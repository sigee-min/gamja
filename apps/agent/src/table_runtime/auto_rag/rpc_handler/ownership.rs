use super::*;
use crate::table_runtime::auto_rag::AutoRagRuntime;
use contracts::auto_rag::{PolicyBinding, PolicyOwner, rpc::PolicyMutation};

impl AutoRagRuntime {
    pub(in crate::table_runtime::auto_rag) fn require_migrated(&self) -> Result<()> {
        if self
            .zero_egress_worker()
            .list_policies()?
            .iter()
            .any(|p| p.source_owner.is_some() && p.needs_adoption())
        {
            return Err(Error::conflict("Auto-RAG owner migration pending"));
        }
        Ok(())
    }

    fn migrate(&self, id: &str, change: PolicyMutation) -> Result<()> {
        let mut epoch = self.policy_gate.write();
        let old = self.get_policy(id)?.ok_or(Error::NotFound)?;
        self.check_binding(&old)?;
        let mut next = old.clone();
        next.binding = Some(match change {
            PolicyMutation::Adopt { principal } => {
                let owner = PolicyOwner::Staged(principal);
                if let Some(existing) = &old.binding {
                    return if existing.owner == owner {
                        Ok(())
                    } else {
                        Err(Error::conflict("ambiguous Auto-RAG owner"))
                    };
                }
                PolicyBinding::new(owner)?
            }
            PolicyMutation::Activate { expected } => {
                let active = expected.activate()?;
                if old.binding.as_ref() == Some(&active) {
                    return Ok(());
                }
                expected.check(&old)?;
                active
            }
            _ => return Err(Error::Unauthorized),
        });
        self.zero_egress_worker()
            .replace_policy(&next, Some(&old))?;
        *epoch = epoch.saturating_add(1);
        self.policy_epoch.store(*epoch, Ordering::Release);
        Ok(())
    }
}

impl AgentAutoRagRpc {
    pub(super) fn upsert(
        &self,
        authority: &Arc<TableRuntime>,
        policy: &AutoRagPolicy,
        caller: Option<(String, Option<PolicyBinding>, Option<String>)>,
    ) -> Result<PolicyBinding> {
        let precondition = if self.table_router.owns_local_ddl() {
            UpsertPrecondition::Any
        } else {
            let is_existing = authority
                .auto_rag()
                .get_policy(&policy.policy_id)?
                .is_some();
            if !policy.enabled && is_existing {
                UpsertPrecondition::MustExist
            } else {
                self.validate_policy_target(policy)?;
                UpsertPrecondition::Any
            }
        };
        #[cfg(test)]
        {
            let hook = self.after_policy_read.lock().take();
            if let Some(hook) = hook {
                hook(self)?;
            }
        }

        authority.auto_rag().check_binding(policy)?;
        authority
            .auto_rag()
            .publish_policy(policy, precondition, caller)
    }

    pub(super) fn mutate(&self, id: &str, change: PolicyMutation) -> Result<AutoRagRpcResp> {
        validate_policy_id(id)?;
        if !matches!(
            &change,
            PolicyMutation::Preflight | PolicyMutation::Rebind(_)
        ) {
            validate_free_form_policy_id(id)?;
        }
        let authority = self.authority_engine()?;
        let rt = authority.auto_rag();
        let status = |binding: &PolicyBinding| {
            let reply = rt.status(id)?;
            binding.check(&reply.policy)?;
            Ok::<_, Error>(Box::new(reply))
        };
        let response = match change {
            PolicyMutation::Preflight => return self.preflight(rt),
            PolicyMutation::Rebind(write) => return self.rebind(rt, id, *write),
            change @ (PolicyMutation::Adopt { .. } | PolicyMutation::Activate { .. }) => {
                rt.migrate(id, change)?;
                AutoRagRpcResp::Unit
            }
            PolicyMutation::Upsert {
                provider_etag,
                policy,
                principal,
                expected,
            } => {
                if id != policy.policy_id || policy.binding.is_some() {
                    return Err(Error::Unauthorized);
                }
                let binding = self.upsert(
                    &authority,
                    &policy,
                    Some((principal, expected, provider_etag)),
                )?;
                AutoRagRpcResp::Status(Some(status(&binding)?))
            }
            PolicyMutation::Delete { expected } => {
                rt.delete_checked(id, Some(&expected))?;
                AutoRagRpcResp::Unit
            }
            PolicyMutation::Replay {
                expected,
                entry_id,
                limit,
            } => {
                if let Some(entry) = entry_id.as_deref() {
                    validate_policy_id(entry)?;
                }
                let part = rt.replay_checked(id, entry_id.as_deref(), limit, Some(&expected))?;
                return Ok(AutoRagRpcResp::Replayed(
                    AutoRagDlqReplayReport {
                        attempted: part.attempted,
                        recovered: part.recovered,
                        still_failing: part.still_failing,
                        replayed_ids: Vec::new(),
                    },
                    status(&expected)?,
                ));
            }
        };
        self.refresh_matcher(&authority)?;
        self.notify_policy_change();
        Ok(response)
    }
}
