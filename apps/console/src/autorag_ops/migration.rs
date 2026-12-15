//! Quiesce old binaries before upgrading. The agent rejects policy mutations
//! while an unbound or staged record exists. Staged bindings are durable
//! receipts across interruption, even after retirement of the legacy rows.
use super::*;
use crate::shared::owner_state::TableOwnerStateBackend;
use contracts::auto_rag::PolicyOwner;
use std::collections::BTreeMap;

impl AutoRagCatalogService {
    pub(crate) fn migrate_owners(&self, source: &TableOwnerStateBackend) -> Result<()> {
        let pending = || -> Result<_> {
            let mut isolated = std::collections::BTreeSet::new();
            let mut result = BTreeMap::new();
            for policy in self.backend.list_policies()? {
                if policy.source_owner.is_none() {
                    isolated.insert(policy.policy_id);
                    continue;
                }
                if policy.needs_adoption()
                    && result.insert(policy.policy_id, policy.binding).is_some()
                {
                    return Err(Error::conflict("ambiguous Auto-RAG policy"));
                }
            }
            Ok((result, isolated))
        };
        let (policies, isolated) = pending()?;
        if policies.is_empty() {
            return Ok(());
        }
        let rows = source.legacy_rag_rows()?;
        if rows
            .keys()
            .any(|id| !policies.contains_key(id) && !isolated.contains(id))
        {
            return Err(Error::conflict("unmatched Auto-RAG owner"));
        }
        let mut plan = BTreeMap::new();
        for (id, current) in &policies {
            let principal = match (current, rows.get(id)) {
                (
                    Some(PolicyBinding {
                        owner: PolicyOwner::Staged(owner),
                        ..
                    }),
                    legacy,
                ) if legacy.is_none_or(|s| s == owner) => owner,
                (None, Some(owner)) => owner,
                _ => return Err(Error::conflict("missing or inconsistent Auto-RAG owner")),
            };
            plan.insert(id.clone(), PolicyOwner::Staged(principal.clone()));
        }
        let apply = |id: &str, change| match self.backend.mutate(id, change)? {
            AutoRagRpcResp::Unit => Ok(()),
            _ => Err(unexpected_rpc_reply("Auto-RAG owner migration")),
        };
        for (id, principal) in &rows {
            if matches!(policies.get(id), Some(None)) {
                apply(
                    id,
                    PolicyMutation::Adopt {
                        principal: principal.clone(),
                    },
                )?;
            }
        }
        let (staged, still_isolated) = pending()?;
        if isolated != still_isolated
            || staged.len() != plan.len()
            || staged
                .iter()
                .any(|(id, b)| b.as_ref().map(|b| &b.owner) != plan.get(id))
            || source.legacy_rag_rows()? != rows
        {
            return Err(Error::conflict("incomplete Auto-RAG owner migration"));
        }
        for id in rows.keys().filter(|id| staged.contains_key(*id)) {
            source.retire_rag_row(id)?;
        }
        for (id, binding) in staged {
            apply(
                &id,
                PolicyMutation::Activate {
                    expected: binding.ok_or(Error::Unauthorized)?,
                },
            )?;
        }
        Ok(())
    }
}
