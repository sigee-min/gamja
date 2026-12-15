use contracts::auto_rag::{
    AutoRagStatusReply, PolicyBinding, PolicyOwner,
    rpc::{AutoRagDlqReplayReport, AutoRagRpcResp, PolicyMutation},
};
use model::{Error, Result};
use std::collections::BTreeMap;

pub fn mutate_fixture(
    records: &mut BTreeMap<String, AutoRagStatusReply>,
    id: &str,
    change: PolicyMutation,
) -> Result<AutoRagRpcResp> {
    match change {
        PolicyMutation::Preflight | PolicyMutation::Rebind(_) => Err(Error::Unauthorized),
        PolicyMutation::Adopt { principal } => {
            let rec = records.get_mut(id).ok_or(Error::NotFound)?;
            let owner = PolicyOwner::Staged(principal);
            if let Some(b) = &rec.policy.binding {
                if b.owner != owner {
                    return Err(Error::Unauthorized);
                }
            } else {
                rec.policy.binding = Some(PolicyBinding::new(owner)?);
            }
            Ok(AutoRagRpcResp::Unit)
        }
        PolicyMutation::Activate { expected } => {
            let rec = records.get_mut(id).ok_or(Error::NotFound)?;
            let active = expected.activate()?;
            if rec.policy.binding.as_ref() != Some(&active) {
                expected.check(&rec.policy)?;
                rec.policy.binding = Some(active);
            }
            Ok(AutoRagRpcResp::Unit)
        }
        PolicyMutation::Upsert {
            policy,
            principal,
            expected,
        } => {
            let mut next = *policy;
            let previous = records.get(id);
            next.binding = Some(PolicyBinding::successor(
                previous.map(|s| &s.policy),
                principal,
                expected,
            )?);
            if let Some(prev) = previous {
                next.created_at_ms = prev.policy.created_at_ms;
            }
            next.validate()?;
            let mut status = AutoRagStatusReply {
                policy: next,
                stats: contracts::auto_rag::AutoRagStats {
                    policy_id: id.into(),
                    ..Default::default()
                },
                dlq_entries: vec![],
                dlq_next_cursor: None,
            };
            if let Some(prev) = previous {
                status.stats = prev.stats.clone();
                status.dlq_entries = prev.dlq_entries.clone();
            }
            records.insert(id.into(), status.clone());
            status.policy = status.policy.masked();
            Ok(AutoRagRpcResp::Status(Some(Box::new(status))))
        }
        PolicyMutation::Delete { expected } => {
            expected.check(&records.get(id).ok_or(Error::NotFound)?.policy)?;
            records.remove(id);
            Ok(AutoRagRpcResp::Unit)
        }
        PolicyMutation::Replay {
            expected,
            entry_id,
            limit,
        } => {
            let rec = records.get_mut(id).ok_or(Error::NotFound)?;
            expected.check(&rec.policy)?;
            let mut ids = vec![];
            rec.dlq_entries.retain(|e| {
                if ids.len() < limit && entry_id.as_ref().is_none_or(|x| x == &e.entry_id) {
                    ids.push(e.entry_id.clone());
                    false
                } else {
                    true
                }
            });
            if entry_id.is_some() && ids.is_empty() {
                return Err(Error::NotFound);
            }
            rec.stats.dlq_count = rec.dlq_entries.len() as u64;
            if rec.dlq_entries.is_empty() {
                rec.stats.last_error = None;
            }
            let mut status = rec.clone();
            status.policy = status.policy.masked();
            Ok(AutoRagRpcResp::Replayed(
                AutoRagDlqReplayReport {
                    attempted: ids.len(),
                    recovered: ids.len(),
                    still_failing: 0,
                    replayed_ids: ids,
                },
                Box::new(status),
            ))
        }
    }
}
