//! Generation-conditioned catalog mutations for SQS queues.

use super::{QueueRecord, SqsCatalog, record::apply_attributes};
use contracts::sqs::{
    AddPermissionReq, RemovePermissionReq, SqsError, SqsErrorCode, SqsResult,
    parse_queue_url_parts, wire_queue_arn,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Limit on conditional saves per queue mutation. With eight
/// writers saturating one queue, 5 of 8000 release-probe calls of an edit reached it.
const SAVE_ATTEMPTS: u32 = 128;

impl SqsCatalog {
    pub fn set_queue_attributes(
        &self,
        pk: &str,
        attrs: &BTreeMap<String, String>,
    ) -> SqsResult<QueueRecord> {
        self.mutate_active_queue(pk, |rec| apply_attributes(rec, attrs, false))
    }

    pub(crate) fn admit_purge(&self, queue: QueueRecord, cooldown_secs: u64) -> SqsResult<()> {
        self.mutate_queue(queue, Self::get_queue_by_pk_uncached_active, |rec| {
            // Zero is the stored sentinel for a queue that has never been purged.
            let now = self.clock.now_ms().max(1);
            if rec.last_purge_ms != 0 && now.saturating_sub(rec.last_purge_ms) / 1000 < cooldown_secs {
                return Err(SqsError::new(
                    SqsErrorCode::PurgeQueueInProgress,
                    format!("Only one PurgeQueue operation on a queue is allowed every {cooldown_secs} seconds."),
                ));
            }
            rec.last_purge_ms = now;
            Ok(())
        })?;
        Ok(())
    }

    pub fn add_permission(&self, pk: &str, req: &AddPermissionReq) -> SqsResult<QueueRecord> {
        if req.label.is_empty() || req.label.len() > 80 {
            return Err(SqsError::invalid_param("Invalid permission Label"));
        }
        if req.aws_account_ids.is_empty() || req.actions.is_empty() {
            return Err(SqsError::missing_param(
                "AWSAccountId and ActionName are required",
            ));
        }
        self.mutate_active_queue(pk, |rec| {
            // The queue `Policy` attribute is an AWS-shaped document echoed on the SQS wire.
            let wire_arn = wire_queue_arn(&rec.queue_arn)?;
            let mut doc: Value = match &rec.policy {
                Some(p) => serde_json::from_str(p)
                    .map_err(|_| SqsError::invalid_attr_val("Corrupt queue policy JSON"))?,
                None => json!({
                    "Version": "2012-10-17",
                    "Id": format!("{wire_arn}/SQSDefaultPolicy"),
                    "Statement": []
                }),
            };
            let principals: Vec<Value> = req
                .aws_account_ids
                .iter()
                .map(|id| Value::String(id.clone()))
                .collect();
            let actions: Vec<Value> = req
                .actions
                .iter()
                .map(|act| {
                    if act.starts_with("sqs:") || act == "*" {
                        Value::String(act.clone())
                    } else {
                        Value::String(format!("sqs:{act}"))
                    }
                })
                .collect();
            let stmt = json!({
                "Sid": req.label,
                "Effect": "Allow",
                "Principal": { "AWS": principals },
                "Action": actions,
                "Resource": wire_arn,
            });
            let stmts = doc
                .as_object_mut()
                .and_then(|o| o.get_mut("Statement"))
                .and_then(Value::as_array_mut)
                .ok_or_else(|| SqsError::invalid_attr_val("Policy Statement must be an array"))?;
            stmts.retain(|s| s.get("Sid").and_then(Value::as_str) != Some(req.label.as_str()));
            stmts.push(stmt);
            rec.policy =
                Some(serde_json::to_string(&doc).map_err(|e| SqsError::internal(e.to_string()))?);
            Ok(())
        })
    }

    pub fn remove_permission(&self, pk: &str, req: &RemovePermissionReq) -> SqsResult<QueueRecord> {
        self.mutate_active_queue(pk, |rec| {
            let Some(ref p) = rec.policy else {
                return Err(SqsError::invalid_param("Queue policy does not exist"));
            };
            let mut doc: Value = serde_json::from_str(p)
                .map_err(|_| SqsError::invalid_attr_val("Corrupt queue policy JSON"))?;
            let stmts = doc
                .as_object_mut()
                .and_then(|o| o.get_mut("Statement"))
                .and_then(Value::as_array_mut)
                .ok_or_else(|| SqsError::invalid_attr_val("Policy Statement must be an array"))?;
            let before = stmts.len();
            stmts.retain(|s| s.get("Sid").and_then(Value::as_str) != Some(req.label.as_str()));
            if stmts.len() == before {
                return Err(SqsError::invalid_param("Permission label not found"));
            }
            rec.policy = if stmts.is_empty() {
                None
            } else {
                Some(serde_json::to_string(&doc).map_err(|e| SqsError::internal(e.to_string()))?)
            };
            Ok(())
        })
    }

    pub fn tag_queue(&self, pk: &str, tags: &BTreeMap<String, String>) -> SqsResult<()> {
        self.mutate_active_queue(pk, |rec| {
            for (k, v) in tags {
                rec.tags.insert(k.clone(), v.clone());
            }
            if rec.tags.len() > contracts::sqs::validation::MAX_TAGS_PER_QUEUE {
                return Err(SqsError::invalid_param("Exceeded max tags per queue (50)"));
            }
            Ok(())
        })?;
        Ok(())
    }

    pub fn untag_queue(&self, pk: &str, keys: &[String]) -> SqsResult<()> {
        self.mutate_active_queue(pk, |rec| {
            for k in keys {
                rec.tags.remove(k);
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Persist `deleting = true` in `_gamja.sqs.queues` so concurrent
    /// opens and restarts fail closed while purge and route unpinning complete (retryable if
    /// already marked `deleting = true`).
    pub fn mark_queue_deleting_by_url(
        &self,
        queue_url: &str,
        default_ns: &str,
    ) -> SqsResult<QueueRecord> {
        let (ns, name) = parse_queue_url_parts(queue_url, default_ns)?;
        let pk = Self::queue_pk(&ns, &name);
        // The raw lookup: a tombstone of this generation is a committed deletion to finish.
        let lookup = Self::get_queue_by_pk_uncached_raw;
        let queue = lookup(self, &pk)?.ok_or_else(SqsError::non_existent_queue)?;
        self.mutate_queue(queue, lookup, |rec| {
            rec.deleting = true;
            Ok(())
        })
    }

    fn mutate_active_queue(
        &self,
        pk: &str,
        mutate: impl Fn(&mut QueueRecord) -> SqsResult<()>,
    ) -> SqsResult<QueueRecord> {
        let lookup = Self::get_queue_by_pk_uncached_active;
        self.mutate_queue(self.get_queue_by_pk(pk)?, lookup, mutate)
    }

    /// Apply `mutate` to the current record of the generation first read. A save that loses to
    /// another revision is applied again to the reloaded record, so it is validated afresh.
    /// A tombstone, which only the raw `lookup` returns, is final and is returned unsaved.
    fn mutate_queue(
        &self,
        mut rec: QueueRecord,
        lookup: fn(&Self, &str) -> SqsResult<Option<QueueRecord>>,
        mutate: impl Fn(&mut QueueRecord) -> SqsResult<()>,
    ) -> SqsResult<QueueRecord> {
        let mut attempts = SAVE_ATTEMPTS;
        let generation = rec.generation;
        while !rec.deleting {
            if attempts == 0 {
                return Err(SqsError::internal(
                    "The queue changed concurrently; retry the request.",
                ));
            }
            attempts -= 1;
            let condition = rec.advance(self.clock.now_secs())?;
            mutate(&mut rec)?;
            if self.save_queue_conditional(&rec, condition)? {
                break;
            }
            // Reload after the last attempt too: a gone queue is not contention.
            rec = lookup(self, &rec.pk)?.ok_or_else(SqsError::non_existent_queue)?;
            if rec.generation != generation {
                return Err(SqsError::non_existent_queue());
            }
        }
        Ok(rec)
    }
}
