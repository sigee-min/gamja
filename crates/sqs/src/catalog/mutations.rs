//! Generation-conditioned catalog mutations for active SQS queues.

use super::{QueueRecord, SqsCatalog, record::apply_attributes};
use contracts::sqs::{AddPermissionReq, RemovePermissionReq, SqsError, SqsResult, wire_queue_arn};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Saves one settings edit may lose to other revisions before it gives up. With eight writers
/// saturating one queue, 5 of 8000 release-probe calls reached it.
const SETTINGS_SAVE_ATTEMPTS: u32 = 128;

impl SqsCatalog {
    pub fn set_queue_attributes(
        &self,
        pk: &str,
        attrs: &BTreeMap<String, String>,
    ) -> SqsResult<QueueRecord> {
        self.mutate_active_queue(pk, SETTINGS_SAVE_ATTEMPTS, |rec| {
            apply_attributes(rec, attrs, false)
        })
    }

    pub fn record_purge(&self, pk: &str, ts_ms: u64) -> SqsResult<()> {
        // One save only: the purge this records has already run and is never replayed.
        self.mutate_active_queue(pk, 1, |rec| {
            rec.last_purge_ms = ts_ms;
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
        self.mutate_active_queue(pk, SETTINGS_SAVE_ATTEMPTS, |rec| {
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
        self.mutate_active_queue(pk, SETTINGS_SAVE_ATTEMPTS, |rec| {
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
        self.mutate_active_queue(pk, SETTINGS_SAVE_ATTEMPTS, |rec| {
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
        self.mutate_active_queue(pk, SETTINGS_SAVE_ATTEMPTS, |rec| {
            for k in keys {
                rec.tags.remove(k);
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Apply `mutate` to the current record of the generation first read. A save that loses to
    /// another revision is applied again to the reloaded record, so it is validated afresh.
    fn mutate_active_queue(
        &self,
        pk: &str,
        attempts: u32,
        mutate: impl Fn(&mut QueueRecord) -> SqsResult<()>,
    ) -> SqsResult<QueueRecord> {
        let load = || {
            self.get_queue_by_pk_uncached_active(pk)?
                .ok_or_else(SqsError::non_existent_queue)
        };
        let mut rec = load()?;
        let generation = rec.generation;
        for _ in 0..attempts {
            let condition = rec.advance(self.clock.now_secs())?;
            mutate(&mut rec)?;
            if self.save_queue_conditional(&rec, condition)? {
                return Ok(rec);
            }
            // Reload after the last attempt too: a gone queue is not contention.
            rec = load()?;
            if rec.generation != generation {
                return Err(SqsError::non_existent_queue());
            }
        }
        Err(SqsError::internal(
            "The queue changed concurrently; retry the request.",
        ))
    }
}
