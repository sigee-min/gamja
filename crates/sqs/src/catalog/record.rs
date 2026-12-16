//! Queue & DLQ move-task record models, attribute parsing, and DynamoDB Item conversions.

use contracts::authz::{PolicyKind, compile_policy};
pub use contracts::sqs::{RedriveAllowPolicy, RedrivePolicy};
use contracts::{
    sqs::{
        EXTENDED_MAX_MESSAGE_SIZE, MAX_DELAY_SECS, MAX_VISIBILITY_TIMEOUT_SECS, MAX_WAIT_TIME_SECS,
        MIN_MESSAGE_SIZE, MIN_RETENTION_SECS, MessageMoveTaskInfo, SqsError, SqsResult,
        canonical_queue_arn, parse_queue_arn, parse_queue_url_parts,
    },
    table::{AttributeValue, ConditionExpr, Item},
};
use std::collections::BTreeMap;

/// Persisted SQS queue metadata in `_gamja.sqs.queues`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueRecord {
    pub pk: String,
    /// Immutable input to both the durable route pin and cell key prefix.
    pub storage_key: String,
    pub namespace: String,
    pub queue_name: String,
    pub queue_arn: String,
    pub queue_url: String,
    pub fifo: bool,
    pub content_based_dedup: bool,
    pub dedup_scope: String,
    pub fifo_throughput_limit: String,
    pub delay_seconds: u32,
    pub max_message_size: usize,
    pub message_retention_period: u32,
    pub receive_wait_time_seconds: u32,
    pub visibility_timeout: u32,
    pub policy: Option<String>,
    pub redrive_policy: Option<RedrivePolicy>,
    pub redrive_allow_policy: Option<RedriveAllowPolicy>,
    pub tags: BTreeMap<String, String>,
    pub created_ts: u64,
    pub last_modified_ts: u64,
    pub last_purge_ms: u64,
    pub deleting: bool,
    pub generation: u64,
    pub revision: u64,
}

impl QueueRecord {
    pub(super) fn generation_key(pk: &str, generation: u64) -> String {
        format!("{pk}#{generation:016x}")
    }

    pub(crate) fn render_redrive_attributes(
        &self,
        attrs: &mut BTreeMap<String, String>,
    ) -> SqsResult<()> {
        if let Some(policy) = &self.redrive_policy {
            attrs.insert("RedrivePolicy".into(), policy.clone().wire_json()?);
        }
        if let Some(policy) = &self.redrive_allow_policy {
            attrs.insert("RedriveAllowPolicy".into(), policy.clone().wire_json()?);
        }
        Ok(())
    }

    pub fn allows_redrive_from(&self, source_arn: &str) -> bool {
        let Some(allow) = &self.redrive_allow_policy else {
            return true;
        };
        match allow.redrive_permission.as_str() {
            "allowAll" => true,
            "denyAll" => false,
            "byQueue" => {
                let Ok(source) = canonical_queue_arn(source_arn) else {
                    return false;
                };
                allow.source_queue_arns.iter().any(|a| a == &source)
            }
            _ => false,
        }
    }

    pub(crate) fn to_item(&self) -> SqsResult<Item> {
        let mut item = BTreeMap::new();
        item.insert(
            "storage_key".into(),
            AttributeValue::S(self.storage_key.clone()),
        );
        item.insert("pk".into(), AttributeValue::S(self.pk.clone()));
        item.insert(
            "namespace".into(),
            AttributeValue::S(self.namespace.clone()),
        );
        item.insert(
            "queue_name".into(),
            AttributeValue::S(self.queue_name.clone()),
        );
        item.insert(
            "queue_arn".into(),
            AttributeValue::S(self.queue_arn.clone()),
        );
        item.insert(
            "queue_url".into(),
            AttributeValue::S(self.queue_url.clone()),
        );
        item.insert("fifo".into(), AttributeValue::Bool(self.fifo));
        item.insert(
            "content_based_dedup".into(),
            AttributeValue::Bool(self.content_based_dedup),
        );
        item.insert(
            "dedup_scope".into(),
            AttributeValue::S(self.dedup_scope.clone()),
        );
        item.insert(
            "fifo_throughput_limit".into(),
            AttributeValue::S(self.fifo_throughput_limit.clone()),
        );
        item.insert(
            "delay_seconds".into(),
            AttributeValue::N(self.delay_seconds.to_string()),
        );
        item.insert(
            "max_message_size".into(),
            AttributeValue::N(self.max_message_size.to_string()),
        );
        item.insert(
            "message_retention_period".into(),
            AttributeValue::N(self.message_retention_period.to_string()),
        );
        item.insert(
            "receive_wait_time_seconds".into(),
            AttributeValue::N(self.receive_wait_time_seconds.to_string()),
        );
        item.insert(
            "visibility_timeout".into(),
            AttributeValue::N(self.visibility_timeout.to_string()),
        );
        if let Some(ref p) = self.policy {
            item.insert("policy".into(), AttributeValue::S(p.clone()));
        }
        if let Some(ref rp) = self.redrive_policy {
            item.insert(
                "redrive_policy".into(),
                AttributeValue::S(rp.canonical_json()?),
            );
            item.insert(
                "dlq_target_arn".into(),
                AttributeValue::S(rp.dead_letter_target_arn.clone()),
            );
        }
        if let Some(ref rap) = self.redrive_allow_policy {
            item.insert(
                "redrive_allow_policy".into(),
                AttributeValue::S(rap.canonical_json()?),
            );
        }
        let tags_json = serde_json::to_string(&self.tags)
            .map_err(|_| SqsError::internal("serialize queue tags"))?;
        item.insert("tags_json".into(), AttributeValue::S(tags_json));
        item.insert(
            "created_ts".into(),
            AttributeValue::N(self.created_ts.to_string()),
        );
        item.insert(
            "last_modified_ts".into(),
            AttributeValue::N(self.last_modified_ts.to_string()),
        );
        item.insert(
            "last_purge_ms".into(),
            AttributeValue::N(self.last_purge_ms.to_string()),
        );
        item.insert("deleting".into(), AttributeValue::Bool(self.deleting));
        item.insert(
            "generation".into(),
            AttributeValue::N(self.generation.to_string()),
        );
        item.insert(
            "revision".into(),
            AttributeValue::N(self.revision.to_string()),
        );
        Ok(item)
    }

    pub(crate) fn from_item(item: &Item) -> SqsResult<Self> {
        let invalid = || SqsError::internal("invalid stored queue attributes");
        let tags = serde_json::from_str(&attr_str(item, "tags_json")?).map_err(|_| invalid())?;
        let pk = attr_str(item, "pk")?;
        let generation = number(item, "generation")?;
        let policy = attr_opt_str(item, "policy")?;
        if let Some(raw) = &policy {
            compile_policy(raw, PolicyKind::Resource).map_err(|_| invalid())?;
        }
        let redrive_policy = attr_opt_str(item, "redrive_policy")?
            .as_deref()
            .map(RedrivePolicy::parse_canonical)
            .transpose()
            .map_err(|_| invalid())?;
        let redrive_allow_policy = attr_opt_str(item, "redrive_allow_policy")?
            .as_deref()
            .map(RedriveAllowPolicy::parse_canonical)
            .transpose()
            .map_err(|_| invalid())?;
        if attr_opt_str(item, "dlq_target_arn")?.as_ref()
            != redrive_policy.as_ref().map(|rp| &rp.dead_letter_target_arn)
        {
            return Err(invalid());
        }
        let storage_key = match item.get("storage_key") {
            Some(AttributeValue::S(key)) if *key == Self::generation_key(&pk, generation) => {
                key.clone()
            }
            _ => return Err(SqsError::internal("invalid queue storage identity")),
        };
        let row = Self {
            pk,
            storage_key,
            generation,
            policy,
            redrive_policy,
            redrive_allow_policy,
            tags,
            namespace: attr_str(item, "namespace")?,
            queue_name: attr_str(item, "queue_name")?,
            queue_arn: attr_str(item, "queue_arn")?,
            queue_url: attr_str(item, "queue_url")?,
            dedup_scope: attr_str(item, "dedup_scope")?,
            fifo_throughput_limit: attr_str(item, "fifo_throughput_limit")?,
            fifo: attr_bool(item, "fifo")?,
            content_based_dedup: attr_bool(item, "content_based_dedup")?,
            deleting: attr_bool(item, "deleting")?,
            delay_seconds: number(item, "delay_seconds")?,
            max_message_size: number(item, "max_message_size")?,
            message_retention_period: number(item, "message_retention_period")?,
            receive_wait_time_seconds: number(item, "receive_wait_time_seconds")?,
            visibility_timeout: number(item, "visibility_timeout")?,
            created_ts: number(item, "created_ts")?,
            last_modified_ts: number(item, "last_modified_ts")?,
            last_purge_ms: number(item, "last_purge_ms")?,
            revision: number(item, "revision")?,
        };
        let (_, ns, name) = parse_queue_arn(&row.queue_arn).map_err(|_| invalid())?;
        if ns != row.namespace
            || name != row.queue_name
            || row.pk != super::SqsCatalog::queue_pk(&ns, &name)
            || parse_queue_url_parts(&row.queue_url, "root").map_err(|_| invalid())? != (ns, name)
            || row.fifo != row.queue_name.ends_with(".fifo")
            || (!row.fifo && row.content_based_dedup)
            || !(matches!(row.dedup_scope.as_str(), "messageGroup" | "queue")
                || !row.fifo && row.dedup_scope.is_empty())
            || !(matches!(
                row.fifo_throughput_limit.as_str(),
                "perMessageGroupId" | "perQueue"
            ) || !row.fifo && row.fifo_throughput_limit.is_empty())
        {
            return Err(invalid());
        }
        row.validate_limits().map_err(|_| invalid())?;
        Ok(row)
    }

    fn validate_limits(&self) -> SqsResult<()> {
        if self.delay_seconds > MAX_DELAY_SECS {
            return Err(SqsError::invalid_attr_val("DelaySeconds must be 0..=900"));
        }
        if !(MIN_MESSAGE_SIZE..=EXTENDED_MAX_MESSAGE_SIZE).contains(&self.max_message_size) {
            return Err(SqsError::invalid_attr_val(
                "MaximumMessageSize out of range",
            ));
        }
        if !(MIN_RETENTION_SECS..=contracts::sqs::validation::MAX_RETENTION_SECS)
            .contains(&self.message_retention_period)
        {
            return Err(SqsError::invalid_attr_val(
                "MessageRetentionPeriod must be 60..=1209600",
            ));
        }
        if self.receive_wait_time_seconds > MAX_WAIT_TIME_SECS {
            return Err(SqsError::invalid_attr_val(
                "ReceiveMessageWaitTimeSeconds must be 0..=20",
            ));
        }
        if self.visibility_timeout > MAX_VISIBILITY_TIMEOUT_SECS {
            return Err(SqsError::invalid_attr_val(
                "VisibilityTimeout must be 0..=43200",
            ));
        }
        Ok(())
    }
}

pub(crate) fn queue_not_exists_condition() -> ConditionExpr {
    ConditionExpr {
        expression: "attribute_not_exists(pk)".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

impl QueueRecord {
    pub(super) fn condition(&self) -> ConditionExpr {
        let mut clauses = vec!["attribute_exists(pk)".to_owned()];
        let mut values = BTreeMap::new();
        for (key, value) in [("generation", self.generation), ("revision", self.revision)] {
            clauses.push(format!("{key} = :{key}"));
            values.insert(format!(":{key}"), AttributeValue::N(value.to_string()));
        }
        clauses.push("deleting = :state".into());
        values.insert(":state".into(), AttributeValue::Bool(self.deleting));
        ConditionExpr {
            expression: clauses.join(" AND "),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: values,
        }
    }

    pub(super) fn advance(&mut self, now: u64) -> SqsResult<ConditionExpr> {
        let condition = self.condition();
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| SqsError::internal("queue revision exhausted"))?;
        self.last_modified_ts = now;
        Ok(condition)
    }
}

pub(crate) fn move_task_from_item(item: &Item) -> SqsResult<MessageMoveTaskInfo> {
    Ok(MessageMoveTaskInfo {
        task_handle: Some(attr_str(item, "task_handle")?),
        status: attr_str(item, "status")?,
        source_arn: attr_str(item, "source_arn")?,
        destination_arn: attr_opt_str(item, "destination_arn")?,
        max_number_of_messages_per_second: optional_number(item, "max_per_sec")?,
        approximate_number_of_messages_moved: number(item, "approx_moved")?,
        approximate_number_of_messages_to_move: optional_number(item, "approx_to_move")?,
        failure_reason: attr_opt_str(item, "failure_reason")?,
        started_timestamp: number(item, "started_ts")?,
    })
}

pub(crate) fn apply_attributes(
    rec: &mut QueueRecord,
    attrs: &BTreeMap<String, String>,
    is_create: bool,
) -> SqsResult<()> {
    for (k, v) in attrs {
        match k.as_str() {
            "DelaySeconds" => {
                let n: u32 = v
                    .parse()
                    .map_err(|_| SqsError::invalid_attr_val("Invalid DelaySeconds"))?;
                rec.delay_seconds = n;
            }
            "MaximumMessageSize" => {
                let n: usize = v
                    .parse()
                    .map_err(|_| SqsError::invalid_attr_val("Invalid MaximumMessageSize"))?;
                rec.max_message_size = n;
            }
            "MessageRetentionPeriod" => {
                let n: u32 = v
                    .parse()
                    .map_err(|_| SqsError::invalid_attr_val("Invalid MessageRetentionPeriod"))?;
                rec.message_retention_period = n;
            }
            "ReceiveMessageWaitTimeSeconds" => {
                let n: u32 = v.parse().map_err(|_| {
                    SqsError::invalid_attr_val("Invalid ReceiveMessageWaitTimeSeconds")
                })?;
                rec.receive_wait_time_seconds = n;
            }
            "VisibilityTimeout" => {
                let n: u32 = v
                    .parse()
                    .map_err(|_| SqsError::invalid_attr_val("Invalid VisibilityTimeout"))?;
                rec.visibility_timeout = n;
            }
            "Policy" => {
                if v.trim().is_empty() {
                    rec.policy = None;
                } else {
                    compile_policy(v, PolicyKind::Resource)
                        .map_err(|_| SqsError::invalid_attr_val("Invalid Policy JSON"))?;
                    rec.policy = Some(v.clone());
                }
            }
            "RedrivePolicy" => {
                if v.trim().is_empty() {
                    rec.redrive_policy = None;
                } else {
                    rec.redrive_policy = Some(RedrivePolicy::parse_canonical(v)?);
                }
            }
            "RedriveAllowPolicy" => {
                if v.trim().is_empty() {
                    rec.redrive_allow_policy = None;
                } else {
                    rec.redrive_allow_policy = Some(RedriveAllowPolicy::parse_canonical(v)?);
                }
            }
            "FifoQueue" => {
                let b = parse_bool_attr(v, "FifoQueue")?;
                if !is_create && b != rec.fifo {
                    return Err(SqsError::invalid_attr_name("Cannot change FifoQueue"));
                }
                rec.fifo = b;
            }
            "ContentBasedDeduplication" => {
                let b = parse_bool_attr(v, "ContentBasedDeduplication")?;
                if !rec.fifo && b {
                    return Err(SqsError::invalid_attr_name(
                        "ContentBasedDeduplication requires a FIFO queue",
                    ));
                }
                rec.content_based_dedup = b;
            }
            "DeduplicationScope" => {
                if !matches!(v.as_str(), "messageGroup" | "queue") {
                    return Err(SqsError::invalid_attr_val(
                        "DeduplicationScope must be messageGroup or queue",
                    ));
                }
                rec.dedup_scope = v.clone();
            }
            "FifoThroughputLimit" => {
                if !matches!(v.as_str(), "perMessageGroupId" | "perQueue") {
                    return Err(SqsError::invalid_attr_val(
                        "FifoThroughputLimit must be perMessageGroupId or perQueue",
                    ));
                }
                rec.fifo_throughput_limit = v.clone();
            }
            "SqsManagedSseEnabled" | "KmsMasterKeyId" | "KmsDataKeyReusePeriodSeconds" => {}
            other => {
                return Err(SqsError::invalid_attr_name(format!(
                    "Unknown attribute {other}"
                )));
            }
        }
    }
    rec.validate_limits()
}

pub(crate) fn attributes_match_existing(
    existing: &QueueRecord,
    requested: &BTreeMap<String, String>,
    fifo: bool,
) -> bool {
    if existing.fifo != fifo {
        return false;
    }
    let mut clone = existing.clone();
    if apply_attributes(&mut clone, requested, true).is_err() {
        return false;
    }
    clone.delay_seconds == existing.delay_seconds
        && clone.max_message_size == existing.max_message_size
        && clone.message_retention_period == existing.message_retention_period
        && clone.receive_wait_time_seconds == existing.receive_wait_time_seconds
        && clone.visibility_timeout == existing.visibility_timeout
        && clone.content_based_dedup == existing.content_based_dedup
        && clone.dedup_scope == existing.dedup_scope
        && clone.fifo_throughput_limit == existing.fifo_throughput_limit
        && clone.policy == existing.policy
        && clone.redrive_policy == existing.redrive_policy
        && clone.redrive_allow_policy == existing.redrive_allow_policy
}

fn parse_bool_attr(v: &str, name: &str) -> SqsResult<bool> {
    if v.eq_ignore_ascii_case("true") {
        Ok(true)
    } else if v.eq_ignore_ascii_case("false") {
        Ok(false)
    } else {
        Err(SqsError::invalid_attr_val(format!(
            "{name} must be true or false"
        )))
    }
}

pub(crate) fn attr_str(item: &Item, k: &str) -> SqsResult<String> {
    match item.get(k) {
        Some(AttributeValue::S(s)) => Ok(s.clone()),
        _ => Err(SqsError::internal(format!("missing string attr {k}"))),
    }
}

fn attr_opt_str(item: &Item, k: &str) -> SqsResult<Option<String>> {
    item.get(k).map(|_| attr_str(item, k)).transpose()
}

fn optional_number<T: std::str::FromStr>(item: &Item, k: &str) -> SqsResult<Option<T>> {
    item.get(k).map(|_| number(item, k)).transpose()
}

fn number<T: std::str::FromStr>(item: &Item, k: &str) -> SqsResult<T> {
    let invalid = || SqsError::internal(format!("invalid numeric attr {k}"));
    match item.get(k) {
        Some(AttributeValue::N(n)) => n.parse().map_err(|_| invalid()),
        _ => Err(invalid()),
    }
}

fn attr_bool(item: &Item, k: &str) -> SqsResult<bool> {
    match item.get(k) {
        Some(AttributeValue::Bool(b)) => Ok(*b),
        _ => Err(SqsError::internal(format!("invalid boolean attr {k}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::SqsCatalog;
    use contracts::{
        sqs::{CreateQueueReq, SqsErrorCode},
        table::{PutItemReq, ReturnValues, TablePort},
        test_support::MemTable,
    };
    use std::sync::Arc;

    #[test]
    fn queue_writer_fields_are_required_before_mutation() -> SqsResult<()> {
        let table = Arc::new(MemTable::new());
        let catalog = SqsCatalog::new(
            table.clone(),
            table.clone(),
            "us-east-1",
            "https://sqs.test",
        );
        let table_id = catalog.ensure_tables()?.queues_id;
        let mut row = catalog.new_queue(
            &CreateQueueReq {
                queue_name: "orders".into(),
                ..Default::default()
            },
            "root",
            false,
        )?;
        row.generation = 0;
        row.revision = 0;
        row.storage_key = QueueRecord::generation_key(&row.pk, 0);
        let item = row.to_item()?;
        assert_eq!(QueueRecord::from_item(&item)?, row);
        let reject = |bad: &Item| {
            assert!(
                matches!(
                    QueueRecord::from_item(bad),
                    Err(SqsError {
                        code: SqsErrorCode::InternalError,
                        ..
                    })
                ),
                "{bad:?}"
            );
        };
        for field in item.keys() {
            let mut bad = item.clone();
            bad.remove(field);
            reject(&bad);
            bad.insert(field.clone(), AttributeValue::B(vec![]));
            reject(&bad);
        }
        for deleting in [false, true] {
            let mut candidate = row.clone();
            candidate.deleting = deleting;
            let valid = candidate.to_item()?;
            assert_eq!(QueueRecord::from_item(&valid)?, candidate);

            let mut absent = valid.clone();
            absent.remove("storage_key");
            reject(&absent);

            let mut bare = valid.clone();
            bare.insert(
                "storage_key".into(),
                AttributeValue::S(candidate.pk.clone()),
            );
            reject(&bare);

            let mut wrong_gen = valid.clone();
            wrong_gen.insert(
                "storage_key".into(),
                AttributeValue::S(QueueRecord::generation_key(
                    &candidate.pk,
                    candidate.generation + 1,
                )),
            );
            reject(&wrong_gen);
        }
        for field in [
            "policy",
            "redrive_policy",
            "redrive_allow_policy",
            "dlq_target_arn",
            "tags_json",
            "dedup_scope",
            "fifo_throughput_limit",
            "queue_arn",
            "queue_url",
            "pk",
        ] {
            for value in [
                AttributeValue::S("invalid".into()),
                AttributeValue::Bool(false),
            ] {
                let mut bad = item.clone();
                bad.insert(field.into(), value);
                reject(&bad);
            }
        }
        for (field, n) in [
            ("generation", "bad"),
            ("revision", "-1"),
            ("delay_seconds", "4294967296"),
            ("visibility_timeout", "43201"),
            ("message_retention_period", "59"),
            ("max_message_size", "0"),
            ("receive_wait_time_seconds", "21"),
        ] {
            let mut bad = item.clone();
            bad.insert(field.into(), AttributeValue::N(n.into()));
            reject(&bad);
        }
        let redrive = serde_json::json!({
            "deadLetterTargetArn":"arn:gamja:sqs:us-east-1:root:dlq", "maxReceiveCount":1
        });
        let deny = serde_json::json!({
            "Version":"2012-10-17",
            "Statement":[{"Effect":"Deny","Principal":"*","Action":"sqs:SendMessage","Resource":"*"}]
        });
        let attrs = BTreeMap::from([
            ("RedrivePolicy".into(), redrive.to_string()),
            (
                "RedriveAllowPolicy".into(),
                r#"{"redrivePermission":"denyAll"}"#.into(),
            ),
            ("Policy".into(), deny.to_string()),
        ]);
        apply_attributes(&mut row, &attrs, false)?;
        let mut bad = row.to_item()?;
        assert_eq!(QueueRecord::from_item(&bad)?, row);
        bad.remove("dlq_target_arn");
        reject(&bad);
        let mut bad = row.to_item()?;
        bad.insert("tags_json".into(), AttributeValue::S(r#"{"key":1}"#.into()));
        table
            .put_item(&PutItemReq {
                table_id,
                item: bad,
                condition: None,
                return_values: ReturnValues::None,
            })
            .map_err(SqsError::from_model_error)?;
        let before = table.row_write_count(table_id);
        assert_eq!(
            catalog
                .list_dlq_source_queues("arn:gamja:sqs:us-east-1:root:dlq", None, None)
                .unwrap_err()
                .code,
            SqsErrorCode::InternalError
        );
        assert_eq!(
            catalog
                .list_queues("root", None, None, None)
                .unwrap_err()
                .code,
            SqsErrorCode::InternalError
        );
        assert_eq!(
            catalog.get_queue_by_arn(&row.queue_arn).unwrap_err().code,
            SqsErrorCode::InternalError
        );
        assert_eq!(
            catalog.record_purge(&row.pk, 1).unwrap_err().code,
            SqsErrorCode::InternalError
        );
        assert_eq!(table.row_write_count(table_id), before);
        Ok(())
    }
}
