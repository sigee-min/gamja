#![forbid(unsafe_code)]
//! S3 bucket notification dispatcher invoked once per object during typed S3 branch merges.

use contracts::{
    branch::{S3MergeEvent, S3MergeNotifier},
    sqs::{GetQueueUrlReq, SendMessageReq, SqsPort, parse_queue_arn},
    table::{AttributeValue, GetItemReq, KeyScalar, TableKey, TableName, TablePort},
};
use model::{Error, Result};
use serde::Deserialize;
use std::{collections::BTreeMap, sync::Arc};

use crate::runtime::microstore_routing::MicroStoreTableRouter;

const S3_NOTIFICATIONS_TABLE: &str = "_gamja.s3.notifications";

#[derive(Deserialize)]
struct StoredNotificationConfig {
    #[serde(default)]
    queue_configurations: Vec<StoredQueueRule>,
}

#[derive(Deserialize)]
struct StoredQueueRule {
    queue_arn: String,
    #[serde(default)]
    events: Vec<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    suffix: Option<String>,
}

/// Dispatches configured `_gamja.s3.notifications` SQS rules for merged S3 objects.
pub struct AgentS3MergeNotifier {
    table_router: Arc<MicroStoreTableRouter>,
    sqs: Arc<dyn SqsPort>,
}

impl AgentS3MergeNotifier {
    pub fn new(table_router: Arc<MicroStoreTableRouter>, sqs: Arc<dyn SqsPort>) -> Self {
        Self { table_router, sqs }
    }
}

impl S3MergeNotifier for AgentS3MergeNotifier {
    fn on_object_event(&self, event: S3MergeEvent) -> Result<()> {
        let table_name = TableName::parse(S3_NOTIFICATIONS_TABLE)?;
        let schema = match self.table_router.get_table_schema_by_name(&table_name) {
            Ok(s) => s,
            Err(Error::NotFound) => return Ok(()),
            Err(err) => return Err(err),
        };
        let resp = self.table_router.get_item(&GetItemReq {
            table_id: schema.id,
            key: TableKey {
                pk: KeyScalar::String(event.bucket.clone()),
                sk: None,
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        let Some(item) = resp.item else {
            return Ok(());
        };
        let Some(AttributeValue::S(json)) = item.get("config_json") else {
            return Ok(());
        };
        let cfg: StoredNotificationConfig = serde_json::from_str(json)
            .map_err(|_| Error::Corruption("invalid bucket notification JSON".into()))?;
        let short_event = event
            .event_name
            .strip_prefix("s3:")
            .unwrap_or(event.event_name);
        let payload = serde_json::json!({
            "Records": [{
                "eventVersion": "2.1",
                "eventSource": "aws:s3",
                "eventName": short_event,
                "s3": {
                    "bucket": { "name": event.bucket },
                    "object": {
                        "key": event.key,
                        "size": event.size,
                        "eTag": event.etag,
                        "versionId": event.version_id,
                    }
                }
            }]
        })
        .to_string();

        for rule in &cfg.queue_configurations {
            if !rule_matches(rule, event.event_name, &event.key) {
                continue;
            }
            let (_region, account_id, queue_name) =
                parse_queue_arn(&rule.queue_arn).map_err(|e| {
                    Error::InvalidArgument(format!("invalid SQS queue ARN: {e}").into())
                })?;
            let url = block_on_sqs(self.sqs.get_queue_url(&GetQueueUrlReq {
                namespace: account_id.clone(),
                queue_name,
                queue_owner_aws_account_id: Some(account_id),
            }))?
            .queue_url;
            block_on_sqs(self.sqs.send_message(&SendMessageReq {
                queue_url: url,
                message_body: payload.clone(),
                delay_seconds: None,
                message_group_id: None,
                message_deduplication_id: None,
                message_attributes: BTreeMap::new(),
                message_system_attributes: BTreeMap::new(),
            }))?;
        }
        Ok(())
    }
}

fn block_on_sqs<F, T>(fut: F) -> Result<T>
where
    F: std::future::Future<Output = std::result::Result<T, contracts::sqs::SqsError>>,
{
    let res = match tokio::runtime::Handle::try_current() {
        Ok(handle) => tokio::task::block_in_place(|| handle.block_on(fut)),
        Err(_) => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| {
                    Error::OutcomeUnknown(
                        format!("failed to build tokio runtime for S3 merge notifier: {e}").into(),
                    )
                })?;
            rt.block_on(fut)
        }
    };
    res.map_err(|e| {
        Error::OutcomeUnknown(format!("S3 merge notification SQS dispatch failed: {e}").into())
    })
}

fn rule_matches(rule: &StoredQueueRule, event_name: &str, key: &str) -> bool {
    let event_ok = rule.events.iter().any(|pat| {
        if let Some(prefix) = pat.strip_suffix('*') {
            event_name.starts_with(prefix)
        } else {
            pat == event_name
        }
    });
    if !event_ok {
        return false;
    }
    if let Some(prefix) = &rule.prefix
        && !key.starts_with(prefix.as_str())
    {
        return false;
    }
    if let Some(suffix) = &rule.suffix
        && !key.ends_with(suffix.as_str())
    {
        return false;
    }
    true
}
