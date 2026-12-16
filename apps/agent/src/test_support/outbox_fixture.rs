//! Shared setup and observations for RPC and signed S3 outbox tests.
use crate::{
    AgentNode,
    runtime::s3_events::{FunctionEventInvoker, FunctionInvocation},
};
use contracts::{
    containers::{Create, Kind as ContainerKind},
    s3_events::{BucketNotificationConfig, FunctionNotificationRule, S3_EVENT_KEY_PREFIX},
    table::{
        AttributeValue, PlatformTableClient, PutItemReq, ReturnValues,
        platform_specs::s3_notifications_spec,
    },
};
use model::Result;
use parking_lot::Mutex;
use std::collections::BTreeMap;

#[derive(Default)]
pub struct RecordingFunctionInvoker {
    events: Mutex<Vec<FunctionInvocation>>,
}

impl RecordingFunctionInvoker {
    pub fn snapshot(&self) -> Vec<FunctionInvocation> {
        self.events.lock().clone()
    }
}

impl FunctionEventInvoker for RecordingFunctionInvoker {
    fn invoke(&self, invocation: FunctionInvocation) -> Result<()> {
        self.events.lock().push(invocation);
        Ok(())
    }
}

pub fn create_bucket_req(name: &str) -> Create {
    Create {
        kind: ContainerKind::Bucket,
        name: name.to_owned(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    }
}

pub fn put_function_rule(
    platform: &PlatformTableClient,
    node: &AgentNode,
    bucket: &str,
    generation: String,
    function_arn: &str,
    events: &[&str],
) -> Result<()> {
    let cfg = BucketNotificationConfig {
        queue_configurations: Vec::new(),
        function_configurations: vec![FunctionNotificationRule {
            id: Some(format!("fn-{bucket}")),
            function_arn: function_arn.to_owned(),
            events: events.iter().map(|s| (*s).to_owned()).collect(),
            prefix: None,
            suffix: None,
            bucket_generation: Some(generation),
        }],
    };
    put_notification_json(platform, bucket, serde_json::to_string(&cfg).unwrap())?;
    node.s3_event_dispatcher().unwrap().registry().refresh()
}

pub fn put_notification_json(
    platform: &PlatformTableClient,
    bucket: &str,
    json: String,
) -> Result<()> {
    let table_id = platform.ensure_table(&s3_notifications_spec())?;
    let mut item = BTreeMap::new();
    item.insert("pk".into(), AttributeValue::S(bucket.to_owned()));
    item.insert("revision".into(), AttributeValue::N("1".into()));
    item.insert("config_json".into(), AttributeValue::S(json));
    platform.tables().put_item(&PutItemReq {
        table_id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

pub fn count_s3_event_keys_all_shards(node: &AgentNode) -> Result<usize> {
    let mut total = 0usize;
    for shard in node.microstore_router().shards().iter() {
        let snap = shard.read_snapshot().snapshot()?;
        for entry in snap.scan_prefix_iter(S3_EVENT_KEY_PREFIX, volume::tree::MAX_SCAN) {
            let _ = entry?;
            total += 1;
        }
    }
    Ok(total)
}
