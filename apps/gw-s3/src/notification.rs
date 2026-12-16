//! `gamja-gw-s3` adapters persisting bucket notification rules in `_gamja.s3.notifications`
//! (`TablePort`) and dispatching `aws:s3` event payloads directly into `gamja-sqs` (`SqsPort`).

use contracts::notification::Document;
use contracts::{
    sqs::{GetQueueUrlReq, SendMessageReq, SqsPort, parse_queue_arn},
    table::{PlatformTableClient, PutItemReq, ReturnValues, platform_specs::s3_notifications_spec},
};
use model::Result;

use s3::notification::{
    BucketNotificationConfig, NotificationConfigStore, NotificationFuture, SqsEventDispatcher,
};
use std::{future::Future, pin::Pin, sync::Arc};
use transport::{AgentPool, SqsRpcClient};

struct TableNotificationStore(PlatformTableClient);

impl NotificationConfigStore for TableNotificationStore {
    fn get_bucket_notification<'a>(&'a self, bucket: &'a str) -> NotificationFuture<'a, Document> {
        let bucket = bucket.to_owned();
        Box::pin(async move {
            let client = self.0.clone();
            tokio::task::spawn_blocking(move || {
                let table_id = client.ensure_table(&s3_notifications_spec())?;
                let table = client.tables();
                Document::decode(table.get_item(&Document::read(table_id, &bucket))?.item)
            })
            .await
            .map_err(|e| {
                model::Error::Backend(format!("notification get join error: {e}").into())
            })?
        })
    }

    fn put_bucket_notification<'a>(
        &'a self,
        bucket: &'a str,
        cfg: &'a BucketNotificationConfig,
    ) -> NotificationFuture<'a, ()> {
        let bucket = bucket.to_owned();
        let cfg = cfg.clone();
        Box::pin(async move {
            let client = self.0.clone();
            tokio::task::spawn_blocking(move || {
                let table_id = client.ensure_table(&s3_notifications_spec())?;
                let table = client.tables();
                let current =
                    Document::decode(table.get_item(&Document::read(table_id, &bucket))?.item)?;
                let (item, condition) = current.replace(&bucket, &cfg)?;
                table.put_item(&PutItemReq {
                    table_id,
                    item,
                    condition: Some(condition),
                    return_values: ReturnValues::None,
                })?;
                Ok(())
            })
            .await
            .map_err(|e| {
                model::Error::Backend(format!("notification put join error: {e}").into())
            })?
        })
    }
}

/// Direct `:7000` `/v1/sqs/*` event dispatcher for S3 object events.
pub struct RpcSqsEventDispatcher {
    sqs: Arc<dyn SqsPort>,
}

impl RpcSqsEventDispatcher {
    pub fn new(sqs: Arc<dyn SqsPort>) -> Self {
        Self { sqs }
    }
}

impl SqsEventDispatcher for RpcSqsEventDispatcher {
    fn dispatch_event(
        &self,
        queue_arn: String,
        bucket: String,
        body_json: String,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        let sqs = Arc::clone(&self.sqs);
        Box::pin(async move {
            let (_, ns, qname) = parse_queue_arn(&queue_arn)
                .map_err(|e| model::Error::InvalidArgument(e.message.into()))?;
            let got = sqs
                .get_queue_url(&GetQueueUrlReq {
                    namespace: ns,
                    queue_name: qname.clone(),
                    queue_owner_aws_account_id: None,
                })
                .await
                .map_err(|e| model::Error::Backend(e.message.into()))?;
            let group_id = if qname.ends_with(".fifo") {
                Some(bucket)
            } else {
                None
            };
            sqs.send_message(&SendMessageReq {
                queue_url: got.queue_url,
                message_body: body_json,
                message_group_id: group_id,
                ..Default::default()
            })
            .await
            .map_err(|e| model::Error::Backend(e.message.into()))?;
            Ok(())
        })
    }
}

/// Build production notification store + SQS dispatcher adapters from an [`AgentPool`].
pub fn build_notification_adapters(
    pool: &AgentPool,
) -> Result<(
    Arc<dyn NotificationConfigStore>,
    Arc<dyn SqsEventDispatcher>,
)> {
    let store = Arc::new(TableNotificationStore(pool.platform_tables()));
    let sqs: Arc<SqsRpcClient> = Arc::new(pool.sqs_client()?);
    let sink: Arc<dyn SqsEventDispatcher> = Arc::new(RpcSqsEventDispatcher::new(sqs));
    Ok((store, sink))
}
