//! Queue-owner projection for a guarded table transaction. No independent
//! writes, cache publication, runtime creation or route pinning during planning.
use super::{QueueRecord, SqsCatalog, apply_attributes, queue_not_exists_condition};
use crate::{SqsEngine, rpc_authz::authorize_tenant_gateway};
use contracts::{
    sqs::{
        CreateQueueReq, SetQueueAttributesReq, SqsError, SqsResult, SqsRpcRequest, is_system_queue,
        queue_gamja_arn, validate_queue_name,
    },
    table::{TableId, TransactWriteAction},
};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub enum QueueChange {
    Create {
        attributes: BTreeMap<String, String>,
        tags: BTreeMap<String, String>,
    },
    Attributes {
        revision: u64,
        attributes: BTreeMap<String, String>,
    },
    Delete {
        revision: u64,
    },
}

impl QueueChange {
    /// Reject oversized creates before hashing the request or copying either map.
    pub fn validate_shape(&self) -> SqsResult<()> {
        if let Self::Create { tags, .. } = self
            && tags.len() > contracts::sqs::validation::MAX_TAGS_PER_QUEUE
        {
            return Err(SqsError::invalid_param("Exceeded max tags per queue"));
        }
        Ok(())
    }
}

impl SqsEngine {
    pub fn publication_arn(&self, region: &str, namespace: &str, name: &str) -> SqsResult<String> {
        if self.config.region != region
            || namespace.is_empty()
            || namespace.contains('/')
            || is_system_queue(namespace, name)
        {
            return Err(SqsError::access_denied("invalid queue scope"));
        }
        validate_queue_name(name, name.ends_with(".fifo"))?;
        Ok(queue_gamja_arn(region, namespace, name))
    }

    /// Caller resolves the existing table by name. Recovery cannot provision it.
    pub fn published_queue(
        &self,
        table: TableId,
        namespace: &str,
        name: &str,
    ) -> SqsResult<Option<QueueRecord>> {
        self.catalog
            .read_queue(table, &SqsCatalog::queue_pk(namespace, name))
    }

    pub fn queue_action(
        &self,
        namespace: &str,
        name: &str,
        change: &QueueChange,
    ) -> SqsResult<(QueueRecord, TransactWriteAction)> {
        change.validate_shape()?;
        let arn = self.publication_arn(&self.config.region, namespace, name)?;
        let pk = SqsCatalog::queue_pk(namespace, name);
        let authorize =
            |request| authorize_tenant_gateway(self, &request).map_err(SqsError::from_model_error);
        let (row, guard) = match change {
            QueueChange::Create { attributes, tags } => {
                let req = CreateQueueReq {
                    namespace: namespace.into(),
                    queue_name: name.into(),
                    attributes: attributes.clone(),
                    tags: tags.clone(),
                };
                authorize(SqsRpcRequest::CreateQueue(req.clone()))?;
                self.validate_redrive_target(attributes)?;
                // Only an absent row can earn a creation receipt. Ordinary
                // CreateQueue retains its matching-attributes success path.
                let (ns, fifo) = SqsCatalog::queue_identity(&req)?;
                (
                    self.catalog.new_queue(&req, ns, fifo)?,
                    queue_not_exists_condition(),
                )
            }
            QueueChange::Attributes { revision, .. } | QueueChange::Delete { revision } => {
                let mut row = self.catalog.get_queue_by_pk(&pk)?;
                if row.revision != *revision || row.queue_arn != arn || row.pk != pk {
                    return Err(SqsError::non_existent_queue());
                }
                if row.policy.is_some() {
                    return Err(SqsError::access_denied("queue policy cannot be fenced"));
                }
                let guard = row.advance(self.clock.now_secs())?;
                if let QueueChange::Attributes { attributes, .. } = change {
                    authorize(SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
                        queue_url: row.queue_url.clone(),
                        attributes: attributes.clone(),
                    }))?;
                    self.validate_redrive_target(attributes)?;
                    apply_attributes(&mut row, attributes, false)?;
                } else {
                    row.deleting = true;
                }
                (row, guard)
            }
        };
        if row.policy.is_some() {
            return Err(SqsError::access_denied("queue policy cannot be fenced"));
        }
        let action = TransactWriteAction::Put {
            table_id: self.catalog.ensure_tables()?.queues_id,
            item: row.to_item()?,
            condition: Some(guard),
        };
        Ok((row, action))
    }
}
