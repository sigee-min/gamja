//! Durable cleanup intents share the versions table in a partition outside all function keys.

use contracts::table::{
    BatchGetReq, BatchGetTableKeys, DeleteItemReq, ReturnValues, TransactWriteAction,
};

use super::{
    metadata::{FunctionKey, PlatformFunctionMetadataStore},
    service_error,
};
use crate::{
    FunctionResult,
    ports::{CleanupIntent, Page},
    record::{FunctionRecord, FunctionVersionRecord},
};

// Function child partitions always contain a namespace/name separator.
pub(super) const CLEANUP_PARTITION: &str = "cleanup";

impl FunctionKey {
    pub(super) fn cleanup_intent(
        &self,
        deleted_blob_keys: Vec<String>,
        versions: Vec<u64>,
        deleted_instance_id: Option<String>,
        deleted_invocation_partition: Option<String>,
    ) -> FunctionResult<CleanupIntent> {
        Ok(CleanupIntent {
            id: crate::new_uuid_v4()?,
            namespace: self.namespace.clone(),
            function_name: self.name.clone(),
            deleted_blob_keys,
            versions,
            deleted_instance_id,
            deleted_invocation_partition,
        })
    }
    pub(super) fn code_cleanup_intent(
        &self,
        id: String,
        deleted_blob_key: String,
    ) -> CleanupIntent {
        CleanupIntent {
            id,
            namespace: self.namespace.clone(),
            function_name: self.name.clone(),
            deleted_blob_keys: vec![deleted_blob_key],
            versions: Vec::new(),
            deleted_instance_id: None,
            deleted_invocation_partition: None,
        }
    }
}

impl PlatformFunctionMetadataStore {
    pub(super) fn enqueue_cleanup(
        &self,
        intent: &CleanupIntent,
    ) -> FunctionResult<TransactWriteAction> {
        let key = self.versions.key(CLEANUP_PARTITION, &intent.id);
        Ok(self.versions.put(
            self.versions.item(key, intent, &intent.id)?,
            Some(self.versions.existence(false)),
        ))
    }

    pub(crate) async fn cleanup_page(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<CleanupIntent>> {
        let marker = marker.map(str::to_owned);
        self.blocking(move |store| {
            store.versions.page(
                &store.client,
                CLEANUP_PARTITION,
                marker.as_deref(),
                max_items,
                |_| true,
            )
        })
        .await
    }

    pub(crate) async fn cleanup_unreferenced(&self, intent: CleanupIntent) -> FunctionResult<bool> {
        self.blocking(move |store| {
            let key = FunctionKey::new(&intent.namespace, &intent.function_name);
            let table_keys = |table_id, keys| BatchGetTableKeys {
                table_id,
                keys,
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            };
            let mut tables = vec![table_keys(store.functions.id, vec![key.parent(&store)])];
            if !intent.versions.is_empty() {
                tables.push(table_keys(
                    store.versions.id,
                    intent
                        .versions
                        .iter()
                        .map(|&version| key.version(&store, version))
                        .collect(),
                ));
            }
            let response = store
                .client
                .tables()
                .batch_get(&BatchGetReq {
                    page_bytes: None,
                    tables,
                })
                .map_err(service_error)?;
            if response.tables.len() != 1 + usize::from(!intent.versions.is_empty()) {
                return Err(service_error("incomplete cleanup reference check"));
            }
            for table in response.tables {
                if !table.unprocessed_keys.is_empty() {
                    return Err(service_error(
                        "cleanup reference check has unprocessed keys",
                    ));
                }
                for item in table.items {
                    let code = if table.table_id == store.functions.id {
                        let row = super::rows::decode::<FunctionRecord>(item)?;
                        let record = row.record;
                        if intent
                            .deleted_instance_id
                            .as_deref()
                            .is_some_and(|id| id == record.instance_id)
                        {
                            return Ok(false);
                        }
                        record.code
                    } else if table.table_id == store.versions.id {
                        let row = super::rows::decode::<FunctionVersionRecord>(item)?;
                        row.record.code
                    } else {
                        return Err(service_error("unexpected cleanup reference table"));
                    };
                    if intent.deleted_blob_keys.contains(&code.blob_key) {
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        })
        .await
    }

    pub(crate) async fn remove_cleanup(&self, id: &str) -> FunctionResult<()> {
        let key = self.versions.key(CLEANUP_PARTITION, id);
        self.blocking(move |store| {
            store
                .client
                .tables()
                .delete_item(&DeleteItemReq {
                    table_id: store.versions.id,
                    key,
                    condition: None,
                    return_values: ReturnValues::None,
                })
                .map(|_| ())
                .map_err(service_error)
        })
        .await
    }
}
