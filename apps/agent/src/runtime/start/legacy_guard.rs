//! Fail-closed startup guard refusing pre-#599 `lambda` durable storage state.
//!
//! Renaming `_gamja.lambda.*` tables, `_gamja.lambda.async` SQS queue, and the `protocol:lambda`
//! (`lambda/`) code-object scope to `function` is a fresh-install-only hard-cut (Law 1).
//! Refusing startup whenever any legacy state is present prevents an upgraded cluster from
//! silently booting with an empty Function service while old data remains orphaned on disk.
#![forbid(unsafe_code)]

use super::super::microstore_routing::{MicroStoreObjectRouter, MicroStoreTableRouter};
use contracts::{
    ObjectService,
    sqs::SYSTEM_QUEUE_NAMESPACE,
    table::{
        GetItemReq, KeyScalar, PartitionDirectoryPort, TableKey, TableName, TablePort,
        platform_specs::SQS_QUEUES_TABLE,
    },
};
use model::{DatasetId, Error, Result};
use pool::MicroStoreRouter;
use std::{collections::BTreeMap, sync::Arc};

const LEGACY_LAMBDA_TABLES: &[&str] = &[
    "_gamja.lambda.functions",
    "_gamja.lambda.versions",
    "_gamja.lambda.aliases",
    "_gamja.lambda.event_invoke_configs",
];
const LEGACY_LAMBDA_ASYNC_QUEUE: &str = "_gamja.lambda.async";
const LEGACY_LAMBDA_OBJECT_SCOPE: &str = "lambda";

const UNSUPPORTED_UPGRADE_HINT: &str =
    "in-place upgrade from pre-#599 lambda naming is unsupported; fresh install required";

impl MicroStoreTableRouter {
    pub(in crate::runtime) fn open_checked_tables(self) -> Result<Arc<Self>> {
        self.open_after_startup_guards(|tables, router| {
            verify_no_legacy_tables(tables)?;
            verify_no_legacy_async_queue(tables)?;
            verify_no_legacy_code_objects(router)
        })
    }
}

fn verify_no_legacy_tables(directory: &dyn PartitionDirectoryPort) -> Result<()> {
    for table_name in LEGACY_LAMBDA_TABLES {
        let parsed = TableName::parse(table_name)?;
        match directory.get_table_schema_by_name(&parsed) {
            // A pre-#599 `_gamja.lambda.*` table schema on disk either resolves or fails
            // schema validation/decode once `PlatformService::Lambda` is removed.
            Ok(_) | Err(Error::InvalidArgument(_)) | Err(Error::Corruption(_)) => {
                return Err(Error::InvalidArgument(
                    format!("legacy table `{table_name}` detected; {UNSUPPORTED_UPGRADE_HINT}")
                        .into(),
                ));
            }
            Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn verify_no_legacy_async_queue(tables: &MicroStoreTableRouter) -> Result<()> {
    let queues_table_name = TableName::parse(SQS_QUEUES_TABLE)?;
    let schema = match tables.get_table_schema_by_name(&queues_table_name) {
        Ok(schema) => schema,
        Err(Error::NotFound) => return Ok(()),
        Err(err) => return Err(err),
    };
    // Replication has not opened yet. Inspect only this fixed key in the recovered
    // local snapshot, without a quorum read barrier or a serving TablePort.
    let reply = tables.engine_for_table(schema.id)?.get_item(&GetItemReq {
        table_id: schema.id,
        key: TableKey {
            pk: KeyScalar::String(SYSTEM_QUEUE_NAMESPACE.to_owned()),
            sk: Some(KeyScalar::String(LEGACY_LAMBDA_ASYNC_QUEUE.to_owned())),
        },
        consistent_read: false,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    if reply.item.is_some() {
        return Err(Error::InvalidArgument(
            format!(
                "legacy SQS queue `{LEGACY_LAMBDA_ASYNC_QUEUE}` detected in `{SQS_QUEUES_TABLE}`; \
                 {UNSUPPORTED_UPGRADE_HINT}"
            )
            .into(),
        ));
    }
    Ok(())
}

fn verify_no_legacy_code_objects(router: &Arc<MicroStoreRouter>) -> Result<()> {
    // Ephemeral read-only check only; never registered in `ObjectServices`.
    let legacy_objects =
        MicroStoreObjectRouter::protocol(Arc::clone(router), LEGACY_LAMBDA_OBJECT_SCOPE)?;
    match legacy_objects.list_objects(DatasetId::SYSTEM, "", None, 1) {
        Ok(page) if !page.objects.is_empty() => Err(Error::InvalidArgument(
            format!(
                "legacy code-object scope `_gamja.lambda.` (`protocol:{LEGACY_LAMBDA_OBJECT_SCOPE}`) \
                 contains objects; {UNSUPPORTED_UPGRADE_HINT}"
            )
            .into(),
        )),
        Ok(_) | Err(Error::NotFound) => Ok(()),
        Err(err) => Err(err),
    }
}
