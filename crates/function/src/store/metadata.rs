#![forbid(unsafe_code)]

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use contracts::table::{
    AttributeValue, ConditionExpr, Item, PlatformTableClient, PutItemReq, ReturnValues, TableKey,
    TransactWriteAction, TransactWriteReq,
    platform_specs::{
        function_aliases_spec, function_esm_checkpoints_spec, function_event_invoke_configs_spec,
        function_event_source_mapping_claims_spec, function_event_source_mappings_spec,
        function_functions_spec, function_invocations_spec, function_policies_spec,
        function_versions_spec,
    },
};

pub(super) use super::children::FunctionKey;
use super::{
    invocations::{FUNCTION_INSTANCE_ID_ATTR, InFlightBlockingGate},
    rows::{Row, RowTable, conflict, not_found, retry_item_lock},
    service_error,
};
use crate::{
    FunctionError, FunctionResult,
    ports::{CleanupIntent, FunctionMetadataStore, Page},
    record::{
        AliasRecord, CodeUpdate, ConfigurationUpdate, EventInvokeConfigRecord, FunctionRecord,
        FunctionVersionRecord, VersionPublish, VersionRef,
    },
};

const MAX_CAS_ATTEMPTS: usize = 16;

#[derive(Clone)]
pub struct PlatformFunctionMetadataStore {
    pub(super) client: PlatformTableClient,
    pub(super) functions: RowTable,
    pub(super) versions: RowTable,
    pub(super) aliases: RowTable,
    pub(super) event_invoke_configs: RowTable,
    pub(super) event_source_mappings: RowTable,
    pub(super) esm_checkpoints: RowTable,
    pub(super) event_source_mapping_claims: RowTable,
    pub(super) policies: RowTable,
    pub(super) invocations: RowTable,
    pub(super) invocation_write_gate: Arc<InFlightBlockingGate>,
}

impl PlatformFunctionMetadataStore {
    /// Resolve and provision the canonical Function platform tables. This performs blocking I/O.
    pub fn new(client: PlatformTableClient) -> FunctionResult<Self> {
        super::verify_no_legacy_lambda_tables(&client)?;
        let open = |spec| RowTable::new(&client, spec);
        let functions = open(function_functions_spec())?.with_function_generation();
        let versions = open(function_versions_spec())?.with_version_generation(functions.clone());
        Ok(Self {
            functions,
            versions,
            aliases: open(function_aliases_spec())?,
            event_invoke_configs: open(function_event_invoke_configs_spec())?,
            event_source_mappings: open(function_event_source_mappings_spec())?,
            esm_checkpoints: open(function_esm_checkpoints_spec())?,
            event_source_mapping_claims: open(function_event_source_mapping_claims_spec())?,
            policies: open(function_policies_spec())?,
            invocations: open(function_invocations_spec())?,
            invocation_write_gate: Arc::new(InFlightBlockingGate::default()),
            client,
        })
    }

    pub(super) fn function_item(
        &self,
        key: TableKey,
        record: &FunctionRecord,
    ) -> FunctionResult<Item> {
        let mut item = self.functions.item(key, record, &record.revision_id)?;
        item.insert(
            FUNCTION_INSTANCE_ID_ATTR.into(),
            AttributeValue::S(record.instance_id.clone()),
        );
        Ok(item)
    }

    pub(super) async fn blocking<T: Send + 'static>(
        &self,
        operation: impl FnOnce(Self) -> FunctionResult<T> + Send + 'static,
    ) -> FunctionResult<T> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || operation(store))
            .await
            .map_err(service_error)?
    }

    pub(super) fn require_function(
        &self,
        key: &FunctionKey,
    ) -> FunctionResult<Row<FunctionRecord>> {
        self.functions
            .read(&self.client, key.parent(self))?
            .ok_or_else(|| not_found("Function", &key.name))
    }

    // Every child mutation changes the parent etag. This serializes parent deletion and
    // reference checks against concurrent inserts and deletes, including across gateway replicas.
    pub(super) fn replace_parent(
        &self,
        key: &FunctionKey,
        previous: &Row<FunctionRecord>,
        next: &FunctionRecord,
    ) -> FunctionResult<TransactWriteAction> {
        Ok(TransactWriteAction::Put {
            table_id: self.functions.id,
            item: self.function_item(key.parent(self), next)?,
            condition: Some(previous.cas(&previous.record.revision_id)),
        })
    }

    pub(super) fn transact(
        &self,
        mut items: Vec<TransactWriteAction>,
        parent: TransactWriteAction,
    ) -> FunctionResult<bool> {
        // Make the new parent etag or deletion visible after all child actions.
        items.push(parent);
        let request = TransactWriteReq::untokenized(items);
        retry_item_lock(|| self.client.tables().transact_write(&request))
    }

    pub(super) fn retry<T>(
        &self,
        mut operation: impl FnMut() -> FunctionResult<Option<T>>,
    ) -> FunctionResult<T> {
        for _ in 0..MAX_CAS_ATTEMPTS {
            if let Some(result) = operation()? {
                return Ok(result);
            }
        }
        Err(FunctionError::PreconditionFailed(
            "Function metadata changed concurrently; retry the request".into(),
        ))
    }

    fn put(
        &self,
        table: &RowTable,
        item: contracts::table::Item,
        condition: ConditionExpr,
    ) -> FunctionResult<bool> {
        let request = PutItemReq {
            table_id: table.id,
            item,
            condition: Some(condition),
            return_values: ReturnValues::None,
        };
        retry_item_lock(|| self.client.tables().put_item(&request))
    }

    fn mutate_latest<T>(
        &self,
        key: &FunctionKey,
        expected: Option<&str>,
        transition: impl Fn(&mut FunctionRecord) -> FunctionResult<T>,
    ) -> FunctionResult<(FunctionRecord, T)> {
        self.retry(|| {
            let previous = self.require_function(key)?;
            if let Some(expected) = expected {
                previous.record.check_revision(expected)?;
            }
            let mut record = previous.record.clone();
            let result = transition(&mut record)?;
            let item = self.function_item(key.parent(self), &record)?;
            let committed = self.put(
                &self.functions,
                item,
                previous.cas(&previous.record.revision_id),
            )?;
            Ok(committed.then_some((record, result)))
        })
    }
}

#[async_trait]
impl FunctionMetadataStore for PlatformFunctionMetadataStore {
    async fn create_function(&self, record: FunctionRecord) -> FunctionResult<()> {
        self.blocking(move |store| {
            let key = store.functions.key(&record.namespace, &record.name);
            let item = store.function_item(key, &record)?;
            if store.put(&store.functions, item, store.functions.existence(false))? {
                Ok(())
            } else {
                Err(conflict("Function", &record.name))
            }
        })
        .await
    }

    async fn get_function(
        &self,
        namespace: &str,
        name: &str,
    ) -> FunctionResult<Option<FunctionRecord>> {
        let key = self.functions.key(namespace, name);
        self.blocking(move |store| {
            Ok(store
                .functions
                .read(&store.client, key)?
                .map(|row| row.record))
        })
        .await
    }

    async fn list_functions(
        &self,
        namespace: &str,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<FunctionRecord>> {
        let namespace = namespace.to_owned();
        let marker = marker.map(str::to_owned);
        self.blocking(move |store| {
            store.functions.page(
                &store.client,
                &namespace,
                marker.as_deref(),
                max_items,
                |_| true,
            )
        })
        .await
    }

    async fn update_function_code(
        &self,
        namespace: &str,
        name: &str,
        update: CodeUpdate,
        expected_revision_id: &str,
    ) -> FunctionResult<FunctionRecord> {
        let key = FunctionKey::new(namespace, name);
        let expected = expected_revision_id.to_owned();
        self.blocking(move |store| {
            store.retry(|| {
                let previous = store.require_function(&key)?;
                previous.record.check_revision(&expected)?;
                let mut record = previous.record.clone();
                record.apply_code(update.clone());
                let intent = CleanupIntent {
                    id: record.revision_id.clone(),
                    namespace: key.namespace.clone(),
                    function_name: key.name.clone(),
                    deleted_blob_keys: vec![previous.record.code.blob_key.clone()],
                    versions: Vec::new(),
                    deleted_instance_id: None,
                    deleted_invocation_partition: None,
                };
                Ok(store
                    .transact(
                        vec![store.enqueue_cleanup(&intent)?],
                        store.replace_parent(&key, &previous, &record)?,
                    )?
                    .then_some(record))
            })
        })
        .await
    }

    async fn update_function_configuration(
        &self,
        namespace: &str,
        name: &str,
        update: ConfigurationUpdate,
        expected_revision_id: &str,
    ) -> FunctionResult<FunctionRecord> {
        let key = FunctionKey::new(namespace, name);
        let expected = expected_revision_id.to_owned();
        self.blocking(move |store| {
            let (record, ()) = store.mutate_latest(&key, Some(&expected), |record| {
                record.apply_configuration(update.clone());
                Ok(())
            })?;
            Ok(record)
        })
        .await
    }

    async fn publish_version(
        &self,
        namespace: &str,
        name: &str,
        publish: VersionPublish,
        expected_revision_id: &str,
    ) -> FunctionResult<FunctionVersionRecord> {
        let key = FunctionKey::new(namespace, name);
        let expected = expected_revision_id.to_owned();
        self.blocking(move |store| {
            store.retry(|| {
                let previous = store.require_function(&key)?;
                previous.record.check_revision(&expected)?;
                let mut next = previous.record.clone();
                let version = next.apply_publish(publish.clone())?;
                let table = &store.versions;
                let committed = store.transact(
                    vec![TransactWriteAction::Put {
                        table_id: table.id,
                        item: table.item(
                            key.version(&store, version.version),
                            &version,
                            &version.revision_id,
                        )?,
                        condition: Some(table.existence(false)),
                    }],
                    store.replace_parent(&key, &previous, &next)?,
                )?;
                Ok(committed.then_some(version))
            })
        })
        .await
    }

    async fn get_version(
        &self,
        namespace: &str,
        name: &str,
        version: u64,
    ) -> FunctionResult<Option<FunctionVersionRecord>> {
        let key = FunctionKey::new(namespace, name).version(self, version);
        self.blocking(move |store| {
            Ok(store
                .versions
                .read(&store.client, key)?
                .map(|row| row.record))
        })
        .await
    }

    async fn list_versions(
        &self,
        namespace: &str,
        name: &str,
        marker: Option<u64>,
        max_items: usize,
    ) -> FunctionResult<Page<FunctionVersionRecord>> {
        let key = FunctionKey::new(namespace, name);
        let marker = marker.map(|v| format!("{v:020}"));
        self.blocking(move |store| {
            store.require_function(&key)?;
            store.versions.page(
                &store.client,
                &key.child_partition,
                marker.as_deref(),
                max_items,
                |_| true,
            )
        })
        .await
    }

    async fn create_alias(&self, record: AliasRecord) -> FunctionResult<()> {
        self.blocking(move |store| {
            let key = FunctionKey::new(&record.namespace, &record.function_name);
            store.write_alias(&key, &record, None)
        })
        .await
    }

    async fn get_alias(
        &self,
        namespace: &str,
        function_name: &str,
        alias: &str,
    ) -> FunctionResult<Option<AliasRecord>> {
        let key = FunctionKey::new(namespace, function_name).alias(self, alias);
        self.blocking(move |store| {
            Ok(store
                .aliases
                .read(&store.client, key)?
                .map(|row| row.record))
        })
        .await
    }

    async fn list_aliases(
        &self,
        namespace: &str,
        function_name: &str,
        target: Option<VersionRef>,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<AliasRecord>> {
        let key = FunctionKey::new(namespace, function_name);
        let marker = marker.map(str::to_owned);
        self.blocking(move |store| {
            store.require_function(&key)?;
            match target {
                Some(target) => store.aliases_by_target(&key, target, marker.as_deref(), max_items),
                None => store.aliases.page(
                    &store.client,
                    &key.child_partition,
                    marker.as_deref(),
                    max_items,
                    |_| true,
                ),
            }
        })
        .await
    }

    async fn update_alias(
        &self,
        record: AliasRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<()> {
        let expected = expected_revision_id.to_owned();
        self.blocking(move |store| {
            let key = FunctionKey::new(&record.namespace, &record.function_name);
            store.write_alias(&key, &record, Some(&expected))
        })
        .await
    }

    async fn delete_alias(
        &self,
        namespace: &str,
        function_name: &str,
        alias: &str,
    ) -> FunctionResult<()> {
        let key = FunctionKey::new(namespace, function_name);
        let alias = alias.to_owned();
        self.blocking(move |store| store.delete_alias_sync(&key, &alias))
            .await
    }

    async fn tag_resource(
        &self,
        namespace: &str,
        name: &str,
        tags: BTreeMap<String, String>,
    ) -> FunctionResult<()> {
        let key = FunctionKey::new(namespace, name);
        self.blocking(move |store| {
            store.mutate_latest(&key, None, |record| record.apply_tags(tags.clone()))?;
            Ok(())
        })
        .await
    }

    async fn untag_resource(
        &self,
        namespace: &str,
        name: &str,
        tag_keys: &[String],
    ) -> FunctionResult<()> {
        let key = FunctionKey::new(namespace, name);
        let tag_keys = tag_keys.to_vec();
        self.blocking(move |store| {
            store.mutate_latest(&key, None, |record| {
                record.remove_tags(&tag_keys);
                Ok(())
            })?;
            Ok(())
        })
        .await
    }

    async fn list_tags(
        &self,
        namespace: &str,
        name: &str,
    ) -> FunctionResult<BTreeMap<String, String>> {
        let key = FunctionKey::new(namespace, name);
        self.blocking(move |store| Ok(store.require_function(&key)?.record.tags))
            .await
    }

    async fn delete_function(
        &self,
        namespace: &str,
        name: &str,
        version: Option<u64>,
    ) -> FunctionResult<CleanupIntent> {
        let key = FunctionKey::new(namespace, name);
        self.blocking(move |store| {
            store.retry(|| {
                let parent = store.require_function(&key)?;
                match version {
                    Some(version) => store.delete_version(&key, &parent, version),
                    None => store.delete_all(&key, &parent),
                }
            })
        })
        .await
    }
    async fn list_pending_cleanups(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<CleanupIntent>> {
        self.cleanup_page(marker, max_items).await
    }

    async fn cleanup_ready(&self, intent: &CleanupIntent) -> FunctionResult<bool> {
        self.cleanup_unreferenced(intent.clone()).await
    }

    async fn ack_cleanup(&self, id: &str) -> FunctionResult<()> {
        self.remove_cleanup(id).await
    }

    async fn purge_invocation_partition(&self, partition: &str) -> FunctionResult<bool> {
        let partition = partition.to_owned();
        self.blocking(move |store| store.purge_invocation_partition_sync(&partition))
            .await
    }

    async fn put_event_invoke_config(
        &self,
        record: EventInvokeConfigRecord,
    ) -> FunctionResult<EventInvokeConfigRecord> {
        self.blocking(move |store| {
            let key = FunctionKey::new(&record.namespace, &record.function_name);
            store.put_event_invoke_config_sync(&key, &record)
        })
        .await
    }

    async fn get_event_invoke_config(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<Option<EventInvokeConfigRecord>> {
        let key = FunctionKey::new(namespace, function_name).event_invoke_config(self, qualifier);
        self.blocking(move |store| {
            Ok(store
                .event_invoke_configs
                .read(&store.client, key)?
                .map(|row| row.record))
        })
        .await
    }

    async fn update_event_invoke_config(
        &self,
        record: EventInvokeConfigRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventInvokeConfigRecord> {
        let expected = expected_revision_id.to_owned();
        self.blocking(move |store| {
            let key = FunctionKey::new(&record.namespace, &record.function_name);
            store.update_event_invoke_config_sync(&key, &record, &expected)
        })
        .await
    }

    async fn delete_event_invoke_config(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<()> {
        let key = FunctionKey::new(namespace, function_name);
        let qualifier = qualifier.to_owned();
        self.blocking(move |store| store.delete_event_invoke_config_sync(&key, &qualifier))
            .await
    }

    async fn list_event_invoke_configs(
        &self,
        namespace: &str,
        function_name: &str,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<EventInvokeConfigRecord>> {
        let key = FunctionKey::new(namespace, function_name);
        let marker = marker.map(str::to_owned);
        self.blocking(move |store| {
            store.require_function(&key)?;
            store.event_invoke_configs.page(
                &store.client,
                &key.child_partition,
                marker.as_deref(),
                max_items,
                |_| true,
            )
        })
        .await
    }
}

impl PlatformFunctionMetadataStore {
    pub(crate) async fn stack_plan(
        &self,
        ns: &str,
        name: &str,
        expected: Option<(&str, &str)>,
        before: Option<FunctionRecord>,
        next: Option<FunctionRecord>,
        replace_code: bool,
    ) -> FunctionResult<contracts::stack_rpc::function::Projection> {
        use contracts::stack_rpc::function::{Child, Projection, Row as Image};
        let key = FunctionKey::new(ns, name);
        let expected = expected.map(|(id, rev)| (id.to_owned(), rev.to_owned()));
        self.blocking(move |store| {
            let mut children = Vec::new();
            let mut cleanup = None;
            let mut previous_etag = None;
            let instance = if let Some((id, revision)) = expected {
                let previous = store.require_function(&key)?;
                previous.record.check_revision(&revision)?;
                if previous.record.instance_id != id
                    || before.as_ref().is_some_and(|old| old != &previous.record)
                {
                    return Err(FunctionError::PreconditionFailed(
                        "function replaced".into(),
                    ));
                }
                if let Some(record) = &next {
                    if record.instance_id != id {
                        return Err(FunctionError::PreconditionFailed(
                            "function replaced".into(),
                        ));
                    }
                    if replace_code {
                        cleanup = Some(CleanupIntent {
                            id: record.revision_id.clone(),
                            namespace: key.namespace.clone(),
                            function_name: key.name.clone(),
                            deleted_blob_keys: vec![previous.record.code.blob_key.clone()],
                            versions: vec![],
                            deleted_instance_id: None,
                            deleted_invocation_partition: None,
                        });
                    }
                } else {
                    use contracts::stack_rpc::mutation::{EpochGuards, PUBLICATION_REGISTRY_ITEMS};
                    const CAPACITY: usize = super::children::DELETE_CHILD_CAPACITY
                        - EpochGuards::MAX_CHECKS
                        - PUBLICATION_REGISTRY_ITEMS;
                    let (actions, intent) = store.delete_plan(&key, &previous, CAPACITY)?;
                    cleanup = Some(intent);
                    for action in actions {
                        let TransactWriteAction::Delete { table_id, key, .. } = action else {
                            return Err(service_error("unexpected child write"));
                        };
                        let Some(contracts::table::KeyScalar::String(sort)) = key.sk else {
                            return Err(service_error("invalid child key"));
                        };
                        children.push(if table_id == store.versions.id {
                            Child::Version(sort)
                        } else if table_id == store.aliases.id {
                            Child::Alias(sort)
                        } else if table_id == store.event_invoke_configs.id {
                            Child::Config(sort)
                        } else if table_id == store.policies.id {
                            Child::Policy(sort)
                        } else {
                            return Err(service_error("unknown function child"));
                        });
                    }
                }
                previous_etag = Some(previous.etag);
                id
            } else {
                next.as_ref()
                    .ok_or_else(|| service_error("missing create record"))?
                    .instance_id
                    .clone()
            };
            let image = |mut item: Item| -> FunctionResult<Image> {
                let mut take = |attr: &str| match item.remove(attr) {
                    Some(AttributeValue::S(s)) => Ok(s),
                    _ => Err(service_error("invalid function projection")),
                };
                Ok(Image {
                    payload: take("record")?,
                    revision: take("revision_id")?,
                    etag: take("row_etag")?,
                })
            };
            let next = next
                .map(|r| image(store.function_item(key.parent(&store), &r)?))
                .transpose()?;
            let cleanup = cleanup
                .map(|r| {
                    image(store.versions.item(
                        store.versions.key(super::cleanup::CLEANUP_PARTITION, &r.id),
                        &r,
                        &r.id,
                    )?)
                })
                .transpose()?;
            Ok(Projection {
                instance,
                previous_etag,
                next,
                cleanup,
                children,
            })
        })
        .await
    }
}
