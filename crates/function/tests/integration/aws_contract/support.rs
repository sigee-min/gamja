//! In-memory ports and an HTTP-level harness.

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use function::{
    FunctionError, FunctionResult, FunctionService,
    aws::{LambdaHttpRequest, LambdaHttpResponse, dispatch},
    esm::record::{
        EsmLease, EventSourceMappingRecord, EventSourceMappingState, LeasedEventSourceMapping,
    },
    ports::{
        AsyncInvocationDelivery, AsyncInvocationQueue, CleanupIntent, CodeBundleStore,
        EsmLeaseRequest, EsmListQuery, EventSourceMappingStore, FunctionMetadataStore,
        FunctionPolicyStore, FunctionRuntime, InvocationOutcome, InvocationRequest, Page,
        RuntimePolicyConfig, StoredBundleMeta,
    },
    record::{
        AliasRecord, AsyncInvocationEnvelope, CodeUpdate, ConfigurationUpdate,
        EventInvokeConfigRecord, FunctionPolicyRecord, FunctionRecord, FunctionVersionRecord,
        VersionPublish, VersionRef,
    },
};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};

pub const REGION: &str = "us-east-1";
pub const NS: &str = "acme";
pub const ROLE: &str = "arn:aws:iam::acme:role/lambda-exec";
pub const FUNCTIONS: &str = "/2015-03-31/functions";

type FunctionKey = (String, String);

#[derive(Default)]
pub struct Tables {
    pub functions: BTreeMap<FunctionKey, FunctionRecord>,
    pub versions: BTreeMap<(FunctionKey, u64), FunctionVersionRecord>,
    pub aliases: BTreeMap<(FunctionKey, String), AliasRecord>,
    pub event_invoke_configs: BTreeMap<(FunctionKey, String), EventInvokeConfigRecord>,
    pub event_source_mappings: BTreeMap<(String, String), (EventSourceMappingRecord, EsmLease)>,
    pub policies: BTreeMap<(FunctionKey, String), FunctionPolicyRecord>,
    pub invocations: Vec<function::record::InvocationRecord>,
    /// Number of upcoming function commits that lose a race to a concurrent configuration change.
    pub lose_races: usize,
    /// Commit the next code update, then report an ambiguous failure.
    pub ambiguous_code_commit: bool,
    pub cleanups: BTreeMap<String, CleanupIntent>,
    pub pause_after_commit: Option<Arc<TestPause>>,
}

#[derive(Clone, Default)]
pub struct MemMetadata(pub Arc<Mutex<Tables>>);

fn key(ns: &str, name: &str) -> FunctionKey {
    (ns.to_owned(), name.to_owned())
}

fn missing(what: &str) -> FunctionError {
    FunctionError::ResourceNotFound(format!("{what} not found"))
}

fn page<T: Clone>(matching: impl Iterator<Item = T>, max_items: usize) -> Page<T> {
    let mut items: Vec<T> = matching.take(max_items + 1).collect();
    let has_more = items.len() > max_items;
    items.truncate(max_items);
    Page { items, has_more }
}

impl Tables {
    fn function(&mut self, ns: &str, name: &str) -> FunctionResult<&mut FunctionRecord> {
        self.functions
            .get_mut(&key(ns, name))
            .ok_or_else(|| missing("function"))
    }

    fn function_at(
        &mut self,
        ns: &str,
        name: &str,
        expected: &str,
    ) -> FunctionResult<&mut FunctionRecord> {
        let race = self.lose_races > 0;
        self.lose_races = self.lose_races.saturating_sub(1);
        let races_left = self.lose_races;
        let record = self.function(ns, name)?;
        if race {
            record.revision_id = format!("concurrent-{races_left}");
        }
        record.check_revision(expected)?;
        Ok(record)
    }

    fn check_target(&self, alias: &AliasRecord) -> FunctionResult<()> {
        let function = key(&alias.namespace, &alias.function_name);
        let exists = self.functions.contains_key(&function)
            && match alias.target {
                VersionRef::Latest => true,
                VersionRef::Published(v) => self.versions.contains_key(&(function, v)),
            };
        exists.then_some(()).ok_or_else(|| missing("version"))
    }
}

fn alias_key(alias: &AliasRecord) -> (FunctionKey, String) {
    (
        key(&alias.namespace, &alias.function_name),
        alias.name.clone(),
    )
}

#[async_trait]
impl function::invocations::InvocationRecordStore for MemMetadata {
    async fn insert_missing_invocation(
        &self,
        record: function::record::InvocationRecord,
    ) -> FunctionResult<bool> {
        let mut t = self.0.lock();
        if t.functions
            .get(&key(&record.namespace, &record.function_name))
            .is_none_or(|f| f.instance_id != record.function_instance_id)
            || t.invocations.iter().any(|r| {
                r.namespace == record.namespace
                    && r.function_name == record.function_name
                    && r.function_instance_id == record.function_instance_id
                    && r.started_ms == record.started_ms
                    && r.request_id == record.request_id
            })
        {
            return Ok(false);
        }
        t.invocations.push(record);
        Ok(true)
    }

    async fn put_invocation_record(
        &self,
        record: function::record::InvocationRecord,
    ) -> FunctionResult<()> {
        let mut t = self.0.lock();
        let Some(func) = t
            .functions
            .get(&key(&record.namespace, &record.function_name))
        else {
            return Err(missing("function"));
        };
        if func.instance_id != record.function_instance_id {
            return Err(missing("function"));
        }
        t.invocations.push(record);
        Ok(())
    }

    async fn list_invocations(
        &self,
        namespace: &str,
        request: function::history::ListInvocationsRequest,
    ) -> FunctionResult<function::history::ListInvocationsResponse> {
        self.history_store(namespace, &request.function)
            .await?
            .list_invocations(namespace, request)
            .await
    }

    async fn get_invocation(
        &self,
        namespace: &str,
        request: function::history::GetInvocationRequest,
    ) -> FunctionResult<function::history::InvocationSummary> {
        self.history_store(namespace, &request.function)
            .await?
            .get_invocation(namespace, request)
            .await
    }
}

impl MemMetadata {
    // Exercise the real query and cursor contract over the fixture data.
    async fn history_store(
        &self,
        ns: &str,
        name: &str,
    ) -> FunctionResult<function::store::PlatformFunctionMetadataStore> {
        use function::invocations::InvocationRecordStore;
        let (parent, records) = {
            let t = self.0.lock();
            let parent = t
                .functions
                .get(&key(ns, name))
                .ok_or_else(|| missing("function"))?
                .clone();
            let records = t
                .invocations
                .iter()
                .filter(|r| {
                    r.namespace == ns
                        && r.function_name == name
                        && r.function_instance_id == parent.instance_id
                })
                .cloned()
                .collect::<Vec<_>>();
            (parent, records)
        };
        let table = Arc::new(contracts::test_support::MemTable::new());
        let store = function::store::PlatformFunctionMetadataStore::new(
            contracts::table::PlatformTableClient::from_unified(table),
        )
        .unwrap();
        store.create_function(parent).await?;
        for r in records {
            store.put_invocation_record(r).await?;
        }
        Ok(store)
    }
}

#[async_trait]
impl EventSourceMappingStore for MemMetadata {
    async fn create_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let mut tables = self.0.lock();
        if !tables
            .functions
            .contains_key(&key(&record.namespace, &record.function_name))
        {
            return Err(missing("function"));
        }
        let dup = tables.event_source_mappings.values().any(|(r, _)| {
            r.namespace == record.namespace
                && r.state != EventSourceMappingState::Deleting
                && r.event_source_arn == record.event_source_arn
                && r.function_arn == record.function_arn
        });
        if dup {
            return Err(FunctionError::ResourceConflict(
                "Event source mapping already exists".into(),
            ));
        }
        tables.event_source_mappings.insert(
            (record.namespace.clone(), record.uuid.clone()),
            (record.clone(), EsmLease::default()),
        );
        Ok(record)
    }

    async fn get_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        Ok(self
            .0
            .lock()
            .event_source_mappings
            .get(&(namespace.to_owned(), uuid.to_owned()))
            .map(|(r, _)| r.clone()))
    }

    async fn update_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let mut tables = self.0.lock();
        let map_key = (record.namespace.clone(), record.uuid.clone());
        let Some((current, lease)) = tables.event_source_mappings.get(&map_key).cloned() else {
            return Err(missing("event source mapping"));
        };
        current.check_revision(expected_revision_id)?;
        if record.function_arn != current.function_arn {
            let dup = tables.event_source_mappings.values().any(|(r, _)| {
                r.namespace == record.namespace
                    && r.uuid != record.uuid
                    && r.state != EventSourceMappingState::Deleting
                    && r.event_source_arn == record.event_source_arn
                    && r.function_arn == record.function_arn
            });
            if dup {
                return Err(FunctionError::ResourceConflict(
                    "Event source mapping already exists".into(),
                ));
            }
        }
        let next_lease = if record.state == EventSourceMappingState::Enabled {
            lease
        } else {
            EsmLease::default()
        };
        tables
            .event_source_mappings
            .insert(map_key, (record.clone(), next_lease));
        Ok(record)
    }

    async fn delete_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        self.0
            .lock()
            .event_source_mappings
            .remove(&(namespace.to_owned(), uuid.to_owned()))
            .map(|(r, _)| r)
            .ok_or_else(|| missing("event source mapping"))
    }

    async fn list_event_source_mappings(
        &self,
        query: EsmListQuery<'_>,
    ) -> FunctionResult<Page<EventSourceMappingRecord>> {
        let tables = self.0.lock();
        let matching = tables
            .event_source_mappings
            .iter()
            .filter(|((ns, uuid), (r, _))| {
                ns == query.namespace
                    && query.marker.is_none_or(|m| uuid.as_str() > m)
                    && query
                        .event_source_arn
                        .is_none_or(|src| r.event_source_arn == src)
                    && query.function_arn.is_none_or(|arn| r.function_arn == arn)
                    && query
                        .function_name
                        .is_none_or(|name| r.function_name == name)
            })
            .map(|(_, (r, _))| r.clone());
        Ok(page(matching, query.max_items))
    }

    async fn list_enabled_event_source_mappings(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<LeasedEventSourceMapping>> {
        let tables = self.0.lock();
        let mut enabled: Vec<LeasedEventSourceMapping> = tables
            .event_source_mappings
            .values()
            .filter(|(r, _)| {
                r.state == EventSourceMappingState::Enabled
                    && marker.is_none_or(|m| r.uuid.as_str() > m)
            })
            .map(|(r, l)| LeasedEventSourceMapping {
                record: r.clone(),
                lease: l.clone(),
            })
            .collect();
        enabled.sort_by(|a, b| a.record.uuid.cmp(&b.record.uuid));
        Ok(page(enabled.into_iter(), max_items))
    }

    async fn acquire_or_renew_esm_lease(
        &self,
        req: EsmLeaseRequest<'_>,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        let mut tables = self.0.lock();
        let Some((record, lease)) = tables
            .event_source_mappings
            .get_mut(&(req.namespace.to_owned(), req.uuid.to_owned()))
        else {
            return Ok(None);
        };
        if record.state != EventSourceMappingState::Enabled
            || !lease.is_available_for(req.owner, req.now_ms)
        {
            return Ok(None);
        }
        lease.owner = Some(req.owner.to_owned());
        lease.expires_at_ms = req.now_ms.saturating_add(req.ttl_ms);
        Ok(Some(record.clone()))
    }

    async fn release_esm_lease(
        &self,
        namespace: &str,
        uuid: &str,
        owner: &str,
    ) -> FunctionResult<()> {
        let mut tables = self.0.lock();
        if let Some((_, lease)) = tables
            .event_source_mappings
            .get_mut(&(namespace.to_owned(), uuid.to_owned()))
            && lease.owner.as_deref() == Some(owner)
        {
            *lease = EsmLease::default();
        }
        Ok(())
    }

    async fn update_esm_processing_result(
        &self,
        namespace: &str,
        uuid: &str,
        result: &str,
        now_ms: u64,
    ) -> FunctionResult<()> {
        let mut tables = self.0.lock();
        if let Some((record, _)) = tables
            .event_source_mappings
            .get_mut(&(namespace.to_owned(), uuid.to_owned()))
        {
            record.last_processing_result = result.to_owned();
            record.last_modified_ms = now_ms;
        }
        Ok(())
    }
}

#[async_trait]
impl FunctionPolicyStore for MemMetadata {
    async fn get_function_policy(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<Option<FunctionPolicyRecord>> {
        Ok(self
            .0
            .lock()
            .policies
            .get(&(key(namespace, function_name), qualifier.to_owned()))
            .cloned())
    }

    async fn put_function_policy(
        &self,
        record: FunctionPolicyRecord,
        expected_revision_id: Option<&str>,
    ) -> FunctionResult<FunctionPolicyRecord> {
        let mut tables = self.0.lock();
        let fk = key(&record.namespace, &record.function_name);
        if !tables.functions.contains_key(&fk) {
            return Err(missing("Function"));
        }
        let pk = (fk, record.qualifier.clone());
        match (expected_revision_id, tables.policies.get(&pk)) {
            (Some(expected), Some(existing)) => existing.check_revision(expected)?,
            (Some(expected), None) => {
                return Err(FunctionError::PreconditionFailed(format!(
                    "The RevisionId provided ({expected}) does not match the latest RevisionId."
                )));
            }
            (None, Some(existing)) => {
                return Err(FunctionError::PreconditionFailed(format!(
                    "A policy already exists with RevisionId ({}); expected no existing policy.",
                    existing.revision_id
                )));
            }
            (None, None) => {}
        }
        tables.policies.insert(pk, record.clone());
        Ok(record)
    }

    async fn delete_function_policy(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
        expected_revision_id: &str,
    ) -> FunctionResult<()> {
        let mut tables = self.0.lock();
        let fk = key(namespace, function_name);
        let pk = (fk, qualifier.to_owned());
        let existing = tables.policies.get(&pk).ok_or_else(|| missing("Policy"))?;
        existing.check_revision(expected_revision_id)?;
        tables.policies.remove(&pk);
        Ok(())
    }
}

#[async_trait]
impl FunctionMetadataStore for MemMetadata {
    async fn create_function(&self, record: FunctionRecord) -> FunctionResult<()> {
        let pause = {
            let mut t = self.0.lock();
            let key = key(&record.namespace, &record.name);
            if t.functions.contains_key(&key) {
                return Err(FunctionError::ResourceConflict("exists".into()));
            }
            t.functions.insert(key, record);
            t.pause_after_commit.take()
        };
        if let Some(pause) = pause {
            pause.wait().await;
        }
        Ok(())
    }

    async fn get_function(&self, ns: &str, name: &str) -> FunctionResult<Option<FunctionRecord>> {
        Ok(self.0.lock().functions.get(&key(ns, name)).cloned())
    }

    async fn list_functions(
        &self,
        ns: &str,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<FunctionRecord>> {
        let t = self.0.lock();
        let matching = t
            .functions
            .values()
            .filter(|f| f.namespace == ns && marker.is_none_or(|m| f.name.as_str() > m));
        Ok(page(matching.cloned(), max_items))
    }

    async fn update_function_code(
        &self,
        ns: &str,
        name: &str,
        update: CodeUpdate,
        expected: &str,
    ) -> FunctionResult<FunctionRecord> {
        let (record, pause) = {
            let mut t = self.0.lock();
            let record = t.function_at(ns, name, expected)?;
            let replaced = record.code.blob_key.clone();
            record.apply_code(update);
            let record = record.clone();
            let id = record.revision_id.clone();
            t.cleanups.insert(
                id.clone(),
                CleanupIntent {
                    id,
                    namespace: ns.into(),
                    function_name: name.into(),
                    deleted_blob_keys: vec![replaced],
                    versions: Vec::new(),
                    deleted_instance_id: None,
                    deleted_invocation_partition: None,
                },
            );
            if std::mem::take(&mut t.ambiguous_code_commit) {
                return Err(FunctionError::Service(
                    "connection reset after commit".into(),
                ));
            }
            (record, t.pause_after_commit.take())
        };
        if let Some(pause) = pause {
            pause.wait().await;
        }
        Ok(record)
    }

    async fn update_function_configuration(
        &self,
        ns: &str,
        name: &str,
        update: ConfigurationUpdate,
        expected: &str,
    ) -> FunctionResult<FunctionRecord> {
        let mut t = self.0.lock();
        let record = t.function_at(ns, name, expected)?;
        record.apply_configuration(update);
        Ok(record.clone())
    }

    async fn publish_version(
        &self,
        ns: &str,
        name: &str,
        publish: VersionPublish,
        expected: &str,
    ) -> FunctionResult<FunctionVersionRecord> {
        let mut t = self.0.lock();
        let version = t.function_at(ns, name, expected)?.apply_publish(publish)?;
        t.versions
            .insert((key(ns, name), version.version), version.clone());
        Ok(version)
    }

    async fn get_version(
        &self,
        ns: &str,
        name: &str,
        version: u64,
    ) -> FunctionResult<Option<FunctionVersionRecord>> {
        Ok(self
            .0
            .lock()
            .versions
            .get(&(key(ns, name), version))
            .cloned())
    }

    async fn list_versions(
        &self,
        ns: &str,
        name: &str,
        marker: Option<u64>,
        max_items: usize,
    ) -> FunctionResult<Page<FunctionVersionRecord>> {
        let t = self.0.lock();
        let matching = t.versions.values().filter(|v| {
            v.namespace == ns && v.name == name && marker.is_none_or(|m| v.version > m)
        });
        Ok(page(matching.cloned(), max_items))
    }

    async fn create_alias(&self, record: AliasRecord) -> FunctionResult<()> {
        let mut t = self.0.lock();
        t.check_target(&record)?;
        if t.aliases.contains_key(&alias_key(&record)) {
            return Err(FunctionError::ResourceConflict("alias exists".into()));
        }
        t.aliases.insert(alias_key(&record), record);
        Ok(())
    }

    async fn get_alias(
        &self,
        ns: &str,
        function_name: &str,
        alias: &str,
    ) -> FunctionResult<Option<AliasRecord>> {
        let key = (key(ns, function_name), alias.to_owned());
        Ok(self.0.lock().aliases.get(&key).cloned())
    }

    async fn list_aliases(
        &self,
        ns: &str,
        function_name: &str,
        target: Option<VersionRef>,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<AliasRecord>> {
        let t = self.0.lock();
        let matching = t.aliases.values().filter(|a| {
            a.namespace == ns
                && a.function_name == function_name
                && target.is_none_or(|v| a.target == v)
                && marker.is_none_or(|m| a.name.as_str() > m)
        });
        Ok(page(matching.cloned(), max_items))
    }

    async fn update_alias(&self, record: AliasRecord, expected: &str) -> FunctionResult<()> {
        let mut t = self.0.lock();
        t.check_target(&record)?;
        let current = t
            .aliases
            .get_mut(&alias_key(&record))
            .ok_or_else(|| missing("alias"))?;
        current.check_revision(expected)?;
        *current = record;
        Ok(())
    }

    async fn delete_alias(&self, ns: &str, function_name: &str, alias: &str) -> FunctionResult<()> {
        let mut t = self.0.lock();
        t.function(ns, function_name)?;
        t.aliases
            .remove(&(key(ns, function_name), alias.to_owned()));
        Ok(())
    }

    async fn tag_resource(
        &self,
        ns: &str,
        name: &str,
        tags: BTreeMap<String, String>,
    ) -> FunctionResult<()> {
        self.0.lock().function(ns, name)?.apply_tags(tags)
    }

    async fn untag_resource(
        &self,
        ns: &str,
        name: &str,
        tag_keys: &[String],
    ) -> FunctionResult<()> {
        self.0.lock().function(ns, name)?.remove_tags(tag_keys);
        Ok(())
    }

    async fn list_tags(&self, ns: &str, name: &str) -> FunctionResult<BTreeMap<String, String>> {
        Ok(self.0.lock().function(ns, name)?.tags.clone())
    }

    async fn delete_function(
        &self,
        ns: &str,
        name: &str,
        version: Option<u64>,
    ) -> FunctionResult<CleanupIntent> {
        let mut t = self.0.lock();
        let function = key(ns, name);
        let mut deleted_blob_keys = Vec::new();
        if let Some(version) = version {
            let row = (function.clone(), version);
            if !t.versions.contains_key(&row) {
                return Err(missing("version"));
            }
            if t.aliases
                .iter()
                .any(|((f, _), a)| *f == function && a.target == VersionRef::Published(version))
            {
                return Err(FunctionError::ResourceConflict(
                    "alias references it".into(),
                ));
            }
            deleted_blob_keys.extend(t.versions.remove(&row).map(|v| v.code.blob_key));
        } else {
            let record = t
                .functions
                .remove(&function)
                .ok_or_else(|| missing("function"))?;
            deleted_blob_keys.push(record.code.blob_key);
            t.aliases.retain(|(f, _), _| *f != function);
            t.policies.retain(|(f, _), _| *f != function);
            t.invocations.retain(|r| {
                !(r.namespace == ns
                    && r.function_name == name
                    && r.function_instance_id == record.instance_id)
            });
            t.versions.retain(|(f, _), v| {
                if *f == function {
                    deleted_blob_keys.push(v.code.blob_key.clone());
                }
                *f != function
            });
        }
        let id = deleted_blob_keys[0].clone();
        let intent = CleanupIntent {
            id: id.clone(),
            namespace: ns.into(),
            function_name: name.into(),
            deleted_blob_keys,
            versions: version.into_iter().collect(),
            deleted_instance_id: None,
            deleted_invocation_partition: None,
        };
        t.cleanups.insert(id, intent.clone());
        Ok(intent)
    }

    async fn list_pending_cleanups(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<CleanupIntent>> {
        let t = self.0.lock();
        Ok(page(
            t.cleanups
                .values()
                .filter(|intent| marker.is_none_or(|m| intent.id.as_str() > m))
                .cloned(),
            max_items,
        ))
    }

    async fn cleanup_ready(&self, _: &CleanupIntent) -> FunctionResult<bool> {
        Ok(true)
    }

    async fn ack_cleanup(&self, id: &str) -> FunctionResult<()> {
        self.0.lock().cleanups.remove(id);
        Ok(())
    }

    async fn put_event_invoke_config(
        &self,
        record: EventInvokeConfigRecord,
    ) -> FunctionResult<EventInvokeConfigRecord> {
        let mut tables = self.0.lock();
        let fk = key(&record.namespace, &record.function_name);
        if !tables.functions.contains_key(&fk) {
            return Err(missing("Function"));
        }
        tables
            .event_invoke_configs
            .insert((fk, record.qualifier.clone()), record.clone());
        Ok(record)
    }

    async fn get_event_invoke_config(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<Option<EventInvokeConfigRecord>> {
        Ok(self
            .0
            .lock()
            .event_invoke_configs
            .get(&(key(namespace, function_name), qualifier.to_owned()))
            .cloned())
    }

    async fn update_event_invoke_config(
        &self,
        record: EventInvokeConfigRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventInvokeConfigRecord> {
        let mut tables = self.0.lock();
        let k = (
            key(&record.namespace, &record.function_name),
            record.qualifier.clone(),
        );
        let current = tables
            .event_invoke_configs
            .get(&k)
            .ok_or_else(|| missing("EventInvokeConfig"))?;
        current.check_revision(expected_revision_id)?;
        tables.event_invoke_configs.insert(k, record.clone());
        Ok(record)
    }

    async fn delete_event_invoke_config(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<()> {
        let mut tables = self.0.lock();
        let k = (key(namespace, function_name), qualifier.to_owned());
        tables
            .event_invoke_configs
            .remove(&k)
            .ok_or_else(|| missing("EventInvokeConfig"))?;
        Ok(())
    }

    async fn list_event_invoke_configs(
        &self,
        namespace: &str,
        function_name: &str,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<EventInvokeConfigRecord>> {
        let tables = self.0.lock();
        let fk = key(namespace, function_name);
        if !tables.functions.contains_key(&fk) {
            return Err(missing("Function"));
        }
        Ok(page(
            tables
                .event_invoke_configs
                .iter()
                .filter(|((k, q), _)| *k == fk && marker.is_none_or(|m| q.as_str() > m))
                .map(|(_, v)| v.clone()),
            max_items,
        ))
    }
}

#[derive(Clone, Default)]
pub struct MemBundles(
    pub Arc<Mutex<BTreeMap<String, Bytes>>>,
    pub Arc<BundleObservation>,
);

#[derive(Default)]
pub struct BundleObservation {
    pub reads: std::sync::atomic::AtomicUsize,
    pub pause: Mutex<Option<Arc<TestPause>>>,
}

#[derive(Default)]
pub struct TestPause {
    pub entered: tokio::sync::Notify,
    pub release: tokio::sync::Notify,
}

impl TestPause {
    async fn wait(&self) {
        self.entered.notify_one();
        self.release.notified().await;
    }
}

#[async_trait]
impl CodeBundleStore for MemBundles {
    async fn put_bundle(&self, blob_key: &str, bytes: Bytes) -> FunctionResult<StoredBundleMeta> {
        let meta = StoredBundleMeta {
            sha256_base64: STANDARD.encode(model::crypto::sha256(&bytes)),
            code_size: bytes.len() as u64,
        };
        let previous = self.0.lock().insert(blob_key.to_owned(), bytes);
        assert!(previous.is_none(), "blob key {blob_key} was reused");
        Ok(meta)
    }

    async fn get_bundle(&self, blob_key: &str) -> FunctionResult<Bytes> {
        self.1
            .reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pause = self.1.pause.lock().take();
        if let Some(pause) = pause {
            pause.wait().await;
        }
        let blobs = self.0.lock();
        blobs.get(blob_key).cloned().ok_or_else(|| missing("blob"))
    }

    async fn delete_bundles(&self, blob_keys: &[String]) -> FunctionResult<()> {
        let mut blobs = self.0.lock();
        for key in blob_keys {
            blobs.remove(key);
        }
        Ok(())
    }
}

/// Records invocations and echoes the payload unless an outcome is scripted.
#[derive(Clone, Default)]
pub struct FakeRuntime {
    pub slots: Option<Arc<tokio::sync::Semaphore>>,
    pub calls: Arc<Mutex<Vec<InvocationRequest>>>,
    pub next: Arc<Mutex<Option<FunctionResult<InvocationOutcome>>>>,
    pub invalidated: Arc<Mutex<Vec<(String, String)>>>,
}

#[async_trait]
impl FunctionRuntime for FakeRuntime {
    type Slot = Option<tokio::sync::OwnedSemaphorePermit>;

    fn acquire_slot(&self) -> FunctionResult<Self::Slot> {
        self.slots
            .clone()
            .map(|slots| {
                slots.try_acquire_owned().map_err(|_| {
                    FunctionError::TooManyRequests("No function isolate is available".into())
                })
            })
            .transpose()
    }

    async fn invoke_with_slot(
        &self,
        _: Self::Slot,
        req: InvocationRequest,
    ) -> FunctionResult<InvocationOutcome> {
        self.calls.lock().push(req.clone());
        self.next.lock().take().unwrap_or(Ok(InvocationOutcome {
            payload: req.payload,
            function_error: None,
            log_tail: None,
            executed_version: req.executed_version,
        }))
    }

    async fn invalidate_credentials(&self, namespace: &str, function_name: &str) {
        self.invalidated
            .lock()
            .push((namespace.to_owned(), function_name.to_owned()));
    }
}

#[derive(Clone, Default)]
pub struct FakeAsyncQueue {
    pub enqueued: Arc<Mutex<Vec<AsyncInvocationEnvelope>>>,
    pub dead_letters: Arc<Mutex<Vec<(String, AsyncInvocationEnvelope)>>>,
    pub fail_dlq_write: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait]
impl function::dlq::DeadLetterQueue for FakeAsyncQueue {
    async fn enqueue_dead_letter(
        &self,
        namespace: &str,
        envelope: AsyncInvocationEnvelope,
    ) -> FunctionResult<()> {
        if self
            .fail_dlq_write
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(FunctionError::Service("injected DLQ write failure".into()));
        }
        self.dead_letters
            .lock()
            .push((namespace.to_owned(), envelope));
        Ok(())
    }

    async fn list_dead_letters(
        &self,
        namespace: &str,
        function: Option<&str>,
        _page: Option<&str>,
        page_size: usize,
    ) -> FunctionResult<function::dlq::ListDeadLettersResponse> {
        let items = self
            .dead_letters
            .lock()
            .iter()
            .enumerate()
            .filter(|(_, (ns, env))| {
                ns == namespace && function.is_none_or(|f| env.function_name == f)
            })
            .take(page_size)
            .map(|(idx, (_, env))| function::dlq::DeadLetterSummary {
                message_id: format!("dlq-{idx}"),
                request_id: env.request_id.clone(),
                function_name: env.function_name.clone(),
                qualifier: env.qualifier.clone(),
                enqueued_at_ms: env.enqueued_at_ms,
                failure: env.failure.clone(),
            })
            .collect();
        Ok(function::dlq::ListDeadLettersResponse {
            dead_letters: items,
            next_page: None,
        })
    }

    async fn redrive_dead_letters(
        &self,
        namespace: &str,
        function: Option<&str>,
        max_messages: Option<usize>,
        _page: Option<&str>,
    ) -> FunctionResult<function::dlq::RedriveDeadLettersResponse> {
        let mut dlq = self.dead_letters.lock();
        let mut enqueued = self.enqueued.lock();
        let mut remaining = Vec::new();
        let mut moved = 0u64;
        for (ns, mut env) in dlq.drain(..) {
            let matches = ns == namespace && function.is_none_or(|f| env.function_name == f);
            let under_cap = max_messages.is_none_or(|m| (moved as usize) < m);
            if matches && under_cap {
                env.failure = None;
                env.attempt = 0;
                enqueued.push(env);
                moved += 1;
            } else {
                remaining.push((ns, env));
            }
        }
        *dlq = remaining;
        if function.is_none() && max_messages.is_none() {
            Ok(function::dlq::RedriveDeadLettersResponse {
                task_handle: Some("fake-move-task".into()),
                redriven_count: None,
                next_page: None,
            })
        } else {
            Ok(function::dlq::RedriveDeadLettersResponse {
                task_handle: None,
                redriven_count: Some(moved),
                next_page: None,
            })
        }
    }
}

#[async_trait]
impl AsyncInvocationQueue for FakeAsyncQueue {
    async fn enqueue(&self, envelope: AsyncInvocationEnvelope) -> FunctionResult<()> {
        self.enqueued.lock().push(envelope);
        Ok(())
    }

    async fn poll(&self, _: usize, _: u32, _: u32) -> FunctionResult<Vec<AsyncInvocationDelivery>> {
        Ok(Vec::new())
    }

    async fn ack(&self, _: &str) -> FunctionResult<()> {
        Ok(())
    }

    async fn nack_with_delay(&self, _: &str, _: u32) -> FunctionResult<()> {
        Ok(())
    }
}

pub struct Harness {
    pub metadata: MemMetadata,
    pub bundles: MemBundles,
    pub runtime: FakeRuntime,
    pub async_queue: Arc<FakeAsyncQueue>,
    pub service: Arc<FunctionService<MemMetadata, MemBundles, FakeRuntime>>,
}

impl Harness {
    pub fn new() -> Self {
        Self::with_policy(RuntimePolicyConfig::default())
    }

    pub fn with_policy(policy: RuntimePolicyConfig) -> Self {
        let metadata = MemMetadata::default();
        let bundles = MemBundles::default();
        let runtime = FakeRuntime {
            slots: Some(Arc::new(tokio::sync::Semaphore::new(policy.max_isolates))),
            ..FakeRuntime::default()
        };
        let async_queue = Arc::new(FakeAsyncQueue::default());
        let service = FunctionService::new(
            REGION,
            policy,
            metadata.clone(),
            bundles.clone(),
            runtime.clone(),
            async_queue.clone(),
        )
        .unwrap();
        Self {
            metadata,
            bundles,
            runtime,
            async_queue,
            service: Arc::new(service),
        }
    }

    pub async fn send(&self, req: LambdaHttpRequest) -> LambdaHttpResponse {
        dispatch(&self.service, &req, NS, None, |_| async { Ok(()) }).await
    }

    /// Send a JSON request and return the body, asserting the status.
    pub async fn call(&self, method: Method, uri: &str, body: Value, status: u16) -> Value {
        let response = self.send(request(method, uri, body)).await;
        let text = String::from_utf8_lossy(&response.body).into_owned();
        assert_eq!(response.status.as_u16(), status, "{uri}: {text}");
        assert_eq!(header(&response, "x-amzn-requestid"), Some("req-1"));
        if response.body.is_empty() {
            return Value::Null;
        }
        assert_eq!(header(&response, "content-type"), Some("application/json"));
        serde_json::from_str(&text).unwrap()
    }

    pub async fn get(&self, uri: &str) -> Value {
        self.call(Method::GET, uri, Value::Null, 200).await
    }

    pub async fn create(&self, name: &str) -> Value {
        let body = create_body(name, "v1");
        self.call(Method::POST, FUNCTIONS, body, 201).await
    }

    /// Assert an error's status, `x-amzn-errortype`, and JSON shape, returning its message.
    pub async fn expect_error(&self, req: LambdaHttpRequest, status: u16, code: &str) -> String {
        let uri = req.path.clone();
        assert_error(&self.send(req).await, status, code, &uri)
    }

    /// Assert the stored blobs are exactly those referenced by function and version records, each
    /// owned once and named after its owner.
    pub fn assert_exact_blob_ownership(&self) {
        let t = self.metadata.0.lock();
        let mut owned: Vec<String> = t
            .functions
            .values()
            .map(|f| f.code.blob_key.clone())
            .chain(t.versions.values().map(|v| {
                let expected = format!("code/{}/{}/{}", v.namespace, v.name, v.revision_id);
                assert_eq!(v.code.blob_key, expected);
                expected
            }))
            .collect();
        owned.sort();
        let stored: Vec<String> = self.bundles.0.lock().keys().cloned().collect();
        assert_eq!(stored, owned);
    }
}

pub fn assert_error(response: &LambdaHttpResponse, status: u16, code: &str, uri: &str) -> String {
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(response.status.as_u16(), status, "{uri}: {body}");
    assert_eq!(header(response, "x-amzn-errortype"), Some(code), "{uri}");
    let request_id = header(response, "x-amzn-requestid").unwrap();
    assert_eq!(request_id, "req-1");
    assert_eq!(body.as_object().unwrap().len(), 2);
    assert_eq!(body["RequestId"], request_id);
    body["message"].as_str().unwrap().to_owned()
}

pub fn header<'a>(response: &'a LambdaHttpResponse, name: &str) -> Option<&'a str> {
    response.headers.get(name).map(|v| v.to_str().unwrap())
}

pub fn raw_request(method: Method, uri: &str, body: impl Into<Bytes>) -> LambdaHttpRequest {
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    LambdaHttpRequest {
        request_id: "req-1".into(),
        method,
        path: path.into(),
        query: query.into(),
        headers: HeaderMap::new(),
        body: body.into(),
    }
}

/// Build a request with a JSON body; `Null` sends no body.
pub fn request(method: Method, uri: &str, body: Value) -> LambdaHttpRequest {
    let body = if body.is_null() {
        String::new()
    } else {
        body.to_string()
    };
    raw_request(method, uri, body)
}

pub fn with_header(
    mut req: LambdaHttpRequest,
    name: &'static str,
    value: &'static str,
) -> LambdaHttpRequest {
    req.headers.insert(
        HeaderName::from_static(name),
        HeaderValue::from_static(value),
    );
    req
}

/// Bytes with a ZIP signature; extraction belongs to the runtime.
pub fn bundle(tag: &str) -> Vec<u8> {
    [b"PK\x03\x04".as_slice(), tag.as_bytes()].concat()
}

pub fn zip(tag: &str) -> String {
    STANDARD.encode(bundle(tag))
}

pub fn sha(tag: &str) -> String {
    STANDARD.encode(model::crypto::sha256(&bundle(tag)))
}

pub fn create_body(name: &str, code: &str) -> Value {
    json!({
        "FunctionName": name,
        "Runtime": "nodejs22.x",
        "Role": ROLE,
        "Handler": "index.handler",
        "Code": { "ZipFile": zip(code) },
    })
}
