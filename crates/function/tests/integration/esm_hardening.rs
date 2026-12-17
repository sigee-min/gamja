//! Hardening integration tests for ESM findings 2, 3, 4, 7, 8, 9, and 10:
//! - Finding 2 & 10: 4-shard durable fixture (`volume::Store` + `TableEngine`) with restart,
//!   failover, concurrent create/retarget uniqueness, and zero-residual deletion.
//! - Finding 3: lease-expiry fencing after renewal failure and exclusive ownership through drain.
//! - Finding 4: forced shutdown aborts and joins child workers; draining doesn't block siblings.
//! - Finding 7: short-visibility queue prevents redelivery across batching window + slow handler.
//! - Finding 8: pinned function/alias snapshot across role/alias change during receive.
//! - Finding 9: exponential backoff preserved across sleeps/siblings + processing-result write retry.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use auth::TemporaryCredentials;
use bytes::Bytes;
use contracts::{
    table::{
        AttributeValue, GetItemReq, KeyScalar, PlatformTableClient, TableId, TableKey, TablePort,
    },
    test_support::MemTable,
};
use function::{
    FunctionError, FunctionResult, FunctionService,
    aws::{
        esm_types::EventSourceMappingConfiguration,
        types::{Architecture, SupportedRuntime},
    },
    esm::{
        EsmSupervisor, EsmSupervisorConfig, EventSourceMappingRecord, EventSourceMappingState,
        EventSourcePoller, LeasedEventSourceMapping, PollOutcome, SqsEventSourcePoller,
        SqsPollerConfig, SqsPollerRuntime,
    },
    ports::{
        AsyncInvocationDelivery, AsyncInvocationQueue, CodeBundleStore, EsmLeaseRequest,
        EsmListQuery, EventSourceMappingStore, FunctionMetadataStore, FunctionRuntime,
        InternalCallRequest, InternalCallResponse, InternalPlatformBridge, InvocationOutcome,
        InvocationRequest, Page, RuntimePolicyConfig, StoredBundleMeta,
    },
    record::{
        AliasRecord, AsyncInvocationEnvelope, CodeArtifact, ConfigurationUpdate, FunctionRecord,
        FunctionSettings, VersionPublish, VersionRef,
    },
    store::PlatformFunctionMetadataStore,
};
use http::{HeaderMap, StatusCode};
use model::time::{Clock, now_ms, now_secs};
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

struct PausedTokioClock {
    base_ms: u64,
    origin: tokio::time::Instant,
}

impl PausedTokioClock {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            base_ms: now_ms(),
            origin: tokio::time::Instant::now(),
        })
    }
}

impl Clock for PausedTokioClock {
    fn now_ms(&self) -> u64 {
        self.base_ms
            .saturating_add(self.origin.elapsed().as_millis() as u64)
    }
}

async fn wait_until(notify: &Notify, mut cond: impl FnMut() -> bool, msg: &str) {
    assert!(
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if cond() {
                    break;
                }
                notified.await;
            }
        })
        .await
        .is_ok(),
        "{msg}"
    );
}

use crate::esm_tables;
use esm_tables::ShardedEsmTables;

const ESM_TABLE: TableId = TableId(5);
const ESM_CLAIMS_TABLE: TableId = TableId(6);
const NS: &str = "acme";
const REGION: &str = "us-east-1";
const QUEUE_ARN: &str = "arn:aws:sqs:us-east-1:acme:orders";
const ROLE_V1: &str = "arn:gamja:iam::acme:role/exec-v1";
const ROLE_V2: &str = "arn:gamja:iam::acme:role/exec-v2";

struct MemBundles;

#[async_trait]
impl CodeBundleStore for MemBundles {
    async fn put_bundle(&self, _: &str, bytes: Bytes) -> FunctionResult<StoredBundleMeta> {
        Ok(StoredBundleMeta {
            sha256_base64: "abc".into(),
            code_size: bytes.len() as u64,
        })
    }
    async fn get_bundle(&self, _: &str) -> FunctionResult<Bytes> {
        Ok(Bytes::from_static(b"zip"))
    }
    async fn delete_bundles(&self, _: &[String]) -> FunctionResult<()> {
        Ok(())
    }
}

struct NoopAsyncQueue;

#[async_trait]
impl function::dlq::DeadLetterQueue for NoopAsyncQueue {
    async fn enqueue_dead_letter(&self, _: &str, _: AsyncInvocationEnvelope) -> FunctionResult<()> {
        Ok(())
    }

    async fn list_dead_letters(
        &self,
        _: &str,
        _: Option<&str>,
        _: Option<&str>,
        _: usize,
    ) -> FunctionResult<function::dlq::ListDeadLettersResponse> {
        Ok(function::dlq::ListDeadLettersResponse {
            dead_letters: Vec::new(),
            next_page: None,
        })
    }

    async fn redrive_dead_letters(
        &self,
        _: &str,
        _: Option<&str>,
        _: Option<usize>,
        _page: Option<&str>,
    ) -> FunctionResult<function::dlq::RedriveDeadLettersResponse> {
        Ok(function::dlq::RedriveDeadLettersResponse {
            task_handle: None,
            redriven_count: Some(0),
            next_page: None,
        })
    }
}

#[async_trait]
impl AsyncInvocationQueue for NoopAsyncQueue {
    async fn enqueue(&self, _: AsyncInvocationEnvelope) -> FunctionResult<()> {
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

fn sample_fn_record(name: &str, role_arn: &str, timeout_secs: u32) -> FunctionRecord {
    FunctionRecord {
        namespace: NS.into(),
        name: name.into(),
        settings: FunctionSettings {
            runtime: SupportedRuntime::NodeJs22,
            role_arn: role_arn.into(),
            handler: "index.handler".into(),
            description: String::new(),
            timeout_secs,
            memory_mb: 128,
            environment: BTreeMap::new(),
            architecture: Architecture::X86_64,
        },
        code: CodeArtifact {
            blob_key: format!("fn/{name}/bundle.zip"),
            code_size: 16,
            sha256_base64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        },
        tags: BTreeMap::new(),
        revision_id: format!("rev-{name}"),
        last_version: 0,
        published_revision_id: None,
        last_modified_ms: now_ms(),
        instance_id: format!("inst-{name}"),
    }
}

fn sample_esm(uuid: &str, fn_name: &str) -> EventSourceMappingRecord {
    let now = now_ms();
    EventSourceMappingRecord {
        destination_config: None,
        namespace: NS.into(),
        uuid: uuid.into(),
        event_source_arn: QUEUE_ARN.into(),
        function_arn: format!("arn:aws:lambda:{REGION}:{NS}:function:{fn_name}"),
        source: function::esm::EventSource::Sqs,
        function_name: fn_name.into(),
        qualifier: None,
        state: EventSourceMappingState::Enabled,
        enabled: true,
        state_transition_reason: "USER_INITIATED".into(),
        batch_size: 10,
        maximum_batching_window_in_seconds: 0,
        maximum_concurrency: Some(2),
        function_response_types: Vec::new(),
        last_processing_result: "No records processed".into(),
        revision_id: format!("rev-{uuid}"),
        last_modified_ms: now,
    }
}

#[test]
fn mapping_requires_source_and_response_types() {
    let mapping = sample_esm("id", "target");
    let value = serde_json::to_value(&mapping).unwrap();
    assert_eq!(
        serde_json::from_value::<EventSourceMappingRecord>(value.clone()).unwrap(),
        mapping
    );
    for key in ["source", "function_response_types"] {
        let mut incomplete = value.clone();
        incomplete.as_object_mut().unwrap().remove(key);
        assert!(serde_json::from_value::<EventSourceMappingRecord>(incomplete).is_err());
    }
}

#[test]
fn esm_renderer_rejects_wrong_resource_and_inconsistent_stored_scope() {
    let valid = sample_esm("mapping", "fn-a");
    assert!(EventSourceMappingConfiguration::from_record(REGION, valid.clone()).is_ok());
    for target in [
        "arn:gamja:function:us-east-1:acme:event-source-mapping:mapping",
        "arn:gamja:function:us-west-2:acme:function:fn-a",
        "arn:gamja:function:us-east-1:other:function:fn-a",
        "arn:gamja:function:us-east-1:acme:function:fn-b",
        "arn:gamja:function:us-east-1:acme:function:fn-a:prod",
    ] {
        let mut invalid = valid.clone();
        invalid.function_arn = target.into();
        assert!(
            matches!(
                EventSourceMappingConfiguration::from_record(REGION, invalid),
                Err(FunctionError::Service(_))
            ),
            "{target}"
        );
    }
    for source in [
        "arn:gamja:sqs:us-west-2:acme:orders",
        "arn:gamja:sqs:us-east-1:other:orders",
    ] {
        let mut invalid = valid.clone();
        invalid.event_source_arn = source.into();
        assert!(
            matches!(
                EventSourceMappingConfiguration::from_record(REGION, invalid),
                Err(FunctionError::Service(_))
            ),
            "{source}"
        );
    }
    // Even an internally consistent pair must belong to the serving region.
    let mut wrong_region = valid;
    wrong_region.event_source_arn = "arn:aws:sqs:us-west-2:acme:orders".into();
    wrong_region.function_arn = "arn:aws:lambda:us-west-2:acme:function:fn-a".into();
    assert!(matches!(
        EventSourceMappingConfiguration::from_record(REGION, wrong_region),
        Err(FunctionError::Service(_))
    ));
}

#[tokio::test]
async fn findings_2_and_10_four_shard_durable_restart_failover_uniqueness_and_zero_residual() {
    let dir = tempfile::tempdir().unwrap();
    let tables = ShardedEsmTables::open(dir.path(), Arc::default());
    let store = PlatformFunctionMetadataStore::new(tables.clone().client()).unwrap();

    for name in ["fn-a", "fn-b", "fn-c"] {
        store
            .create_function(sample_fn_record(name, ROLE_V1, 3))
            .await
            .unwrap();
    }

    // Create two distinct ESMs pointing at fn-a and fn-b.
    let esm1 = store
        .create_event_source_mapping(sample_esm("11111111-1111-4111-8111-111111111111", "fn-a"))
        .await
        .unwrap();
    let esm2 = store
        .create_event_source_mapping(sample_esm("22222222-2222-4222-8222-222222222222", "fn-b"))
        .await
        .unwrap();

    // Before the canonical record format, Lambda used the namespace spelling
    // while SQS used the AWS numeric root account alias in the durable claim.
    let mut root_fn = sample_fn_record("root-fn", ROLE_V1, 3);
    root_fn.namespace = "root".into();
    store.create_function(root_fn).await.unwrap();
    let mut old_root = sample_esm("root-mapping", "root-fn");
    old_root.namespace = "root".into();
    old_root.event_source_arn = "arn:aws:sqs:us-east-1:000000000000:orders".into();
    old_root.function_arn = "arn:aws:lambda:us-east-1:root:function:root-fn".into();
    old_root.enabled = false;
    old_root.state = EventSourceMappingState::Disabled;
    let old_root = store.create_event_source_mapping(old_root).await.unwrap();

    // Primary acquires lease on esm1.
    let t0 = now_ms();
    let leased = store
        .acquire_or_renew_esm_lease(EsmLeaseRequest {
            namespace: NS,
            uuid: &esm1.uuid,
            owner: "primary-node",
            now_ms: t0,
            ttl_ms: 500,
        })
        .await
        .unwrap();
    assert!(leased.is_some());

    // Simulate process restart: drop store & engines, reopen from 4-shard disk images.
    drop((store, tables));
    let reopened = ShardedEsmTables::open(dir.path(), Arc::default());
    let store2 = PlatformFunctionMetadataStore::new(reopened.clone().client()).unwrap();

    // The exact pre-migration claim key must still exist after restart.
    let historical_claim = reopened
        .get_item(&GetItemReq {
            table_id: ESM_CLAIMS_TABLE,
            key: TableKey {
                pk: KeyScalar::String("root".into()),
                sk: Some(KeyScalar::String(format!(
                    "{}|{}",
                    old_root.event_source_arn, old_root.function_arn
                ))),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })
        .unwrap()
        .item
        .unwrap();
    assert_eq!(
        historical_claim.get("owner_uuid"),
        Some(&AttributeValue::S(old_root.uuid.clone()))
    );

    // Both filter spellings identify the exact same legacy row. Wire output is AWS
    // while the claim remains stable even when an update changes the record spelling.
    let canonical_queue = "arn:gamja:sqs:us-east-1:root:orders";
    let canonical_function = "arn:gamja:function:us-east-1:root:function:root-fn";
    for source in [
        None,
        Some(old_root.event_source_arn.as_str()),
        Some(canonical_queue),
    ] {
        for target in [
            None,
            Some(old_root.function_arn.as_str()),
            Some(canonical_function),
        ] {
            let page = store2
                .list_event_source_mappings(EsmListQuery {
                    namespace: "root",
                    event_source_arn: source,
                    function_arn: target,
                    function_name: None,
                    marker: None,
                    max_items: 10,
                })
                .await
                .unwrap();
            assert_eq!(page.items, vec![old_root.clone()]);
            let rendered = EventSourceMappingConfiguration::from_record(
                REGION,
                page.items.into_iter().next().unwrap(),
            )
            .unwrap();
            assert_eq!(rendered.event_source_arn, old_root.event_source_arn);
            assert_eq!(
                rendered.function_arn,
                "arn:aws:lambda:us-east-1:000000000000:function:root-fn"
            );
        }
    }
    let mut canonical_root = old_root.clone();
    canonical_root.event_source_arn = canonical_queue.into();
    canonical_root.function_arn = canonical_function.into();
    let mut duplicate = canonical_root.clone();
    duplicate.uuid = "duplicate-root-mapping".into();
    assert!(matches!(
        store2.create_event_source_mapping(duplicate).await,
        Err(FunctionError::ResourceConflict(_))
    ));
    canonical_root.revision_id = "rev-canonical-root".into();
    store2
        .update_event_source_mapping(canonical_root, &old_root.revision_id)
        .await
        .unwrap();
    store2
        .delete_event_source_mapping("root", &old_root.uuid)
        .await
        .unwrap();

    // Verify base rows & enabled-index entries survived restart.
    assert!(
        store2
            .get_event_source_mapping(NS, &esm1.uuid)
            .await
            .unwrap()
            .is_some()
    );
    let enabled = store2
        .list_enabled_event_source_mappings(None, 10)
        .await
        .unwrap();
    assert_eq!(enabled.items.len(), 2);

    // Primary->Follower failover: before lease expiry follower is blocked; after expiry follower takes over.
    let blocked = store2
        .acquire_or_renew_esm_lease(EsmLeaseRequest {
            namespace: NS,
            uuid: &esm1.uuid,
            owner: "follower-node",
            now_ms: t0 + 100,
            ttl_ms: 500,
        })
        .await
        .unwrap();
    assert!(blocked.is_none(), "follower must not steal unexpired lease");
    let taken = store2
        .acquire_or_renew_esm_lease(EsmLeaseRequest {
            namespace: NS,
            uuid: &esm1.uuid,
            owner: "follower-node",
            now_ms: t0 + 600,
            ttl_ms: 500,
        })
        .await
        .unwrap();
    assert!(
        taken.is_some(),
        "follower must take over after lease expiry"
    );

    // Finding 2: concurrent retarget race (esm1 -> fn-c vs esm2 -> fn-c) on durable 4-shard store.
    let mut r1 = esm1.clone();
    r1.function_name = "fn-c".into();
    r1.event_source_arn = format!("arn:gamja:sqs:{REGION}:{NS}:orders");
    r1.function_arn = format!("arn:gamja:function:{REGION}:{NS}:function:fn-c");
    r1.revision_id = "rev-retarget-1".into();
    let mut r2 = esm2.clone();
    r2.function_name = "fn-c".into();
    r2.function_arn = format!("arn:aws:lambda:{REGION}:{NS}:function:fn-c");
    r2.revision_id = "rev-retarget-2".into();

    let s1 = store2.clone();
    let s2 = store2.clone();
    let e1_rev = esm1.revision_id.clone();
    let e2_rev = esm2.revision_id.clone();
    let (res1, res2) = tokio::join!(
        tokio::spawn(async move { s1.update_event_source_mapping(r1, &e1_rev).await }),
        tokio::spawn(async move { s2.update_event_source_mapping(r2, &e2_rev).await }),
    );
    let results = [res1.unwrap(), res2.unwrap()];
    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let conflict_count = results
        .iter()
        .filter(|r| matches!(r, Err(FunctionError::ResourceConflict(_))))
        .count();
    assert_eq!(ok_count, 1, "exactly one concurrent retarget must win");
    assert_eq!(conflict_count, 1, "loser must fail with ResourceConflict");

    // Concurrent create vs existing retargeted (source, fn-c) must also fail with ResourceConflict.
    let dup = store2
        .create_event_source_mapping(sample_esm("33333333-3333-4333-8333-333333333333", "fn-c"))
        .await;
    assert!(matches!(dup, Err(FunctionError::ResourceConflict(_))));

    // Delete both ESMs and verify exact zero-residual across base table, GSI, and claims table.
    store2
        .delete_event_source_mapping(NS, &esm1.uuid)
        .await
        .unwrap();
    store2
        .delete_event_source_mapping(NS, &esm2.uuid)
        .await
        .unwrap();

    let enabled_after = store2
        .list_enabled_event_source_mappings(None, 10)
        .await
        .unwrap();
    assert!(enabled_after.items.is_empty());
    assert_eq!(reopened.table_metrics(ESM_TABLE).unwrap().item_count, 0);
    assert_eq!(
        reopened.table_metrics(ESM_CLAIMS_TABLE).unwrap().item_count,
        0
    );
}

#[derive(Clone)]
struct FaultyEsmStore {
    inner: PlatformFunctionMetadataStore,
    fail_renew_for: Arc<Mutex<Option<String>>>,
    fail_result_writes_remaining: Arc<AtomicUsize>,
    result_write_attempts: Arc<AtomicUsize>,
    list_enabled_calls: Arc<AtomicUsize>,
    list_enabled_seen: Arc<Notify>,
    last_persisted_result: Arc<Mutex<Option<String>>>,
    result_persisted: Arc<Notify>,
}

impl FaultyEsmStore {
    fn new(
        inner: PlatformFunctionMetadataStore,
        fail_renew_for: Arc<Mutex<Option<String>>>,
        fail_result_writes_remaining: usize,
    ) -> Self {
        Self {
            inner,
            fail_renew_for,
            fail_result_writes_remaining: Arc::new(AtomicUsize::new(fail_result_writes_remaining)),
            result_write_attempts: Arc::new(AtomicUsize::new(0)),
            list_enabled_calls: Arc::new(AtomicUsize::new(0)),
            list_enabled_seen: Arc::new(Notify::new()),
            last_persisted_result: Arc::new(Mutex::new(None)),
            result_persisted: Arc::new(Notify::new()),
        }
    }
}

#[async_trait]
impl EventSourceMappingStore for FaultyEsmStore {
    async fn create_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
    ) -> FunctionResult<EventSourceMappingRecord> {
        self.inner.create_event_source_mapping(record).await
    }
    async fn get_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        self.inner.get_event_source_mapping(namespace, uuid).await
    }
    async fn update_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        self.inner
            .update_event_source_mapping(record, expected_revision_id)
            .await
    }
    async fn delete_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        self.inner
            .delete_event_source_mapping(namespace, uuid)
            .await
    }
    async fn list_event_source_mappings(
        &self,
        query: EsmListQuery<'_>,
    ) -> FunctionResult<Page<EventSourceMappingRecord>> {
        self.inner.list_event_source_mappings(query).await
    }
    async fn list_enabled_event_source_mappings(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<LeasedEventSourceMapping>> {
        let page = self
            .inner
            .list_enabled_event_source_mappings(marker, max_items)
            .await?;
        self.list_enabled_calls.fetch_add(1, Ordering::SeqCst);
        self.list_enabled_seen.notify_waiters();
        Ok(page)
    }
    async fn acquire_or_renew_esm_lease(
        &self,
        req: EsmLeaseRequest<'_>,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        if self.fail_renew_for.lock().as_deref() == Some(req.owner) {
            return Err(FunctionError::Service("injected renew failure".into()));
        }
        self.inner.acquire_or_renew_esm_lease(req).await
    }
    async fn release_esm_lease(
        &self,
        namespace: &str,
        uuid: &str,
        owner: &str,
    ) -> FunctionResult<()> {
        self.inner.release_esm_lease(namespace, uuid, owner).await
    }
    async fn update_esm_processing_result(
        &self,
        namespace: &str,
        uuid: &str,
        result: &str,
        now_ms: u64,
    ) -> FunctionResult<()> {
        self.result_write_attempts.fetch_add(1, Ordering::SeqCst);
        let rem = self.fail_result_writes_remaining.load(Ordering::SeqCst);
        if rem > 0
            && self
                .fail_result_writes_remaining
                .compare_exchange(rem, rem - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            return Err(FunctionError::Service(
                "transient metadata write error".into(),
            ));
        }
        self.inner
            .update_esm_processing_result(namespace, uuid, result, now_ms)
            .await?;
        *self.last_persisted_result.lock() = Some(result.to_owned());
        self.result_persisted.notify_waiters();
        Ok(())
    }
}

struct GatePoller {
    owner: String,
    active_owners: Arc<Mutex<Vec<String>>>,
    started: Arc<Notify>,
    release: Arc<Notify>,
    block: Arc<AtomicBool>,
    polls: Arc<AtomicUsize>,
    running_children: Arc<AtomicUsize>,
    stopped: Arc<Notify>,
    last_cancel: Arc<Mutex<Option<CancellationToken>>>,
}

struct ChildGuard {
    counter: Arc<AtomicUsize>,
    on_zero: Option<Arc<Notify>>,
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::SeqCst) == 1
            && let Some(notify) = &self.on_zero
        {
            notify.notify_waiters();
        }
    }
}

#[async_trait]
impl EventSourcePoller for GatePoller {
    fn supports(&self, _: &str) -> bool {
        true
    }
    async fn poll_once(
        &self,
        _mapping: &EventSourceMappingRecord,
        cancel: &CancellationToken,
    ) -> PollOutcome {
        self.running_children.fetch_add(1, Ordering::SeqCst);
        let _guard = ChildGuard {
            counter: Arc::clone(&self.running_children),
            on_zero: Some(Arc::clone(&self.stopped)),
        };
        *self.last_cancel.lock() = Some(cancel.clone());
        self.polls.fetch_add(1, Ordering::SeqCst);
        self.active_owners.lock().push(self.owner.clone());
        self.started.notify_waiters();
        if self.block.load(Ordering::SeqCst) {
            self.release.notified().await;
        } else {
            cancel.cancelled().await;
        }
        PollOutcome::Idle
    }
}

#[tokio::test(start_paused = true)]
async fn finding3_lease_expiry_fencing_and_exclusive_disable_drain() {
    let clock = PausedTokioClock::new();
    let mem = Arc::new(MemTable::new());
    let base = PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(mem)).unwrap();
    base.create_function(sample_fn_record("f1", ROLE_V1, 3))
        .await
        .unwrap();
    let esm = base
        .create_event_source_mapping(sample_esm("44444444-4444-4444-8444-444444444444", "f1"))
        .await
        .unwrap();

    let fail_renew = Arc::new(Mutex::new(None));
    let faulty = Arc::new(FaultyEsmStore::new(
        base.clone(),
        Arc::clone(&fail_renew),
        0,
    ));

    let active_owners = Arc::new(Mutex::new(Vec::new()));
    let started_a = Arc::new(Notify::new());
    let release_a = Arc::new(Notify::new());
    let block_a = Arc::new(AtomicBool::new(true));
    let polls_a = Arc::new(AtomicUsize::new(0));
    let started_b = Arc::new(Notify::new());
    let polls_b = Arc::new(AtomicUsize::new(0));
    let running = Arc::new(AtomicUsize::new(0));

    let poller_a: Arc<dyn EventSourcePoller> = Arc::new(GatePoller {
        owner: "owner-a".into(),
        active_owners: Arc::clone(&active_owners),
        started: Arc::clone(&started_a),
        release: Arc::clone(&release_a),
        block: Arc::clone(&block_a),
        polls: Arc::clone(&polls_a),
        running_children: Arc::clone(&running),
        stopped: Arc::new(Notify::new()),
        last_cancel: Arc::new(Mutex::new(None)),
    });
    let poller_b: Arc<dyn EventSourcePoller> = Arc::new(GatePoller {
        owner: "owner-b".into(),
        active_owners: Arc::clone(&active_owners),
        started: Arc::clone(&started_b),
        release: Arc::new(Notify::new()),
        block: Arc::new(AtomicBool::new(false)),
        polls: Arc::clone(&polls_b),
        running_children: Arc::clone(&running),
        stopped: Arc::new(Notify::new()),
        last_cancel: Arc::new(Mutex::new(None)),
    });

    let cfg = |owner: &str| EsmSupervisorConfig {
        owner_id: owner.into(),
        reconcile_interval: Duration::from_millis(30),
        lease_ttl: Duration::from_millis(250),
        node_max_concurrency: 1,
        initial_backoff: Duration::from_millis(20),
        max_backoff: Duration::from_millis(100),
    };

    let sup_a = EsmSupervisor::spawn_with_clock(
        Arc::clone(&faulty),
        vec![poller_a],
        cfg("owner-a"),
        clock.clone(),
    );
    wait_until(
        &started_a,
        || polls_a.load(Ordering::SeqCst) > 0,
        "owner-a must start batch",
    )
    .await;

    // Subtest A: Disable then immediately re-enable while owner-a's batch is in flight.
    let mut disabled = esm.clone();
    disabled.state = EventSourceMappingState::Disabled;
    disabled.revision_id = "rev-dis".into();
    base.update_event_source_mapping(disabled.clone(), &esm.revision_id)
        .await
        .unwrap();
    let mut reenabled = disabled.clone();
    reenabled.state = EventSourceMappingState::Enabled;
    reenabled.revision_id = "rev-en".into();
    base.update_event_source_mapping(reenabled, &disabled.revision_id)
        .await
        .unwrap();

    // Start owner-b while owner-a still has its batch in flight: owner-b must NOT acquire yet.
    let calls_before_b = faulty.list_enabled_calls.load(Ordering::SeqCst);
    let sup_b = EsmSupervisor::spawn_with_clock(
        Arc::clone(&faulty),
        vec![poller_b],
        cfg("owner-b"),
        clock.clone(),
    );
    for _ in 0..4 {
        tokio::time::advance(Duration::from_millis(30)).await;
    }
    wait_until(
        &faulty.list_enabled_seen,
        || faulty.list_enabled_calls.load(Ordering::SeqCst) >= calls_before_b + 4,
        "owner-b must complete reconcile sweeps while owner-a holds lease",
    )
    .await;
    assert_eq!(
        polls_b.load(Ordering::SeqCst),
        0,
        "owner-b must not take over while owner-a holds unexpired lease"
    );

    // Subtest B: Fail owner-a's renewals and release its blocked batch; once lease expires,
    // owner-a must fence polling and owner-b must take over cleanly.
    *fail_renew.lock() = Some("owner-a".into());
    release_a.notify_one();

    wait_until(
        &started_b,
        || polls_b.load(Ordering::SeqCst) > 0,
        "owner-b must take over after owner-a lease expires",
    )
    .await;

    let polls_a_after_takeover = polls_a.load(Ordering::SeqCst);
    for _ in 0..5 {
        release_a.notify_waiters();
        tokio::time::advance(Duration::from_millis(30)).await;
    }
    assert_eq!(
        polls_a.load(Ordering::SeqCst),
        polls_a_after_takeover,
        "owner-a must stop launching batches after lease expiry"
    );

    sup_a.shutdown(Duration::from_secs(1)).await;
    sup_b.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn finding4_forced_shutdown_aborts_children_with_zero_leaks() {
    let mem = Arc::new(MemTable::new());
    let store = Arc::new(
        PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(mem)).unwrap(),
    );
    store
        .create_function(sample_fn_record("stuck", ROLE_V1, 3))
        .await
        .unwrap();
    store
        .create_event_source_mapping(sample_esm("55555555-5555-4555-8555-555555555555", "stuck"))
        .await
        .unwrap();

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let running_children = Arc::new(AtomicUsize::new(0));
    let poller: Arc<dyn EventSourcePoller> = Arc::new(GatePoller {
        owner: "stuck-owner".into(),
        active_owners: Arc::new(Mutex::new(Vec::new())),
        started: Arc::clone(&started),
        release,
        block: Arc::new(AtomicBool::new(true)),
        polls: Arc::new(AtomicUsize::new(0)),
        running_children: Arc::clone(&running_children),
        stopped: Arc::new(Notify::new()),
        last_cancel: Arc::new(Mutex::new(None)),
    });

    let sup = EsmSupervisor::spawn(
        store,
        vec![poller],
        EsmSupervisorConfig {
            owner_id: "stuck-owner".into(),
            reconcile_interval: Duration::from_millis(20),
            lease_ttl: Duration::from_secs(5),
            node_max_concurrency: 2,
            initial_backoff: Duration::from_millis(20),
            max_backoff: Duration::from_millis(100),
        },
    );
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .unwrap();
    assert!(running_children.load(Ordering::SeqCst) >= 1);

    // Forced shutdown at deadline must abort and join all child poll_once tasks.
    sup.shutdown(Duration::from_millis(60)).await;
    assert_eq!(
        running_children.load(Ordering::SeqCst),
        0,
        "forced shutdown must leave zero child tasks running"
    );
}

struct BackoffPoller {
    timestamps: Arc<Mutex<Vec<tokio::time::Instant>>>,
}

#[async_trait]
impl EventSourcePoller for BackoffPoller {
    fn supports(&self, _: &str) -> bool {
        true
    }
    async fn poll_once(
        &self,
        _mapping: &EventSourceMappingRecord,
        _cancel: &CancellationToken,
    ) -> PollOutcome {
        let mut ts = self.timestamps.lock();
        let idx = ts.len();
        ts.push(tokio::time::Instant::now());
        if idx < 3 {
            PollOutcome::Error {
                processing_result: "PROBLEM: transient error".into(),
            }
        } else {
            PollOutcome::Processed {
                processing_result: "OK".into(),
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn finding9_exponential_backoff_and_result_write_retry() {
    let clock = PausedTokioClock::new();
    let mem = Arc::new(MemTable::new());
    let base = PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(mem)).unwrap();
    base.create_function(sample_fn_record("bo", ROLE_V1, 3))
        .await
        .unwrap();
    let esm = base
        .create_event_source_mapping(sample_esm("66666666-6666-4666-8666-666666666666", "bo"))
        .await
        .unwrap();

    let faulty = Arc::new(FaultyEsmStore::new(
        base.clone(),
        Arc::new(Mutex::new(None)),
        2,
    ));
    let timestamps = Arc::new(Mutex::new(Vec::new()));
    let poller: Arc<dyn EventSourcePoller> = Arc::new(BackoffPoller {
        timestamps: Arc::clone(&timestamps),
    });

    let sup = EsmSupervisor::spawn_with_clock(
        Arc::clone(&faulty),
        vec![poller],
        EsmSupervisorConfig {
            owner_id: "bo-owner".into(),
            reconcile_interval: Duration::from_millis(30),
            lease_ttl: Duration::from_secs(5),
            node_max_concurrency: 1,
            initial_backoff: Duration::from_millis(60),
            max_backoff: Duration::from_millis(400),
        },
        clock,
    );

    wait_until(
        &faulty.result_persisted,
        || {
            faulty.last_persisted_result.lock().as_deref() == Some("OK")
                && timestamps.lock().len() >= 4
        },
        "worker must recover after backoff and persist OK after transient write failures",
    )
    .await;
    let rec = base
        .get_event_source_mapping(NS, &esm.uuid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.last_processing_result, "OK");

    let ts = timestamps.lock().clone();
    let gap1 = ts[1].duration_since(ts[0]);
    let gap2 = ts[2].duration_since(ts[1]);
    assert!(
        gap2 >= gap1 + Duration::from_millis(30),
        "expected increasing backoff intervals: gap1={gap1:?}, gap2={gap2:?}"
    );
    assert!(
        faulty.result_write_attempts.load(Ordering::SeqCst) >= 3,
        "failed processing-result writes must be retried until confirmed"
    );

    sup.shutdown(Duration::from_secs(1)).await;
}

struct VisibilityBridge {
    origin: Instant,
    clock_offset_ms: AtomicU64,
    queue: Mutex<VecDeque<(String, String, Option<u64>)>>,
    received_visibility_timeouts: Mutex<Vec<u32>>,
    deleted: Mutex<Vec<String>>,
    redeliveries: AtomicUsize,
}

impl VisibilityBridge {
    fn now_ms(&self) -> u64 {
        (self.origin.elapsed().as_millis() as u64)
            .saturating_add(self.clock_offset_ms.load(Ordering::SeqCst))
    }

    fn advance_ms(&self, delta_ms: u64) {
        self.clock_offset_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    fn has_visible_messages(&self) -> bool {
        let now = self.now_ms();
        self.queue
            .lock()
            .iter()
            .any(|(_, _, visible_at)| visible_at.is_none_or(|t| now >= t))
    }
}

#[async_trait]
impl InternalPlatformBridge for VisibilityBridge {
    async fn call(&self, req: InternalCallRequest) -> FunctionResult<InternalCallResponse> {
        let target = req
            .headers
            .get("x-amz-target")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        match target {
            "AmazonSQS.GetQueueAttributes" => Ok(InternalCallResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::from_static(br#"{"Attributes":{"VisibilityTimeout":"1"}}"#),
            }),
            "AmazonSQS.ReceiveMessage" => {
                let vis = body["VisibilityTimeout"].as_u64().unwrap_or(1) as u32;
                self.received_visibility_timeouts.lock().push(vis);
                let now = self.now_ms();
                let mut q = self.queue.lock();
                let mut out = Vec::new();
                for (id, rh, visible_at) in q.iter_mut() {
                    if visible_at.is_none_or(|t| now >= t) {
                        if visible_at.is_some() {
                            self.redeliveries.fetch_add(1, Ordering::SeqCst);
                        }
                        *visible_at = Some(now.saturating_add(u64::from(vis) * 1000));
                        out.push(json!({
                            "MessageId": id,
                            "ReceiptHandle": rh,
                            "Body": "payload",
                            "MD5OfBody": "md5",
                        }));
                        break;
                    }
                }
                Ok(InternalCallResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(serde_json::to_vec(&json!({ "Messages": out })).unwrap()),
                })
            }
            "AmazonSQS.DeleteMessageBatch" => {
                let mut ok = Vec::new();
                if let Some(entries) = body["Entries"].as_array() {
                    let mut q = self.queue.lock();
                    let mut del = self.deleted.lock();
                    for e in entries {
                        let id = e["Id"].as_str().unwrap_or("").to_owned();
                        let rh = e["ReceiptHandle"].as_str().unwrap_or("").to_owned();
                        q.retain(|(_, r, _)| r != &rh);
                        del.push(rh);
                        ok.push(json!({ "Id": id }));
                    }
                }
                Ok(InternalCallResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(
                        serde_json::to_vec(&json!({ "Successful": ok, "Failed": [] })).unwrap(),
                    ),
                })
            }
            other => panic!("unexpected target: {other}"),
        }
    }
}

struct RecordingRuntime {
    bridge: Arc<dyn InternalPlatformBridge>,
    on_invoke: Option<Arc<dyn Fn() + Send + Sync>>,
    observed: Arc<Mutex<Vec<(String, String)>>>,
}

#[async_trait]
impl FunctionRuntime for RecordingRuntime {
    type Slot = ();
    fn acquire_slot(&self) -> FunctionResult<Self::Slot> {
        Ok(())
    }
    async fn invoke_with_slot(
        &self,
        (): Self::Slot,
        req: InvocationRequest,
    ) -> FunctionResult<InvocationOutcome> {
        if let Some(hook) = &self.on_invoke {
            hook();
        }
        self.observed
            .lock()
            .push((req.executed_version.clone(), req.role_arn.clone()));
        Ok(InvocationOutcome {
            payload: Bytes::from_static(br#"{"ok":true}"#),
            function_error: None,
            log_tail: None,
            executed_version: req.executed_version,
        })
    }
}

#[async_trait]
impl SqsPollerRuntime for RecordingRuntime {
    async fn assume_execution_credentials(
        &self,
        _namespace: &str,
        _function_name: &str,
        role_arn: &str,
        _timeout_secs: u32,
    ) -> FunctionResult<Arc<TemporaryCredentials>> {
        Ok(Arc::new(TemporaryCredentials {
            access_key_id: format!("AKIA-{role_arn}"),
            secret_access_key: contracts::SecretString::from("secret"),
            session_token: "token".into(),
            expiration: now_secs() + 3600,
            principal: role_arn.to_owned(),
        }))
    }
    fn internal_bridge(&self) -> &Arc<dyn InternalPlatformBridge> {
        &self.bridge
    }
}

#[tokio::test]
async fn finding7_short_visibility_queue_keeps_receipts_invisible_across_window_and_slow_handler() {
    let mem = Arc::new(MemTable::new());
    let store = PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(mem)).unwrap();
    store
        .create_function(sample_fn_record("slow", ROLE_V1, 3))
        .await
        .unwrap();

    let bridge = Arc::new(VisibilityBridge {
        origin: Instant::now(),
        clock_offset_ms: AtomicU64::new(0),
        queue: Mutex::new(VecDeque::from([("m1".into(), "rh-1".into(), None)])),
        received_visibility_timeouts: Mutex::new(Vec::new()),
        deleted: Mutex::new(Vec::new()),
        redeliveries: AtomicUsize::new(0),
    });
    let observed = Arc::new(Mutex::new(Vec::new()));
    let bridge_for_invoke = Arc::clone(&bridge);
    let runtime = RecordingRuntime {
        bridge: Arc::clone(&bridge) as Arc<dyn InternalPlatformBridge>,
        on_invoke: Some(Arc::new(move || {
            bridge_for_invoke.advance_ms(1200);
            assert!(
                !bridge_for_invoke.has_visible_messages(),
                "receipt must remain invisible past the 1s queue default during slow handler"
            );
        })),
        observed: Arc::clone(&observed),
    };
    let service = Arc::new(
        FunctionService::new(
            REGION,
            RuntimePolicyConfig::default(),
            store,
            MemBundles,
            runtime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );
    let poller = SqsEventSourcePoller::new(
        service,
        SqsPollerConfig {
            max_wait_time_secs: 0,
            http_timeout_buffer: Duration::from_secs(2),
            delete_timeout: Duration::from_secs(5),
        },
    );

    let mut mapping = sample_esm("77777777-7777-4777-8777-777777777777", "slow");
    mapping.batch_size = 2;
    mapping.maximum_batching_window_in_seconds = 1;

    let outcome = poller.poll_once(&mapping, &CancellationToken::new()).await;
    assert!(matches!(outcome, PollOutcome::Processed { .. }));
    assert_eq!(bridge.redeliveries.load(Ordering::SeqCst), 0);
    assert_eq!(*bridge.deleted.lock(), vec!["rh-1".to_owned()]);
    assert!(
        bridge
            .received_visibility_timeouts
            .lock()
            .iter()
            .all(|&v| v >= 9),
        "ReceiveMessage must set safe VisibilityTimeout >= window(1) + timeout(3) + buffer(5)"
    );
}

struct AliasFlipBridge {
    store: PlatformFunctionMetadataStore,
    flipped: AtomicBool,
    delete_roles: Mutex<Vec<String>>,
}

#[async_trait]
impl InternalPlatformBridge for AliasFlipBridge {
    async fn call(&self, req: InternalCallRequest) -> FunctionResult<InternalCallResponse> {
        let target = req
            .headers
            .get("x-amz-target")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        match target {
            "AmazonSQS.GetQueueAttributes" => Ok(InternalCallResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::from_static(br#"{"Attributes":{"VisibilityTimeout":"30"}}"#),
            }),
            "AmazonSQS.ReceiveMessage" => {
                if !self.flipped.swap(true, Ordering::SeqCst) {
                    // Retarget alias `prod` from v1 (ROLE_V1) to v2 (ROLE_V2) mid-receive!
                    let alias = self.store.get_alias(NS, "aliased", "prod").await?.unwrap();
                    let mut updated = alias.clone();
                    updated.target = VersionRef::Published(2);
                    updated.revision_id = "rev-alias-v2".into();
                    self.store.update_alias(updated, &alias.revision_id).await?;
                }
                Ok(InternalCallResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(
                        serde_json::to_vec(&json!({
                            "Messages": [{
                                "MessageId": "m-pin",
                                "ReceiptHandle": "rh-pin",
                                "Body": "secret",
                                "MD5OfBody": "md5",
                            }]
                        }))
                        .unwrap(),
                    ),
                })
            }
            "AmazonSQS.DeleteMessageBatch" => {
                self.delete_roles
                    .lock()
                    .push(req.credentials.principal.clone());
                Ok(InternalCallResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(br#"{"Successful":[{"Id":"0"}],"Failed":[]}"#),
                })
            }
            other => panic!("unexpected target: {other}"),
        }
    }
}

#[tokio::test]
async fn finding8_pins_function_snapshot_across_alias_and_role_change_during_receive() {
    let mem = Arc::new(MemTable::new());
    let store = PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(mem)).unwrap();

    let mut fn_rec = sample_fn_record("aliased", ROLE_V1, 3);
    fn_rec.code.blob_key = "fn/aliased/v1.zip".into();
    store.create_function(fn_rec.clone()).await.unwrap();
    store
        .publish_version(
            NS,
            "aliased",
            VersionPublish {
                description: None,
                code: fn_rec.code.clone(),
                version_revision_id: "rev-v1".into(),
                function_revision_id: "rev-fn-after-v1".into(),
                last_modified_ms: now_ms(),
            },
            &fn_rec.revision_id,
        )
        .await
        .unwrap();
    let mut settings_v2 = fn_rec.settings.clone();
    settings_v2.role_arn = ROLE_V2.into();
    let updated_fn = store
        .update_function_configuration(
            NS,
            "aliased",
            ConfigurationUpdate {
                settings: settings_v2,
                revision_id: "rev-fn-v2-cfg".into(),
                last_modified_ms: now_ms(),
            },
            "rev-fn-after-v1",
        )
        .await
        .unwrap();
    let mut code_v2 = fn_rec.code.clone();
    code_v2.blob_key = "fn/aliased/v2.zip".into();
    store
        .publish_version(
            NS,
            "aliased",
            VersionPublish {
                description: None,
                code: code_v2,
                version_revision_id: "rev-v2".into(),
                function_revision_id: "rev-fn-after-v2".into(),
                last_modified_ms: now_ms(),
            },
            &updated_fn.revision_id,
        )
        .await
        .unwrap();
    store
        .create_alias(AliasRecord {
            namespace: NS.into(),
            function_name: "aliased".into(),
            name: "prod".into(),
            target: VersionRef::Published(1),
            description: String::new(),
            revision_id: "rev-alias-v1".into(),
        })
        .await
        .unwrap();

    let bridge = Arc::new(AliasFlipBridge {
        store: store.clone(),
        flipped: AtomicBool::new(false),
        delete_roles: Mutex::new(Vec::new()),
    });
    let observed = Arc::new(Mutex::new(Vec::new()));
    let runtime = RecordingRuntime {
        bridge: Arc::clone(&bridge) as Arc<dyn InternalPlatformBridge>,
        on_invoke: None,
        observed: Arc::clone(&observed),
    };
    let service = Arc::new(
        FunctionService::new(
            REGION,
            RuntimePolicyConfig::default(),
            store,
            MemBundles,
            runtime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );
    let poller = SqsEventSourcePoller::new(service, SqsPollerConfig::default());
    let mut mapping = sample_esm("88888888-8888-4888-8888-888888888888", "aliased");
    mapping.qualifier = Some("prod".into());
    mapping.function_arn = format!("arn:aws:lambda:{REGION}:{NS}:function:aliased:prod");

    let outcome = poller.poll_once(&mapping, &CancellationToken::new()).await;
    assert!(matches!(outcome, PollOutcome::Processed { .. }));

    // Despite alias `prod` flipping to v2/ROLE_V2 during ReceiveMessage, delivery and settlement
    // must remain bound to the pinned v1/ROLE_V1 snapshot.
    assert_eq!(
        *observed.lock(),
        vec![("1".to_owned(), ROLE_V1.to_owned())],
        "invocation must execute the pinned snapshot version and role"
    );
    assert_eq!(
        *bridge.delete_roles.lock(),
        vec![ROLE_V1.to_owned()],
        "settlement must use the same pinned role"
    );
}

#[derive(Clone)]
struct Round2EsmStore {
    inner: PlatformFunctionMetadataStore,
    empty_list_seen: Arc<Notify>,
    stall_release_uuid: Arc<Mutex<Option<String>>>,
    release_attempts: Arc<AtomicUsize>,
    fail_result_writes: Arc<AtomicBool>,
    failed_result_writes: Arc<AtomicUsize>,
    succeeded_result_writes: Arc<Mutex<Vec<String>>>,
    stall_result_writes: Arc<AtomicBool>,
    stalled_result_write_started: Arc<Notify>,
    stalled_result_write_active: Arc<AtomicUsize>,
    stalled_result_write_dropped: Arc<Notify>,
    delay_error_write: Arc<AtomicBool>,
    error_write_started: Arc<Notify>,
    release_error_write: Arc<Notify>,
    result_write_succeeded: Arc<Notify>,
    last_lease_expires_at_ms: Arc<AtomicU64>,
    lease_renewed: Arc<Notify>,
}

impl Round2EsmStore {
    fn new(inner: PlatformFunctionMetadataStore) -> Self {
        Self {
            inner,
            empty_list_seen: Arc::new(Notify::new()),
            stall_release_uuid: Arc::new(Mutex::new(None)),
            release_attempts: Arc::new(AtomicUsize::new(0)),
            fail_result_writes: Arc::new(AtomicBool::new(false)),
            failed_result_writes: Arc::new(AtomicUsize::new(0)),
            succeeded_result_writes: Arc::new(Mutex::new(Vec::new())),
            stall_result_writes: Arc::new(AtomicBool::new(false)),
            stalled_result_write_started: Arc::new(Notify::new()),
            stalled_result_write_active: Arc::new(AtomicUsize::new(0)),
            stalled_result_write_dropped: Arc::new(Notify::new()),
            delay_error_write: Arc::new(AtomicBool::new(false)),
            error_write_started: Arc::new(Notify::new()),
            release_error_write: Arc::new(Notify::new()),
            result_write_succeeded: Arc::new(Notify::new()),
            last_lease_expires_at_ms: Arc::new(AtomicU64::new(0)),
            lease_renewed: Arc::new(Notify::new()),
        }
    }
}

#[async_trait]
impl EventSourceMappingStore for Round2EsmStore {
    async fn create_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
    ) -> FunctionResult<EventSourceMappingRecord> {
        self.inner.create_event_source_mapping(record).await
    }
    async fn get_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        self.inner.get_event_source_mapping(namespace, uuid).await
    }
    async fn update_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        self.inner
            .update_event_source_mapping(record, expected_revision_id)
            .await
    }
    async fn delete_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        self.inner
            .delete_event_source_mapping(namespace, uuid)
            .await
    }
    async fn list_event_source_mappings(
        &self,
        query: EsmListQuery<'_>,
    ) -> FunctionResult<Page<EventSourceMappingRecord>> {
        self.inner.list_event_source_mappings(query).await
    }
    async fn list_enabled_event_source_mappings(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<LeasedEventSourceMapping>> {
        let page = self
            .inner
            .list_enabled_event_source_mappings(marker, max_items)
            .await?;
        if page.items.is_empty() {
            self.empty_list_seen.notify_waiters();
        }
        Ok(page)
    }
    async fn acquire_or_renew_esm_lease(
        &self,
        req: EsmLeaseRequest<'_>,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        let expires_at_ms = req.now_ms.saturating_add(req.ttl_ms);
        let res = self.inner.acquire_or_renew_esm_lease(req).await?;
        if res.is_some() {
            self.last_lease_expires_at_ms
                .store(expires_at_ms, Ordering::SeqCst);
            self.lease_renewed.notify_waiters();
        }
        Ok(res)
    }
    async fn release_esm_lease(
        &self,
        namespace: &str,
        uuid: &str,
        owner: &str,
    ) -> FunctionResult<()> {
        self.release_attempts.fetch_add(1, Ordering::SeqCst);
        if self.stall_release_uuid.lock().as_deref() == Some(uuid) {
            std::future::pending::<()>().await;
        }
        self.inner.release_esm_lease(namespace, uuid, owner).await
    }
    async fn update_esm_processing_result(
        &self,
        namespace: &str,
        uuid: &str,
        result: &str,
        now_ms: u64,
    ) -> FunctionResult<()> {
        if self.stall_result_writes.load(Ordering::SeqCst) {
            self.stalled_result_write_active
                .fetch_add(1, Ordering::SeqCst);
            let _guard = ChildGuard {
                counter: Arc::clone(&self.stalled_result_write_active),
                on_zero: Some(Arc::clone(&self.stalled_result_write_dropped)),
            };
            self.stalled_result_write_started.notify_waiters();
            std::future::pending::<()>().await;
        }
        if self.delay_error_write.load(Ordering::SeqCst) && result.starts_with("PROBLEM:") {
            let inner = self.inner.clone();
            let ns = namespace.to_owned();
            let id = uuid.to_owned();
            let res = result.to_owned();
            let started = Arc::clone(&self.error_write_started);
            let release = Arc::clone(&self.release_error_write);
            let succeeded = Arc::clone(&self.succeeded_result_writes);
            let write_succeeded = Arc::clone(&self.result_write_succeeded);
            // Spawn a detached task to mirror `spawn_blocking`: dropping the caller's
            // future does not cancel the underlying durable commit.
            let handle = tokio::spawn(async move {
                started.notify_one();
                release.notified().await;
                let out = inner
                    .update_esm_processing_result(&ns, &id, &res, now_ms)
                    .await;
                if out.is_ok() {
                    succeeded.lock().push(res);
                    write_succeeded.notify_waiters();
                }
                out
            });
            return handle
                .await
                .map_err(|err| FunctionError::Service(format!("detached write failed: {err}")))?;
        }
        if self.fail_result_writes.load(Ordering::SeqCst) {
            self.failed_result_writes.fetch_add(1, Ordering::SeqCst);
            return Err(FunctionError::Service("injected result write error".into()));
        }
        self.inner
            .update_esm_processing_result(namespace, uuid, result, now_ms)
            .await?;
        self.succeeded_result_writes.lock().push(result.to_owned());
        self.result_write_succeeded.notify_waiters();
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn round2_finding1_disable_observed_and_reenable_fences_in_flight_work() {
    let clock = PausedTokioClock::new();
    let mem = Arc::new(MemTable::new());
    let base = PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(mem)).unwrap();
    base.create_function(sample_fn_record("f-drain", ROLE_V1, 3))
        .await
        .unwrap();
    let esm = base
        .create_event_source_mapping(sample_esm(
            "91111111-1111-4111-8111-111111111111",
            "f-drain",
        ))
        .await
        .unwrap();
    let store = Arc::new(Round2EsmStore::new(base.clone()));

    let cfg = |owner: &str| EsmSupervisorConfig {
        owner_id: owner.into(),
        reconcile_interval: Duration::from_millis(25),
        lease_ttl: Duration::from_millis(240),
        node_max_concurrency: 1,
        initial_backoff: Duration::from_millis(20),
        max_backoff: Duration::from_millis(100),
    };

    // Part A: Disable observed by supervisor -> re-enabled before expiry -> old invocation held
    // past the original lease deadline. Owner-a must keep renewing the draining lease so owner-b
    // cannot overlap the active invocation.
    let started_a = Arc::new(Notify::new());
    let release_a = Arc::new(Notify::new());
    let block_a = Arc::new(AtomicBool::new(true));
    let polls_a = Arc::new(AtomicUsize::new(0));
    let cancel_slot_a = Arc::new(Mutex::new(None));
    let started_b = Arc::new(Notify::new());
    let polls_b = Arc::new(AtomicUsize::new(0));
    let running = Arc::new(AtomicUsize::new(0));

    let poller_a: Arc<dyn EventSourcePoller> = Arc::new(GatePoller {
        owner: "owner-a".into(),
        active_owners: Arc::new(Mutex::new(Vec::new())),
        started: Arc::clone(&started_a),
        release: Arc::clone(&release_a),
        block: Arc::clone(&block_a),
        polls: Arc::clone(&polls_a),
        running_children: Arc::clone(&running),
        stopped: Arc::new(Notify::new()),
        last_cancel: Arc::clone(&cancel_slot_a),
    });
    let poller_b: Arc<dyn EventSourcePoller> = Arc::new(GatePoller {
        owner: "owner-b".into(),
        active_owners: Arc::new(Mutex::new(Vec::new())),
        started: Arc::clone(&started_b),
        release: Arc::new(Notify::new()),
        block: Arc::new(AtomicBool::new(false)),
        polls: Arc::clone(&polls_b),
        running_children: Arc::clone(&running),
        stopped: Arc::new(Notify::new()),
        last_cancel: Arc::new(Mutex::new(None)),
    });

    let sup_a = EsmSupervisor::spawn_with_clock(
        Arc::clone(&store),
        vec![poller_a],
        cfg("owner-a"),
        clock.clone(),
    );
    wait_until(
        &started_a,
        || polls_a.load(Ordering::SeqCst) > 0,
        "owner-a must start batch",
    )
    .await;
    let cancel_a = cancel_slot_a.lock().clone().expect("cancel token captured");

    let mut disabled = esm.clone();
    disabled.state = EventSourceMappingState::Disabled;
    disabled.revision_id = "rev-dis-1".into();
    base.update_event_source_mapping(disabled.clone(), &esm.revision_id)
        .await
        .unwrap();

    // Wait deterministically until owner-a observes the disable and transitions the worker to draining.
    tokio::time::timeout(Duration::from_secs(2), cancel_a.cancelled())
        .await
        .expect("owner-a must observe disabled mapping and start draining");

    let mut reenabled = disabled.clone();
    reenabled.state = EventSourceMappingState::Enabled;
    reenabled.revision_id = "rev-en-1".into();
    base.update_event_source_mapping(reenabled.clone(), &disabled.revision_id)
        .await
        .unwrap();

    let initial_expiry = store.last_lease_expires_at_ms.load(Ordering::SeqCst);
    let sup_b = EsmSupervisor::spawn_with_clock(
        Arc::clone(&store),
        vec![poller_b],
        cfg("owner-b"),
        clock.clone(),
    );
    // Hold owner-a's invocation well past the original 240ms lease deadline via controlled virtual time.
    let target_expiry = initial_expiry.saturating_add(360);
    wait_until(
        &store.lease_renewed,
        || store.last_lease_expires_at_ms.load(Ordering::SeqCst) >= target_expiry,
        "owner-a must keep renewing draining lease past original deadline",
    )
    .await;
    assert_eq!(
        polls_b.load(Ordering::SeqCst),
        0,
        "owner-b must not start while owner-a's draining invocation is still active"
    );
    assert_eq!(
        running.load(Ordering::SeqCst),
        1,
        "owner-a's draining invocation must remain active under its renewed lease"
    );

    block_a.store(false, Ordering::SeqCst);
    release_a.notify_waiters();
    sup_a.shutdown(Duration::from_secs(1)).await;

    wait_until(
        &started_b,
        || polls_b.load(Ordering::SeqCst) > 0,
        "owner-b must take over after owner-a finishes draining",
    )
    .await;
    sup_b.shutdown(Duration::from_secs(1)).await;

    // Part B: Disable observed and kept disabled past the lease deadline so renewal is impossible.
    // Owner-a must abort its draining invocation strictly before lease expiry.
    let started_a2 = Arc::new(Notify::new());
    let stopped_a2 = Arc::new(Notify::new());
    let running2 = Arc::new(AtomicUsize::new(0));
    let poller_a2: Arc<dyn EventSourcePoller> = Arc::new(GatePoller {
        owner: "owner-a2".into(),
        active_owners: Arc::new(Mutex::new(Vec::new())),
        started: Arc::clone(&started_a2),
        release: Arc::new(Notify::new()),
        block: Arc::new(AtomicBool::new(true)),
        polls: Arc::new(AtomicUsize::new(0)),
        running_children: Arc::clone(&running2),
        stopped: Arc::clone(&stopped_a2),
        last_cancel: Arc::new(Mutex::new(None)),
    });
    let sup_a2 = EsmSupervisor::spawn_with_clock(
        Arc::clone(&store),
        vec![poller_a2],
        cfg("owner-a2"),
        clock,
    );
    wait_until(
        &started_a2,
        || running2.load(Ordering::SeqCst) > 0,
        "owner-a2 must start batch",
    )
    .await;
    assert_eq!(running2.load(Ordering::SeqCst), 1);

    let mut disabled2 = reenabled.clone();
    disabled2.state = EventSourceMappingState::Disabled;
    disabled2.revision_id = "rev-dis-2".into();
    base.update_event_source_mapping(disabled2, &reenabled.revision_id)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), store.empty_list_seen.notified())
        .await
        .expect("owner-a2 must observe second disable");

    wait_until(
        &stopped_a2,
        || running2.load(Ordering::SeqCst) == 0,
        "draining invocation must be aborted before lease expiry when renewal is impossible",
    )
    .await;

    sup_a2.shutdown(Duration::from_secs(1)).await;
}

struct PerUuidShutdownPoller {
    fast_uuid: String,
    fast_started: Arc<Notify>,
    stuck_started: Arc<Notify>,
    stuck_running: Arc<AtomicUsize>,
}

#[async_trait]
impl EventSourcePoller for PerUuidShutdownPoller {
    fn supports(&self, _: &str) -> bool {
        true
    }
    async fn poll_once(
        &self,
        mapping: &EventSourceMappingRecord,
        cancel: &CancellationToken,
    ) -> PollOutcome {
        // The test awaits startup sequentially. Keep a permit if either worker starts
        // before its waiter is registered, since the stuck worker signals only once.
        if mapping.uuid == self.fast_uuid {
            self.fast_started.notify_one();
            cancel.cancelled().await;
            PollOutcome::Idle
        } else {
            self.stuck_running.fetch_add(1, Ordering::SeqCst);
            let _guard = ChildGuard {
                counter: Arc::clone(&self.stuck_running),
                on_zero: None,
            };
            self.stuck_started.notify_one();
            std::future::pending::<()>().await;
            PollOutcome::Idle
        }
    }
}

#[tokio::test(start_paused = true)]
async fn round2_finding2_stalled_lease_release_respects_shutdown_deadline() {
    let clock = PausedTokioClock::new();
    let mem = Arc::new(MemTable::new());
    let base = PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(mem)).unwrap();
    base.create_function(sample_fn_record("f-shut-fast", ROLE_V1, 3))
        .await
        .unwrap();
    base.create_function(sample_fn_record("f-shut-stuck", ROLE_V1, 3))
        .await
        .unwrap();
    let fast_uuid = "11111111-1111-4111-8111-111111111111";
    let stuck_uuid = "99999999-9999-4999-8999-999999999999";
    base.create_event_source_mapping(sample_esm(fast_uuid, "f-shut-fast"))
        .await
        .unwrap();
    base.create_event_source_mapping(sample_esm(stuck_uuid, "f-shut-stuck"))
        .await
        .unwrap();

    let store = Arc::new(Round2EsmStore::new(base));
    *store.stall_release_uuid.lock() = Some(fast_uuid.to_owned());

    // Each worker can start before its single waiter subscribes. Keep the permit.
    let fast_started = Arc::new(Notify::new());
    let stuck_started = Arc::new(Notify::new());
    let stuck_running = Arc::new(AtomicUsize::new(0));
    let poller: Arc<dyn EventSourcePoller> = Arc::new(PerUuidShutdownPoller {
        fast_uuid: fast_uuid.to_owned(),
        fast_started: Arc::clone(&fast_started),
        stuck_started: Arc::clone(&stuck_started),
        stuck_running: Arc::clone(&stuck_running),
    });

    let sup = EsmSupervisor::spawn_with_clock(
        Arc::clone(&store),
        vec![poller],
        EsmSupervisorConfig {
            owner_id: "shut-owner".into(),
            reconcile_interval: Duration::from_millis(25),
            lease_ttl: Duration::from_secs(5),
            node_max_concurrency: 1,
            initial_backoff: Duration::from_millis(20),
            max_backoff: Duration::from_millis(100),
        },
        clock,
    );

    tokio::time::timeout(Duration::from_secs(2), fast_started.notified())
        .await
        .expect("fast worker must start");
    tokio::time::timeout(Duration::from_secs(2), stuck_started.notified())
        .await
        .expect("stuck worker must start");
    assert_eq!(stuck_running.load(Ordering::SeqCst), 1);

    let start = tokio::time::Instant::now();
    tokio::time::timeout(
        Duration::from_secs(2),
        sup.shutdown(Duration::from_millis(120)),
    )
    .await
    .expect("shutdown must not hang on stalled lease release");

    assert!(
        start.elapsed() < Duration::from_millis(700),
        "shutdown should finish near deadline; elapsed={:?}",
        start.elapsed()
    );
    assert!(
        store.release_attempts.load(Ordering::SeqCst) >= 1,
        "shutdown must have attempted the stalled lease release"
    );
    assert_eq!(
        stuck_running.load(Ordering::SeqCst),
        0,
        "stalled lease release must not prevent cancelling and joining other workers"
    );
}

struct RecoveryStatusPoller {
    step: AtomicUsize,
    fail_result_writes: Arc<AtomicBool>,
    failed_result_writes: Arc<AtomicUsize>,
    recovered: Arc<Notify>,
}

#[async_trait]
impl EventSourcePoller for RecoveryStatusPoller {
    fn supports(&self, _: &str) -> bool {
        true
    }
    async fn poll_once(
        &self,
        _mapping: &EventSourceMappingRecord,
        cancel: &CancellationToken,
    ) -> PollOutcome {
        match self.step.fetch_add(1, Ordering::SeqCst) {
            0 => PollOutcome::Error {
                processing_result: "PROBLEM: transient failure".into(),
            },
            1 => {
                assert!(
                    self.failed_result_writes.load(Ordering::SeqCst) >= 1,
                    "error status write must have failed before recovery poll"
                );
                self.fail_result_writes.store(false, Ordering::SeqCst);
                PollOutcome::Processed {
                    processing_result: "OK".into(),
                }
            }
            _ => {
                self.recovered.notify_waiters();
                cancel.cancelled().await;
                PollOutcome::Idle
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn round2_finding3_recovery_discards_superseded_pending_error_status() {
    let clock = PausedTokioClock::new();
    let mem = Arc::new(MemTable::new());
    let base = PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(mem)).unwrap();
    base.create_function(sample_fn_record("f-rec", ROLE_V1, 3))
        .await
        .unwrap();
    let esm = base
        .create_event_source_mapping(sample_esm("93333333-3333-4333-8333-333333333333", "f-rec"))
        .await
        .unwrap();
    base.update_esm_processing_result(NS, &esm.uuid, "OK", clock.now_ms())
        .await
        .unwrap();

    let store = Arc::new(Round2EsmStore::new(base.clone()));
    store.fail_result_writes.store(true, Ordering::SeqCst);

    let recovered = Arc::new(Notify::new());
    let poller: Arc<dyn EventSourcePoller> = Arc::new(RecoveryStatusPoller {
        step: AtomicUsize::new(0),
        fail_result_writes: Arc::clone(&store.fail_result_writes),
        failed_result_writes: Arc::clone(&store.failed_result_writes),
        recovered: Arc::clone(&recovered),
    });

    let sup = EsmSupervisor::spawn_with_clock(
        Arc::clone(&store),
        vec![poller],
        EsmSupervisorConfig {
            owner_id: "rec-owner".into(),
            reconcile_interval: Duration::from_millis(25),
            lease_ttl: Duration::from_secs(5),
            node_max_concurrency: 1,
            initial_backoff: Duration::from_millis(30),
            max_backoff: Duration::from_millis(120),
        },
        clock,
    );

    tokio::time::timeout(Duration::from_secs(2), recovered.notified())
        .await
        .expect("worker must recover after transient error");
    // Advance controlled virtual clock across 5 retry intervals to verify stale error is never flushed.
    for _ in 0..5 {
        tokio::time::advance(Duration::from_millis(30)).await;
    }

    assert!(store.failed_result_writes.load(Ordering::SeqCst) >= 1);
    assert!(
        store.succeeded_result_writes.lock().is_empty(),
        "stale error status must be discarded once recovery matches durable OK, got {:?}",
        *store.succeeded_result_writes.lock()
    );
    let persisted = base
        .get_event_source_mapping(NS, &esm.uuid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(persisted.last_processing_result, "OK");

    sup.shutdown(Duration::from_secs(1)).await;
}

struct TimestampDropGuard {
    counter: Arc<AtomicUsize>,
    dropped_at_ms: Arc<AtomicU64>,
    clock: Arc<dyn Clock>,
    on_drop: Arc<Notify>,
}

impl Drop for TimestampDropGuard {
    fn drop(&mut self) {
        self.dropped_at_ms
            .store(self.clock.now_ms(), Ordering::SeqCst);
        self.counter.fetch_sub(1, Ordering::SeqCst);
        self.on_drop.notify_waiters();
    }
}

struct TwoBatchStalledDrainPoller {
    seq: AtomicUsize,
    started_count: AtomicUsize,
    both_started: Arc<Notify>,
    release_first: Arc<Notify>,
    running_second: Arc<AtomicUsize>,
    second_dropped_at_ms: Arc<AtomicU64>,
    second_dropped: Arc<Notify>,
    clock: Arc<dyn Clock>,
}

#[async_trait]
impl EventSourcePoller for TwoBatchStalledDrainPoller {
    fn supports(&self, _: &str) -> bool {
        true
    }
    async fn poll_once(
        &self,
        _mapping: &EventSourceMappingRecord,
        _cancel: &CancellationToken,
    ) -> PollOutcome {
        let idx = self.seq.fetch_add(1, Ordering::SeqCst);
        if idx == 0 {
            if self.started_count.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
                self.both_started.notify_waiters();
            }
            self.release_first.notified().await;
            PollOutcome::Processed {
                processing_result: "OK".into(),
            }
        } else {
            self.running_second.fetch_add(1, Ordering::SeqCst);
            let _guard = TimestampDropGuard {
                counter: Arc::clone(&self.running_second),
                dropped_at_ms: Arc::clone(&self.second_dropped_at_ms),
                clock: Arc::clone(&self.clock),
                on_drop: Arc::clone(&self.second_dropped),
            };
            if self.started_count.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
                self.both_started.notify_waiters();
            }
            std::future::pending::<()>().await;
            PollOutcome::Idle
        }
    }
}

#[tokio::test(start_paused = true)]
async fn round3_finding1_stalled_status_write_during_drain_still_fences_second_batch() {
    let clock = PausedTokioClock::new();
    let mem = Arc::new(MemTable::new());
    let base = PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(mem)).unwrap();
    base.create_function(sample_fn_record("f-drain-stall", ROLE_V1, 3))
        .await
        .unwrap();
    let mut record = sample_esm("94444444-4444-4444-8444-444444444444", "f-drain-stall");
    record.maximum_concurrency = Some(2);
    let esm = base.create_event_source_mapping(record).await.unwrap();

    let store = Arc::new(Round2EsmStore::new(base.clone()));
    store.stall_result_writes.store(true, Ordering::SeqCst);

    let both_started = Arc::new(Notify::new());
    let release_first = Arc::new(Notify::new());
    let running_second = Arc::new(AtomicUsize::new(0));
    let second_dropped_at_ms = Arc::new(AtomicU64::new(0));
    let second_dropped = Arc::new(Notify::new());
    let poller: Arc<dyn EventSourcePoller> = Arc::new(TwoBatchStalledDrainPoller {
        seq: AtomicUsize::new(0),
        started_count: AtomicUsize::new(0),
        both_started: Arc::clone(&both_started),
        release_first: Arc::clone(&release_first),
        running_second: Arc::clone(&running_second),
        second_dropped_at_ms: Arc::clone(&second_dropped_at_ms),
        second_dropped: Arc::clone(&second_dropped),
        clock: clock.clone(),
    });

    let sup = EsmSupervisor::spawn_with_clock(
        Arc::clone(&store),
        vec![poller],
        EsmSupervisorConfig {
            owner_id: "drain-stall-owner".into(),
            reconcile_interval: Duration::from_millis(25),
            lease_ttl: Duration::from_millis(300),
            node_max_concurrency: 2,
            initial_backoff: Duration::from_millis(20),
            max_backoff: Duration::from_millis(100),
        },
        clock,
    );

    tokio::time::timeout(Duration::from_secs(2), both_started.notified())
        .await
        .expect("both concurrent batches must start");
    assert_eq!(running_second.load(Ordering::SeqCst), 1);

    // Disable mapping so the worker enters the drain loop and cannot renew its lease.
    let mut disabled = esm.clone();
    disabled.state = EventSourceMappingState::Disabled;
    disabled.revision_id = "rev-dis-stall".into();
    base.update_event_source_mapping(disabled, &esm.revision_id)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), store.empty_list_seen.notified())
        .await
        .expect("supervisor must observe disabled mapping");
    let lease_expires_at_ms = store.last_lease_expires_at_ms.load(Ordering::SeqCst);
    assert!(lease_expires_at_ms > 0, "lease must have been acquired");

    // Complete batch 1 during drain so the worker starts a stalled status write
    // while batch 2 remains in flight.
    release_first.notify_waiters();
    tokio::time::timeout(
        Duration::from_secs(2),
        store.stalled_result_write_started.notified(),
    )
    .await
    .expect("stalled status write must start during drain");
    assert_eq!(
        store.stalled_result_write_active.load(Ordering::SeqCst),
        1,
        "status write must be stalled in flight"
    );
    assert_eq!(
        running_second.load(Ordering::SeqCst),
        1,
        "second batch must still be in flight when status write stalls"
    );

    // The lease fence must drop the stalled status write and abort batch 2 before lease expiry.
    wait_until(
        &store.stalled_result_write_dropped,
        || store.stalled_result_write_active.load(Ordering::SeqCst) == 0,
        "lease fence must drop stalled status write",
    )
    .await;
    wait_until(
        &second_dropped,
        || running_second.load(Ordering::SeqCst) == 0,
        "lease fence must cancel second batch",
    )
    .await;

    let aborted_at_ms = second_dropped_at_ms.load(Ordering::SeqCst);
    assert!(
        aborted_at_ms > 0,
        "second batch drop timestamp must be recorded"
    );
    assert!(
        aborted_at_ms < lease_expires_at_ms,
        "second batch must be cancelled strictly before lease expiry: aborted_at_ms={aborted_at_ms} lease_expires_at_ms={lease_expires_at_ms}"
    );

    sup.shutdown(Duration::from_secs(1)).await;
}

struct DelayedErrorThenRecoveryPoller {
    step: AtomicUsize,
    recovery_recorded: Arc<Notify>,
}

#[async_trait]
impl EventSourcePoller for DelayedErrorThenRecoveryPoller {
    fn supports(&self, _: &str) -> bool {
        true
    }
    async fn poll_once(
        &self,
        _mapping: &EventSourceMappingRecord,
        cancel: &CancellationToken,
    ) -> PollOutcome {
        match self.step.fetch_add(1, Ordering::SeqCst) {
            0 => PollOutcome::Error {
                processing_result: "PROBLEM: transient failure".into(),
            },
            1 => PollOutcome::Processed {
                processing_result: "OK".into(),
            },
            _ => {
                // With concurrency 1, poll 2 starts only after the worker has processed
                // poll 1's `Processed("OK")` outcome.
                self.recovery_recorded.notify_one();
                cancel.cancelled().await;
                PollOutcome::Idle
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn round4_finding1_delayed_error_write_does_not_overwrite_newer_ok_outcome() {
    let clock = PausedTokioClock::new();
    let mem = Arc::new(MemTable::new());
    let base = PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(mem)).unwrap();
    base.create_function(sample_fn_record("f-order", ROLE_V1, 3))
        .await
        .unwrap();
    let esm = base
        .create_event_source_mapping(sample_esm(
            "95555555-5555-4555-8555-555555555555",
            "f-order",
        ))
        .await
        .unwrap();
    base.update_esm_processing_result(NS, &esm.uuid, "OK", clock.now_ms())
        .await
        .unwrap();

    let store = Arc::new(Round2EsmStore::new(base.clone()));
    store.delay_error_write.store(true, Ordering::SeqCst);

    let recovery_recorded = Arc::new(Notify::new());
    let poller: Arc<dyn EventSourcePoller> = Arc::new(DelayedErrorThenRecoveryPoller {
        step: AtomicUsize::new(0),
        recovery_recorded: Arc::clone(&recovery_recorded),
    });

    let sup = EsmSupervisor::spawn_with_clock(
        Arc::clone(&store),
        vec![poller],
        EsmSupervisorConfig {
            owner_id: "order-owner".into(),
            reconcile_interval: Duration::from_millis(25),
            lease_ttl: Duration::from_secs(5),
            node_max_concurrency: 1,
            initial_backoff: Duration::from_millis(20),
            max_backoff: Duration::from_millis(100),
        },
        clock,
    );

    // Wait for the error status write to start in flight, then wait for the newer OK
    // outcome to be processed by the worker while the error write is still blocked.
    tokio::time::timeout(Duration::from_secs(2), store.error_write_started.notified())
        .await
        .expect("delayed error status write must start");
    tokio::time::timeout(Duration::from_secs(2), recovery_recorded.notified())
        .await
        .expect("worker must process newer OK outcome while error write is still in flight");

    // Release the delayed error write so its underlying store commit completes.
    // The worker must keep it in flight and then immediately flush the newer OK status.
    store.release_error_write.notify_one();

    wait_until(
        &store.result_write_succeeded,
        || store.succeeded_result_writes.lock().len() >= 2,
        "worker must flush newer OK status after delayed error write commits",
    )
    .await;

    assert_eq!(
        *store.succeeded_result_writes.lock(),
        vec!["PROBLEM: transient failure".to_owned(), "OK".to_owned()]
    );
    let persisted = base
        .get_event_source_mapping(NS, &esm.uuid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(persisted.last_processing_result, "OK");

    sup.shutdown(Duration::from_secs(1)).await;
}

struct GatedReceiveBridge {
    receive_calls: AtomicUsize,
    receive_entered: Arc<Notify>,
    receive_release: Arc<Notify>,
    deleted: Mutex<Vec<String>>,
}

#[async_trait]
impl InternalPlatformBridge for GatedReceiveBridge {
    async fn call(&self, req: InternalCallRequest) -> FunctionResult<InternalCallResponse> {
        let target = req
            .headers
            .get("x-amz-target")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        match target {
            "AmazonSQS.GetQueueAttributes" => Ok(InternalCallResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::from_static(br#"{"Attributes":{"VisibilityTimeout":"30"}}"#),
            }),
            "AmazonSQS.ReceiveMessage" => {
                self.receive_calls.fetch_add(1, Ordering::SeqCst);
                self.receive_entered.notify_one();
                self.receive_release.notified().await;
                Ok(InternalCallResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(
                        serde_json::to_vec(&json!({
                            "Messages": [{
                                "MessageId": "m-inflight",
                                "ReceiptHandle": "rh-inflight",
                                "Body": "payload",
                                "MD5OfBody": "md5",
                            }]
                        }))
                        .unwrap(),
                    ),
                })
            }
            "AmazonSQS.DeleteMessageBatch" => {
                let mut ok = Vec::new();
                if let Some(entries) = body["Entries"].as_array() {
                    let mut del = self.deleted.lock();
                    for entry in entries {
                        let id = entry["Id"].as_str().unwrap_or("").to_owned();
                        let rh = entry["ReceiptHandle"].as_str().unwrap_or("").to_owned();
                        del.push(rh);
                        ok.push(json!({ "Id": id }));
                    }
                }
                Ok(InternalCallResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Bytes::from(
                        serde_json::to_vec(&json!({ "Successful": ok, "Failed": [] })).unwrap(),
                    ),
                })
            }
            other => panic!("unexpected target: {other}"),
        }
    }
}

#[tokio::test]
async fn sqs_short_poll_in_flight_at_cancel_settles_received_message() {
    let mem = Arc::new(MemTable::new());
    let store = PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(mem)).unwrap();
    store
        .create_function(sample_fn_record("short-poll", ROLE_V1, 3))
        .await
        .unwrap();

    let receive_entered = Arc::new(Notify::new());
    let receive_release = Arc::new(Notify::new());
    let bridge = Arc::new(GatedReceiveBridge {
        receive_calls: AtomicUsize::new(0),
        receive_entered: Arc::clone(&receive_entered),
        receive_release: Arc::clone(&receive_release),
        deleted: Mutex::new(Vec::new()),
    });
    let observed = Arc::new(Mutex::new(Vec::new()));
    let runtime = RecordingRuntime {
        bridge: Arc::clone(&bridge) as Arc<dyn InternalPlatformBridge>,
        on_invoke: None,
        observed: Arc::clone(&observed),
    };
    let service = Arc::new(
        FunctionService::new(
            REGION,
            RuntimePolicyConfig::default(),
            store,
            MemBundles,
            runtime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );
    let poller = Arc::new(SqsEventSourcePoller::new(
        service,
        SqsPollerConfig {
            max_wait_time_secs: 0,
            http_timeout_buffer: Duration::from_secs(2),
            delete_timeout: Duration::from_secs(2),
        },
    ));
    let mapping = sample_esm("96666666-6666-4666-8666-666666666666", "short-poll");

    // Pre-cancelled poll must not issue ReceiveMessage at all.
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    assert_eq!(
        poller.poll_once(&mapping, &pre_cancel).await,
        PollOutcome::Idle
    );
    assert_eq!(bridge.receive_calls.load(Ordering::SeqCst), 0);

    // Cancelling while an already-dispatched short-poll ReceiveMessage is in flight must let it
    // finish, invoke the target function, and delete the message instead of stranding it in SQS.
    let cancel = CancellationToken::new();
    let poll_poller = Arc::clone(&poller);
    let poll_mapping = mapping.clone();
    let poll_cancel = cancel.clone();
    let poll_task =
        tokio::spawn(async move { poll_poller.poll_once(&poll_mapping, &poll_cancel).await });

    tokio::time::timeout(Duration::from_secs(2), receive_entered.notified())
        .await
        .expect("short-poll ReceiveMessage must start");
    cancel.cancel();
    receive_release.notify_one();

    let outcome = tokio::time::timeout(Duration::from_secs(2), poll_task)
        .await
        .expect("in-flight short-poll must settle cleanly")
        .unwrap();
    assert!(matches!(outcome, PollOutcome::Processed { .. }));
    assert_eq!(observed.lock().len(), 1);
    assert_eq!(*bridge.deleted.lock(), vec!["rh-inflight".to_owned()]);
}

#[tokio::test]
async fn shutdown_renews_lease_while_draining_in_flight_batch() {
    let mem = Arc::new(MemTable::new());
    let base = PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(mem)).unwrap();
    base.create_function(sample_fn_record("f-shut-renew", ROLE_V1, 3))
        .await
        .unwrap();
    base.create_event_source_mapping(sample_esm(
        "97777777-7777-4777-8777-777777777777",
        "f-shut-renew",
    ))
    .await
    .unwrap();
    let store = Arc::new(Round2EsmStore::new(base));

    let cfg = |owner: &str| EsmSupervisorConfig {
        owner_id: owner.into(),
        reconcile_interval: Duration::from_millis(25),
        lease_ttl: Duration::from_millis(160),
        node_max_concurrency: 1,
        initial_backoff: Duration::from_millis(20),
        max_backoff: Duration::from_millis(100),
    };

    let started_a = Arc::new(Notify::new());
    let release_a = Arc::new(Notify::new());
    let block_a = Arc::new(AtomicBool::new(true));
    let running_a = Arc::new(AtomicUsize::new(0));
    let started_b = Arc::new(Notify::new());
    let polls_b = Arc::new(AtomicUsize::new(0));

    let poller_a: Arc<dyn EventSourcePoller> = Arc::new(GatePoller {
        owner: "owner-a".into(),
        active_owners: Arc::new(Mutex::new(Vec::new())),
        started: Arc::clone(&started_a),
        release: Arc::clone(&release_a),
        block: Arc::clone(&block_a),
        polls: Arc::new(AtomicUsize::new(0)),
        running_children: Arc::clone(&running_a),
        stopped: Arc::new(Notify::new()),
        last_cancel: Arc::new(Mutex::new(None)),
    });
    let poller_b: Arc<dyn EventSourcePoller> = Arc::new(GatePoller {
        owner: "owner-b".into(),
        active_owners: Arc::new(Mutex::new(Vec::new())),
        started: Arc::clone(&started_b),
        release: Arc::new(Notify::new()),
        block: Arc::new(AtomicBool::new(false)),
        polls: Arc::clone(&polls_b),
        running_children: Arc::new(AtomicUsize::new(0)),
        stopped: Arc::new(Notify::new()),
        last_cancel: Arc::new(Mutex::new(None)),
    });

    let sup_a = EsmSupervisor::spawn(Arc::clone(&store), vec![poller_a], cfg("owner-a"));
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = started_a.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if running_a.load(Ordering::SeqCst) > 0 {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("owner-a must start batch");
    let sup_b = EsmSupervisor::spawn(Arc::clone(&store), vec![poller_b], cfg("owner-b"));

    let initial_expiry = store.last_lease_expires_at_ms.load(Ordering::SeqCst);
    assert!(initial_expiry > 0, "owner-a lease must be recorded");

    // Shut down owner-a while its batch is still blocked; owner-a must keep renewing its lease
    // past the original lease_ttl until the batch completes instead of prematurely self-fencing.
    let shutdown_a = tokio::spawn(sup_a.shutdown(Duration::from_secs(2)));
    let target_expiry = initial_expiry.saturating_add(200);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = store.lease_renewed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if store.last_lease_expires_at_ms.load(Ordering::SeqCst) >= target_expiry {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("shutdown drain must keep renewing the lease past initial expiry");

    assert_eq!(
        running_a.load(Ordering::SeqCst),
        1,
        "draining batch must remain active while shutdown renews its lease"
    );
    assert_eq!(
        polls_b.load(Ordering::SeqCst),
        0,
        "owner-b must not take over while owner-a is draining under its renewed lease"
    );
    assert!(
        !shutdown_a.is_finished(),
        "shutdown must wait for draining batch"
    );

    block_a.store(false, Ordering::SeqCst);
    release_a.notify_waiters();
    tokio::time::timeout(Duration::from_secs(2), shutdown_a)
        .await
        .expect("owner-a shutdown must complete once batch finishes")
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = started_b.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if polls_b.load(Ordering::SeqCst) > 0 {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("owner-b must acquire lease after owner-a releases it");
    sup_b.shutdown(Duration::from_secs(1)).await;
}
