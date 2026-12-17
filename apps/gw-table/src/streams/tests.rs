#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{token::ITERATOR_TTL_MS, *};
use crate::{
    admission::TableAdmissionController,
    auth_sigv4::{SigV4Credentials, SigV4Verifier, sign_v4},
    coordinator_2pc::PartitionExecutor,
    error::DynamoErrorCode,
    gateway::{GatewayApp, GatewayLimits, GatewayRuntimeConfig},
    mapper::TableControlPlane,
    test_support::make_schema,
    vector::VectorGatewayBackend,
};
use auth::{
    Authority, Config as AuthConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    identity::{Identity, IdentityProvider},
    sts::{TemporaryCredentials, VerifiedWebIdentityInput},
};
use bytes::Bytes;
use contracts::{
    table::{
        AttributeValue, CdcEventKind, Item, KeyScalar, PartitionDirectorySnapshot, PartitionId,
        PartitionRange, PlatformTableClient, PollCdcReq, PollCdcResp, StreamConsumerPort,
        StreamGeneration, StreamSpecification, StreamViewType, TableId, TableKey, TablePort,
        TableSchema, TableSchemaUpdate, TableStreamRecord, VectorSearchPort,
    },
    test_support::MemTable,
};
use gateway_kit::{PlaneIsolation, PlaneIsolationLimits};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use model::time::Clock;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use transport::{
    CreateTableReply, CreateTableRequest, DeleteTableReply, DescribeTableReply, ListTablesReply,
    ListTablesRequest,
};
use zeroize::Zeroizing;

pub(super) use model::time::ManualClock;

pub(super) const DEFAULT_LABEL_MS: u64 = 1_712_750_400_000;
pub(super) const DEFAULT_NOW_MS: u64 = 1_712_750_500_000;
const DEFAULT_TOKEN_KEY: [u8; 32] = [0x42; 32];

pub(super) fn default_ctx(now_ms: u64) -> StreamDispatchContext<'static> {
    StreamDispatchContext {
        caller_namespace: "root",
        token_key: &DEFAULT_TOKEN_KEY,
        now_ms,
    }
}

pub(super) struct StreamHandle {
    pub(super) label: String,
    pub(super) arn: String,
}

impl StreamHandle {
    pub(super) fn new(region: &str, table_name: &str, label: String) -> Self {
        let arn = format_stream_arn(region, "root", table_name, &label);
        Self { label, arn }
    }

    pub(super) fn shard(&self, partition: u64) -> String {
        format_shard_id(PartitionId(partition), &self.label)
    }
}

pub(super) struct PartitionCdcLog {
    pub(super) records: Vec<TableStreamRecord>,
    pub(super) high_watermark: u64,
    pub(super) generations: Vec<StreamGeneration>,
}

struct MockStreamPort {
    logs: Arc<Mutex<BTreeMap<(TableId, PartitionId), PartitionCdcLog>>>,
}

impl StreamConsumerPort for MockStreamPort {
    fn poll_cdc(&self, req: &PollCdcReq) -> model::Result<PollCdcResp> {
        req.validate()?;
        let guard = self.logs.lock();
        let Some(log) = guard.get(&(req.table_id, req.partition_id)) else {
            return Ok(PollCdcResp {
                records: Vec::new(),
                high_watermark: 0,
                stream_generations: Vec::new(),
            });
        };
        let records = log
            .records
            .iter()
            .filter(|r| r.sequence > req.after_sequence)
            .take(req.limit)
            .cloned()
            .collect();
        Ok(PollCdcResp {
            records,
            high_watermark: log.high_watermark,
            stream_generations: log.generations.clone(),
        })
    }
}

pub(super) struct MockStreamCluster {
    region: String,
    tables: Mutex<BTreeMap<String, (TableSchema, PartitionDirectorySnapshot)>>,
    logs: Arc<Mutex<BTreeMap<(TableId, PartitionId), PartitionCdcLog>>>,
}

impl MockStreamCluster {
    pub(super) fn new() -> Arc<Self> {
        Self::new_in_region("us-east-1")
    }

    pub(super) fn new_in_region(region: &str) -> Arc<Self> {
        Arc::new(Self {
            region: region.to_owned(),
            tables: Mutex::new(BTreeMap::new()),
            logs: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    pub(super) fn insert_table(&self, schema: TableSchema, partitions: Vec<u64>) {
        let table_id = schema.id;
        let initial_gen = schema
            .stream_specification
            .as_ref()
            .filter(|s| s.enabled)
            .and_then(|s| {
                s.view_type.map(|vt| StreamGeneration {
                    label_ms: s.label_ms,
                    view_type: vt,
                    enabled: true,
                    activation_seq: 1,
                    closure_seq: None,
                })
            });
        let dir = PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: partitions
                .iter()
                .map(|&p| PartitionRange {
                    id: PartitionId(p),
                    table_id,
                    start_key: Vec::new(),
                    end_key: None,
                    group_id: contracts::table::ReplicaGroupId([(p + 1) as u8; 16]),
                    epoch: 1,
                })
                .collect(),
        };
        if let Some(generation) = initial_gen {
            let mut logs = self.logs.lock();
            for p in partitions {
                logs.entry((table_id, PartitionId(p)))
                    .or_insert_with(|| PartitionCdcLog {
                        records: Vec::new(),
                        high_watermark: 0,
                        generations: vec![generation.clone()],
                    });
            }
        }
        self.tables
            .lock()
            .insert(schema.name.clone(), (schema, dir));
    }

    pub(super) fn seed_stream(
        &self,
        id: u64,
        name: &str,
        view_type: StreamViewType,
        partitions: Vec<u64>,
    ) -> StreamHandle {
        let schema = stream_schema(id, name, view_type, DEFAULT_LABEL_MS);
        let label = schema.stream_specification.as_ref().unwrap().label();
        self.insert_table(schema, partitions);
        StreamHandle::new(&self.region, name, label)
    }

    pub(super) fn push_record(&self, rec: TableStreamRecord) {
        let mut logs = self.logs.lock();
        let entry = logs
            .entry((rec.table_id, rec.partition_id))
            .or_insert_with(|| PartitionCdcLog {
                records: Vec::new(),
                high_watermark: 0,
                generations: Vec::new(),
            });
        entry.high_watermark = entry.high_watermark.max(rec.sequence);
        entry.records.push(rec);
    }

    pub(super) fn push_inserts(
        &self,
        table_id: u64,
        partition_id: u64,
        seqs: impl IntoIterator<Item = u64>,
        val: &str,
    ) {
        for seq in seqs {
            self.push_record(make_record(
                table_id,
                partition_id,
                seq,
                CdcEventKind::Insert,
                &format!("k{seq}"),
                None,
                Some(val),
            ));
        }
    }

    pub(super) fn push_crud(
        &self,
        table_id: u64,
        partition_id: u64,
        pk: &str,
        first_image: Item,
        updated_image: Item,
    ) {
        for (seq, kind, old_image, new_image) in [
            (1, CdcEventKind::Insert, None, Some(first_image.clone())),
            (
                2,
                CdcEventKind::Modify,
                Some(first_image),
                Some(updated_image.clone()),
            ),
            (3, CdcEventKind::Remove, Some(updated_image), None),
        ] {
            let mut rec = make_record(table_id, partition_id, seq, kind, pk, None, None);
            rec.old_image = old_image;
            rec.new_image = new_image;
            self.push_record(rec);
        }
    }

    pub(super) fn trim_before(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
        min_retained_seq: u64,
    ) {
        if let Some(entry) = self.logs.lock().get_mut(&(table_id, partition_id)) {
            entry.records.retain(|r| r.sequence >= min_retained_seq);
        }
    }

    pub(super) fn delete_sequence(&self, table_id: TableId, partition_id: PartitionId, seq: u64) {
        if let Some(entry) = self.logs.lock().get_mut(&(table_id, partition_id)) {
            entry.records.retain(|r| r.sequence != seq);
        }
    }

    pub(super) fn prune_closed_generations(&self, table_id: TableId, partition_id: PartitionId) {
        let mut logs = self.logs.lock();
        let log = logs.get_mut(&(table_id, partition_id)).unwrap();
        assert!(log.records.is_empty());
        log.generations.retain(|generation| generation.enabled);
    }

    fn update_generations(
        &self,
        table_id: TableId,
        part_ids: &[PartitionId],
        next_gen: Option<(StreamViewType, u64)>,
    ) {
        let mut logs = self.logs.lock();
        for &pid in part_ids {
            let entry = logs
                .entry((table_id, pid))
                .or_insert_with(|| PartitionCdcLog {
                    records: Vec::new(),
                    high_watermark: 0,
                    generations: Vec::new(),
                });
            let hwm = entry.high_watermark;
            for generation in &mut entry.generations {
                if generation.enabled {
                    generation.enabled = false;
                    generation.closure_seq = Some(hwm);
                }
            }
            if let Some((view_type, label_ms)) = next_gen {
                entry.generations.push(StreamGeneration {
                    label_ms,
                    view_type,
                    enabled: true,
                    activation_seq: hwm.saturating_add(1),
                    closure_seq: None,
                });
            }
        }
    }

    pub(super) fn disable_stream(&self, table_name: &str) {
        let mut guard = self.tables.lock();
        let (schema, dir) = guard.get_mut(table_name).unwrap();
        let table_id = schema.id;
        let part_ids: Vec<PartitionId> = dir.partitions.iter().map(|p| p.id).collect();
        if let Some(spec) = schema.stream_specification.as_mut() {
            spec.enabled = false;
            spec.view_type = None;
        }
        self.update_generations(table_id, &part_ids, None);
    }

    pub(super) fn enable_stream(&self, table_name: &str, view_type: StreamViewType, label_ms: u64) {
        let mut guard = self.tables.lock();
        let (schema, dir) = guard.get_mut(table_name).unwrap();
        let table_id = schema.id;
        let part_ids: Vec<PartitionId> = dir.partitions.iter().map(|p| p.id).collect();
        schema.stream_specification = Some(StreamSpecification {
            enabled: true,
            view_type: Some(view_type),
            label_ms,
        });
        self.update_generations(table_id, &part_ids, Some((view_type, label_ms)));
    }
}

impl TableControlPlane for MockStreamCluster {
    fn region(&self) -> &str {
        &self.region
    }
    fn update_table_schema(
        &self,
        _table_name: &str,
        _update: &TableSchemaUpdate,
    ) -> Result<DescribeTableReply, DynamoError> {
        Err(DynamoError::validation("unsupported in mock"))
    }
    fn create_table(&self, _req: &CreateTableRequest) -> Result<CreateTableReply, DynamoError> {
        Err(DynamoError::validation("unsupported in mock"))
    }
    fn describe_table(&self, table_name: &str) -> Result<DescribeTableReply, DynamoError> {
        let guard = self.tables.lock();
        let (schema, dir) = guard
            .get(table_name)
            .ok_or_else(|| DynamoError::not_found(format!("table '{table_name}' not found")))?;
        Ok(DescribeTableReply {
            schema: schema.clone(),
            directory: dir.clone(),
        })
    }
    fn list_tables(&self, req: &ListTablesRequest) -> Result<ListTablesReply, DynamoError> {
        let guard = self.tables.lock();
        let mut all: Vec<TableSchema> = guard.values().map(|(s, _)| s.clone()).collect();
        all.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        if let Some(start) = req.exclusive_start_table_name.as_deref() {
            all.retain(|s| s.name.as_str() > start);
        }
        let has_more = all.len() > req.limit;
        let tables: Vec<TableSchema> = all.into_iter().take(req.limit).collect();
        let last = has_more.then(|| tables.last().unwrap().name.clone());
        Ok(ListTablesReply {
            tables,
            last_evaluated_table_name: last,
        })
    }
    fn delete_table(&self, _table_name: &str) -> Result<DeleteTableReply, DynamoError> {
        Err(DynamoError::validation("unsupported in mock"))
    }
}

impl PartitionExecutor for MockStreamCluster {
    fn resolve_schema(&self, table_name: &str) -> Result<Arc<TableSchema>, DynamoError> {
        self.describe_table(table_name).map(|r| Arc::new(r.schema))
    }
    fn resolve_schema_by_id(&self, table_id: TableId) -> Result<Arc<TableSchema>, DynamoError> {
        let guard = self.tables.lock();
        guard
            .values()
            .find(|(s, _)| s.id == table_id)
            .map(|(s, _)| Arc::new(s.clone()))
            .ok_or_else(|| DynamoError::not_found("table not found"))
    }
    fn directory(&self, table_id: TableId) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        let guard = self.tables.lock();
        guard
            .values()
            .find(|(s, _)| s.id == table_id)
            .map(|(_, d)| Arc::new(d.clone()))
            .ok_or_else(|| DynamoError::not_found("table not found"))
    }
    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.directory(table_id)
    }
    fn route_key(&self, table_id: TableId, _pk: &[u8]) -> Result<PartitionRange, DynamoError> {
        Ok(self.directory(table_id)?.partitions[0].clone())
    }
    fn port_for_partition(
        &self,
        _table_id: TableId,
        _partition_id: PartitionId,
    ) -> Result<Arc<dyn TablePort>, DynamoError> {
        Err(DynamoError::validation("not mounted"))
    }
    fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
        Err(DynamoError::validation("not mounted"))
    }
    fn stream_port_for_partition(
        &self,
        _table_id: TableId,
        _partition_id: PartitionId,
    ) -> Result<Arc<dyn StreamConsumerPort>, DynamoError> {
        Ok(Arc::new(MockStreamPort {
            logs: Arc::clone(&self.logs),
        }))
    }
}

impl VectorGatewayBackend for MockStreamCluster {
    fn vector_port_for_partition(
        &self,
        _table_id: TableId,
        _partition_id: PartitionId,
    ) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Err(DynamoError::validation("vector not mounted"))
    }
    fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Err(DynamoError::validation("vector not mounted"))
    }
    fn compact_vectors_cluster(
        &self,
        _req: &contracts::table::CompactVectorsReq,
    ) -> Result<contracts::table::CompactVectorsResp, DynamoError> {
        Err(DynamoError::validation("vector not mounted"))
    }
}

pub(super) fn item_with(pk: &str, val: &str) -> Item {
    let mut item = Item::new();
    item.insert("pk".to_owned(), AttributeValue::S(pk.to_owned()));
    item.insert("v".to_owned(), AttributeValue::S(val.to_owned()));
    item
}

pub(super) fn stream_schema(
    id: u64,
    name: &str,
    view_type: StreamViewType,
    label_ms: u64,
) -> TableSchema {
    let mut s = make_schema(id, name, false, 0, 0);
    s.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(view_type),
        label_ms,
    });
    s
}

pub(super) fn make_record(
    table_id: u64,
    partition_id: u64,
    seq: u64,
    kind: CdcEventKind,
    pk: &str,
    old_val: Option<&str>,
    new_val: Option<&str>,
) -> TableStreamRecord {
    TableStreamRecord {
        table_id: TableId(table_id),
        partition_id: PartitionId(partition_id),
        sequence: seq,
        timestamp_ms: DEFAULT_LABEL_MS + seq * 1000,
        kind,
        key: TableKey {
            pk: KeyScalar::String(pk.to_owned()),
            sk: None,
        },
        old_image: old_val.map(|v| item_with(pk, v)),
        new_image: new_val.map(|v| item_with(pk, v)),
    }
}

pub(super) fn list_streams(
    backend: &(impl TableControlPlane + PartitionExecutor),
    ctx: &StreamDispatchContext<'_>,
    table_name: Option<&str>,
) -> Value {
    let req = table_name.map_or_else(|| json!({}), |t| json!({ "TableName": t }));
    handle_list_streams(&req, backend, backend, ctx).unwrap()
}

pub(super) fn describe_stream(
    backend: &(impl TableControlPlane + PartitionExecutor),
    ctx: &StreamDispatchContext<'_>,
    arn: &str,
) -> Value {
    handle_describe_stream(&json!({ "StreamArn": arn }), backend, backend, ctx).unwrap()
}

pub(super) fn get_iterator(
    backend: &(impl TableControlPlane + PartitionExecutor),
    ctx: &StreamDispatchContext<'_>,
    arn: &str,
    shard: &str,
    kind: &str,
    seq: Option<&str>,
) -> Result<Value, DynamoError> {
    let mut req = json!({
        "StreamArn": arn,
        "ShardId": shard,
        "ShardIteratorType": kind,
    });
    if let Some(seq) = seq {
        req["SequenceNumber"] = json!(seq);
    }
    handle_get_shard_iterator(&req, backend, backend, ctx)
}

pub(super) fn must_iterator(
    backend: &(impl TableControlPlane + PartitionExecutor),
    ctx: &StreamDispatchContext<'_>,
    arn: &str,
    shard: &str,
    kind: &str,
    seq: Option<&str>,
) -> String {
    get_iterator(backend, ctx, arn, shard, kind, seq).unwrap()["ShardIterator"]
        .as_str()
        .unwrap()
        .to_owned()
}

pub(super) fn get_records(
    backend: &(impl TableControlPlane + PartitionExecutor),
    ctx: &StreamDispatchContext<'_>,
    iter: &str,
    limit: Option<usize>,
) -> Result<Value, DynamoError> {
    let mut req = json!({ "ShardIterator": iter });
    if let Some(limit) = limit {
        req["Limit"] = json!(limit);
    }
    handle_get_records(&req, backend, backend, ctx)
}

pub(super) fn must_records(
    backend: &(impl TableControlPlane + PartitionExecutor),
    ctx: &StreamDispatchContext<'_>,
    iter: &str,
    limit: Option<usize>,
) -> Value {
    get_records(backend, ctx, iter, limit).unwrap()
}

pub(super) fn record_seqs(page: &Value) -> Vec<&str> {
    page["Records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["dynamodb"]["SequenceNumber"].as_str().unwrap())
        .collect()
}

/// Expected `(has_old_image, has_new_image)` for an INSERT (0), MODIFY (1), or REMOVE (2) event.
pub(super) fn expected_view_images(view_type: StreamViewType, op_idx: usize) -> (bool, bool) {
    match (view_type, op_idx) {
        (StreamViewType::KeysOnly, _) => (false, false),
        (StreamViewType::NewImage, 0 | 1) => (false, true),
        (StreamViewType::NewImage, 2) => (false, false),
        (StreamViewType::OldImage, 0) => (false, false),
        (StreamViewType::OldImage, 1 | 2) => (true, false),
        (StreamViewType::NewAndOldImages, 0) => (false, true),
        (StreamViewType::NewAndOldImages, 1) => (true, true),
        (StreamViewType::NewAndOldImages, 2) => (true, false),
        _ => unreachable!("unexpected op index {op_idx}"),
    }
}

pub(super) async fn build_authority_with_roles(
    namespaces: &[&str],
    roles: &[(&str, &str, &str, &str)],
) -> Arc<Authority> {
    let mem_tables = Arc::new(MemTable::new());
    let platform = PlatformTableClient::from_unified(Arc::clone(&mem_tables));
    let mut cfg = AuthConfig::new("http://127.0.0.1:8080").unwrap();
    cfg.network.allow_insecure_loopback = true;
    let authority = Authority::new(platform, cfg).await.unwrap();
    let actor = ActorAuthority::root();

    for &ns in namespaces {
        authority
            .authz_store()
            .upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: ns.into(),
                    display_name: Some(ns.into()),
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
    }

    for &(ns, role_name, policy_name, policy_json) in roles {
        authority
            .authz_store()
            .upsert_policy(
                &actor,
                UpsertPolicyInput {
                    namespace: ns.into(),
                    name: policy_name.into(),
                    description: None,
                    policy_json: policy_json.into(),
                },
            )
            .unwrap();
        authority
            .authz_store()
            .upsert_role(
                &actor,
                UpsertRoleInput {
                    namespace: ns.into(),
                    name: role_name.into(),
                    description: None,
                    trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                    attached_policies: vec![format!("{ns}/{policy_name}")],
                    inline_policy_json: None,
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
    }

    authority
}

pub(super) async fn issue_role_creds(
    authority: &Arc<Authority>,
    role_arn: &str,
    sub: &str,
) -> TemporaryCredentials {
    let now = model::time::now_secs();
    authority
        .issue_verified_web_identity(VerifiedWebIdentityInput {
            identity: Identity {
                provider: IdentityProvider::Oidc,
                issuer: "https://idp.gamja.test".into(),
                tenant: None,
                local_idp_kind: None,
                subject: sub.into(),
                display_name: Some(sub.into()),
                email: None,
                groups: Vec::new(),
                roles: Vec::new(),
                claims: BTreeMap::new(),
                aud: vec!["gamja-sts".into()],
                tags: BTreeMap::new(),
                transitive_tag_keys: Vec::new(),
                source_identity: None,
            },
            token_exp: now + 3600,
            email_verified: Some(true),
            role_arn,
            session_name: "stream-test-session",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await
        .unwrap()
        .credentials
}

pub(super) fn build_stream_gateway(
    cluster: &Arc<MockStreamCluster>,
    authority: &Arc<Authority>,
    now_ms: u64,
) -> (Arc<GatewayApp>, Arc<ManualClock>, Zeroizing<[u8; 32]>) {
    let clock = Arc::new(ManualClock::new(now_ms));
    let token_key = authority.derive_domain_key(STREAM_ITERATOR_DOMAIN);
    let verifier =
        Arc::new(SigV4Verifier::new("us-east-1", 300, Some(Arc::clone(authority))).unwrap());
    let admission = Arc::new(TableAdmissionController::new(16 * 1024 * 1024, 0, 0, 5).unwrap());
    let plane = PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(16)).unwrap();
    let app = GatewayApp::new_with_stream_runtime(
        Arc::clone(cluster) as _,
        Arc::clone(cluster) as _,
        Arc::clone(cluster) as _,
        admission,
        plane,
        verifier,
        GatewayRuntimeConfig {
            limits: GatewayLimits::new(16 * 1024 * 1024, Duration::from_secs(5)),
            stream_token_key: Some(token_key.clone()),
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        },
    );
    (app, clock, token_key)
}

pub(super) async fn send_signed_stream_req(
    app: &Arc<GatewayApp>,
    op: &str,
    creds: &TemporaryCredentials,
    body: Value,
) -> (StatusCode, Value) {
    let target = format!("DynamoDBStreams_20120810.{op}");
    let raw = serde_json::to_vec(&body).unwrap();
    let amz_date = model::time::format_amz_date_utc(model::time::now_secs());
    let auth_hdr = sign_v4(
        SigV4Credentials {
            access_key: &creds.access_key_id,
            secret_key: creds.secret_access_key.expose_secret(),
            region: "us-east-1",
            service: "dynamodb",
        },
        "POST",
        "/",
        "localhost",
        &amz_date,
        Some(&target),
        &raw,
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/")
        .header("host", "localhost")
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", crate::auth_sigv4::sha256_hex(&raw))
        .header("x-amz-target", &target)
        .header("x-amz-security-token", creds.session_token.clone())
        .header("authorization", auth_hdr)
        .body(Full::new(Bytes::from(raw)))
        .unwrap();
    let resp = Arc::clone(app).handle_http_body(req).await;
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice::<Value>(&bytes).unwrap())
}

pub(super) fn assert_error_type(status: StatusCode, body: &Value, expected: &str) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "unexpected body: {body}");
    assert!(
        body["__type"]
            .as_str()
            .unwrap()
            .ends_with(&format!("#{expected}")),
        "expected {expected}, got {body}"
    );
}

#[test]
fn sdk_conformance_insert_modify_remove_per_shard_across_all_four_view_types() {
    let sctx = default_ctx(DEFAULT_NOW_MS);

    for (idx, view_type) in [
        StreamViewType::KeysOnly,
        StreamViewType::NewImage,
        StreamViewType::OldImage,
        StreamViewType::NewAndOldImages,
    ]
    .into_iter()
    .enumerate()
    {
        let cluster = MockStreamCluster::new();
        let tid = 10 + idx as u64;
        let stream = cluster.seed_stream(tid, "orders", view_type, vec![1, 2]);
        cluster.push_crud(tid, 1, "k1", item_with("k1", "a"), item_with("k1", "b"));
        cluster.push_record(make_record(
            tid,
            2,
            1,
            CdcEventKind::Insert,
            "p2",
            None,
            Some("z"),
        ));

        let listed = list_streams(cluster.as_ref(), &sctx, None);
        let stream_arn = listed["Streams"][0]["StreamArn"].as_str().unwrap();
        assert_eq!(stream_arn, stream.arn);

        let described = describe_stream(cluster.as_ref(), &sctx, stream_arn);
        assert_eq!(described["StreamDescription"]["StreamStatus"], "ENABLED");
        let shards = described["StreamDescription"]["Shards"].as_array().unwrap();
        assert_eq!(shards.len(), 2);
        assert_eq!(shards[0]["ShardId"], stream.shard(1));
        assert_eq!(shards[1]["ShardId"], stream.shard(2));
        assert!(
            shards[0]["SequenceNumberRange"]
                .get("EndingSequenceNumber")
                .is_none()
        );

        let iter_token = must_iterator(
            cluster.as_ref(),
            &sctx,
            stream_arn,
            &stream.shard(1),
            "TRIM_HORIZON",
            None,
        );
        let rec_resp = must_records(cluster.as_ref(), &sctx, &iter_token, None);
        assert!(
            rec_resp["NextShardIterator"].is_string(),
            "NextShardIterator must always be present while stream is enabled"
        );
        let recs = rec_resp["Records"].as_array().unwrap();
        let names: Vec<&str> = recs
            .iter()
            .map(|r| r["eventName"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["INSERT", "MODIFY", "REMOVE"]);

        for (i, rec) in recs.iter().enumerate() {
            assert_eq!(rec["eventVersion"], "1.1");
            assert_eq!(rec["eventSource"], "aws:dynamodb");
            assert_eq!(rec["awsRegion"], "us-east-1");
            let ddb = &rec["dynamodb"];
            assert_eq!(ddb["Keys"]["pk"]["S"], "k1");
            assert_eq!(ddb["SequenceNumber"], format!("{:021}", i + 1));
            assert!(ddb["SizeBytes"].as_u64().unwrap() > 0);
            assert!(ddb["ApproximateCreationDateTime"].as_f64().is_some());
            assert_eq!(
                (ddb.get("OldImage").is_some(), ddb.get("NewImage").is_some()),
                expected_view_images(view_type, i)
            );
        }

        // Empty tail poll still returns NextShardIterator while enabled.
        let tail = must_records(
            cluster.as_ref(),
            &sctx,
            rec_resp["NextShardIterator"].as_str().unwrap(),
            None,
        );
        assert!(tail["Records"].as_array().unwrap().is_empty());
        assert!(tail["NextShardIterator"].is_string());

        // Partition 2 has only its own record.
        let p2_iter = must_iterator(
            cluster.as_ref(),
            &sctx,
            stream_arn,
            &stream.shard(2),
            "TRIM_HORIZON",
            None,
        );
        let p2_recs = must_records(cluster.as_ref(), &sctx, &p2_iter, None);
        assert_eq!(p2_recs["Records"].as_array().unwrap().len(), 1);
        assert_eq!(p2_recs["Records"][0]["dynamodb"]["Keys"]["pk"]["S"], "p2");
    }
}

#[test]
fn retention_trim_horizon_stale_seq_disabled_and_iterator_types() {
    let sctx = default_ctx(DEFAULT_NOW_MS);
    let cluster = MockStreamCluster::new();
    let stream = cluster.seed_stream(20, "events", StreamViewType::NewAndOldImages, vec![1]);
    let shard_id = stream.shard(1);
    cluster.push_inserts(20, 1, 1..=5, "v");
    // Retention reclaims seq 1..=3; only 4 and 5 remain.
    cluster.trim_before(TableId(20), PartitionId(1), 4);

    let desc = describe_stream(cluster.as_ref(), &sctx, &stream.arn);
    assert_eq!(
        desc["StreamDescription"]["Shards"][0]["SequenceNumberRange"]["StartingSequenceNumber"],
        "000000000000000000004"
    );

    // TRIM_HORIZON returns only retained records (4, 5).
    let trim_iter = must_iterator(
        cluster.as_ref(),
        &sctx,
        &stream.arn,
        &shard_id,
        "TRIM_HORIZON",
        None,
    );
    let trim_recs = must_records(cluster.as_ref(), &sctx, &trim_iter, None);
    assert_eq!(
        record_seqs(&trim_recs),
        vec!["000000000000000000004", "000000000000000000005"]
    );

    // Stale seq -> TrimmedDataAccessException (AT_SEQUENCE_NUMBER & AFTER_SEQUENCE_NUMBER).
    for kind in ["AT_SEQUENCE_NUMBER", "AFTER_SEQUENCE_NUMBER"] {
        let err = get_iterator(
            cluster.as_ref(),
            &sctx,
            &stream.arn,
            &shard_id,
            kind,
            Some("000000000000000000002"),
        )
        .unwrap_err();
        assert_eq!(err.code, DynamoErrorCode::TrimmedDataAccessException);
    }

    // Valid AT_SEQUENCE_NUMBER(4), then trim 4 before GetRecords -> TrimmedDataAccessException.
    let at_four = must_iterator(
        cluster.as_ref(),
        &sctx,
        &stream.arn,
        &shard_id,
        "AT_SEQUENCE_NUMBER",
        Some("4"),
    );
    cluster.trim_before(TableId(20), PartitionId(1), 5);
    let err = get_records(cluster.as_ref(), &sctx, &at_four, None).unwrap_err();
    assert_eq!(err.code, DynamoErrorCode::TrimmedDataAccessException);

    // LATEST sees only newly written seq 6.
    let latest_iter = must_iterator(
        cluster.as_ref(),
        &sctx,
        &stream.arn,
        &shard_id,
        "LATEST",
        None,
    );
    cluster.push_record(make_record(
        20,
        1,
        6,
        CdcEventKind::Insert,
        "k6",
        None,
        Some("new"),
    ));
    let latest_recs = must_records(cluster.as_ref(), &sctx, &latest_iter, None);
    assert_eq!(latest_recs["Records"].as_array().unwrap().len(), 1);
    assert_eq!(
        latest_recs["Records"][0]["dynamodb"]["Keys"]["pk"]["S"],
        "k6"
    );

    // Disabled stream shows DISABLED + EndingSequenceNumber and omits NextShardIterator once drained.
    cluster.disable_stream("events");
    let desc_off = describe_stream(cluster.as_ref(), &sctx, &stream.arn);
    assert_eq!(desc_off["StreamDescription"]["StreamStatus"], "DISABLED");
    assert_eq!(
        desc_off["StreamDescription"]["Shards"][0]["SequenceNumberRange"]["EndingSequenceNumber"],
        "000000000000000000006"
    );
    let drained = must_records(
        cluster.as_ref(),
        &sctx,
        latest_recs["NextShardIterator"].as_str().unwrap(),
        None,
    );
    assert!(drained.get("NextShardIterator").is_none());
}

#[test]
fn iterator_expiry_15m_tamper_limit_bounds_and_one_mb_cap() {
    let cluster = MockStreamCluster::new();
    let stream = cluster.seed_stream(30, "big", StreamViewType::NewImage, vec![1]);
    // 4 records of ~350 KiB each -> > 1 MB total.
    let big_val = "x".repeat(350 * 1024);
    cluster.push_inserts(30, 1, 1..=4, &big_val);

    let sctx_t0 = default_ctx(DEFAULT_NOW_MS);
    let iter_str = must_iterator(
        cluster.as_ref(),
        &sctx_t0,
        &stream.arn,
        &stream.shard(1),
        "TRIM_HORIZON",
        None,
    );

    // Limit bounds: 0 and 1001 rejected.
    for (limit, expected) in [
        (0, DynamoErrorCode::ValidationException),
        (1001, DynamoErrorCode::LimitExceededException),
    ] {
        assert_eq!(
            get_records(cluster.as_ref(), &sctx_t0, &iter_str, Some(limit))
                .unwrap_err()
                .code,
            expected
        );
    }

    // Tampered token rejected.
    let mut tampered = iter_str.clone().into_bytes();
    let last = tampered.len() - 1;
    tampered[last] = if tampered[last] == b'a' { b'b' } else { b'a' };
    let tampered = String::from_utf8(tampered).unwrap();
    assert_eq!(
        get_records(cluster.as_ref(), &sctx_t0, &tampered, None)
            .unwrap_err()
            .code,
        DynamoErrorCode::ValidationException
    );

    // 1 MB cap splits 4 x 350 KiB records across two GetRecords calls with zero loss.
    let page1 = must_records(cluster.as_ref(), &sctx_t0, &iter_str, Some(1000));
    assert_eq!(
        page1["Records"].as_array().unwrap().len(),
        2,
        "2 x 350 KiB fits under 1 MB, 3rd exceeds 1 MB"
    );
    assert!(serde_json::to_vec(&page1).unwrap().len() <= MAX_GET_RECORDS_BYTES);

    let page2 = must_records(
        cluster.as_ref(),
        &sctx_t0,
        page1["NextShardIterator"].as_str().unwrap(),
        Some(1000),
    );
    assert_eq!(
        record_seqs(&page2),
        vec!["000000000000000000003", "000000000000000000004"]
    );

    // Injected clock: exactly 15 minutes is valid; 15 minutes + 1 ms -> ExpiredIteratorException.
    let sctx_15m = default_ctx(DEFAULT_NOW_MS + ITERATOR_TTL_MS);
    assert!(get_records(cluster.as_ref(), &sctx_15m, &iter_str, Some(1)).is_ok());
    let sctx_expired = default_ctx(DEFAULT_NOW_MS + ITERATOR_TTL_MS + 1);
    assert_eq!(
        get_records(cluster.as_ref(), &sctx_expired, &iter_str, None)
            .unwrap_err()
            .code,
        DynamoErrorCode::ExpiredIteratorException
    );
}

#[tokio::test]
async fn http_gateway_iam_get_records_denied_namespace_isolation_and_expiry() {
    let authority = build_authority_with_roles(
        &["root", "tenant-b"],
        &[
            (
                "root",
                "stream-meta-only",
                "no-get-records",
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:ListStreams","dynamodb:DescribeStream","dynamodb:GetShardIterator"],"Resource":"*"}]}"#,
            ),
            (
                "tenant-b",
                "tenant-b-reader",
                "all-ddb",
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"}]}"#,
            ),
            (
                "root",
                "root-reader",
                "root-full",
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"}]}"#,
            ),
        ],
    )
    .await;

    let meta_only_creds = issue_role_creds(
        &authority,
        "arn:gamja:iam::root:role/stream-meta-only",
        "sub-meta",
    )
    .await;
    let tenant_b_creds = issue_role_creds(
        &authority,
        "arn:gamja:iam::tenant-b:role/tenant-b-reader",
        "sub-b",
    )
    .await;
    let root_full_creds = issue_role_creds(
        &authority,
        "arn:gamja:iam::root:role/root-reader",
        "sub-root",
    )
    .await;

    let cluster = MockStreamCluster::new();
    let stream = cluster.seed_stream(40, "orders", StreamViewType::NewAndOldImages, vec![1]);
    cluster.push_record(make_record(
        40,
        1,
        1,
        CdcEventKind::Insert,
        "o1",
        None,
        Some("ok"),
    ));
    let (app, clock, _) = build_stream_gateway(&cluster, &authority, DEFAULT_NOW_MS);

    // 1. Other-namespace principal (tenant-b) sees 0 root streams in ListStreams.
    let (st, tb_list) =
        send_signed_stream_req(&app, "ListStreams", &tenant_b_creds, json!({})).await;
    assert_eq!(st, StatusCode::OK);
    assert!(tb_list["Streams"].as_array().unwrap().is_empty());

    // 2. Root principal without GetRecords can ListStreams, DescribeStream, GetShardIterator...
    let (st, list_body) =
        send_signed_stream_req(&app, "ListStreams", &meta_only_creds, json!({})).await;
    assert_eq!(st, StatusCode::OK);
    let stream_arn = list_body["Streams"][0]["StreamArn"].as_str().unwrap();

    let (st, _) = send_signed_stream_req(
        &app,
        "DescribeStream",
        &meta_only_creds,
        json!({ "StreamArn": stream_arn }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, iter_body) = send_signed_stream_req(
        &app,
        "GetShardIterator",
        &meta_only_creds,
        json!({
            "StreamArn": stream_arn,
            "ShardId": stream.shard(1),
            "ShardIteratorType": "TRIM_HORIZON",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let shard_iter = iter_body["ShardIterator"].as_str().unwrap().to_owned();

    // ...but is DENIED on GetRecords!
    let (st, denied) = send_signed_stream_req(
        &app,
        "GetRecords",
        &meta_only_creds,
        json!({ "ShardIterator": shard_iter }),
    )
    .await;
    assert_error_type(st, &denied, "AccessDeniedException");

    // 3. Cross-namespace DescribeStream / GetRecords denied for tenant-b.
    let (st, cross_desc) = send_signed_stream_req(
        &app,
        "DescribeStream",
        &tenant_b_creds,
        json!({ "StreamArn": stream_arn }),
    )
    .await;
    assert_error_type(st, &cross_desc, "AccessDeniedException");

    let (st, cross_rec) = send_signed_stream_req(
        &app,
        "GetRecords",
        &tenant_b_creds,
        json!({ "ShardIterator": shard_iter }),
    )
    .await;
    assert_error_type(st, &cross_rec, "AccessDeniedException");

    // 4. Root full reader succeeds on GetRecords, then fails with ExpiredIteratorException after 15m+1ms.
    let (st, ok_recs) = send_signed_stream_req(
        &app,
        "GetRecords",
        &root_full_creds,
        json!({ "ShardIterator": shard_iter }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ok_recs["Records"].as_array().unwrap().len(), 1);

    clock.advance_ms(ITERATOR_TTL_MS + 1);
    let (st, exp_body) = send_signed_stream_req(
        &app,
        "GetRecords",
        &root_full_creds,
        json!({ "ShardIterator": shard_iter }),
    )
    .await;
    assert_error_type(st, &exp_body, "ExpiredIteratorException");
}
