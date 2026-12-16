#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
use bytes::Bytes;
use contracts::{
    agent::*,
    auto_rag::rpc::{AutoRagRpcReq, AutoRagRpcResp},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    containers::{Container, Create, Directory, Kind as CK},
    controller::{AgentRecord, PeerRole, ReplicaGroupRecord},
    events::{HookConfig, HookDeliveryRecord, HookDeliveryStatus, HookDlqEntry, HookUpsertRequest},
    projection_rpc::{ProjectionRpcReq, ProjectionRpcResp},
    replication::*,
    table::*,
    test_support::{MemFiles, MemObjects, MemTable},
};
use gamja_console::{
    ConsoleAdminNode, ConsoleConfig, ConsoleUserNode,
    config::{AuthSettings, BootstrapSettings},
};
use gateway_kit::http::test_support::{ClusterTestPki, cluster_peer_http_client, spawn_http};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Response};
use model::{DatasetId, Error, Result};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::{
    AutoRagRpcExtension, AutoRagRpcHandler, BranchRpcExtension, BranchRpcHandler, CatalogServices,
    ControllerHandler, ControllerHttpResponse as Chr, CreateTableRequest, DeleteTableRequest,
    DescribeTableRequest, FilesServices, ListTablesReply, MultiplexServices, ObjectServices,
    ProjectionRpcExtension, ProjectionRpcHandler, ServerConfig, ServerHandle,
    TableDirectoryRequest, TableServices, bootstrap::write_pki_files_atomic, start_controller_tls,
    start_multiplex_tls,
};

macro_rules! ret_stub {
    {$(fn $f:ident($($a:ty),*) -> $r:ty = $v:expr;)*} => { $(fn $f(&self, $(_: $a),*) -> $r { Ok($v) })* };
}

pub fn j(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}
fn de<T: DeserializeOwned>(s: &str) -> T {
    serde_json::from_str(s).unwrap()
}
fn js<T: DeserializeOwned>(b: &[u8]) -> T {
    serde_json::from_slice(b).unwrap()
}
pub fn to_j<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap()
}

pub fn assert_subset(actual: &Value, expected: &Value) {
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => e
            .iter()
            .for_each(|(k, ev)| assert_subset(a.get(k).unwrap_or(&Value::Null), ev)),
        (Value::Array(a), Value::Array(e)) => {
            assert!(
                a.len() >= e.len(),
                "array too short: {actual} vs {expected}"
            );
            a.iter().zip(e).for_each(|(av, ev)| assert_subset(av, ev));
        }
        _ => assert_eq!(actual, expected),
    }
}

pub fn http_get_raw(addr: SocketAddr, path: &str) -> Result<(u16, String)> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = String::new();
    s.read_to_string(&mut raw)?;
    let st = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    Ok((
        st,
        raw.split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.into()),
    ))
}

pub fn json_http(st: u16, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(st)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

pub struct MemCatalog(pub Mutex<Vec<Container>>);
impl MemCatalog {
    pub fn ctr(kind: CK, name: &str, dataset: u64, slot: u32) -> Container {
        Container {
            kind,
            id: name.into(),
            name: name.into(),
            dataset,
            slot,
            revision: 1,
            read_only: false,
            creation_token: None,
        }
    }
}
impl Default for MemCatalog {
    fn default() -> Self {
        Self(Mutex::new(vec![Self::ctr(CK::Bucket, "photos", 10, 1)]))
    }
}
impl Directory for MemCatalog {
    fn containers(&self, kind: CK) -> Result<Vec<Container>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.kind == kind)
            .cloned()
            .collect())
    }
    fn create(&self, r: Create) -> Result<Container> {
        let mut g = self.0.lock().unwrap();
        let c = Container {
            kind: r.kind,
            id: r.name.clone(),
            name: r.name,
            dataset: 100 + g.len() as u64,
            slot: g.len() as u32 + 1,
            revision: 1,
            read_only: r.read_only,
            creation_token: None,
        };
        g.push(c.clone());
        Ok(c)
    }
    fn delete(&self, kind: CK, id: &str, _: u64) -> Result<()> {
        let mut g = self.0.lock().unwrap();
        let n = g.len();
        g.retain(|c| !(c.kind == kind && (c.id == id || c.name == id)));
        (g.len() != n).then_some(()).ok_or(Error::NotFound)
    }
    fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

pub struct MockAgent {
    pub rpc_addr: Mutex<String>,
    pub metrics_addr: Option<String>,
    pub table_telemetry: Option<TableTelemetrySummary>,
    pub node_state: Mutex<NodeState>,
    pub gc_runs: AtomicU64,
    pub reconcile_calls: AtomicU64,
    pub step_down_calls: AtomicU64,
    pub promote_calls: AtomicU64,
}
impl MockAgent {
    pub fn new(metrics_addr: Option<String>) -> Self {
        Self::with_table_telemetry(metrics_addr, None)
    }
    pub fn with_table_telemetry(
        metrics_addr: Option<String>,
        table_telemetry: Option<TableTelemetrySummary>,
    ) -> Self {
        Self {
            rpc_addr: Mutex::new("127.0.0.1:7000".into()),
            metrics_addr,
            table_telemetry,
            node_state: Mutex::new(NodeState::Active),
            gc_runs: 0.into(),
            reconcile_calls: 0.into(),
            step_down_calls: 0.into(),
            promote_calls: 0.into(),
        }
    }
}
impl AgentAdmin for MockAgent {
    fn status(&self) -> Result<AgentStatus> {
        Ok(self.telemetry()?.status)
    }
    fn telemetry(&self) -> Result<AgentTelemetry> {
        let gc = self.gc_runs.load(Ordering::Relaxed);
        let mut status: AgentStatus = de(
            r#"{"replica_id":"01010101010101010101010101010101","pool_id":"44444444444444444444444444444444","node_id":"agent-mock-1","rack":"rack-a","node_state":"active","role":"primary","group_id":"44444444444444444444444444444444","last_term":4,"last_order":120,"committed_order":120,"applied_order":118,"generation":9,"uptime_secs":300,"version":"0.1.0","rpc_addr":"127.0.0.1:7000","metrics_addr":null,"in_flight_maintenance":[],"disk":{"capacity_bytes":104857600,"committed_bytes":92274688,"reusable_bytes":20971520,"unallocated_bytes":12582912,"append_only":false,"oldest_pinned_snapshot_age_secs":2000,"pending_free_segments":4,"gc_runs_total":0,"gc_reclaimed_bytes_total":0,"gc_adaptive_threshold_percent":85},"memory":{"budget_bytes":33554432,"used_bytes":4194304,"peak_bytes":8388608,"cache_bytes":2097152,"rss_bytes":16777216,"s3_fifo_small_entries":0,"s3_fifo_main_entries":0,"s3_fifo_ghost_entries":0,"s3_fifo_hits_total":95,"s3_fifo_misses_total":5,"s3_fifo_promotions_total":0,"elastic_reclaims_total":0,"elastic_reclaimed_bytes_total":0,"memory_denials_total":0},"replication":{"group":"44444444444444444444444444444444","replica":"01010101010101010101010101010101","role":"primary","term":4,"committed_order":120,"applied_order":118,"fenced":false,"local_shards":6,"local_shard_bytes":2097152,"stripe_manifests":3,"peers":[{"replica":"02020202020202020202020202020202","node":"agent-phase6-2","reachable":false,"durable_order":110},{"replica":"03030303030303030303030303030303","node":"agent-phase6-3","reachable":false,"durable_order":115}],"last_reconcile":{"stripes_scanned":3,"stripes_healthy":2,"stripes_degraded":1,"stripes_unrecoverable":0,"stripes_repaired":0,"shards_repaired":0,"corrupt_shards_healed":0,"bytes_repaired":0,"brake_triggered":{"reason":"cluster_unhealthy_ratio_exceeded","unhealthy_nodes":2,"total_nodes":3,"limit_bps":3334}},"auto_seal":{"sealed_segments_total":5,"sealed_bytes_total":167772160,"skipped_insufficient_domains_total":1,"errors_total":0,"last_seal_unix_ms":1700000500000},"orphan_gc":{"pending_deletes":2,"deleted_remote_shards_total":4,"deleted_local_orphans_total":1,"reclaimed_shard_bytes_total":8388608,"reverse_scrub_runs_total":3}},"activity":{"transactions":0,"journal_appends":0,"journal_waiters":0,"read_views":0,"write_waiters":0,"draining":false}}"#,
        );
        status.node_state = *self.node_state.lock().unwrap();
        status.rpc_addr = self.rpc_addr.lock().unwrap().clone();
        status.metrics_addr = self.metrics_addr.clone();
        status.disk.gc_runs_total = gc;
        status.disk.gc_reclaimed_bytes_total = gc * (4 << 20);
        Ok(AgentTelemetry {
            io_counter_epoch: contracts::agent::IoCounterEpoch([1; 16]),
            status,
            io: Default::default(),
            devices: de(
                r#"[{"id":0,"uuid":"abababababababababababababababab","path":"/var/lib/gamja/pool.img","error":null,"kind":"image","state":"ready","capacity_bytes":67108864,"observed_capacity_bytes":67108864,"committed_bytes":8388608,"pending_bytes":0,"logical_sector_bytes":4096,"physical_sector_bytes":4096}]"#,
            ),
            table: self.table_telemetry.clone(),
        })
    }
    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        Ok(self.telemetry()?.status.replication)
    }
    fn trigger_online_gc(&self, r: OnlineGcRequest) -> Result<OnlineGcReport> {
        r.validate()?;
        let n = self.gc_runs.fetch_add(1, Ordering::Relaxed) + 1;
        Ok(OnlineGcReport {
            ran: !r.dry_run,
            generation: 4 + n,
            free_segments: 1,
            retained_segments: 0,
            reclaimed_bytes: 4 << 20,
            detail: "ok".into(),
        })
    }
    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.reconcile_calls.fetch_add(1, Ordering::Relaxed);
        Ok(ReconcileReport {
            stripes_scanned: 3,
            stripes_healthy: 3,
            ..Default::default()
        })
    }
    fn set_node_state(&self, r: NodeStateRequest) -> Result<NodeState> {
        r.validate()?;
        *self.node_state.lock().unwrap() = r.state;
        Ok(r.state)
    }
    fn planned_step_down(&self, r: StepDownRequest) -> Result<StepDownReply> {
        self.step_down_calls.fetch_add(1, Ordering::Relaxed);
        Ok(StepDownReply {
            fenced_term: r.expected_term,
            final_order: 120,
        })
    }
    fn promote_term(&self, r: PromoteTermRequest) -> Result<PromoteTermReply> {
        self.promote_calls.fetch_add(1, Ordering::Relaxed);
        Ok(PromoteTermReply {
            term: r.new_term,
            leader: ReplicaId([1; 16]),
            durable_order: r.min_required_order,
        })
    }
    ret_stub! {
        fn seal_segment(SealSegmentRequest) -> Result<SealSegmentReport> = Default::default();
        fn analyze_capacity() -> Result<CapacityAnalysisDto> = Default::default();
        fn device_op(DeviceOpRequest) -> Result<DeviceOpOutcome> = DeviceOpOutcome { detail: "ok".into(), analysis: None, submitted: false };
    }
}

#[derive(Default)]
pub struct TableState {
    pub next_id: u64,
    pub by_name: BTreeMap<String, TableSchema>,
    pub by_id: BTreeMap<u64, TableSchema>,
    pub items: BTreeMap<u64, BTreeMap<String, Item>>,
    pub branch_overlays: BTreeMap<(String, u64), BTreeMap<String, Option<Item>>>,
    pub compactions: Vec<CompactVectorsReq>,
}

pub struct MockBranchState {
    next_gen: u64,
    branches: BTreeMap<String, contracts::branch::BranchRef>,
    block_volumes: BTreeMap<String, contracts::block::BlockVolumeInfo>,
    timestamps: BTreeMap<u64, u64>,
    table_state: Arc<Mutex<TableState>>,
}

type StackList = dyn Fn(
        contracts::branch_stack::StackAuthContext,
        contracts::branch_stack::ListStackReq,
    ) -> contracts::branch_stack::StackBranchResult<
        contracts::branch_stack::Page<contracts::branch_stack::StackRef>,
    > + Send
    + Sync;

pub struct MockBranchStateHandler {
    stacks: Mutex<BTreeMap<String, contracts::branch_stack::StackRef>>,
    pub stack_list: Mutex<Option<Box<StackList>>>,
    inner: Mutex<MockBranchState>,
    pub stack_calls: AtomicU64,
}

impl MockBranchStateHandler {
    pub fn new(table_state: Arc<Mutex<TableState>>) -> Self {
        let mut timestamps = BTreeMap::new();
        timestamps.insert(1_700_000_000_000, 1);
        Self {
            stack_calls: AtomicU64::new(0),
            stacks: Mutex::default(),
            stack_list: Mutex::new(None),
            inner: Mutex::new(MockBranchState {
                next_gen: 1,
                branches: BTreeMap::new(),
                block_volumes: BTreeMap::new(),
                timestamps,
                table_state,
            }),
        }
    }

    pub fn seed_block_volume(&self, info: contracts::block::BlockVolumeInfo) {
        self.inner
            .lock()
            .unwrap()
            .block_volumes
            .insert(info.volume_id.clone(), info);
    }

    pub fn set_block_volume_status(
        &self,
        volume_id: &str,
        status: contracts::block::BlockVolumeStatus,
    ) {
        if let Some(v) = self.inner.lock().unwrap().block_volumes.get_mut(volume_id) {
            v.status = status;
        }
    }
}

impl MockBranchStateHandler {
    pub fn handle_branch(&self, req: BranchRpcReq) -> Result<BranchRpcResp> {
        use contracts::branch::*;
        let mut g = self.inner.lock().unwrap();
        match req {
            BranchRpcReq::ListBranches { scope } => {
                let list: Vec<BranchRef> = match scope {
                    Some(scope) => g
                        .branches
                        .values()
                        .filter(|b| b.scope == scope)
                        .cloned()
                        .collect(),
                    None => g.branches.values().cloned().collect(),
                };
                Ok(BranchRpcResp::Branches(list))
            }
            BranchRpcReq::GetBranch(id) => {
                if id.is_main() {
                    return Ok(BranchRpcResp::Branch(Some(BranchRef {
                        branch_id: BranchId::main(),
                        parent_branch: None,
                        scope: BranchScope::Namespace("main".into()),
                        base_generation: g.next_gen,
                        base_timestamp_ms: 0,
                        created_at_ms: 0,
                        overlay_key_count: 0,
                        status: BranchStatus::Active,
                        owner: None,
                    })));
                }
                Ok(BranchRpcResp::Branch(g.branches.get(id.as_str()).cloned()))
            }
            BranchRpcReq::ResolveAsOf(pt) => {
                let gen_num = match pt {
                    AsOfPoint::Latest => g.next_gen,
                    AsOfPoint::Generation(v) if v <= g.next_gen => v,
                    AsOfPoint::TimestampMs(ts) => g
                        .timestamps
                        .range(..=ts)
                        .next_back()
                        .map(|(_, v)| *v)
                        .ok_or(Error::NotFound)?,
                    _ => return Err(Error::NotFound),
                };
                Ok(BranchRpcResp::ResolvedGen(gen_num))
            }
            BranchRpcReq::CreateBranch(req) => {
                req.validate()?;
                if g.branches.contains_key(req.branch_id.as_str()) {
                    return Err(Error::Conflict("branch already exists".into()));
                }
                let base_gen = g.next_gen;
                g.next_gen += 1;
                let now = 1_700_000_000_000 + g.next_gen;
                let next_gen = g.next_gen;
                g.timestamps.insert(now, next_gen);
                let b = BranchRef {
                    branch_id: req.branch_id.clone(),
                    parent_branch: req.parent_branch,
                    scope: req.scope,
                    base_generation: base_gen,
                    base_timestamp_ms: now,
                    created_at_ms: now,
                    overlay_key_count: 0,
                    status: BranchStatus::Active,
                    owner: req.owner,
                };
                g.branches
                    .insert(req.branch_id.as_str().to_owned(), b.clone());
                Ok(BranchRpcResp::CreatedBranch(b))
            }
            BranchRpcReq::DiffBranches(req) => {
                req.validate()?;
                if !req.source_branch.is_main()
                    && !g.branches.contains_key(req.source_branch.as_str())
                {
                    return Err(Error::NotFound);
                }
                let ts = g.table_state.lock().unwrap();
                let mut entries = Vec::new();
                for ((br, tid), map) in &ts.branch_overlays {
                    if br == req.source_branch.as_str() {
                        for (k, v) in map {
                            let mut pk = contracts::table::Item::new();
                            pk.insert(
                                "pk".to_owned(),
                                contracts::table::AttributeValue::S(k.clone()),
                            );
                            entries.push(BranchDiffEntry {
                                service: contracts::branch::MemberService::Table,
                                key: contracts::branch::DiffKey::Table {
                                    table: format!("table-{tid}"),
                                    pk,
                                },
                                change: if v.is_some() {
                                    BranchDiffKind::Modified
                                } else {
                                    BranchDiffKind::Deleted
                                },
                                base_etag: None,
                                branch_etag: None,
                                main_etag: None,
                            });
                        }
                    }
                }
                Ok(BranchRpcResp::Diff(contracts::branch::DiffPage {
                    entries,
                    next_cursor: None,
                }))
            }
            BranchRpcReq::MergeBranch(req) => {
                req.validate()?;
                let src = g
                    .branches
                    .get_mut(req.source_branch.as_str())
                    .ok_or(Error::NotFound)?;
                src.status = BranchStatus::Merged;
                let mut applied = 0u64;
                if req.target_branch.is_main() {
                    let mut ts = g.table_state.lock().unwrap();
                    let matching: Vec<(String, u64)> = ts
                        .branch_overlays
                        .keys()
                        .filter(|(b, _)| b == req.source_branch.as_str())
                        .cloned()
                        .collect();
                    for k_ov in matching {
                        if let Some(ov) = ts.branch_overlays.remove(&k_ov) {
                            let main_tbl = ts.items.entry(k_ov.1).or_default();
                            for (rk, opt_item) in ov {
                                match opt_item {
                                    Some(it) => {
                                        main_tbl.insert(rk, it);
                                        applied += 1;
                                    }
                                    None => {
                                        main_tbl.remove(&rk);
                                        applied += 1;
                                    }
                                }
                            }
                        }
                    }
                }
                g.next_gen += 1;
                Ok(BranchRpcResp::Merge(MergeReport {
                    merge_id: req.merge_id.unwrap_or_else(|| "mock-merge".to_owned()),
                    source_branch: req.source_branch,
                    target_branch: req.target_branch,
                    strategy: req.strategy,
                    applied,
                    skipped: 0,
                    conflicts: Vec::new(),
                    committed_generation: Some(g.next_gen),
                    merged_at_ms: 1_700_000_000_000 + g.next_gen,
                }))
            }
            BranchRpcReq::DeleteBranch(req) => {
                req.validate()?;
                g.branches
                    .remove(req.branch_id.as_str())
                    .ok_or(Error::NotFound)?;
                Ok(BranchRpcResp::Unit)
            }
            BranchRpcReq::ListBlockVolumes => Ok(BranchRpcResp::BlockVolumes(
                g.block_volumes.values().cloned().collect(),
            )),
            BranchRpcReq::GetBlockVolume(vid) => Ok(BranchRpcResp::BlockVolume(
                g.block_volumes.get(&vid.to_hex()).cloned(),
            )),
            BranchRpcReq::CreateBlockSnapshot(req) => {
                let vid = req.source_volume.to_hex();
                let vol = g.block_volumes.get(&vid).cloned().ok_or(Error::NotFound)?;
                let name = req
                    .branch_name
                    .clone()
                    .ok_or_else(|| Error::InvalidArgument("missing branch_name".into()))?;
                let bid = BranchId::parse(&name)?;
                if g.branches.contains_key(bid.as_str()) {
                    return Err(Error::Conflict("branch already exists".into()));
                }
                let base_gen = g.next_gen;
                g.next_gen += 1;
                let now = 1_700_000_000_000 + g.next_gen;
                g.branches.insert(
                    bid.as_str().to_owned(),
                    BranchRef {
                        branch_id: bid.clone(),
                        parent_branch: None,
                        scope: BranchScope::Volume(vid),
                        base_generation: base_gen,
                        base_timestamp_ms: now,
                        created_at_ms: now,
                        overlay_key_count: 0,
                        status: BranchStatus::Active,
                        owner: None,
                    },
                );
                Ok(BranchRpcResp::BlockSnapshot(
                    contracts::block::BlockBranchCloneResp {
                        branch_id: bid.as_str().to_owned(),
                        base_generation: base_gen,
                        bytes: vol.capacity_bytes,
                        branch_name: req.branch_name,
                        as_of_ms: req.as_of_ms,
                    },
                ))
            }
            BranchRpcReq::RestoreBlockSnapshot(req) => {
                let vol = g
                    .block_volumes
                    .get(&req.volume_id)
                    .cloned()
                    .ok_or(Error::NotFound)?;
                if vol.status != contracts::block::BlockVolumeStatus::Detached {
                    return Err(Error::Conflict(
                        "cannot restore snapshot onto an attached block volume; detach volume first"
                            .into(),
                    ));
                }
                let b = g.branches.get(&req.branch_id).ok_or(Error::NotFound)?;
                if b.scope != BranchScope::Volume(req.volume_id.clone()) {
                    return Err(Error::InvalidArgument(
                        "snapshot branch does not belong to target block volume".into(),
                    ));
                }
                g.next_gen += 1;
                Ok(BranchRpcResp::BlockRestore(
                    contracts::block::BlockVolumeRestoreResp {
                        volume_id: req.volume_id,
                        branch_id: req.branch_id,
                        shard: vol.shard,
                        restored_sectors: 1,
                        deleted_sectors: 0,
                        committed_generation: g.next_gen,
                        restored_at_ms: 1_700_000_000_000 + g.next_gen,
                    },
                ))
            }
        }
    }
}

pub struct MockProjectionStateHandler {
    branches: Arc<MockBranchStateHandler>,
    projections: Mutex<BTreeMap<String, contracts::projection::ProjectionRef>>,
}

impl ProjectionRpcHandler for MockProjectionStateHandler {
    fn handle(&self, req: ProjectionRpcReq) -> Result<ProjectionRpcResp> {
        use contracts::projection::*;
        match req {
            ProjectionRpcReq::List => {
                let g = self.projections.lock().unwrap();
                Ok(ProjectionRpcResp::List(g.values().cloned().collect()))
            }
            ProjectionRpcReq::Get(id) => {
                let g = self.projections.lock().unwrap();
                Ok(ProjectionRpcResp::Get(g.get(id.as_str()).cloned()))
            }
            ProjectionRpcReq::Origin(id) => {
                use contracts::{
                    projection_rpc::ProjectionOrigin,
                    replication::{AuthorityTerm, ReplicaGroupId},
                    table::decision::{BranchPlacement, DecisionAuthority},
                };
                let branch = self
                    .branches
                    .inner
                    .lock()
                    .unwrap()
                    .branches
                    .get(id.as_str())
                    .cloned();
                Ok(ProjectionRpcResp::Origin(branch.map(|branch| {
                    Box::new(ProjectionOrigin {
                        branch,
                        incarnation: 1,
                        placement: BranchPlacement {
                            participant: DecisionAuthority {
                                group: ReplicaGroupId([1; 16]),
                                term: AuthorityTerm(1),
                            },
                            shard: 0,
                            epoch: 1,
                            revision: 1,
                        },
                    })
                })))
            }
            ProjectionRpcReq::Inspect(id) => Ok(ProjectionRpcResp::Inspect(
                self.projections
                    .lock()
                    .unwrap()
                    .get(id.as_str())
                    .cloned()
                    .map(|projection| {
                        Box::new(contracts::projection_rpc::MountedProjection {
                            projection,
                            incarnation: 1,
                        })
                    }),
            )),
            ProjectionRpcReq::Create(req) | ProjectionRpcReq::CreateOverlay(req, _) => {
                req.validate()?;
                let mut g = self.projections.lock().unwrap();
                if g.contains_key(req.spec.projection_id.as_str()) {
                    return Err(Error::Conflict("projection already exists".into()));
                }
                let pref = ProjectionRef {
                    projection_id: req.spec.projection_id.clone(),
                    export_path: req.spec.export_path,
                    source: req.spec.source,
                    mode: req.spec.mode,
                    rbac: req.spec.rbac,
                    file_count: req.spec.entries.len() as u64,
                    dir_count: 1,
                    total_bytes: req.spec.entries.iter().map(|e| e.size_bytes).sum(),
                    copied_bytes: 0,
                    created_at_ms: 1_700_000_000_000,
                };
                g.insert(pref.projection_id.as_str().to_owned(), pref.clone());
                Ok(ProjectionRpcResp::Create(pref))
            }
            ProjectionRpcReq::DeleteBound(_, n) if n != 1 => Err(Error::Unauthorized),
            ProjectionRpcReq::Delete(_) => Err(Error::conflict("missing incarnation")),
            ProjectionRpcReq::DeleteBound(req, _) => self
                .projections
                .lock()
                .unwrap()
                .remove(req.projection_id.as_str())
                .map(|_| ProjectionRpcResp::Unit)
                .ok_or(Error::NotFound),
        }
    }
}

#[path = "../../src/autorag_ops/fixture.rs"]
mod autorag_fixture;
#[derive(Default)]
pub struct MockAutoRagStateHandler {
    records: Mutex<BTreeMap<String, contracts::auto_rag::AutoRagStatusReply>>,
}

fn autorag_extension() -> AutoRagRpcExtension {
    AutoRagRpcExtension::new(Arc::new(MockAutoRagStateHandler::default()))
}

impl AutoRagRpcHandler for MockAutoRagStateHandler {
    fn handle(&self, req: AutoRagRpcReq) -> Result<AutoRagRpcResp> {
        use contracts::auto_rag::{rpc::AutoRagDlqReplayReport, *};
        match req {
            AutoRagRpcReq::Provider {
                request: contracts::embedding::ProviderRequest::GetEmbeddingProvider { provider_id },
                ..
            } if provider_id == "offline" => Ok(AutoRagRpcResp::Providers(vec![
                contracts::embedding::EmbeddingProviderSpec::deterministic("offline", 4, 42),
            ])),
            AutoRagRpcReq::Provider { .. } => Err(Error::NotFound),
            AutoRagRpcReq::Mutate { policy_id, change } => autorag_fixture::mutate_fixture(
                &mut self.records.lock().unwrap(),
                &policy_id,
                change,
            ),
            AutoRagRpcReq::ListPolicies => {
                let g = self.records.lock().unwrap();
                Ok(AutoRagRpcResp::Policies(
                    g.values().map(|r| r.policy.clone()).collect(),
                ))
            }
            AutoRagRpcReq::GetStatus { policy_id } => {
                validate_policy_id(&policy_id)?;
                let g = self.records.lock().unwrap();
                Ok(AutoRagRpcResp::Status(g.get(&policy_id).map(|r| {
                    Box::new(AutoRagStatusReply {
                        policy: r.policy.clone(),
                        stats: r.stats.clone(),
                        dlq_entries: r.dlq_entries.clone(),
                        dlq_next_cursor: None,
                    })
                })))
            }
            AutoRagRpcReq::GetStatuses { policy_ids } => {
                let records = self.records.lock().unwrap();
                let statuses = policy_ids
                    .iter()
                    .map(|id| {
                        validate_policy_id(id)?;
                        Ok(records.get(id).cloned().map(Box::new))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(AutoRagRpcResp::Statuses(statuses))
            }
            req @ (AutoRagRpcReq::ListAllDlq { .. } | AutoRagRpcReq::ListPolicyDlq { .. }) => {
                let (policy_id, limit, after) = match req {
                    AutoRagRpcReq::ListAllDlq { limit, after } => (None, limit, after),
                    AutoRagRpcReq::ListPolicyDlq {
                        policy_id,
                        limit,
                        after,
                    } => (Some(policy_id), limit, after),
                    _ => unreachable!(),
                };
                let g = self.records.lock().unwrap();
                let policy = policy_id
                    .as_ref()
                    .map(|id| {
                        g.get(id)
                            .map(|record| (&record.policy).into())
                            .ok_or(Error::NotFound)
                    })
                    .transpose()?;
                let limit = limit.unwrap_or(DLQ_PAGE_SIZE);
                let mut entries: Vec<_> = g
                    .values()
                    .filter(|record| {
                        policy_id
                            .as_ref()
                            .is_none_or(|id| *id == record.policy.policy_id)
                    })
                    .flat_map(|record| &record.dlq_entries)
                    .filter(|entry| {
                        after
                            .as_deref()
                            .is_none_or(|cursor| entry.cursor().as_str() > cursor)
                    })
                    .collect();
                entries.sort_by_cached_key(|entry| entry.cursor());
                let has_more = entries.len() > limit;
                entries.truncate(limit);
                let next_cursor = entries
                    .last()
                    .filter(|_| has_more)
                    .map(|entry| entry.cursor());
                let page = AutoRagDlqPage {
                    entries: entries.into_iter().cloned().collect(),
                    next_cursor,
                };
                Ok(match policy {
                    Some(policy) => {
                        AutoRagRpcResp::PolicyDlq(AutoRagPolicyDlqPage { policy, page })
                    }
                    None => AutoRagRpcResp::Dlq(page),
                })
            }
            AutoRagRpcReq::QueueStats => Ok(AutoRagRpcResp::QueueStats(Default::default())),
            AutoRagRpcReq::UpsertPolicy(mut next)
            | AutoRagRpcReq::EnsureTableAndUpsertPolicy {
                policy: mut next, ..
            } => {
                validate_policy_id(&next.policy_id)?;
                let pid = next.policy_id.clone();
                let mut g = self.records.lock().unwrap();
                let (stats, dlq_entries) = if let Some(prev) = g.get(&pid) {
                    next.created_at_ms = prev.policy.created_at_ms;
                    (prev.stats.clone(), prev.dlq_entries.clone())
                } else {
                    (
                        AutoRagStats {
                            policy_id: pid.clone(),
                            ..Default::default()
                        },
                        Vec::new(),
                    )
                };
                next.validate()?;
                g.insert(
                    pid,
                    AutoRagStatusReply {
                        policy: next,
                        stats,
                        dlq_entries,
                        dlq_next_cursor: None,
                    },
                );
                Ok(AutoRagRpcResp::Unit)
            }
            AutoRagRpcReq::DeletePolicy { policy_id } => {
                validate_policy_id(&policy_id)?;
                self.records
                    .lock()
                    .unwrap()
                    .remove(&policy_id)
                    .map(|_| AutoRagRpcResp::Unit)
                    .ok_or(Error::NotFound)
            }
            AutoRagRpcReq::EnqueueEvent { .. } => Ok(AutoRagRpcResp::Unit),
            AutoRagRpcReq::ReplayDlq {
                policy_id,
                entry_id,
                limit,
            } => {
                let pid =
                    policy_id.ok_or_else(|| Error::InvalidArgument("policy_id required".into()))?;
                validate_policy_id(&pid)?;
                let mut g = self.records.lock().unwrap();
                let rec = g.get_mut(&pid).ok_or(Error::NotFound)?;
                if let Some(eid) = entry_id.as_deref()
                    && !rec.dlq_entries.iter().any(|e| e.entry_id == eid)
                {
                    return Err(Error::NotFound);
                }
                let target_ids: Vec<String> = rec
                    .dlq_entries
                    .iter()
                    .filter(|e| entry_id.as_deref().is_none_or(|eid| e.entry_id == eid))
                    .take(limit)
                    .map(|e| e.entry_id.clone())
                    .collect();
                rec.dlq_entries
                    .retain(|e| !target_ids.iter().any(|tid| tid == &e.entry_id));
                rec.stats.dlq_count = rec.dlq_entries.len() as u64;
                let count = target_ids.len();
                Ok(AutoRagRpcResp::ReplayReport(AutoRagDlqReplayReport {
                    attempted: count,
                    recovered: count,
                    still_failing: 0,
                    replayed_ids: target_ids,
                }))
            }
            AutoRagRpcReq::DrainNow => Ok(AutoRagRpcResp::Drained(0)),
            AutoRagRpcReq::PutBucketAutoIndex(_)
            | AutoRagRpcReq::GetBucketAutoIndex { .. }
            | AutoRagRpcReq::ReconcileBucketAutoIndex { .. }
            | AutoRagRpcReq::DeleteBucketAutoIndex { .. } => Err(Error::InvalidArgument(
                "bucket auto-index mock not configured".into(),
            )),
        }
    }
}

pub struct MockBranchTableHandler {
    state: Arc<Mutex<TableState>>,
}

impl MockBranchTableHandler {
    pub fn new(state: Arc<Mutex<TableState>>) -> Self {
        Self { state }
    }

    fn merged_items(g: &TableState, tid: u64, branch: Option<&str>) -> BTreeMap<String, Item> {
        let mut out = g.items.get(&tid).cloned().unwrap_or_default();
        if let Some(br) = branch
            && let Some(ov) = g.branch_overlays.get(&(br.to_owned(), tid))
        {
            for (k, v) in ov {
                match v {
                    Some(it) => {
                        out.insert(k.clone(), it.clone());
                    }
                    None => {
                        out.remove(k);
                    }
                }
            }
        }
        out
    }

    pub fn handle_table_branch(&self, req: BranchTableRpcReq) -> Result<BranchTableRpcResp> {
        let mut g = self.state.lock().unwrap();
        let resp = match req {
            BranchTableRpcReq::PutItem { req, ctx } => {
                if ctx.as_of_ms.is_some() {
                    BranchTableRpcResp::Err(BranchRpcError::from_model(&Error::InvalidArgument(
                        "cannot mutate historical as_of_ms".into(),
                    )))
                } else {
                    let s = match g.by_id.get(&req.table_id.0) {
                        Some(s) => s.clone(),
                        None => {
                            return Ok(BranchTableRpcResp::Err(BranchRpcError::from_model(
                                &Error::NotFound,
                            )));
                        }
                    };
                    let rk = rk_item(&s, &req.item);
                    let br = ctx.branch_name.unwrap_or_else(|| "main".into());
                    g.branch_overlays
                        .entry((br, req.table_id.0))
                        .or_default()
                        .insert(rk, Some(req.item));
                    BranchTableRpcResp::PutItem(PutItemResp { attributes: None })
                }
            }
            BranchTableRpcReq::GetItem { req, ctx } => {
                let merged = Self::merged_items(&g, req.table_id.0, ctx.branch_name.as_deref());
                BranchTableRpcResp::GetItem(GetItemResp {
                    item: merged.get(&rk_tk(&req.key)).cloned(),
                })
            }
            BranchTableRpcReq::UpdateItem { req, ctx } => {
                if ctx.as_of_ms.is_some() {
                    BranchTableRpcResp::Err(BranchRpcError::from_model(&Error::InvalidArgument(
                        "cannot mutate historical as_of_ms".into(),
                    )))
                } else {
                    let rk = rk_tk(&req.key);
                    let mut cur =
                        Self::merged_items(&g, req.table_id.0, ctx.branch_name.as_deref())
                            .remove(&rk)
                            .unwrap_or_default();
                    apply_mock_patch(&mut cur, &req.update);
                    let br = ctx.branch_name.unwrap_or_else(|| "main".into());
                    g.branch_overlays
                        .entry((br, req.table_id.0))
                        .or_default()
                        .insert(rk, Some(cur.clone()));
                    BranchTableRpcResp::UpdateItem(UpdateItemResp {
                        attributes: Some(cur),
                    })
                }
            }
            BranchTableRpcReq::DeleteItem { req, ctx } => {
                if ctx.as_of_ms.is_some() {
                    BranchTableRpcResp::Err(BranchRpcError::from_model(&Error::InvalidArgument(
                        "cannot mutate historical as_of_ms".into(),
                    )))
                } else {
                    let br = ctx.branch_name.unwrap_or_else(|| "main".into());
                    g.branch_overlays
                        .entry((br, req.table_id.0))
                        .or_default()
                        .insert(rk_tk(&req.key), None);
                    BranchTableRpcResp::DeleteItem(DeleteItemResp { attributes: None })
                }
            }
            BranchTableRpcReq::Query { req, ctx } => {
                let merged = Self::merged_items(&g, req.table_id.0, ctx.branch_name.as_deref());
                let pk_val = req.key_condition.expr_attr_values.get(":pk");
                let pk_name = req.key_condition.expr_attr_names.get("#pk");
                let items: Vec<Item> = merged
                    .into_values()
                    .filter(|it| match (pk_name, pk_val) {
                        (Some(n), Some(v)) => it.get(n) == Some(v),
                        _ => true,
                    })
                    .take(req.limit)
                    .collect();
                let scanned_count = items.len();
                BranchTableRpcResp::Query(QueryResp {
                    items,
                    scanned_count,
                    last_evaluated_key: None,
                })
            }
            BranchTableRpcReq::Scan { req, ctx } => {
                let merged = Self::merged_items(&g, req.table_id.0, ctx.branch_name.as_deref());
                let items: Vec<Item> = merged.into_values().take(req.limit).collect();
                let scanned_count = items.len();
                BranchTableRpcResp::Scan(ScanResp {
                    items,
                    scanned_count,
                    last_evaluated_key: None,
                })
            }
            _ => BranchTableRpcResp::Err(BranchRpcError::from_model(&Error::InvalidArgument(
                "unsupported mock branch op".into(),
            ))),
        };
        Ok(resp)
    }
}

pub struct MockBranchAndTableHandler {
    pub branch: Arc<MockBranchStateHandler>,
    pub table: Arc<MockBranchTableHandler>,
}

impl BranchRpcHandler for MockBranchAndTableHandler {
    fn handle_branch(&self, req: BranchRpcReq) -> Result<BranchRpcResp> {
        self.branch.handle_branch(req)
    }
    fn handle_table_branch(&self, req: BranchTableRpcReq) -> Result<BranchTableRpcResp> {
        self.table.handle_table_branch(req)
    }
    fn handle_stack_branch(
        &self,
        req: contracts::branch_rpc::StackBranchRpcReq,
    ) -> Result<contracts::branch_rpc::StackBranchRpcResp> {
        use contracts::{
            branch::{BranchScope, CreateBranchReq},
            branch_rpc::{StackBranchRpcReq, StackBranchRpcResp},
            branch_stack::{
                StackBranchError, StackMember, StackRef, StackState, generate_stack_ulid,
                stack_arn, stack_member_branch_id,
            },
        };

        self.branch.stack_calls.fetch_add(1, Ordering::SeqCst);
        if let StackBranchRpcReq::List { ctx, req } = req {
            let handler = self.branch.stack_list.lock().unwrap();
            return Ok(StackBranchRpcResp::Page(handler
                .as_ref()
                .ok_or(Error::NotFound)?(
                ctx, req
            )));
        }
        use contracts::{
            branch::{DiffImage, DiffImages, MergeBranchReq},
            branch_stack::{MergePreview, Promote, StackDiffPage},
        };
        let lookup = |name: &str| {
            self.branch
                .stacks
                .lock()
                .unwrap()
                .get(name)
                .cloned()
                .ok_or(Error::NotFound)
        };
        match req {
            StackBranchRpcReq::Get { name, .. } => {
                return Ok(StackBranchRpcResp::Stack(Ok(lookup(&name)?)));
            }
            StackBranchRpcReq::Preview(a) => {
                let (_, scope, _) = a.into_parts();
                return Ok(StackBranchRpcResp::Preview(Ok(MergePreview {
                    stack_id: lookup(&scope.name)?.stack_id,
                    strategy: Promote::request().strategy,
                    eligible: true,
                    conflict_count: 0,
                    conflicts: vec![],
                })));
            }
            StackBranchRpcReq::Diff(a) => {
                let (_, scope, request) = a.into_parts();
                let member = lookup(&scope.name)?.members[request.member as usize].clone();
                let state = self.branch.inner.lock().unwrap();
                let tables = state.table_state.lock().unwrap();
                let table = tables
                    .by_name
                    .get(&member.resource)
                    .ok_or(Error::NotFound)?;
                let mut page = contracts::branch::DiffPage::default();
                let mut details = Vec::new();
                for (key, row) in tables
                    .branch_overlays
                    .get(&(member.branch_id.as_str().to_owned(), table.id.0))
                    .into_iter()
                    .flatten()
                {
                    let Some(item) = row else { continue };
                    let main = tables.items[&table.id.0]
                        .get(key)
                        .cloned()
                        .map_or(DiffImage::Absent, DiffImage::Table);
                    details.push(DiffImages {
                        base: main.clone(),
                        main,
                        branch: DiffImage::Table(item.clone()),
                    });
                    page.entries.push(contracts::branch::BranchDiffEntry {
                        service: member.service,
                        key: contracts::branch::DiffKey::Table {
                            table: member.resource.clone(),
                            pk: item
                                .iter()
                                .filter(|(k, _)| matches!(k.as_str(), "pk" | "sk"))
                                .map(|(k, v)| (k.clone(), v.clone()))
                                .collect(),
                        },
                        change: contracts::branch::BranchDiffKind::Modified,
                        base_etag: None,
                        main_etag: None,
                        branch_etag: None,
                    });
                }
                return Ok(StackBranchRpcResp::Diff(Ok(StackDiffPage {
                    member,
                    page,
                    details: request.detail.then_some(details),
                    next: None,
                })));
            }
            StackBranchRpcReq::Promote(a) => {
                let (_, scope, _) = a.into_parts();
                for m in lookup(&scope.name)?.members {
                    self.branch
                        .handle_branch(BranchRpcReq::MergeBranch(MergeBranchReq {
                            source_branch: m.branch_id,
                            target_branch: contracts::branch::BranchId::main(),
                            strategy: Promote::request().strategy,
                            merge_id: Some("promote".into()),
                        }))?;
                }
                return Ok(StackBranchRpcResp::Unit(Ok(())));
            }
            _ => {}
        }
        let StackBranchRpcReq::Create { ctx, req } = req else {
            return Err(Error::NotFound);
        };
        let now = model::time::now_ms();
        let stack_id = generate_stack_ulid(now).map_err(Error::from)?;
        let mut members = Vec::new();
        for (idx, spec) in req.members.into_iter().enumerate() {
            let scope = match spec.service {
                contracts::branch_stack::MemberService::S3 => {
                    BranchScope::Bucket(spec.resource.clone())
                }
                contracts::branch_stack::MemberService::Table => {
                    BranchScope::Table(spec.resource.clone())
                }
                service => return Err(Error::from(StackBranchError::UnsupportedService(service))),
            };
            let branch_id =
                stack_member_branch_id(&stack_id, spec.service, idx).map_err(Error::from)?;
            let owner = ctx.owner.clone();
            let resp = self
                .branch
                .handle_branch(BranchRpcReq::CreateBranch(CreateBranchReq {
                    branch_id,
                    scope,
                    parent_branch: None,
                    as_of: Some(req.as_of),
                    owner: Some(owner),
                }))?;
            let BranchRpcResp::CreatedBranch(branch) = resp else {
                unreachable!("create branch reply");
            };
            members.push(StackMember {
                service: spec.service,
                resource: spec.resource,
                branch_id: branch.branch_id,
                shard_id: 0,
                resource_id: String::new(),
                base_generation: branch.base_generation,
                base_timestamp_ms: branch.base_timestamp_ms,
            });
        }
        let stack = StackRef {
            arn: stack_arn(&ctx.region, &ctx.account, &req.name),
            stack_id,
            name: req.name,
            account: ctx.account,
            region: ctx.region,
            as_of_ms: now,
            state: StackState::Ready,
            step: members.len() as u32,
            members,
            created_at_ms: now,
            updated_at_ms: now,
            owner_principal: ctx.principal,
            owner: Some(ctx.owner),
            error: None,
        };
        self.branch
            .stacks
            .lock()
            .unwrap()
            .insert(stack.name.clone(), stack.clone());
        Ok(StackBranchRpcResp::Stack(Ok(stack)))
    }
}

pub fn new_platform_mem_table() -> Arc<MemTable> {
    let mem = MemTable::new();
    let sentinel: TableSchema = de(
        r#"{"id":1000000,"name":"__reserved_sentinel","key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":null},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":0}"#,
    );
    mem.create_table(&sentinel).unwrap();
    Arc::new(mem)
}

pub struct CombinedTableService {
    pub user: Option<Arc<MockTableService>>,
    pub platform: Arc<MemTable>,
}

impl CombinedTableService {
    pub fn new(user: Option<Arc<MockTableService>>, platform: Arc<MemTable>) -> Arc<Self> {
        Arc::new(Self { user, platform })
    }
    fn user_ref(&self) -> Result<&MockTableService> {
        self.user.as_deref().ok_or(Error::NotFound)
    }
    fn is_platform(id: TableId) -> bool {
        id.0 > 1_000_000
    }
}

impl PlatformTableEnsurePort for CombinedTableService {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        self.platform.ensure_platform_tables(req)
    }
}

impl TablePort for CombinedTableService {
    fn put_item(&self, r: &PutItemReq) -> Result<PutItemResp> {
        if Self::is_platform(r.table_id) {
            self.platform.put_item(r)
        } else {
            self.user_ref()?.put_item(r)
        }
    }
    fn get_item(&self, r: &GetItemReq) -> Result<GetItemResp> {
        if Self::is_platform(r.table_id) {
            self.platform.get_item(r)
        } else {
            self.user_ref()?.get_item(r)
        }
    }
    fn update_item(&self, r: &UpdateItemReq) -> Result<UpdateItemResp> {
        if Self::is_platform(r.table_id) {
            self.platform.update_item(r)
        } else {
            self.user_ref()?.update_item(r)
        }
    }
    fn delete_item(&self, r: &DeleteItemReq) -> Result<DeleteItemResp> {
        if Self::is_platform(r.table_id) {
            self.platform.delete_item(r)
        } else {
            self.user_ref()?.delete_item(r)
        }
    }
    fn table_metrics(&self, tid: TableId) -> Result<TableMetricsSnapshot> {
        if Self::is_platform(tid) {
            self.platform.table_metrics(tid)
        } else {
            self.user_ref()?.table_metrics(tid)
        }
    }
    fn query(&self, r: &QueryReq) -> Result<QueryResp> {
        if Self::is_platform(r.table_id) {
            self.platform.query(r)
        } else {
            self.user_ref()?.query(r)
        }
    }
    fn batch_get(&self, r: &BatchGetReq) -> Result<BatchGetResp> {
        if r.tables
            .first()
            .is_some_and(|t| Self::is_platform(t.table_id))
        {
            self.platform.batch_get(r)
        } else {
            self.user_ref()?.batch_get(r)
        }
    }
    fn batch_write(&self, r: &BatchWriteReq) -> Result<BatchWriteResp> {
        if r.tables
            .first()
            .is_some_and(|t| Self::is_platform(t.table_id))
        {
            self.platform.batch_write(r)
        } else {
            self.user_ref()?.batch_write(r)
        }
    }
    fn transact_write(&self, r: &TransactWriteReq) -> Result<TransactWriteResp> {
        let is_plat = r
            .items
            .first()
            .is_some_and(|a| Self::is_platform(a.table_id()));
        if is_plat {
            self.platform.transact_write(r)
        } else {
            self.user_ref()?.transact_write(r)
        }
    }
    fn prepare_transact_item(&self, r: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        let tid = r.action.table_id();
        if Self::is_platform(tid) {
            self.platform.prepare_transact_item(r)
        } else {
            self.user_ref()?.prepare_transact_item(r)
        }
    }
    fn commit_transact(&self, r: &CommitTransactReq) -> Result<()> {
        if self.user.is_some() {
            self.user_ref()?.commit_transact(r)
        } else {
            self.platform.commit_transact(r)
        }
    }
    fn abort_transact(&self, r: &AbortTransactReq) -> Result<()> {
        if self.user.is_some() {
            self.user_ref()?.abort_transact(r)
        } else {
            self.platform.abort_transact(r)
        }
    }
}

impl PartitionDirectoryPort for CombinedTableService {
    fn get_table_schema(&self, id: TableId) -> Result<TableSchema> {
        if Self::is_platform(id) {
            self.platform.get_table_schema(id)
        } else {
            self.user_ref()?.get_table_schema(id)
        }
    }
    fn get_table_schema_by_name(&self, n: &TableName) -> Result<TableSchema> {
        if n.as_str().starts_with("_gamja.") {
            self.platform.get_table_schema_by_name(n)
        } else {
            self.user_ref()?.get_table_schema_by_name(n)
        }
    }
    fn get_directory(&self, tid: TableId) -> Result<PartitionDirectorySnapshot> {
        if Self::is_platform(tid) {
            self.platform.get_directory(tid)
        } else {
            self.user_ref()?.get_directory(tid)
        }
    }
    fn route_key(&self, tid: TableId, k: &[u8]) -> Result<PartitionRange> {
        if Self::is_platform(tid) {
            self.platform.route_key(tid, k)
        } else {
            self.user_ref()?.route_key(tid, k)
        }
    }
}

impl VectorSearchPort for CombinedTableService {
    fn vector_query(&self, r: &VectorQueryReq) -> Result<VectorQueryResp> {
        self.user_ref()?.vector_query(r)
    }
    fn compact_vectors(&self, r: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        self.user_ref()?.compact_vectors(r)
    }
    fn hybrid_query(&self, r: &HybridQueryReq) -> Result<HybridQueryResp> {
        self.user_ref()?.hybrid_query(r)
    }
    fn multi_vector_query(&self, r: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        self.user_ref()?.multi_vector_query(r)
    }
}

impl StreamConsumerPort for CombinedTableService {
    fn poll_cdc(&self, r: &PollCdcReq) -> Result<PollCdcResp> {
        self.user_ref()?.poll_cdc(r)
    }
}
pub struct MockTableService {
    pub state: Arc<Mutex<TableState>>,
    pub group_id: ReplicaGroupId,
}
impl MockTableService {
    pub fn seeded_docs_vec() -> Arc<Self> {
        let s: TableSchema = de(
            r#"{"id":7,"name":"docs-vec","key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":{"name":"sk","kind":"Number"}},"lsis":[],"gsis":[],"vector_indexes":[{"name":"emb_idx","vector_attr":"emb","dimension":128,"metric":"Cosine","quantization":"Int8Scalar","nlist":8}],"sparse_indexes":[{"name":"bm25_body","attribute":"body","metric":{"Bm25":{"k1_millis":1200,"b_millis":750}},"tokenizer":"UnicodeWordCjk2Gram"}],"payload_indexes":[{"name":"pl_tenant","attribute":"tenant","field_type":"Keyword"},{"name":"pl_tags","attribute":"tags","field_type":"TagSet"}],"multi_vector_indexes":[{"name":"mv_colbert","attribute":"tok_embs","dimensions":128,"metric":"Dot","compression":"RaBitQ4"}],"ttl":{"attr_name":"ttl","enabled":true},"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":1700000000000}"#,
        );
        let mut st = TableState {
            next_id: 8,
            ..Default::default()
        };
        st.by_name.insert(s.name.clone(), s.clone());
        st.by_id.insert(7, s);
        Arc::new(Self {
            state: Arc::new(Mutex::new(st)),
            group_id: ReplicaGroupId([0x44; 16]),
        })
    }
    fn first_item(&self, tid: u64, fb: &str) -> Item {
        self.state
            .lock()
            .unwrap()
            .items
            .get(&tid)
            .and_then(|m| m.values().next().cloned())
            .unwrap_or_else(|| BTreeMap::from([("pk".into(), AttributeValue::S(fb.into()))]))
    }
}
fn rk_item(s: &TableSchema, it: &Item) -> String {
    let f = |n: &str| it.get(n).map(|v| format!("{v:?}")).unwrap_or_default();
    let sk = s
        .key_schema
        .sort_key
        .as_ref()
        .map_or(String::new(), |k| f(&k.name));
    format!("{}|{sk}", f(&s.key_schema.partition_key.name))
}
fn rk_tk(k: &TableKey) -> String {
    let sa = |s: &KeyScalar| match s {
        KeyScalar::String(v) => format!("S({v:?})"),
        KeyScalar::Number(v) => format!("N({v:?})"),
        KeyScalar::Binary(v) => format!("B({v:?})"),
    };
    format!("{}|{}", sa(&k.pk), k.sk.as_ref().map_or(String::new(), sa))
}
// Follow the Console patch placeholders directly. Iterating map values by
// ordinal loses the binding when SET and REMOVE appear in one request.
fn apply_mock_patch(item: &mut Item, patch: &UpdateExpr) {
    for (placeholder, name) in &patch.expr_attr_names {
        if placeholder.starts_with("#r") {
            item.remove(name);
        } else if let Some(value) = patch
            .expr_attr_values
            .get(&placeholder.replacen('#', ":", 1))
        {
            item.insert(name.clone(), value.clone());
        }
    }
}

impl TablePort for MockTableService {
    fn put_item(&self, r: &PutItemReq) -> Result<PutItemResp> {
        let mut g = self.state.lock().unwrap();
        let s = g.by_id.get(&r.table_id.0).cloned().ok_or(Error::NotFound)?;
        let k = rk_item(&s, &r.item);
        Ok(PutItemResp {
            attributes: g
                .items
                .entry(r.table_id.0)
                .or_default()
                .insert(k, r.item.clone()),
        })
    }
    fn get_item(&self, r: &GetItemReq) -> Result<GetItemResp> {
        let g = self.state.lock().unwrap();
        Ok(GetItemResp {
            item: g
                .items
                .get(&r.table_id.0)
                .and_then(|m| m.get(&rk_tk(&r.key)))
                .cloned(),
        })
    }
    fn update_item(&self, r: &UpdateItemReq) -> Result<UpdateItemResp> {
        let mut g = self.state.lock().unwrap();
        let e = g
            .items
            .get_mut(&r.table_id.0)
            .and_then(|m| m.get_mut(&rk_tk(&r.key)))
            .ok_or(Error::NotFound)?;
        apply_mock_patch(e, &r.update);
        Ok(UpdateItemResp {
            attributes: (!matches!(r.return_values, ReturnValues::None)).then(|| e.clone()),
        })
    }
    fn delete_item(&self, r: &DeleteItemReq) -> Result<DeleteItemResp> {
        let mut g = self.state.lock().unwrap();
        Ok(DeleteItemResp {
            attributes: g
                .items
                .get_mut(&r.table_id.0)
                .and_then(|m| m.remove(&rk_tk(&r.key))),
        })
    }
    fn table_metrics(&self, tid: TableId) -> Result<TableMetricsSnapshot> {
        let g = self.state.lock().unwrap();
        if !g.by_id.contains_key(&tid.0) {
            return Err(Error::NotFound);
        }
        let n = g.items.get(&tid.0).map_or(250, |m| m.len() as u64);
        Ok(de(&format!(
            r#"{{"table_id":{},"item_count":{n},"total_bytes":65536,"read_ops_total":40,"write_ops_total":12,"vector_queries_total":18,"cdc_events_pending":3,"captured_at_ms":1700000123000}}"#,
            tid.0
        )))
    }
    ret_stub! {
        fn query(&QueryReq) -> Result<QueryResp> = QueryResp { items: vec![], scanned_count: 0, last_evaluated_key: None };
        fn batch_get(&BatchGetReq) -> Result<BatchGetResp> = BatchGetResp { tables: vec![] };
        fn batch_write(&BatchWriteReq) -> Result<BatchWriteResp> = BatchWriteResp { unprocessed: vec![] };
        fn transact_write(&TransactWriteReq) -> Result<TransactWriteResp> = TransactWriteResp { committed_at_ms: 1 };
        fn prepare_transact_item(&PrepareTransactReq) -> Result<PrepareTransactResp> = PrepareTransactResp { prepared: true };
        fn commit_transact(&CommitTransactReq) -> Result<()> = ();
        fn abort_transact(&AbortTransactReq) -> Result<()> = ();
    }
}
impl contracts::table::TableScanPort for MockTableService {
    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        use std::ops::Bound::{Excluded, Unbounded};
        let state = self.state.lock().unwrap();
        let schema = state.by_id.get(&req.table_id.0).ok_or(Error::NotFound)?;
        let start = req
            .exclusive_start_key
            .as_ref()
            .map_or(Unbounded, |k| Excluded(rk_tk(k)));
        let mut rows = state
            .items
            .get(&req.table_id.0)
            .into_iter()
            .flat_map(|m| m.range((start.clone(), Unbounded)));
        let items: Vec<_> = rows
            .by_ref()
            .take(req.limit)
            .map(|(_, i)| i.clone())
            .collect();
        let last_evaluated_key = if rows.next().is_some() {
            items
                .last()
                .map(|i| TableKey::from_item(i, &schema.key_schema))
                .transpose()?
        } else {
            None
        };
        Ok(ScanResp {
            scanned_count: items.len(),
            items,
            last_evaluated_key,
        })
    }
}
impl contracts::table::TableScanPort for CombinedTableService {
    fn scan(&self, r: &ScanReq) -> Result<ScanResp> {
        if Self::is_platform(r.table_id) {
            self.platform.scan(r)
        } else {
            self.user_ref()?.scan(r)
        }
    }
}
impl VectorSearchPort for MockTableService {
    ret_stub! { fn vector_query(&VectorQueryReq) -> Result<VectorQueryResp> = VectorQueryResp { hits: vec![], probed_lists: 0 }; }
    fn compact_vectors(&self, r: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        self.state.lock().unwrap().compactions.push(r.clone());
        Ok(CompactVectorsResp {
            compacted_vectors: 42,
            segment_bytes: 8192,
        })
    }
    fn hybrid_query(&self, r: &HybridQueryReq) -> Result<HybridQueryResp> {
        let ep = if r.payload_filter.is_some() {
            "PayloadPreFilterExact"
        } else {
            "HybridRrf"
        };
        let item = r
            .include_item
            .then(|| self.first_item(r.table_id.0, "doc-1"));
        let plan = if r.explain {
            format!(r#"{{"execution_path":"{ep}","estimated_candidates":24,"selectivity_bps":75}}"#)
        } else {
            "null".into()
        };
        Ok(de(&format!(
            r#"{{"items":[{{"key":{{"pk":{{"String":"doc-1"}},"sk":{{"Number":"1"}}}},"item":{},"score":0.0328,"dense_rank":1,"sparse_rank":2}}],"plan":{plan}}}"#,
            to_j(&item)
        )))
    }
    fn multi_vector_query(&self, r: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        let item = r
            .include_item
            .then(|| self.first_item(r.table_id.0, "doc-mv"));
        let plan = if r.explain {
            r#"{"execution_path":"MultiVectorMaxSim","estimated_candidates":16,"selectivity_bps":1000}"#
        } else {
            "null"
        };
        Ok(de(&format!(
            r#"{{"items":[{{"key":{{"pk":{{"String":"doc-mv"}},"sk":{{"Number":"2"}}}},"item":{},"score":0.914}}],"plan":{plan}}}"#,
            to_j(&item)
        )))
    }
}
impl PartitionDirectoryPort for MockTableService {
    fn get_table_schema(&self, id: TableId) -> Result<TableSchema> {
        self.state
            .lock()
            .unwrap()
            .by_id
            .get(&id.0)
            .cloned()
            .ok_or(Error::NotFound)
    }
    fn get_table_schema_by_name(&self, n: &TableName) -> Result<TableSchema> {
        self.state
            .lock()
            .unwrap()
            .by_name
            .get(n.as_str())
            .cloned()
            .ok_or(Error::NotFound)
    }
    fn get_directory(&self, tid: TableId) -> Result<PartitionDirectorySnapshot> {
        if !self.state.lock().unwrap().by_id.contains_key(&tid.0) {
            return Err(Error::NotFound);
        }
        Ok(de(&format!(
            r#"{{"table_id":{},"epoch":1,"partitions":[{{"id":101,"table_id":{},"start_key":[],"end_key":null,"group_id":"{}","epoch":1}}]}}"#,
            tid.0,
            tid.0,
            self.group_id.to_hex()
        )))
    }
    fn route_key(&self, tid: TableId, _: &[u8]) -> Result<PartitionRange> {
        Ok(self.get_directory(tid)?.partitions.remove(0))
    }
}
impl StreamConsumerPort for MockTableService {
    ret_stub! { fn poll_cdc(&PollCdcReq) -> Result<PollCdcResp> = PollCdcResp { records: vec![], high_watermark: 0, stream_generations: vec![] }; }
}

pub fn principal_hook_tag(p: &str) -> String {
    Sha256::digest(p.as_bytes())[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub mod rs256 {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    pub const N_B64: &str = "0gfAvmldUuMyvPgbEDPy3LWyy25cXUdBvkJubekItQDjXO0uEjPvxlyyNmF_NadprBCFMWYpJBiTW2zzgX6VzRNG6JfJNJC2vzGlIqU1YUSCuulAku7T9LeXFmRsBVQRwl309hE14PzfOwZgbDun0FD8g0UUTRFQWYxhwD7gVniMr0uwpSY3XtFp1IUvWGErlwf7Mgj0sxcWYsotQxVH05k3AGkJMLdRsrujsBjPXd61TX8GSX4IYIOoQA-5G3AiyLo5msJ_iBH1qa3MstpVQ9PM3-9Hf1sP2cXMUf5fsDwitH2QVMlEr_MQOrRLXUMUp5595gW7MrCsEKVYH8nWWQ";
    pub const E_B64: &str = "AQAB";
    const N_HEX: &str = "d207c0be695d52e332bcf81b1033f2dcb5b2cb6e5c5d4741be426e6de908b500e35ced2e1233efc65cb236617f35a769ac10853166292418935b6cf3817e95cd1346e897c93490b6bf31a522a535614482bae94092eed3f4b79716646c055411c25df4f61135e0fcdf3b06606c3ba7d050fc8345144d1150598c61c03ee056788caf4bb0a526375ed169d4852f58612b9707fb3208f4b3171662ca2d431547d3993700690930b751b2bba3b018cf5ddeb54d7f06497e086083a8400fb91b7022c8ba399ac27f8811f5a9adccb2da5543d3ccdfef477f5b0fd9c5cc51fe5fb03c22b47d9054c944aff3103ab44b5d4314a79e7de605bb32b0ac10a5581fc9d659";
    const D_HEX: &str = "3fe165c94448c336212f8292d0a9cc3b3ef463956c785e7ceb7e4f1214e7b60dd0196a7631c9242b83f41c40292dcb7e837bfed6d888b8d6d4b2e0ff6b2a722b8eaa6982090b78dc6c68901e6a7b42db509bc2e80608a7e4ed960194879a53489782764805520add3e94384b498017796fb86dc0abfd08c0148c730ac2d4fed75c099d8dcbb549abe4e2b9f0c1262c0de3b00dcbad70ad0a9a21e615eb4db84932582b52b63e186bd41141635e4e11197433d9c9b9753c29e1ff9f41563c833241de8b099ca1bdf473e2e999db4ba0b427b62b6000234e344abd394d59e83b4106fc8fa5f9d4983fe1029c254fc3290fdbf06ec295b121bb0d3d4a115c92acd5";
    pub const SAML_CERT_B64: &str = "MIIC5jCCAc6gAwIBAgIUCntG2JQrVu62BmHaufSz13RgYtIwDQYJKoZIhvcNAQELBQAwEzERMA8GA1UEAwwIbW9jay1pZHAwHhcNMjYxMTI3MTcxOTAzWhcNMjcxMTI3MTcxOTAzWjATMREwDwYDVQQDDAhtb2NrLWlkcDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANIHwL5pXVLjMrz4GxAz8ty1sstuXF1HQb5Cbm3pCLUA41ztLhIz78ZcsjZhfzWnaawQhTFmKSQYk1ts84F+lc0TRuiXyTSQtr8xpSKlNWFEgrrpQJLu0/S3lxZkbAVUEcJd9PYRNeD83zsGYGw7p9BQ/INFFE0RUFmMYcA+4FZ4jK9LsKUmN17RadSFL1hhK5cH+zII9LMXFmLKLUMVR9OZNwBpCTC3UbK7o7AYz13etU1/Bkl+CGCDqEAPuRtwIsi6OZrCf4gR9amtzLLaVUPTzN/vR39bD9nFzFH+X7A8IrR9kFTJRK/zEDq0S11DFKeefeYFuzKwrBClWB/J1lkCAwEAAaMyMDAwHQYDVR0OBBYEFDEfON5PLk+a9Md8J/Ayey9/lqMSMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAIF7cc5R+x9kqnH8XrDK9exg7ZVE/MHIHPX/jPJYOQPQipMwC1vHakqk2pjMBTJRwBOt4rpBuSB4vETDjNL1p55HYBXQfCcF88hj+EwfLIn7V6HlB2jBYw3OuxsLfOpKC2oErG4z8YaNp5rbm/+PAfEV/b7HNn+3EFN9SfLDOByqUJ67lHHby6VuLzug7JxIEbzSUloKdOlUvaPTl67KfvycvcdJHKrY25KMfJPIxmWC/PlZUM+wMqQ+uxukrEquNQmfFuQtuvp6TqNWPgbw0qbr8PX3G29w3zCZ6o7WnQ+eQQPCoOeg9P1rJfKn/eylfAJ0kuaMrVeLXLdu1nafS5M=";
    fn from_be(b: &[u8; 256]) -> [u64; 32] {
        std::array::from_fn(|i| u64::from_be_bytes(b[248 - i * 8..256 - i * 8].try_into().unwrap()))
    }
    fn reduce(r: &mut [u64; 33], m: &[u64; 32]) {
        if r[32] == 0
            && (0..32)
                .rev()
                .find_map(|i| (r[i] != m[i]).then(|| r[i] < m[i]))
                .unwrap_or(false)
        {
            return;
        }
        let mut bor = 0u128;
        for i in 0..32 {
            let d = u128::from(r[i]).wrapping_sub(u128::from(m[i]) + bor);
            r[i] = d as u64;
            bor = (d >> 127) & 1;
        }
        r[32] = r[32].wrapping_sub(bor as u64);
    }
    fn mont(a: &[u64; 32], b: &[u64; 32], m: &[u64; 32], n0: u64) -> [u64; 32] {
        let mut t = [0u64; 34];
        for &ai in a {
            let mut c = 0u128;
            for j in 0..32 {
                let s = u128::from(t[j]) + u128::from(ai) * u128::from(b[j]) + c;
                t[j] = s as u64;
                c = s >> 64;
            }
            let s = u128::from(t[32]) + c;
            (t[32], t[33]) = (s as u64, (s >> 64) as u64);
            let k = t[0].wrapping_mul(n0);
            let mut c = (u128::from(t[0]) + u128::from(k) * u128::from(m[0])) >> 64;
            for j in 1..32 {
                let s = u128::from(t[j]) + u128::from(k) * u128::from(m[j]) + c;
                t[j - 1] = s as u64;
                c = s >> 64;
            }
            let s = u128::from(t[32]) + c;
            (t[31], t[32], t[33]) = (s as u64, t[33] + (s >> 64) as u64, 0);
        }
        let mut rem: [u64; 33] = t[..33].try_into().unwrap();
        reduce(&mut rem, m);
        rem[..32].try_into().unwrap()
    }
    pub fn sign_jwt(claims: &str, kid: &str) -> String {
        type RsaParams = ([u64; 32], [u64; 32], [u64; 32], [u64; 32], u64);
        static PARAMS: std::sync::OnceLock<RsaParams> = std::sync::OnceLock::new();
        let (n, d, r1, r2, n0) = PARAMS.get_or_init(|| {
            let hx = |h: &str| {
                from_be(&std::array::from_fn(|i| {
                    u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()
                }))
            };
            let (n, d, mut inv, mut rem, mut r1) =
                (hx(N_HEX), hx(D_HEX), 1u64, [0u64; 33], [0u64; 32]);
            for _ in 0..6 {
                inv = inv.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(inv)));
            }
            rem[0] = 1;
            for step in 0..4096 {
                let mut c = 0u64;
                for r in &mut rem {
                    let nx = (*r >> 63) & 1;
                    *r = (*r << 1) | c;
                    c = nx;
                }
                reduce(&mut rem, &n);
                if step == 2047 {
                    r1.copy_from_slice(&rem[..32]);
                }
            }
            (n, d, r1, rem[..32].try_into().unwrap(), inv.wrapping_neg())
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"RS256","typ":"JWT","kid":"{kid}"}}"#)),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let mut em = [0xffu8; 256];
        (em[0], em[1], em[204]) = (0, 1, 0);
        em[205..224].copy_from_slice(&[
            48, 49, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1, 5, 0, 4, 32,
        ]);
        em[224..].copy_from_slice(&Sha256::digest(input.as_bytes()));
        let (mut acc, mut cur) = (*r1, mont(&from_be(&em), r2, n, *n0));
        for limb in d {
            for bit in 0..64 {
                if (limb >> bit) & 1 == 1 {
                    acc = mont(&acc, &cur, n, *n0);
                }
                cur = mont(&cur, &cur, n, *n0);
            }
        }
        let mut one = [0u64; 32];
        one[0] = 1;
        let out = mont(&acc, &one, n, *n0);
        let mut sig = [0u8; 256];
        out.iter()
            .enumerate()
            .for_each(|(i, v)| sig[248 - i * 8..256 - i * 8].copy_from_slice(&v.to_be_bytes()));
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}

pub type WebhookReceived = Arc<Mutex<Vec<(Option<String>, String)>>>;
pub type CapturedApRequests = Arc<Mutex<Vec<(String, String, Option<String>, String)>>>;

pub async fn start_mock_webhook_server(
    rx: WebhookReceived,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    spawn_http(false, move |_, _, req| {
        let rx = rx.clone();
        async move {
            let sig = req
                .headers()
                .get("x-gamja-signature-256")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = req.into_body().collect().await.unwrap().to_bytes();
            rx.lock()
                .unwrap()
                .push((sig, String::from_utf8_lossy(&body).into_owned()));
            Response::new(Full::new(Bytes::from_static(b"ok")))
        }
    })
    .await
}

pub async fn start_mock_autopilot_mtls_server(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
    cap: CapturedApRequests,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let acceptor = pki::tls::server_http11_mtls(cert_pem, key_pem, ca_pem).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let cap = cap.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let peer = tls_stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .and_then(|cert| pki::extract_peer_principal(cert.as_ref()).ok());
                let Some(peer) = peer else {
                    return;
                };
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let cap = cap.clone();
                        let peer = peer.clone();
                        async move {
                            let (m, path) = (req.method().clone(), req.uri().path().to_owned());
                            if !matches!(
                                peer.role,
                                PeerRole::Console | PeerRole::Controller | PeerRole::CliAdmin
                            ) {
                                return Ok::<_, std::convert::Infallible>(json_http(
                                    403,
                                    r#"{"error":"forbidden"}"#.into(),
                                ));
                            }
                            if req.headers().contains_key(http::header::AUTHORIZATION) {
                                return Ok(json_http(
                                    400,
                                    r#"{"error":"legacy_bearer_header_forbidden"}"#.into(),
                                ));
                            }
                            let actor = req
                                .headers()
                                .get("x-gamja-actor")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            if actor.is_some() {
                                return Ok(json_http(
                                    400,
                                    r#"{"error":"forbidden_actor_header"}"#.into(),
                                ));
                            }
                            let body = String::from_utf8_lossy(
                                &req.into_body().collect().await.unwrap().to_bytes(),
                            )
                            .into_owned();
                            cap.lock().unwrap().push((
                                m.to_string(),
                                path.clone(),
                                actor.clone(),
                                body.clone(),
                            ));
                            let act = "admin";
                            let (st, out): (u16, String) = match (m, path.as_str()) {
                            (Method::GET, "/v1/autopilot/status") => (200, r#"{"configured":true,"enabled":true,"native_decision_enabled":true,"llm_enabled":true,"mode":"assisted","tier2_approval_mode":"auto_approve","circuit_breaker":{"count":0,"limit":12,"remaining":12,"tripped":false},"provider":"openai_compat","fast_model":"qwen2.5-7b","deep_model":"qwen2.5-32b","coalesce_window_secs":60,"incidents":[],"cards":[],"prescriptions":[{"prescription_id":"rx-000001","incident_id":"inc-1","rule_id":"r1","title":"Throttle","root_cause":"IO","confidence_pct":85,"tier":"tier1","recommended_action":"adjust_scrub_iops","rollback_hint":"Restore","status":"executed","audit_seq":1,"created_at_ms":1700000000000}],"prescriptions_count":1,"pending_count":0,"audit_entries":[],"audit_head_hash":"0123456789abcdef","chain_valid":true}"#.into()),
                            (Method::GET, "/v1/autopilot/prescriptions") => (200, r#"{"prescriptions":[{"prescription_id":"rx-000001","incident_id":"inc-1","rule_id":"r1","title":"Throttle","root_cause":"IO","confidence_pct":85,"tier":"tier1","recommended_action":"adjust_scrub_iops","rollback_hint":"Restore","status":"executed","audit_seq":1,"created_at_ms":1700000000000}],"total":1}"#.into()),
                            (Method::POST, "/v1/autopilot/decide") => (200, r#"{"prescription":{"prescription_id":"rx-000002","incident_id":"d1","rule_id":"r2","title":"Sub-quorum","root_cause":"Quorum","confidence_pct":94,"tier":"tier2","recommended_action":"force_failover","rollback_hint":"Step","status":"pending_approval","approval_card_id":"card-000001","audit_seq":2,"created_at_ms":1700000001000},"executed_tier1":[],"blocked_cards":[{"card_id":"card-000001"}],"suppressed_by_maintenance":false}"#.into()),
                            (Method::POST, "/v1/autopilot/tickets") => (200, r#"{"configured":true,"outcome":{"Completed":{"blocked_cards":[{"card_id":"card-000001"}]}},"pending_count":1,"chain_valid":true}"#.into()),
                            (Method::POST, "/v1/autopilot/ask") => (200, r#"{"configured":true,"mode":"enabled","model_used":"qwen2.5-7b","escalated_to_deep":false,"steps_taken":2,"step_cap_reached":false,"answer":"Standalone gamja-autopilot diagnosed NVMe queue depth.","rejected_forbidden_tools":[],"blocked_cards":[],"scrub_report":{"total_redactions":1}}"#.into()),
                            (Method::POST, "/v1/autopilot/approvals/card-000001/approve") => (200, format!(r#"{{"card":{{"card_id":"card-000001","status":"approved","decided_by":"{act}"}},"execution_result":"approved","chain_valid":true}}"#)),
                            (Method::POST, "/v1/autopilot/approvals/card-000002/reject") => (200, format!(r#"{{"card":{{"card_id":"card-000002","status":"rejected","decided_by":"{act}"}},"chain_valid":true}}"#)),
                            (Method::POST, "/v1/autopilot/mode") => match serde_json::from_str::<Value>(&body).unwrap_or_default()["mode"].as_str().unwrap_or("auto_approve") {
                                m @ ("auto_approve" | "advisory" | "manual_only") => (200, format!(r#"{{"tier2_approval_mode":"{m}","circuit_breaker":{{"count":1,"limit":12,"remaining":11,"tripped":false}}}}"#)),
                                _ => (400, r#"{"error":"invalid"}"#.into()),
                            },
                            _ => (404, r#"{"error":"not_found"}"#.into()),
                        };
                            Ok(json_http(st, out))
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(hyper_util::rt::TokioIo::new(tls_stream), svc)
                    .await;
            });
        }
    });
    (addr, handle)
}

pub struct MockOidcMode {
    pub sub: String,
    pub gamja_role: String,
    pub nonce: Option<String>,
}
pub async fn start_mock_oidc_idp(mode: MockOidcMode) -> (String, tokio::task::JoinHandle<()>) {
    let mode = Arc::new(parking_lot::Mutex::new(mode));
    let (addr, h) = spawn_http(true, move |addr, _,req| {
        let mode = mode.clone();
        async move {
            let (iss, path, q) = (format!("http://{addr}"), req.uri().path().to_owned(), req.uri().query().unwrap_or("").to_owned());
            match path.as_str() {
                "/.well-known/openid-configuration" => json_http(200, format!(r#"{{"issuer":"{iss}","authorization_endpoint":"{iss}/authorize","token_endpoint":"{iss}/token","jwks_uri":"{iss}/jwks","code_challenge_methods_supported":["S256"]}}"#)),
                "/jwks" | "/openid/v1/jwks" => json_http(200, format!(r#"{{"keys":[{{"kty":"RSA","kid":"rsa-test-1","alg":"RS256","use":"sig","n":"{}","e":"{}"}}]}}"#, rs256::N_B64, rs256::E_B64)),
                "/authorize" => {
                    let p: BTreeMap<String, String> = url::form_urlencoded::parse(q.as_bytes()).into_owned().collect();
                    mode.lock().nonce = p.get("nonce").cloned();
                    let st: String = url::form_urlencoded::byte_serialize(p.get("state").map_or("", String::as_str).as_bytes()).collect();
                    Response::builder().status(302).header("location", format!("{}?code=mock-auth-code&state={st}", p.get("redirect_uri").map_or("", String::as_str))).body(Full::new(Bytes::new())).unwrap()
                }
                "/token" => {
                    let _ = req.into_body().collect().await;
                    let (now, s) = (pki::now_secs(), mode.lock());
                    let claims = format!(r#"{{"iss":"{iss}","sub":"{}","aud":"console-client","iat":{},"exp":{},"nonce":"{}","gamja_role":"{}","email":"{}@example.com"}}"#, s.sub, now - 1, now + 600, s.nonce.as_deref().unwrap_or(""), s.gamja_role, s.sub);
                    json_http(200, format!(r#"{{"id_token":"{}"}}"#, rs256::sign_jwt(&claims, "rsa-test-1")))
                }
                _ => json_http(404, "{}".into()),
            }
        }
    }).await;
    let issuer = format!("http://{addr}");
    (issuer, h)
}

pub struct Session {
    pub client: EdgeHttpClient,
    pub origin: String,
    pub cookie: String,
    pub csrf: String,
    pub principal: String,
    pub access_key_id: Option<String>,
    pub session_token: Option<String>,
}
impl Session {
    /// Fresh unauthenticated `PeerRole::Edge` client (the console listener only admits edge).
    pub fn anon() -> EdgeHttpClient {
        edge_client()
    }
    fn from_info(client: EdgeHttpClient, origin: &str, cookie: String, info: Value) -> Self {
        let (csrf, principal) = (
            info["csrf_token"].as_str().unwrap().into(),
            info["principal"].as_str().unwrap_or("admin").into(),
        );
        Self {
            client,
            origin: origin.into(),
            cookie,
            csrf,
            principal,
            access_key_id: None,
            session_token: None,
        }
    }
    pub async fn login_oidc(h: &TlsClusterHarness) -> Result<Self> {
        use transport::http_client::{HttpClient, HttpRequest};
        let cookie_name = contracts::headers::CONSOLE_SESSION_COOKIE;
        let auth = h.node.user.authority().unwrap();
        let login = auth.oidc_start().await?;
        let redirect = HttpClient::new(Default::default())?
            .send(HttpRequest::get(login.authorization_url))
            .await
            .unwrap();
        assert_eq!(redirect.status, 302);
        let params: std::collections::BTreeMap<_, _> =
            url::Url::parse(redirect.headers["location"].to_str().unwrap())
                .unwrap()
                .query_pairs()
                .into_owned()
                .collect();
        let session = auth
            .oidc_callback(&params["state"], &params["code"], &login.pending_cookie)
            .await?;
        Ok(Session {
            client: Session::anon(),
            origin: h.origin.clone(),
            cookie: format!("{cookie_name}={}", session.cookie),
            csrf: session.csrf_token,
            principal: session.principal,
            access_key_id: None,
            session_token: None,
        })
    }

    pub async fn login_web_identity_role(
        h: &TlsClusterHarness,
        role_arn: &str,
        jwt: &str,
        principal: &str,
    ) -> Self {
        let auth = h.node.authority().unwrap();
        let (identity, token_exp) = auth.verify_external_workload_token(jwt).await.unwrap();
        let creds = auth
            .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
                identity,
                token_exp,
                email_verified: None,
                role_arn,
                session_name: principal,
                duration_seconds: Some(3600),
                session_policy_json: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            })
            .await
            .unwrap()
            .credentials;
        Self {
            client: Self::anon(),
            origin: h.origin.clone(),
            cookie: String::new(),
            csrf: String::new(),
            principal: principal.into(),
            access_key_id: Some(creds.access_key_id),
            session_token: Some(creds.session_token),
        }
    }
    fn cookies(r: &transport::http_client::HttpResponse) -> Vec<String> {
        r.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(|s| s.split(';').next().unwrap().into())
            .collect()
    }
    pub async fn login_local(origin: &str, pw: &str) -> Self {
        let c = Self::anon();
        let r = c
            .send(
                transport::http_client::HttpRequest::post(format!("{origin}/auth/local/login"))
                    .header("Origin", origin)
                    .unwrap()
                    .header("content-type", "application/json")
                    .unwrap()
                    .body(format!(r#"{{"username":"admin","password":"{pw}"}}"#)),
            )
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let ck = Self::cookies(&r).remove(0);
        Self::from_info(c, origin, ck, r.json().unwrap())
    }
    pub async fn req(
        &self,
        m: transport::http_client::Method,
        path: &str,
        origin: Option<&str>,
        csrf: Option<&str>,
        body: Option<&str>,
    ) -> transport::http_client::HttpResponse {
        self.request(m, path, origin, csrf, &[], body.map(str::as_bytes))
            .await
    }
    pub async fn req_with_headers(
        &self,
        m: transport::http_client::Method,
        path: &str,
        extra: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> transport::http_client::HttpResponse {
        let cookie = self.access_key_id.is_none();
        self.request(
            m,
            path,
            cookie.then_some(self.origin.as_str()),
            cookie.then_some(self.csrf.as_str()),
            extra,
            body,
        )
        .await
    }

    async fn request(
        &self,
        m: transport::http_client::Method,
        path: &str,
        origin: Option<&str>,
        csrf: Option<&str>,
        extra: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> transport::http_client::HttpResponse {
        let mut r = transport::http_client::HttpRequest::new(m, route_url(&self.origin, path));
        if let Some(ref ak) = self.access_key_id {
            r = r.header("Authorization", &format!("Bearer {ak}")).unwrap();
            if let Some(ref tok) = self.session_token {
                r = r.header("X-Amz-Security-Token", tok).unwrap();
            }
        } else {
            r = r.header("Cookie", &self.cookie).unwrap();
        }
        if let Some(o) = origin {
            r = r.header("Origin", o).unwrap();
        }
        if let Some(c) = csrf {
            r = r.header("X-CSRF-Token", c).unwrap();
        }
        for &(k, v) in extra {
            r = r.header(k, v).unwrap();
        }
        if let Some(b) = body {
            r = r
                .header("Content-Type", "application/json")
                .unwrap()
                .body(b.to_vec());
        }
        self.client.send(r).await.unwrap()
    }
    pub async fn send(
        &self,
        m: transport::http_client::Method,
        p: &str,
        b: Option<&str>,
    ) -> transport::http_client::HttpResponse {
        self.req(m, p, Some(&self.origin), Some(&self.csrf), b)
            .await
    }
    pub async fn get(&self, p: &str) -> transport::http_client::HttpResponse {
        self.send(transport::http_client::Method::GET, p, None)
            .await
    }
    pub async fn post(&self, p: &str, b: &str) -> transport::http_client::HttpResponse {
        self.send(transport::http_client::Method::POST, p, Some(b))
            .await
    }
    async fn req_j(&self, m: transport::http_client::Method, p: &str, b: Option<&str>) -> Value {
        let r = self.send(m.clone(), p, b).await;
        let (s, t) = (r.status, r.text().unwrap());
        assert_eq!(s, 200, "{m} {p}: {t}");
        j(t)
    }
    pub async fn get_j(&self, p: &str) -> Value {
        self.req_j(transport::http_client::Method::GET, p, None)
            .await
    }
    pub async fn post_j(&self, p: &str, b: &str) -> Value {
        self.req_j(transport::http_client::Method::POST, p, Some(b))
            .await
    }
    pub async fn post_raw(&self, p: &str, o: Option<&str>, c: Option<&str>, b: &str) -> u16 {
        self.req(transport::http_client::Method::POST, p, o, c, Some(b))
            .await
            .status
            .as_u16()
    }
    pub async fn exec_op(&self, op: &str) -> Value {
        let pv = self
            .post_j(
                "/console/api/admin/ops/preview",
                &format!(r#"{{"op":{op}}}"#),
            )
            .await;
        self.post_j(
            "/console/api/admin/ops",
            &format!(
                r#"{{"op":{op},"confirmation_token":"{}","confirm_target":"{}"}}"#,
                pv["confirmation_token"].as_str().unwrap(),
                pv["expected_confirmation"].as_str().unwrap()
            ),
        )
        .await
    }
    pub async fn run_cases(&self, spec: &str) {
        for line in spec.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let mut p = line.split(" | ");
            let (m, path) = p.next().unwrap().split_once(' ').unwrap();
            let codes: Vec<u16> = p
                .next()
                .unwrap()
                .split('|')
                .map(|c| c.parse().unwrap())
                .collect();
            let r = self
                .send(
                    m.parse().unwrap(),
                    path,
                    p.next().filter(|s| !s.is_empty() && *s != "-"),
                )
                .await;
            let (st, txt) = (r.status.as_u16(), r.text().unwrap());
            assert!(
                codes.contains(&st),
                "{m} {path}: got {st}, expected {codes:?}: {txt}"
            );
            if let Some(e) = p.next().filter(|s| !s.is_empty()) {
                assert_subset(&j(txt), &j(e));
            }
        }
    }
}

/// Process-wide cluster PKI shared by every harness: console, agent, controller and autopilot
/// leaves plus the `PeerRole::Edge` client that drives the console's cluster mTLS listener.
static CLUSTER_PKI: std::sync::LazyLock<ClusterTestPki> =
    std::sync::LazyLock::new(ClusterTestPki::new);

pub fn cluster_ca_pem() -> Vec<u8> {
    CLUSTER_PKI.ca_pem().as_bytes().to_vec()
}

/// Issue a cluster `role` leaf `(cert_pem, key_pem)` (`localhost` / `127.0.0.1` SANs).
pub fn cluster_leaf(role: PeerRole, node_id: &str) -> (Vec<u8>, Vec<u8>) {
    CLUSTER_PKI.leaf_bytes(role, node_id)
}

/// HTTP/1.1 `PeerRole::Edge` mTLS client for the console listener (`https://` origins).
/// Declares HTTPS client ingress (`x-forwarded-proto: https`) on every request unless the
/// caller overrides it, matching the `gamja-edge` forwarding hop pinned by #989.
#[derive(Clone)]
pub struct EdgeHttpClient(transport::http_client::HttpClient);

impl EdgeHttpClient {
    pub async fn send(
        &self,
        mut req: transport::http_client::HttpRequest,
    ) -> std::result::Result<
        transport::http_client::HttpResponse,
        transport::http_client::HttpClientError,
    > {
        if !req.headers.contains_key("x-forwarded-proto") {
            req = req.header("x-forwarded-proto", "https").unwrap();
        }
        self.0.send(req).await
    }
}

/// HTTP/1.1 `PeerRole::Edge` mTLS client for the console listener (`https://` origins).
pub fn edge_client() -> EdgeHttpClient {
    let (cert, key) = cluster_leaf(PeerRole::Edge, "edge-test");
    EdgeHttpClient(cluster_peer_http_client(&cert, &key, &cluster_ca_pem()))
}

/// `PeerRole::Edge` cluster TLS slot for raw HTTP/2 connections to the console listener.
pub fn edge_slot() -> gateway_kit::http::ClusterTlsSlot {
    CLUSTER_PKI.slot(PeerRole::Edge, "edge-h2-test")
}

/// User-portal node address per public origin: both console binaries share one public origin
/// (as behind the production ingress) and [`route_url`] sends User Portal paths to the user node.
static USER_NODES: std::sync::LazyLock<Mutex<BTreeMap<String, SocketAddr>>> =
    std::sync::LazyLock::new(|| Mutex::new(BTreeMap::new()));

/// `true` for paths the ingress routes to `gamja-console-user`.
pub fn is_user_portal_path(path: &str) -> bool {
    path.starts_with("/console/api/user/")
        || path.starts_with("/console/user/")
        || path.starts_with("/auth/v1/denials/")
}

/// Resolve `path` under `origin` to the serving binary: User Portal paths go to the user node,
/// everything else to the admin node bound at `origin`.
pub fn route_url(origin: &str, path: &str) -> String {
    if is_user_portal_path(path)
        && let Some(addr) = USER_NODES.lock().unwrap().get(origin)
    {
        return format!("https://{addr}{path}");
    }
    format!("{origin}{path}")
}

/// Both console binaries composed over one bootstrap, sharing a public origin.
pub struct ConsoleNodes {
    pub admin: ConsoleAdminNode,
    pub user: ConsoleUserNode,
}

impl ConsoleNodes {
    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.admin.authority()
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.admin.metrics_addr()
    }

    pub async fn shutdown(self) -> Result<()> {
        let origin = format!("https://{}", self.admin.http_addr());
        USER_NODES.lock().unwrap().remove(&origin);
        let user = self.user.shutdown().await;
        self.admin.shutdown().await?;
        user
    }
}

async fn start_console(
    _dir: &std::path::Path,
    pw: &str,
    metrics_bind: Option<SocketAddr>,
    with_ep: bool,
    ap_addr: Option<SocketAddr>,
    bootstrap: BootstrapSettings,
    configure_user: impl FnOnce(&mut ConsoleConfig),
) -> (ConsoleNodes, String) {
    // The public origin needs the admin's actual port before either node starts.
    // Keep this listener open and transfer it to the admin; never reserve then rebind.
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let ep = |s: &str| with_ep.then(|| format!("https://{s}.wave25.test"));
    let cfg = ConsoleConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind,
            bootstrap: Some(bootstrap),
            ..gateway_kit::BaseConfig::with_bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        },
        public_origin: origin,
        allow_insecure_loopback: true,
        interval_seconds: 1,
        s3_endpoint: ep("s3"),
        table_endpoint: ep("table"),
        registry_endpoint: ep("registry"),
        webdav_endpoint: ep("webdav"),
        autopilot_url: ap_addr.map(|a| format!("https://{a}")),
        auth: AuthSettings {
            bootstrap_admin_password: Some(pw.into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let admin = ConsoleAdminNode::start_with_listener(cfg.clone(), listener)
        .await
        .unwrap();
    let origin = format!("https://{}", admin.http_addr());
    let mut user_cfg = ConsoleConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: None,
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            ..cfg.base
        },
        public_origin: origin.clone(),
        autopilot_url: None,
        ..cfg
    };
    configure_user(&mut user_cfg);
    let user = ConsoleUserNode::start(user_cfg).await.unwrap();
    USER_NODES
        .lock()
        .unwrap()
        .insert(origin.clone(), user.http_addr());
    (ConsoleNodes { admin, user }, origin)
}

pub struct DirectHarness {
    pub _dir: tempfile::TempDir,
    pub node: ConsoleNodes,
    pub rpc_server: ServerHandle,
    pub agent: Arc<MockAgent>,
    pub origin: String,
    pub ap_handle: Option<tokio::task::JoinHandle<()>>,
}
impl DirectHarness {
    pub async fn start(
        pw: &str,
        metrics_bind: Option<SocketAddr>,
        table_telemetry: Option<TableTelemetrySummary>,
        table_svc: Option<Arc<MockTableService>>,
        ap_cap: Option<CapturedApRequests>,
    ) -> Result<Self> {
        let (dir, agent) = (
            tempfile::tempdir()?,
            Arc::new(MockAgent::with_table_telemetry(None, table_telemetry)),
        );
        let ca_pem = cluster_ca_pem();
        let (ac, ak) = cluster_leaf(pki::PeerRole::Agent, "direct-agent-1");
        let (cc, ck) = cluster_leaf(pki::PeerRole::Console, "console-test");
        let tls_dir = dir.path().join("direct-tls");
        write_pki_files_atomic(&tls_dir, &ca_pem, &cc, &ck)?;
        let mut sc = ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        (sc.allow_console_admin, sc.max_connections) = (true, 64);
        let objs = ObjectServices::scoped()
            .with_scope("user", Arc::new(MemObjects::default()))
            .with_scope(
                "tenant:web-multipart-parts",
                Arc::new(MemObjects::default()),
            );
        let platform = new_platform_mem_table();
        let combined = CombinedTableService::new(table_svc, platform);
        let tbls = TableServices::new(combined.clone())
            .with_scan(combined.clone())
            .with_vector(combined.clone())
            .with_directory(combined.clone())
            .with_stream(combined.clone())
            .with_platform_ensure(combined);
        let svcs = MultiplexServices::default()
            .with_objects(objs)
            .with_catalog(CatalogServices::new(Arc::new(MemCatalog::default())))
            .with_agent_admin(agent.clone())
            .with_table(tbls)
            .with_extension(&autorag_extension())?;
        let rpc_server = start_multiplex_tls(sc, svcs, &ac, &ak, &ca_pem)?;
        *agent.rpc_addr.lock().unwrap() = rpc_server.address().to_string();
        let boot = BootstrapSettings {
            node_id: Some("console-test".into()),
            agent_addr: Some(rpc_server.address().to_string()),
            tls_dir: Some(tls_dir),
            ..Default::default()
        };
        let (ap_addr, ap_handle) = if let Some(cap) = ap_cap {
            let (apc, apk) = cluster_leaf(pki::PeerRole::Autopilot, "autopilot-direct-test");
            let (addr, h) = start_mock_autopilot_mtls_server(&ca_pem, &apc, &apk, cap).await;
            (Some(addr), Some(h))
        } else {
            (None, None)
        };
        let (node, origin) =
            start_console(dir.path(), pw, metrics_bind, false, ap_addr, boot, |_| {}).await;
        Ok(Self {
            _dir: dir,
            node,
            rpc_server,
            agent,
            origin,
            ap_handle,
        })
    }
    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(h) = self.ap_handle.take() {
            h.abort();
            let _ = h.await;
        }
        self.node.shutdown().await?;
        self.rpc_server.shutdown()
    }
}

pub struct TlsClusterHarness {
    pub _dir: tempfile::TempDir,
    pub node: ConsoleNodes,
    pub agent_srv: ServerHandle,
    pub ctrl_srv: ServerHandle,
    pub origin: String,
    pub objects: Arc<MemObjects>,
    pub platform_tables: Arc<MemTable>,
    pub user_tables: Arc<Mutex<TableState>>,
    pub branch_state: Arc<MockBranchStateHandler>,
    pub files: Arc<MemFiles>,
    pub dlq: Arc<Mutex<Vec<HookDlqEntry>>>,
    /// Controller transactional outbox served on `/v1/ctrl/events/outbox` (Console SSE source).
    pub outbox: Arc<Mutex<Vec<contracts::events::OutboxEventRecord>>>,
    pub ap_handle: Option<tokio::task::JoinHandle<()>>,
}
impl TlsClusterHarness {
    pub async fn start(pw: &str, webhook_url: Option<String>, with_ep: bool) -> Result<Self> {
        Self::start_with_autopilot(pw, webhook_url, with_ep, None).await
    }

    pub async fn start_with_autopilot(
        pw: &str,
        webhook_url: Option<String>,
        with_ep: bool,
        ap_cap: Option<CapturedApRequests>,
    ) -> Result<Self> {
        Self::start_configured(pw, webhook_url, with_ep, ap_cap, |_| {}).await
    }

    pub async fn start_configured(
        pw: &str,
        webhook_url: Option<String>,
        with_ep: bool,
        ap_cap: Option<CapturedApRequests>,
        configure_user: impl FnOnce(&mut ConsoleConfig),
    ) -> Result<Self> {
        let dir = tempfile::tempdir().unwrap();
        let ca_pem = cluster_ca_pem();
        let ((cc, ck), (ac, ak), (nc, nk)) = (
            cluster_leaf(PeerRole::Controller, "ctrl-1"),
            cluster_leaf(PeerRole::Agent, "agent-1"),
            cluster_leaf(PeerRole::Console, "console-tls"),
        );
        let pki_dir = dir.path().join("pki");
        write_pki_files_atomic(&pki_dir, &ca_pem, &nc, &nk)?;

        let (objects, platform_tables) =
            (Arc::new(MemObjects::default()), new_platform_mem_table());
        let catalog = Arc::new(MemCatalog(Mutex::new(vec![
            MemCatalog::ctr(CK::Bucket, "bucket-a", 11, 1),
            MemCatalog::ctr(CK::Bucket, "bucket-b", 12, 2),
            MemCatalog::ctr(CK::Share, "share-a", 21, 3),
            MemCatalog::ctr(CK::Share, "share-b", 22, 4),
        ])));
        objects.put_bytes(DatasetId(11), "hello.txt", b"s3-obj")?;
        objects.put_bytes(DatasetId(21), "notes/v1.txt", b"file")?;

        let files = Arc::new(
            MemFiles::new(21)
                .with_export_id([2; 16])
                .with_write_batch_limit(None),
        );
        let notes = files.seed_dir(1, "notes").unwrap();
        files.seed_file(notes, "v1.txt", &[0u8; 16]).unwrap();
        let (group1, rep1) = (MemTable::GROUP_ID, ReplicaId([1; 16]));
        let ts = Arc::new(Mutex::new(TableState {
            next_id: 1,
            ..Default::default()
        }));
        let tsvc = Arc::new(MockTableService {
            state: ts.clone(),
            group_id: group1,
        });
        let mut ag_cfg = ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)));
        (ag_cfg.allow_console_admin, ag_cfg.max_connections) = (true, 64);
        let objs = ObjectServices::scoped()
            .with_scope("user", objects.clone())
            .with_scope(
                "tenant:web-multipart-parts",
                Arc::new(MemObjects::default()),
            )
            .with_scope("protocol:registry", Arc::new(MemObjects::default()));
        let branch_state = Arc::new(MockBranchStateHandler::new(ts.clone()));
        let branch_table = Arc::new(MockBranchTableHandler::new(ts.clone()));
        let branch_ext = Arc::new(BranchRpcExtension::new(Arc::new(
            MockBranchAndTableHandler {
                branch: branch_state.clone(),
                table: branch_table,
            },
        )));
        let proj_ext = Arc::new(ProjectionRpcExtension::new(Arc::new(
            MockProjectionStateHandler {
                branches: branch_state.clone(),
                projections: Default::default(),
            },
        )));
        let combined = CombinedTableService::new(Some(tsvc), platform_tables.clone());
        let tbls = TableServices::new(combined.clone())
            .with_scan(combined.clone())
            .with_vector(combined.clone())
            .with_directory(combined.clone())
            .with_stream(combined.clone())
            .with_platform_ensure(combined);
        let ag_svcs = MultiplexServices::default()
            .with_objects(objs)
            .with_catalog(CatalogServices::new(catalog))
            .with_files(FilesServices::single(files.clone()))
            .with_agent_admin(Arc::new(MockAgent::new(None)))
            .with_table(tbls)
            .with_extension(branch_ext.as_ref())?
            .with_extension(proj_ext.as_ref())?
            .with_extension(&autorag_extension())?;
        let agent_srv = start_multiplex_tls(ag_cfg, ag_svcs, &ac, &ak, &ca_pem)?;

        let hooks: Arc<Mutex<Vec<HookConfig>>> = Arc::new(Mutex::new(webhook_url.map(|u| de(&format!(r#"{{"id":"admin-global-hook","name":"Admin","preset":"webhook","url":{},"secret_masked":null,"enabled":true,"dedup_window_secs":0,"filter":{{"event_types":[],"min_severity":"info","subjects":[]}}}}"#, to_j(&u)))).into_iter().collect()));
        let dlq: Arc<Mutex<Vec<HookDlqEntry>>> = Arc::new(Mutex::new(de(
            r#"[{"incarnation":1,"entry_id":"dlq-admin","hook_id":"admin-global-hook","event":{"specversion":"1.0","id":"evt-a","source":"gamja/ctrl","type":"cluster.degraded","time_ms":1700000000000,"subject":"cluster:main","severity":"warning","data":{}},"attempts":3,"last_error":"500","last_http_status":500,"failed_at_ms":1700000000100}]"#,
        )));
        let agents_list: Vec<AgentRecord> = de(&format!(
            r#"[{{"replica_id":"{}","pool_id":"pool-a","node_id":"agent-1","rack":"rack-1","rpc_addr":"{}","role":"primary","node_state":"active","labels":{{}},"last_heartbeat_ms":1}}]"#,
            rep1.to_hex(),
            agent_srv.address()
        ));
        let groups_list: Vec<ReplicaGroupRecord> = de(&format!(
            r#"[{{"group_id":"{}","leader_replica":"{}","term":1,"members":["{}"],"erasure":null,"last_promotion_ms":1,"sub_quorum_fail_closed":false}}]"#,
            group1.to_hex(),
            rep1.to_hex(),
            rep1.to_hex()
        ));
        let (auth_cfg, shield) = (
            Arc::new(Mutex::new(
                contracts::ops::ExternalAuthRuntimeConfig::default(),
            )),
            Arc::new(Mutex::new(contracts::security_shield::ShieldStatusReply {
                policy_revision: 0_u64,
                policy: Default::default(),
                active_worm_locks: vec![],
                quarantined_principals: vec![],
                suspected_alerts_total: 0,
            })),
        );

        // The real controller persists quarantine records into `_gamja.shield.quarantine`, which
        // every binary's canonical security sync reads; the mock mirrors that write path.
        let quarantine_tid =
            contracts::table::PlatformTableClient::from_unified(Arc::clone(&platform_tables))
                .ensure_table(&contracts::table::platform_specs::shield_quarantine_spec())?;
        let quarantine_table = Arc::clone(&platform_tables);
        let dlq_c = dlq.clone();
        let outbox: Arc<Mutex<Vec<contracts::events::OutboxEventRecord>>> = Arc::default();
        let outbox_c = Arc::clone(&outbox);
        let user_tables = ts.clone();
        let ctrl_handler: Arc<ControllerHandler> = Arc::new(move |req| {
            let quarantine_table = Arc::clone(&quarantine_table);
            let outbox = Arc::clone(&outbox_c);
            let (agents, groups, ts, hooks, dlq, auth_cfg, shield) = (
                agents_list.clone(),
                groups_list.clone(),
                ts.clone(),
                hooks.clone(),
                dlq_c.clone(),
                auth_cfg.clone(),
                shield.clone(),
            );
            Box::pin(async move {
                fn ok<T: serde::Serialize>(v: &T) -> Chr {
                    Chr::json(200, serde_json::to_vec(v).unwrap())
                }
                let nf = || {
                    Chr::json(
                        404,
                        transport::http_json::encode_status_error_body(404, "not found"),
                    )
                };
                let mk_dir = |tid| PartitionDirectorySnapshot {
                    table_id: tid,
                    epoch: 1,
                    partitions: vec![PartitionRange {
                        id: PartitionId(1),
                        table_id: tid,
                        start_key: vec![],
                        end_key: None,
                        group_id: group1,
                        epoch: 1,
                    }],
                };
                let z32 = [0u8; 32];
                match req.path.as_str() {
                    "/v1/ctrl/watch-delta" => Chr::binary(200, contracts::test_support::watch_delta_snapshot_body(&req.body, 1, &agents, &groups).unwrap()),
                    "/v1/ctrl/events/outbox" => { let p: transport::control::OutboxListRequest = js(&req.body); ok(&outbox.lock().unwrap().iter().filter(|r| r.seq > p.since_seq).take(p.limit).cloned().collect::<Vec<_>>()) }
                    "/v1/ctrl/cluster/snapshot" => ok(&json!({"cluster_id":"tls-cluster","revision":1,"term":1,"committed_order":1,"applied_order":1,"leader_id":rep1,"leader_addr":"https://127.0.0.1:7443","quorum_size":1,"controllers":[],"agents":agents,"replica_groups":groups,"ca_sha256_pin":z32,"active_join_tokens":0,"issued_certs_count":3,"audit_head_seq":1,"audit_head_hash":z32,"captured_at_ms":1700000000000u64})),
                    "/v1/ctrl/tables/create" => { let p: CreateTableRequest = js(&req.body); let mut g = ts.lock().unwrap(); let tid = TableId(g.next_id); g.next_id += 1; let schema = p.spec.into_schema(tid); g.by_name.insert(schema.name.clone(), schema.clone()); g.by_id.insert(tid.0, schema.clone()); ok(&json!({"schema": schema, "directory": mk_dir(tid)})) }
                    "/v1/ctrl/tables/describe" => { let p: DescribeTableRequest = js(&req.body); let g = ts.lock().unwrap(); p.table_id.and_then(|id| g.by_id.get(&id.0).cloned()).or_else(|| p.table_name.as_deref().and_then(|n| g.by_name.get(n).cloned())).map_or_else(nf, |s| ok(&json!({"directory": mk_dir(s.id), "schema": s}))) }
                    "/v1/ctrl/tables/list" => ok(&ListTablesReply { tables: ts.lock().unwrap().by_name.values().cloned().collect(), last_evaluated_table_name: None }),
                    "/v1/ctrl/tables/delete" => { let p: DeleteTableRequest = js(&req.body); let mut g = ts.lock().unwrap(); match p.table_name.as_deref().and_then(|n| g.by_name.remove(n)).or_else(|| p.table_id.and_then(|id| g.by_id.remove(&id.0))) { Some(s) => { g.by_id.remove(&s.id.0); g.by_name.remove(&s.name); g.items.remove(&s.id.0); ok(&json!({"deleted": true, "table_id": s.id, "table_name": s.name})) } None => nf() } }
                    "/v1/ctrl/tables/directory" => ok(&mk_dir(js::<TableDirectoryRequest>(&req.body).table_id.unwrap_or(TableId(1)))),
                    "/v1/ctrl/hooks/list" => ok(&*hooks.lock().unwrap()),
                    "/v1/ctrl/hooks/upsert" => { let up: HookUpsertRequest = js(&req.body); let cfg = HookConfig { id: up.id, name: up.name, preset: up.preset, url: up.url, secret_masked: up.secret.as_ref().map(|s| contracts::events::mask_secret(s.expose_secret())), enabled: up.enabled, dedup_window_secs: up.dedup_window_secs, filter: up.filter }; let mut g = hooks.lock().unwrap(); if let Some(i) = g.iter().position(|h| h.id == cfg.id) { g[i] = cfg.clone(); } else { g.push(cfg.clone()); } ok(&cfg) }
                    "/v1/ctrl/hooks/delete" => { let id = js::<Value>(&req.body)["hook_id"].as_str().unwrap_or("").to_owned(); hooks.lock().unwrap().retain(|h| h.id != id); Chr::json(200, br#"{"deleted":true}"#.to_vec()) }
                    "/v1/ctrl/hooks/test" => {
                        let transport::control::HookTestRequest { hook_id, .. } = js(&req.body);
                        if !hooks.lock().unwrap().iter().any(|hook| hook.id == hook_id) {
                            return nf();
                        }
                        ok(&HookDeliveryRecord {
                            delivery_id: format!("delivery-test-{hook_id}"),
                            event_id: format!("hook-test-{hook_id}"),
                            hook_id,
                            event_type: "io.gamja.hook.test".into(),
                            status: HookDeliveryStatus::Delivered,
                            attempt: 1,
                            http_status: Some(200),
                            error: None,
                            updated_at_ms: 1_700_000_005_000,
                        })
                    }
                    "/v1/ctrl/hooks/dlq/list" => ok(&json!({"entries":&*dlq.lock().unwrap(),"next_cursor":null})),
                    "/v1/ctrl/hooks/dlq/replay" => { let id = js::<Value>(&req.body)["entry_id"].as_str().unwrap_or("").to_owned(); let mut g = dlq.lock().unwrap(); g.iter().position(|e| e.entry_id == id).map_or_else(nf, |i| { let e = g.remove(i); ok(&json!({"delivery_id":format!("deliv-{}", e.entry_id),"hook_id":e.hook_id,"event_id":e.event.id,"event_type":e.event.event_type,"status":"delivered","attempt":e.attempts+1,"http_status":200,"error":null,"updated_at_ms":1700000005000u64})) }) }
                    "/v1/ctrl/ops/quotas/list" => Chr::json(200, br#"[{"tenant_id":"bucket-a","soft_bytes":1000000,"hard_bytes":2000000,"max_iops":1000,"max_bandwidth_bps":10000000,"warn_at_pct":80}]"#.to_vec()),
                    "/v1/ctrl/ops/ilm/list" => Chr::json(200, br#"[{"policy_id":"ilm-a","dataset":"bucket-a","rules":[{"id":"expire-logs","prefix":"logs/","action":{"action":"expire","after_days":30},"enabled":true}],"updated_at_ms":1700000000000}]"#.to_vec()),
                    "/v1/ctrl/ops/auth/get" => ok(&auth_cfg.lock().unwrap().masked()),
                    "/v1/ctrl/ops/auth/runtime" => {
                        if req.peer.as_ref().map(|p| p.role) != Some(PeerRole::Console) {
                            Chr::json(
                                403,
                                transport::http_json::encode_status_error_body(
                                    403,
                                    "console role required",
                                ),
                            )
                        } else {
                            ok(&*auth_cfg.lock().unwrap())
                        }
                    }
                    "/v1/ctrl/ops/auth/upsert" => {
                        let up: contracts::ops::ControllerExternalAuthUpsertReq = js(&req.body);
                        let mut g = auth_cfg.lock().unwrap();
                        *g = up.merge(g.clone(), 1_700_000_000_000).unwrap();
                        ok(&g.masked())
                    }
                    "/v1/ctrl/ops/auth/scim/rotate" => {
                        let tok = "scim_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
                        let masked = contracts::events::mask_secret(tok);
                        let mut g = auth_cfg.lock().unwrap();
                        g.config.revision += 1;
                        g.config.scim.token_masked = Some(masked.clone());
                        g.scim_static_bearer_token = Some(contracts::SecretString::new(tok));
                        g.config.updated_at_ms = 1_700_000_000_001;
                        ok(&contracts::ops::ScimRotateTokenResp {
                            token: tok.into(),
                            token_masked: masked,
                        })
                    }
                    "/v1/ctrl/ops/shield/status" => ok(&*shield.lock().unwrap()),
                    "/v1/ctrl/ops/shield/policy" => { let update: contracts::security_shield::ShieldPolicyUpdate = js(&req.body);
                    let mut status = shield.lock().unwrap();
                    assert_eq!(status.policy_revision, update.expected_policy_revision);
                    status.policy_revision += 1;
                    status.policy = update.policy;
                    ok(&contracts::security_shield::ShieldPolicyReply { policy: status.policy.clone(), policy_revision: status.policy_revision }) }
                    "/v1/ctrl/ops/shield/worm/seal" => { let s: transport::SealWormRequest = js(&req.body); let now = 1_700_000_100_000u64; let lock = contracts::security_shield::WormLockRecord { lock_id: s.lock_id.unwrap_or_else(|| format!("worm-{}", s.target.base_generation)), target: s.target, retain_until_ms: s.retain_until_ms.unwrap_or(now + s.retain_secs * 1000), sealed_at_ms: s.sealed_at_ms.unwrap_or(now), sealed_by: s.sealed_by.unwrap_or_else(|| "console".into()) }; shield.lock().unwrap().active_worm_locks.push(lock.clone()); ok(&lock) }
                    "/v1/ctrl/ops/shield/worm/restore" => { let r: transport::RestoreWormRequest = js(&req.body); shield.lock().unwrap().active_worm_locks.iter().find(|l| l.lock_id == r.lock_id).cloned().map_or_else(nf, |lock| ok(&json!({"restored":true,"target_scope":r.target_scope.unwrap_or_else(|| lock.target.scope.clone()),"target_generation":r.target_generation.unwrap_or(lock.target.base_generation),"lock":lock,"restored_at_ms":1700000200000u64}))) }
                    "/v1/ctrl/ops/shield/quarantine" => { let q: transport::QuarantineRequest = js(&req.body); let rec = contracts::security_shield::QuarantinedPrincipal { target: q.target, incident_id: q.incident_id.unwrap_or_else(|| "inc-1".into()), quarantined_at_ms: 1_700_000_150_000, quarantined_by: q.quarantined_by.unwrap_or_else(|| "console".into()) }; let mut g = shield.lock().unwrap(); g.quarantined_principals.retain(|p| p.target.principal_id != rec.target.principal_id); g.quarantined_principals.push(rec.clone()); quarantine_table.transact_write(&contracts::shield::put_quarantine_record_transact(quarantine_tid, &rec, None).unwrap()).unwrap(); ok(&rec) }
                    "/v1/ctrl/ops/shield/unquarantine" => { let u: transport::UnquarantineRequest = js(&req.body); quarantine_table.transact_write(&contracts::shield::delete_quarantine_record_transact(quarantine_tid, &u.principal_id)).unwrap(); let mut g = shield.lock().unwrap(); g.quarantined_principals.iter().position(|p| p.target.principal_id == u.principal_id).map_or_else(nf, |i| ok(&json!({"unquarantined": true, "principal": g.quarantined_principals.remove(i)}))) }
                    _ => nf(),
                }
            })
        });
        let ctrl_srv = start_controller_tls(
            ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
            MultiplexServices::default().with_controller_api(ctrl_handler),
            &cc,
            &ck,
            &ca_pem,
        )?;
        let boot = BootstrapSettings {
            controller_seeds: vec![format!("https://{}", ctrl_srv.address())],
            pki_dir: Some(pki_dir),
            node_id: Some("console-tls".into()),
            ..Default::default()
        };
        let (ap_addr, ap_handle) = if let Some(cap) = ap_cap {
            let (apc, apk) = cluster_leaf(PeerRole::Autopilot, "autopilot-tls");
            let (addr, h) = start_mock_autopilot_mtls_server(&ca_pem, &apc, &apk, cap).await;
            (Some(addr), Some(h))
        } else {
            (None, None)
        };
        let (node, origin) =
            start_console(dir.path(), pw, None, with_ep, ap_addr, boot, configure_user).await;
        Ok(Self {
            _dir: dir,
            node,
            agent_srv,
            ctrl_srv,
            origin,
            objects,
            user_tables,
            platform_tables,
            branch_state,
            files,
            dlq,
            outbox,
            ap_handle,
        })
    }
    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(h) = self.ap_handle.take() {
            h.abort();
            let _ = h.await;
        }
        self.node.shutdown().await?;
        self.agent_srv.shutdown()?;
        self.ctrl_srv.shutdown()
    }
}
