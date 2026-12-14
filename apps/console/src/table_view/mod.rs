//! Read-only Table & Vector observability aggregation for `gamja-console`.
//!
//! Combines `ControllerClient` (`list_tables`, `describe_table`), `:7000` `TablePort::table_metrics`,
//! and structured authenticated `AgentTelemetry::table` payloads into [`TableOverviewView`] and
//! [`TableClusterTelemetry`].

pub mod models;
#[cfg(feature = "admin")]
mod platform;
pub mod query;
#[cfg(test)]
mod tests;

pub use models::{TableClusterTelemetry, TableOverviewView};
#[cfg(feature = "admin")]
pub(crate) use platform::{collect_platform_tables, inspect_platform_table};
pub use query::{
    HybridSearchReq, MultiVecSearchReq, execute_hybrid_search, execute_multivec_search,
};

use contracts::{
    agent::AgentTelemetry,
    table::{
        PartitionDirectoryPort, PartitionDirectorySnapshot, TableId, TableMetricsSnapshot,
        TableName, TablePort, TableSchema, TableTelemetrySummary,
    },
};
use model::{Error, Result, exec::global_fanout_pool};
use models::build_table_view;
use std::{collections::BTreeSet, net::SocketAddr};
use transport::{
    AgentPool, ControllerClient, DescribeTableRequest, ListTablesRequest, ListTablesScope,
};

const MAX_CONSOLE_TABLES: usize = 32;

/// Collect bounded Table & Vector observability across controller, `:7000` TablePort,
/// and structured mTLS `AgentTelemetry` payloads already fetched from live agents.
pub fn collect_table_observability(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    agent_telemetry: &[AgentTelemetry],
) -> (Vec<TableOverviewView>, Option<TableClusterTelemetry>) {
    let (summary, discovered_ids) = aggregate_agent_table_telemetry(agent_telemetry);
    let tables = if let Some(ctrl) = controller {
        collect_from_controller(pool, ctrl, ListTablesScope::UserOnly)
    } else {
        collect_from_direct_agent(pool, &discovered_ids)
    };
    let telemetry = merge_telemetry(summary, &tables);
    (tables, telemetry)
}

/// Resolve a user (non-platform) table schema and partition directory; platform-managed
/// tables fail closed with `Unauthorized`.
pub fn resolve_table(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
) -> Result<(TableSchema, Option<PartitionDirectorySnapshot>)> {
    if contracts::table::is_platform_table_name(table_name) {
        return Err(Error::Unauthorized);
    }
    let parsed = TableName::parse(table_name)?;
    let (schema, dir) = if let Some(ctrl) = controller {
        let reply = ctrl.describe_table(&DescribeTableRequest::by_name(parsed.as_str()))?;
        (reply.schema, Some(reply.directory))
    } else {
        let client = pool.table_client()?;
        let schema = client.get_table_schema_by_name(&parsed)?;
        let dir = client.get_directory(schema.id).ok();
        (schema, dir)
    };
    if schema.is_platform_managed() {
        return Err(Error::Unauthorized);
    }
    Ok((schema, dir))
}

/// Aggregates structured `AgentTelemetry::table` payloads across agents and extracts
/// unique persisted table IDs for direct-agent schema discovery.
pub(crate) fn aggregate_agent_table_telemetry(
    agent_telemetry: &[AgentTelemetry],
) -> (Option<TableClusterTelemetry>, Vec<u64>) {
    let mut table_ids = BTreeSet::new();
    let summaries: Vec<&TableTelemetrySummary> = agent_telemetry
        .iter()
        .filter_map(|tel| tel.table.as_ref())
        .collect();
    for summary in &summaries {
        for row in &summary.tables {
            let id = row.table_id.get();
            if id > 0 {
                table_ids.insert(id);
            }
        }
    }
    let aggregated = TableTelemetrySummary::aggregate_cluster(summaries);
    (aggregated, table_ids.into_iter().collect())
}

fn list_bounded_schemas(ctrl: &ControllerClient, scope: ListTablesScope) -> Vec<TableSchema> {
    let mut schemas = Vec::new();
    let mut cursor: Option<String> = None;
    let wants_platform = scope == ListTablesScope::PlatformOnly;
    while schemas.len() < MAX_CONSOLE_TABLES {
        let remaining = MAX_CONSOLE_TABLES - schemas.len();
        let req = ListTablesRequest {
            exclusive_start_table_name: cursor.take(),
            limit: remaining.min(100),
            scope,
        };
        let Ok(reply) = ctrl.list_tables(&req) else {
            break;
        };
        if reply.tables.is_empty() {
            break;
        }
        schemas.extend(reply.tables.into_iter().filter(|s| {
            scope == ListTablesScope::All || s.is_platform_managed() == wants_platform
        }));
        if let Some(next) = reply.last_evaluated_table_name {
            cursor = Some(next);
        } else {
            break;
        }
    }
    schemas.truncate(MAX_CONSOLE_TABLES);
    schemas
}

pub(super) fn collect_from_controller(
    pool: &AgentPool,
    ctrl: &ControllerClient,
    scope: ListTablesScope,
) -> Vec<TableOverviewView> {
    let schemas = list_bounded_schemas(ctrl, scope);
    if schemas.is_empty() {
        return Vec::new();
    }
    let ctrl = ctrl.clone();
    let pool = pool.clone();
    global_fanout_pool()
        .map(schemas, move |schema| {
            let dir = ctrl
                .describe_table(&DescribeTableRequest::by_id(schema.id))
                .ok()
                .map(|r| r.directory);
            let metrics =
                collect_table_metrics(&pool, schema.id, schema.is_platform_managed(), dir.as_ref());
            build_table_view(schema, dir.as_ref(), metrics)
        })
        .unwrap_or_default()
}

fn collect_from_direct_agent(pool: &AgentPool, discovered_ids: &[u64]) -> Vec<TableOverviewView> {
    collect_direct_filtered(pool, discovered_ids, false)
}

pub(super) fn collect_direct_filtered(
    pool: &AgentPool,
    discovered_ids: &[u64],
    want_platform: bool,
) -> Vec<TableOverviewView> {
    let ids: Vec<u64> = discovered_ids
        .iter()
        .copied()
        .take(MAX_CONSOLE_TABLES)
        .collect();
    if ids.is_empty() {
        return Vec::new();
    }
    let Ok(client) = (if want_platform {
        pool.platform_table_client()
    } else {
        pool.table_client()
    }) else {
        return Vec::new();
    };
    let views = global_fanout_pool()
        .map(ids, move |id| {
            let tid = TableId(id);
            let schema = client.get_table_schema(tid).ok()?;
            if schema.is_platform_managed() != want_platform {
                return None;
            }
            let dir = client.get_directory(tid).ok();
            let metrics = client.table_metrics(tid).ok();
            Some(build_table_view(schema, dir.as_ref(), metrics))
        })
        .unwrap_or_default();
    views.into_iter().flatten().collect()
}

pub(super) fn collect_table_metrics(
    pool: &AgentPool,
    table_id: TableId,
    is_platform: bool,
    dir: Option<&PartitionDirectorySnapshot>,
) -> Option<TableMetricsSnapshot> {
    let groups: BTreeSet<_> = dir
        .into_iter()
        .flat_map(|d| &d.partitions)
        .map(|part| part.group_id)
        .collect();
    // Pin the selected addresses so a pool refresh cannot change the fan-out destinations.
    let addresses: BTreeSet<_> = groups
        .into_iter()
        .filter_map(|group| pool.group_endpoint(group).ok().map(|ep| ep.address))
        .collect();
    let fanout_pool = pool.clone();
    let snaps = global_fanout_pool()
        .map(addresses.iter().copied().collect(), move |address| {
            table_metrics_at(&fanout_pool, table_id, is_platform, address)
        })
        .unwrap_or_default();
    snaps.into_iter().flatten().reduce(add_metrics).or_else(|| {
        let primary = pool.primary_endpoint().ok()?.address;
        if addresses.contains(&primary) {
            return None;
        }
        table_metrics_at(pool, table_id, is_platform, primary)
    })
}

fn table_metrics_at(
    pool: &AgentPool,
    table_id: TableId,
    is_platform: bool,
    address: SocketAddr,
) -> Option<TableMetricsSnapshot> {
    let client = if is_platform {
        pool.platform_table_client_at(address).ok()?
    } else {
        pool.table_client_at(address).ok()?
    };
    client.table_metrics(table_id).ok()
}

fn add_metrics(mut a: TableMetricsSnapshot, b: TableMetricsSnapshot) -> TableMetricsSnapshot {
    a.item_count = a.item_count.saturating_add(b.item_count);
    a.total_bytes = a.total_bytes.saturating_add(b.total_bytes);
    a.read_ops_total = a.read_ops_total.saturating_add(b.read_ops_total);
    a.write_ops_total = a.write_ops_total.saturating_add(b.write_ops_total);
    a.vector_queries_total = a
        .vector_queries_total
        .saturating_add(b.vector_queries_total);
    a.cdc_events_pending = a.cdc_events_pending.saturating_add(b.cdc_events_pending);
    a.captured_at_ms = a.captured_at_ms.max(b.captured_at_ms);
    a
}

fn merge_telemetry(
    structured: Option<TableClusterTelemetry>,
    tables: &[TableOverviewView],
) -> Option<TableClusterTelemetry> {
    if structured.is_none() && tables.is_empty() {
        return None;
    }
    let mut out = structured.unwrap_or_default();
    let mut has_rpc_metrics = false;
    let mut sum_items = 0u64;
    let mut sum_bytes = 0u64;
    let mut sum_reads = 0u64;
    let mut sum_writes = 0u64;
    let mut sum_vqueries = 0u64;
    let mut sum_cdc = 0u64;

    for t in tables {
        if let Some(m) = t.metrics.0 {
            has_rpc_metrics = true;
            sum_items = sum_items.saturating_add(m.item_count);
            sum_bytes = sum_bytes.saturating_add(m.total_bytes);
            sum_reads = sum_reads.saturating_add(m.read_ops_total);
            sum_writes = sum_writes.saturating_add(m.write_ops_total);
            sum_vqueries = sum_vqueries.saturating_add(m.vector_queries_total);
            sum_cdc = sum_cdc.saturating_add(m.cdc_events_pending);
        }
    }

    if has_rpc_metrics {
        if out.items_total == 0 {
            out.items_total = sum_items;
        }
        if out.total_bytes == 0 {
            out.total_bytes = sum_bytes;
        }
        if out.read_ops_total == 0 {
            out.read_ops_total = sum_reads;
        }
        if out.write_ops_total == 0 {
            out.write_ops_total = sum_writes;
        }
        if out.vector_queries_total == 0 {
            out.vector_queries_total = sum_vqueries;
        }
        if out.cdc_events_pending == 0 {
            out.cdc_events_pending = sum_cdc;
        }
    }

    Some(out)
}

#[cfg(test)]
mod fanout_tests {
    use super::*;
    use contracts::table::{
        AbortTransactReq, AttributeType, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
        GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, KeyAttribute, KeySchema,
        MultiVectorQueryReq, MultiVectorQueryResp, PartitionRange, PollCdcReq, PollCdcResp,
        PrepareTransactReq, PrepareTransactResp, ProvisionedThroughput, PutItemReq, PutItemResp,
        QueryReq, QueryResp, StreamConsumerPort, TableName, TransactWriteReq, TransactWriteResp,
        UpdateItemReq, UpdateItemResp, VectorQueryReq, VectorQueryResp, VectorSearchPort,
    };
    use model::{Error, Result};
    use parking_lot::{Condvar, Mutex};
    use std::{
        collections::BTreeMap,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use transport::{AgentEndpoint, MultiplexServices, TableServices};

    struct MockBarrier {
        count: Mutex<usize>,
        cv: Condvar,
        target: usize,
    }

    impl MockBarrier {
        fn new(target: usize) -> Arc<Self> {
            Arc::new(Self {
                count: Mutex::new(0),
                cv: Condvar::new(),
                target,
            })
        }

        fn arrive_and_wait(&self) {
            let mut guard = self.count.lock();
            *guard += 1;
            self.cv.notify_all();
            while *guard < self.target {
                let res = self.cv.wait_for(&mut guard, Duration::from_secs(5));
                assert!(
                    !res.timed_out(),
                    "expected {} parallel tasks, only {} arrived",
                    self.target,
                    *guard
                );
            }
        }
    }

    struct StubTableNode {
        schemas: BTreeMap<TableId, TableSchema>,
        metrics: BTreeMap<TableId, TableMetricsSnapshot>,
        fail_dir: BTreeSet<TableId>,
        barrier: Option<Arc<MockBarrier>>,
        barrier_tables: BTreeSet<TableId>,
        metric_calls: AtomicUsize,
    }

    impl StubTableNode {
        fn new() -> Self {
            Self {
                schemas: BTreeMap::new(),
                metrics: BTreeMap::new(),
                fail_dir: BTreeSet::new(),
                barrier: None,
                barrier_tables: BTreeSet::new(),
                metric_calls: AtomicUsize::new(0),
            }
        }
    }

    impl TablePort for StubTableNode {
        fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
            Err(Error::NotFound)
        }
        fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
            Err(Error::NotFound)
        }
        fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
            Err(Error::NotFound)
        }
        fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
            Err(Error::NotFound)
        }
        fn query(&self, _: &QueryReq) -> Result<QueryResp> {
            Err(Error::NotFound)
        }
        fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
            Err(Error::NotFound)
        }
        fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
            Err(Error::NotFound)
        }
        fn transact_write(&self, _: &TransactWriteReq) -> Result<TransactWriteResp> {
            Err(Error::NotFound)
        }
        fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            Err(Error::NotFound)
        }
        fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
            Ok(())
        }
        fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
            Ok(())
        }
        fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
            self.metric_calls.fetch_add(1, Ordering::AcqRel);
            if let Some(b) = &self.barrier
                && (self.barrier_tables.is_empty() || self.barrier_tables.contains(&table_id))
            {
                b.arrive_and_wait();
            }
            self.metrics.get(&table_id).copied().ok_or(Error::NotFound)
        }
    }

    impl VectorSearchPort for StubTableNode {
        fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
            Err(Error::NotFound)
        }
        fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
            Err(Error::NotFound)
        }
        fn hybrid_query(&self, _: &HybridQueryReq) -> Result<HybridQueryResp> {
            Err(Error::NotFound)
        }
        fn multi_vector_query(&self, _: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
            Err(Error::NotFound)
        }
    }

    impl StreamConsumerPort for StubTableNode {
        fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
            Err(Error::NotFound)
        }
    }

    impl PartitionDirectoryPort for StubTableNode {
        fn get_table_schema(&self, id: TableId) -> Result<TableSchema> {
            if let Some(b) = &self.barrier
                && self.barrier_tables.contains(&id)
            {
                b.arrive_and_wait();
            }
            self.schemas.get(&id).cloned().ok_or(Error::NotFound)
        }
        fn get_table_schema_by_name(&self, _: &TableName) -> Result<TableSchema> {
            Err(Error::NotFound)
        }
        fn get_directory(&self, id: TableId) -> Result<PartitionDirectorySnapshot> {
            if self.fail_dir.contains(&id) {
                return Err(Error::NotFound);
            }
            Ok(PartitionDirectorySnapshot {
                table_id: id,
                epoch: 1,
                partitions: vec![],
            })
        }
        fn route_key(&self, _: TableId, _: &[u8]) -> Result<PartitionRange> {
            Err(Error::NotFound)
        }
    }

    fn sample_schema(id: u64, name: &str) -> TableSchema {
        TableSchema {
            id: TableId(id),
            name: name.into(),
            ownership: contracts::table::TableOwnership::default(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: vec![],
            gsis: vec![],
            vector_indexes: vec![],
            sparse_indexes: vec![],
            payload_indexes: vec![],
            multi_vector_indexes: vec![],
            ttl: None,
            throughput: ProvisionedThroughput {
                read_capacity_units: 10,
                write_capacity_units: 10,
            },
            created_at_ms: 1_700_000_000_000,
            incarnation: 0,
            stream_specification: None,
            schema_version: 0,
        }
    }

    fn sample_metrics(id: u64, items: u64, bytes: u64, ts: u64) -> TableMetricsSnapshot {
        TableMetricsSnapshot {
            table_id: TableId(id),
            item_count: items,
            total_bytes: bytes,
            read_ops_total: items * 2,
            write_ops_total: items,
            vector_queries_total: 3,
            cdc_events_pending: 1,
            captured_at_ms: ts,
        }
    }

    #[cfg(all(feature = "user", feature = "admin"))]
    #[test]
    fn controller_table_views_keep_pool_destinations_when_discovery_disagrees() -> Result<()> {
        assert_controller_table_metrics(true)
    }

    #[cfg(all(feature = "user", feature = "admin"))]
    #[test]
    fn controller_table_views_deduplicate_unmapped_group_primary_fallback() -> Result<()> {
        assert_controller_table_metrics(false)
    }

    #[cfg(all(feature = "user", feature = "admin"))]
    fn assert_controller_table_metrics(controller_leader_mismatch: bool) -> Result<()> {
        use contracts::{
            agent::NodeState,
            controller::{AgentRecord, ReplicaGroupRecord},
            replication::ReplicaRole,
            replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
            table::{PartitionId, PlatformService, TableOwnership},
        };
        use std::net::Ipv4Addr;
        use transport::{
            ControllerHandler, ControllerHttpResponse, DescribeTableReply, ListTablesReply,
            ServerConfig, ServerHandle, start_controller_tls,
        };
        fn agent_record(endpoint: &AgentEndpoint) -> AgentRecord {
            AgentRecord {
                replica_id: endpoint.replica_id.unwrap(),
                pool_id: "pool".into(),
                node_id: endpoint.node_id.clone(),
                rpc_addr: endpoint.address.to_string(),
                role: ReplicaRole::Primary,
                node_state: NodeState::Active,
                rack: String::new(),
                metrics_addr: None,
                last_heartbeat_ms: 1,
                last_status: None,
                zone: None,
                media_class: None,
                tier_role: None,
                labels: BTreeMap::new(),
                primary_affinity: None,
            }
        }

        fn start_table_controller(
            topology: (Vec<AgentRecord>, Vec<ReplicaGroupRecord>),
            tables: [DescribeTableReply; 2],
        ) -> Result<(ServerHandle, ControllerClient, Arc<AtomicUsize>)> {
            let discovery_calls = Arc::new(AtomicUsize::new(0));
            let calls = Arc::clone(&discovery_calls);
            let handler: Arc<ControllerHandler> = Arc::new(move |req| {
                let body = match req.path.as_str() {
                    "/v1/ctrl/watch-delta" => {
                        calls.fetch_add(1, Ordering::AcqRel);
                        let body = contracts::test_support::watch_delta_snapshot_body(
                            &req.body,
                            1,
                            &topology.0,
                            &topology.1,
                        )
                        .unwrap();
                        return Box::pin(async move { ControllerHttpResponse::binary(200, body) });
                    }
                    "/v1/ctrl/tables/list" => {
                        let request: ListTablesRequest = serde_json::from_slice(&req.body).unwrap();
                        let platform = request.scope == ListTablesScope::PlatformOnly;
                        let reply = ListTablesReply {
                            tables: vec![tables[usize::from(platform)].schema.clone()],
                            last_evaluated_table_name: None,
                        };
                        Some(serde_json::to_vec(&reply).unwrap())
                    }
                    "/v1/ctrl/tables/describe" => {
                        let request: DescribeTableRequest =
                            serde_json::from_slice(&req.body).unwrap();
                        tables
                            .iter()
                            .find(|table| {
                                request.table_id == Some(table.schema.id)
                                    || request.table_name.as_deref()
                                        == Some(table.schema.name.as_str())
                            })
                            .map(|reply| serde_json::to_vec(reply).unwrap())
                    }
                    _ => None,
                };
                Box::pin(async move {
                    match body {
                        Some(body) => ControllerHttpResponse::json(200, body),
                        None => {
                            ControllerHttpResponse::json(404, br#"{"error":"not found"}"#.to_vec())
                        }
                    }
                })
            });
            let mtls = crate::test_mtls::get();
            let server = start_controller_tls(
                ServerConfig::mtls((Ipv4Addr::LOCALHOST, 0).into()),
                MultiplexServices::default().with_controller_api(handler),
                &mtls.srv_cert,
                &mtls.srv_key,
                &mtls.ca,
            )?;
            let client = ControllerClient::connect_mtls(
                vec![format!("https://{}", server.address())],
                &mtls.ca,
                &mtls.cli_cert,
                &mtls.cli_key,
            )?;
            Ok((server, client, discovery_calls))
        }

        let tid = TableId(42);
        let mut platform_schema = sample_schema(43, "_gamja.console.metrics");
        platform_schema.ownership = TableOwnership::PlatformManaged {
            service: PlatformService::Console,
        };
        let barrier = MockBarrier::new(2);

        let mut node0 = StubTableNode::new();
        node0
            .metrics
            .insert(tid, sample_metrics(42, 10, 100, 1_000));
        node0
            .metrics
            .insert(platform_schema.id, sample_metrics(43, 15, 150, 1_000));
        node0.barrier = Some(Arc::clone(&barrier));

        let mut node1 = StubTableNode::new();
        node1
            .metrics
            .insert(tid, sample_metrics(42, 25, 250, 2_000));
        node1
            .metrics
            .insert(platform_schema.id, sample_metrics(43, 20, 200, 2_000));
        node1.barrier = Some(Arc::clone(&barrier));

        let mut node_err = StubTableNode::new();
        for node in [&mut node0, &mut node1, &mut node_err] {
            node.schemas
                .insert(platform_schema.id, platform_schema.clone());
        }
        let node0 = Arc::new(node0);
        let node1 = Arc::new(node1);
        let node_err = Arc::new(node_err);

        let mtls = crate::test_mtls::get();
        let serve = |node: &Arc<StubTableNode>| {
            mtls.serve(
                MultiplexServices::default()
                    .with_table(TableServices::new(node.clone()).with_directory(node.clone())),
            )
        };
        let srv0 = serve(&node0)?;
        let srv1 = serve(&node1)?;
        let srv_err = serve(&node_err)?;

        let g_main = ReplicaGroupId([1; 16]);
        let g_missing = ReplicaGroupId([2; 16]);
        let g_shared = ReplicaGroupId([3; 16]);
        let g_err = ReplicaGroupId([4; 16]);
        let g_other = ReplicaGroupId([5; 16]);
        let reps = [1, 2, 3].map(|i| ReplicaId([i; 16]));
        let addrs = [srv0.address(), srv1.address(), srv_err.address()];
        let endpoints: Vec<AgentEndpoint> = reps
            .iter()
            .zip(addrs)
            .enumerate()
            .map(|(i, (rep, addr))| AgentEndpoint {
                node_id: format!("node-{i}"),
                replica_id: Some(*rep),
                address: addr,
                is_primary: i == 0,
                ready: true,
            })
            .collect();
        let mut groups: Vec<ReplicaGroupRecord> = [g_main, g_shared, g_other, g_err]
            .into_iter()
            .zip([reps[0], reps[0], reps[1], reps[2]])
            .map(|(gid, rep)| ReplicaGroupRecord {
                group_id: gid,
                leader_replica: rep,
                term: AuthorityTerm(1),
                members: vec![rep],
                erasure: None,
                last_promotion_ms: 1,
                sub_quorum_fail_closed: false,
            })
            .collect();

        let pool = AgentPool::new(endpoints.clone(), mtls.pool_cfg())?;
        pool.replace_topology(1, endpoints.clone(), &groups)?;
        if controller_leader_mismatch {
            let group = groups.iter_mut().find(|g| g.group_id == g_other).unwrap();
            group.leader_replica = reps[0];
            group.members = vec![reps[0]];
        }

        let error_dir = PartitionDirectorySnapshot {
            table_id: tid,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: vec![],
                end_key: None,
                group_id: g_err,
                epoch: 1,
            }],
        };
        let directory = |table_id| PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: [g_main, g_main, g_shared, g_other, g_err, g_missing]
                .into_iter()
                .zip(0_u8..)
                .map(|(group_id, index)| PartitionRange {
                    id: PartitionId(u64::from(index) + 1),
                    table_id,
                    start_key: if index == 0 { vec![] } else { vec![index] },
                    end_key: (index < 5).then(|| vec![index + 1]),
                    group_id,
                    epoch: 1,
                })
                .collect(),
        };
        let platform_name = platform_schema.name.clone();
        let platform_id = platform_schema.id;
        let topology = (endpoints.iter().map(agent_record).collect(), groups);
        let (_server, controller, discovery_calls) = start_table_controller(
            topology,
            [
                DescribeTableReply {
                    schema: sample_schema(42, "user-metrics"),
                    directory: directory(tid),
                },
                DescribeTableReply {
                    schema: platform_schema,
                    directory: directory(platform_id),
                },
            ],
        )?;
        let counts = || {
            [
                &node0.metric_calls,
                &node1.metric_calls,
                &node_err.metric_calls,
            ]
            .map(|calls| calls.load(Ordering::Acquire))
        };
        let assert_metrics = |view: &TableOverviewView, table_id| {
            let agg = view.metrics.0.expect("the healthy groups report metrics");
            assert_eq!(agg.table_id, table_id);
            assert_eq!(agg.item_count, 35);
            assert_eq!(agg.total_bytes, 350);
            assert_eq!(agg.captured_at_ms, 2_000);
        };
        let user = crate::user_tables_ops::list_all_tables(&pool, Some(&controller));
        assert_eq!(user.len(), 1);
        assert_metrics(&user[0], tid);
        assert_eq!(counts(), [1, 1, 1]);
        let platform = collect_platform_tables(&pool, Some(&controller));
        assert_eq!(platform.len(), 1);
        assert_metrics(&platform[0], platform_id);
        assert_eq!(counts(), [2, 2, 2]);
        let inspected = inspect_platform_table(&pool, Some(&controller), &platform_name)?;
        assert_metrics(&inspected, platform_id);
        assert_eq!(counts(), [3, 3, 3]);
        assert_eq!(discovery_calls.load(Ordering::Acquire), 0);

        let primary = collect_table_metrics(&pool, tid, false, Some(&error_dir));
        assert_eq!(primary, Some(sample_metrics(42, 10, 100, 1_000)));
        assert_eq!(counts(), [4, 3, 4]);

        let mut primary_dir = error_dir;
        primary_dir.partitions[0].group_id = g_main;
        assert!(collect_table_metrics(&pool, TableId(44), false, Some(&primary_dir)).is_none());
        assert_eq!(counts(), [5, 3, 4]);
        Ok(())
    }

    #[test]
    fn collect_from_direct_agent_preserves_order_and_handles_partial_errors() -> Result<()> {
        let barrier = MockBarrier::new(2);
        let mut node = StubTableNode::new();
        node.schemas.insert(TableId(1), sample_schema(1, "tbl-1"));
        node.schemas.insert(TableId(2), sample_schema(2, "tbl-2"));
        node.schemas.insert(TableId(3), sample_schema(3, "tbl-3"));
        node.metrics
            .insert(TableId(2), sample_metrics(2, 20, 200, 2_000));
        node.metrics
            .insert(TableId(3), sample_metrics(3, 30, 300, 3_000));
        node.fail_dir.insert(TableId(1));
        node.barrier = Some(Arc::clone(&barrier));
        node.barrier_tables.insert(TableId(3));
        node.barrier_tables.insert(TableId(2));
        let node = Arc::new(node);

        let mtls = crate::test_mtls::get();
        let srv = mtls.serve(
            MultiplexServices::default().with_table(
                TableServices::from_ports(node.clone(), node.clone(), node.clone())
                    .with_directory(node),
            ),
        )?;
        let pool = AgentPool::direct(AgentEndpoint::direct(srv.address()), mtls.pool_cfg())?;

        assert!(collect_from_direct_agent(&pool, &[]).is_empty());

        let single = collect_from_direct_agent(&pool, &[1]);
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].name, "tbl-1");

        let views = collect_from_direct_agent(&pool, &[3, 99, 1, 2]);
        let names: Vec<&str> = views.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(names, vec!["tbl-3", "tbl-1", "tbl-2"]);
        assert_eq!(views[0].metrics.0.unwrap().item_count, 30);
        assert!(views[1].metrics.0.is_none());
        assert_eq!(views[2].metrics.0.unwrap().item_count, 20);
        Ok(())
    }
}
