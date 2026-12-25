//! Read-only Table & Vector observability aggregation for `gamja-console`.
//!
//! Combines `ControllerClient` (`list_tables`, `describe_table`), `:7000` `TablePort::table_metrics`,
//! and structured authenticated `AgentTelemetry::table` payloads into [`TableOverviewView`] and
//! [`TableClusterTelemetry`].

pub mod models;
#[cfg(feature = "admin")]
mod platform;
pub mod query;

pub use models::{TableClusterTelemetry, TableOverviewView};
#[cfg(feature = "admin")]
pub(crate) use platform::{collect_platform_tables, inspect_platform_table};
#[cfg(feature = "admin")]
pub use query::execute_hybrid_search;
pub use query::{HybridSearchReq, MultiVecSearchReq, execute_multivec_search};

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
