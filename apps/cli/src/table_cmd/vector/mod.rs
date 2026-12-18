//! `gamja table vector` subcommands (`create`, `describe`, `hybrid`, `multivec`)
//! over `ControllerClient` (`:7443` mTLS) and `AgentPool` (`:7000` mTLS).

pub(super) mod parse;
pub(super) mod specs;

use self::parse::{build_create_table_request, build_hybrid_query_req, build_multivec_query_req};
use super::{
    build_controller_agent_pool, build_direct_pool, resolve_agent_schema, resolve_controller_table,
};
use crate::{
    output::OutputFormat,
    remote::{ConnectionFlags, RemoteTarget},
    text,
};
use contracts::table::{
    ExecutionPath, FusionStrategy, HybridQueryResp, HybridScoredItem, MultiVectorIndexSpec,
    MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot, PayloadIndexSpec,
    QueryPlanInfo, ScoredTableItem, SparseIndexSpec, TableSchema, VectorIndexSpec,
    VectorSearchPort,
};
use model::{Error, Result};
use serde::Serialize;
use std::{cmp::Ordering, collections::HashMap, ffi::OsString};
use transport::{AgentPool, ControllerClient};

const VECTOR_USAGE: &str = "usage:
  gamja table vector create <table> --namespace <ns> [--pk <attr[:string|number|binary]>] [--sk <attr[:string|number|binary]>] [--partitions <n>] [--dense <name:attr:dim[:cosine|dot|l2][:float32|float16|int8|rabitq4][:nlist]>] [--sparse <name:attr[:bm25|dot][:unicode|pretokenized][:k1_millis:b_millis]>] [--payload <name:attr:keyword|numeric|bool|tagset>] [--multivec <name:attr:dim[:cosine|dot|l2][:float32|float16|int8|rabitq4]>] [--dry-run]
  gamja table vector describe <table>
  gamja table vector hybrid <table> [--dense-index <idx>] [--dense-vector <csv|json>] [--sparse-index <idx>] [--sparse-vector <id:w,...|json>] [--text <query>] [--fusion <rrf|linear>] [--rrf-k <k>] [--dense-weight <w>] [--sparse-weight <w>] [--filter <json>] [--top-k <n>] [--nprobe <n>] [--ef-search <n>] [--consistent-read] [--no-item] [--explain]
  gamja table vector multivec <table> --index <idx> --vectors <json|v1;v2> [--filter <json>] [--top-k <n>] [--consistent-read] [--no-item] [--explain]";

#[derive(Debug, Serialize)]
struct VectorDescribeView {
    table_id: u64,
    name: String,
    dense_indexes: Vec<VectorIndexSpec>,
    sparse_indexes: Vec<SparseIndexSpec>,
    payload_indexes: Vec<PayloadIndexSpec>,
    multi_vector_indexes: Vec<MultiVectorIndexSpec>,
}

pub(super) fn run(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    match args {
        [sub, table_os, rest @ ..] if sub == "create" => {
            cmd_create(conn, text(table_os)?, rest, format)
        }
        [sub, table_os] if sub == "describe" => cmd_describe(conn, text(table_os)?, format),
        [sub, table_os, rest @ ..] if sub == "hybrid" => {
            cmd_hybrid(conn, text(table_os)?, rest, format)
        }
        [sub, table_os, rest @ ..] if sub == "multivec" => {
            cmd_multivec(conn, text(table_os)?, rest, format)
        }
        _ => Err(Error::InvalidArgument(VECTOR_USAGE.into())),
    }
}

fn cmd_create(
    conn: &ConnectionFlags,
    table: &str,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let (req, dry_run) = build_create_table_request(table, args)?;
    if dry_run {
        return format.present(&serde_json::json!({
            "dry_run": true,
            "request": req,
        }));
    }
    let ctrl = conn.connect_controller()?;
    format.present(&ctrl.create_table(&req)?)
}

fn cmd_describe(conn: &ConnectionFlags, table: &str, format: OutputFormat) -> Result<()> {
    let schema = resolve_schema_only(conn, table)?;
    let view = VectorDescribeView {
        table_id: schema.id.get(),
        name: schema.name,
        dense_indexes: schema.vector_indexes,
        sparse_indexes: schema.sparse_indexes,
        payload_indexes: schema.payload_indexes,
        multi_vector_indexes: schema.multi_vector_indexes,
    };
    format.present(&view)
}

fn cmd_hybrid(
    conn: &ConnectionFlags,
    table: &str,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let (schema, dir, pool, controller) = resolve_target_and_pool(conn, table)?;
    let req = build_hybrid_query_req(schema.id, args)?;
    let resp = dispatch_partitions(
        &pool,
        controller.as_ref(),
        dir.as_ref(),
        |client| client.hybrid_query(&req),
        |r| merge_hybrid(r, req.fusion, req.top_k),
    )?;
    format.present(&resp)
}

fn cmd_multivec(
    conn: &ConnectionFlags,
    table: &str,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let (schema, dir, pool, controller) = resolve_target_and_pool(conn, table)?;
    let req = build_multivec_query_req(schema.id, args)?;
    let resp = dispatch_partitions(
        &pool,
        controller.as_ref(),
        dir.as_ref(),
        |client| client.multi_vector_query(&req),
        |r| merge_multivec(r, req.top_k),
    )?;
    format.present(&resp)
}

fn resolve_schema_only(conn: &ConnectionFlags, table: &str) -> Result<TableSchema> {
    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => Ok(resolve_controller_table(&ctrl, table)?.schema),
        RemoteTarget::Agent(_) => {
            let pool = build_direct_pool(conn)?;
            let client = pool.table_client()?;
            resolve_agent_schema(&client, table)
        }
    }
}

fn resolve_target_and_pool(
    conn: &ConnectionFlags,
    table: &str,
) -> Result<(
    TableSchema,
    Option<PartitionDirectorySnapshot>,
    AgentPool,
    Option<ControllerClient>,
)> {
    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => {
            let desc = resolve_controller_table(&ctrl, table)?;
            let pool = build_controller_agent_pool(conn, &ctrl)?;
            Ok((desc.schema, Some(desc.directory), pool, Some(ctrl)))
        }
        RemoteTarget::Agent(_) => {
            let pool = build_direct_pool(conn)?;
            let client = pool.table_client()?;
            let schema = resolve_agent_schema(&client, table)?;
            let dir = client.get_directory(schema.id).ok();
            Ok((schema, dir, pool, None))
        }
    }
}

fn dispatch_partitions<R>(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    dir: Option<&PartitionDirectorySnapshot>,
    call: impl Fn(&transport::TableClient) -> Result<R>,
    merge: impl FnOnce(Vec<R>) -> Result<R>,
) -> Result<R> {
    let Some(snapshot) = dir.filter(|d| !d.partitions.is_empty()) else {
        return call(&pool.table_client()?);
    };
    if let [only] = snapshot.partitions.as_slice() {
        let client = pool.resolve_group_table_client(controller, only.group_id)?;
        return call(&client);
    }
    let mut responses = Vec::with_capacity(snapshot.partitions.len());
    for part in &snapshot.partitions {
        let client = pool.resolve_group_table_client(controller, part.group_id)?;
        responses.push(call(&client)?);
    }
    merge(responses)
}

fn merge_hybrid(
    responses: Vec<HybridQueryResp>,
    fusion: FusionStrategy,
    top_k: usize,
) -> Result<HybridQueryResp> {
    let mut plans = Vec::with_capacity(responses.len());
    let mut dedup: HashMap<Vec<u8>, (HybridScoredItem, Vec<u8>)> = HashMap::new();
    for resp in responses {
        if let Some(p) = resp.plan {
            plans.push(p);
        }
        for hit in resp.items {
            let key = hit.key.encode_composite_key()?;
            if let Some((existing, _)) = dedup.get_mut(&key) {
                if hit.score.total_cmp(&existing.score) == Ordering::Greater {
                    existing.score = hit.score;
                }
                if existing.item.is_none() && hit.item.is_some() {
                    existing.item = hit.item;
                }
                existing.dense_rank = min_opt(existing.dense_rank, hit.dense_rank);
                existing.sparse_rank = min_opt(existing.sparse_rank, hit.sparse_rank);
            } else {
                dedup.insert(key.clone(), (hit, key));
            }
        }
    }
    let mut entries: Vec<(HybridScoredItem, Vec<u8>)> = dedup.into_values().collect();
    if let FusionStrategy::Rrf { k } = fusion {
        let k_f64 = f64::from(k);
        for (item, _) in &mut entries {
            if item.dense_rank.is_some() || item.sparse_rank.is_some() {
                let dr = item
                    .dense_rank
                    .map_or(0.0, |r| 1.0 / (k_f64 + f64::from(r)));
                let sr = item
                    .sparse_rank
                    .map_or(0.0, |r| 1.0 / (k_f64 + f64::from(r)));
                item.score = (dr + sr) as f32;
            }
        }
    }
    entries.sort_by(|(a, ak), (b, bk)| b.score.total_cmp(&a.score).then_with(|| ak.cmp(bk)));
    entries.truncate(top_k);
    Ok(HybridQueryResp {
        items: entries.into_iter().map(|(h, _)| h).collect(),
        plan: aggregate_plans(&plans),
    })
}

fn merge_multivec(
    responses: Vec<MultiVectorQueryResp>,
    top_k: usize,
) -> Result<MultiVectorQueryResp> {
    let mut plans = Vec::with_capacity(responses.len());
    let mut dedup: HashMap<Vec<u8>, (ScoredTableItem, Vec<u8>)> = HashMap::new();
    for resp in responses {
        if let Some(p) = resp.plan {
            plans.push(p);
        }
        for hit in resp.items {
            let key = hit.key.encode_composite_key()?;
            if let Some((existing, _)) = dedup.get_mut(&key) {
                if hit.score.total_cmp(&existing.score) == Ordering::Greater {
                    existing.score = hit.score;
                    if hit.item.is_some() {
                        existing.item = hit.item;
                    }
                }
            } else {
                dedup.insert(key.clone(), (hit, key));
            }
        }
    }
    let mut entries: Vec<(ScoredTableItem, Vec<u8>)> = dedup.into_values().collect();
    entries.sort_by(|(a, ak), (b, bk)| b.score.total_cmp(&a.score).then_with(|| ak.cmp(bk)));
    entries.truncate(top_k);
    Ok(MultiVectorQueryResp {
        items: entries.into_iter().map(|(h, _)| h).collect(),
        plan: aggregate_plans(&plans),
    })
}

fn min_opt(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn aggregate_plans(plans: &[QueryPlanInfo]) -> Option<QueryPlanInfo> {
    let first = plans.first().copied()?;
    let mut estimated_candidates = 0u64;
    let mut selectivity_bps = 0u16;
    let mut execution_path = first.execution_path;
    for p in plans {
        estimated_candidates = estimated_candidates.saturating_add(p.estimated_candidates);
        selectivity_bps = selectivity_bps.max(p.selectivity_bps);
        if matches!(
            p.execution_path,
            ExecutionPath::PayloadPreFilterExact | ExecutionPath::PostFilterIvfBitmap
        ) {
            execution_path = p.execution_path;
        }
    }
    Some(QueryPlanInfo {
        execution_path,
        estimated_candidates,
        selectivity_bps,
    })
}
