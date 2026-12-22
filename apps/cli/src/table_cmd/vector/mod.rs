//! `gamja table vector` subcommands (`create`, `describe`, `hybrid`, `multivec`)
//! over `ControllerClient` (`:7443` mTLS) and `PooledTableClient` (`:7000` mTLS).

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
    MultiVectorIndexSpec, PayloadIndexSpec, SparseIndexSpec, TableSchema, VectorIndexSpec,
    VectorSearchPort,
};
use model::{Error, Result};
use serde::Serialize;
use std::ffi::OsString;
use transport::PooledTableClient;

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
    let (schema, client) = resolve_pooled_client(conn, table)?;
    let req = build_hybrid_query_req(schema.id, args)?;
    format.present(&client.hybrid_query(&req)?)
}

fn cmd_multivec(
    conn: &ConnectionFlags,
    table: &str,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let (schema, client) = resolve_pooled_client(conn, table)?;
    let req = build_multivec_query_req(schema.id, args)?;
    format.present(&client.multi_vector_query(&req)?)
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

fn resolve_pooled_client(
    conn: &ConnectionFlags,
    table: &str,
) -> Result<(TableSchema, PooledTableClient)> {
    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => {
            let desc = resolve_controller_table(&ctrl, table)?;
            let pool = build_controller_agent_pool(conn, &ctrl)?;
            let client = pool.pooled_table_with_controller(ctrl);
            client.put_cached_directory(desc.directory)?;
            Ok((desc.schema, client))
        }
        RemoteTarget::Agent(_) => {
            let pool = build_direct_pool(conn)?;
            let client = pool.pooled_table();
            let schema = resolve_agent_schema(&client, table)?;
            Ok((schema, client))
        }
    }
}
