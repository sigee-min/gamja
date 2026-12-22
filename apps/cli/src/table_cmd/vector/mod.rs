//! `gamja table vector` subcommands (`create`, `describe`, `hybrid`, `multivec`)
//! over `ControllerClient` (`:7443` mTLS) and `PooledTableClient` (`:7000` mTLS).

mod parse;
mod specs;

use self::parse::{CmdKind, VectorCmd, parse_vector_cmd};
use super::{
    build_controller_agent_pool, build_direct_pool, resolve_agent_schema, resolve_controller_table,
};
use crate::{
    output::OutputFormat,
    remote::{ConnectionFlags, RemoteTarget},
    text,
};
use contracts::table::{
    MultiVectorIndexSpec, PayloadIndexSpec, SparseIndexSpec, TableId, TableSchema, VectorIndexSpec,
    VectorSearchPort,
};
use model::{Error, Result};
use serde::Serialize;
use std::ffi::OsString;
use transport::PooledTableClient;

const VECTOR_USAGE: &str = "usage:
  gamja table vector create <table> --namespace <ns> [--pk <attr[:string|number|binary]>] [--sk <attr[:string|number|binary]>] [--partitions <n>] [--dense <name:attr:dim[:cosine|dot|l2][:float32|float16|int8|rabitq4][:nlist]>] [--sparse <name:attr[:bm25[:unicode|pretokenized][:k1_millis:b_millis]|:dot[:unicode|pretokenized]]>] [--payload <name:attr:keyword|numeric|bool|tagset>] [--multivec <name:attr:dim[:cosine|dot|l2][:float32|float16|int8|rabitq4]>] [--dry-run]
  gamja table vector describe <table>
  gamja table vector hybrid <table> [--dense-index <idx>] [--dense-vector <csv|json>] [--sparse-index <idx>] [--sparse-vector <id:w,...|json>] [--text <query>] [--fusion <rrf|linear|weighted_linear>] [--rrf-k <k> (rrf only)] [--dense-weight <w> (linear only)] [--sparse-weight <w> (linear only)] [--filter <json>] [--top-k <n>] [--nprobe <n>] [--ef-search <n>] [--consistent-read] [--no-item] [--explain]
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

pub(super) fn invalid(msg: &'static str) -> Error {
    Error::InvalidArgument(msg.into())
}

pub(super) fn run(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let [sub, table_os, rest @ ..] = args else {
        return Err(invalid(VECTOR_USAGE));
    };
    let table = text(table_os)?;
    let kind = match sub.to_str() {
        Some("describe") if rest.is_empty() => return cmd_describe(conn, table, format),
        Some("create") => CmdKind::Create,
        Some("hybrid") => CmdKind::Hybrid,
        Some("multivec") => CmdKind::Multivec,
        _ => return Err(invalid(VECTOR_USAGE)),
    };
    match parse_vector_cmd(kind, table, TableId(1), rest)? {
        VectorCmd::Create(req, true) => format.present(&serde_json::json!({
            "dry_run": true,
            "request": req,
        })),
        VectorCmd::Create(req, false) => {
            format.present(&conn.connect_controller()?.create_table(&req)?)
        }
        VectorCmd::Hybrid(mut req) => {
            let (schema, client) = resolve_pooled_client(conn, table)?;
            req.table_id = schema.id;
            req.table_id.validate()?;
            format.present(&client.hybrid_query(&req)?)
        }
        VectorCmd::Multivec(mut req) => {
            let (schema, client) = resolve_pooled_client(conn, table)?;
            req.table_id = schema.id;
            req.table_id.validate()?;
            format.present(&client.multi_vector_query(&req)?)
        }
    }
}

fn cmd_describe(conn: &ConnectionFlags, table: &str, format: OutputFormat) -> Result<()> {
    let schema = match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => resolve_controller_table(&ctrl, table)?.schema,
        RemoteTarget::Agent(_) => {
            resolve_agent_schema(&build_direct_pool(conn)?.table_client()?, table)?
        }
    };
    format.present(&VectorDescribeView {
        table_id: schema.id.get(),
        name: schema.name,
        dense_indexes: schema.vector_indexes,
        sparse_indexes: schema.sparse_indexes,
        payload_indexes: schema.payload_indexes,
        multi_vector_indexes: schema.multi_vector_indexes,
    })
}

fn resolve_pooled_client(
    conn: &ConnectionFlags,
    table: &str,
) -> Result<(TableSchema, PooledTableClient)> {
    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => {
            let desc = resolve_controller_table(&ctrl, table)?;
            let client =
                build_controller_agent_pool(conn, &ctrl)?.pooled_table_with_controller(ctrl);
            client.put_cached_directory(desc.directory)?;
            Ok((desc.schema, client))
        }
        RemoteTarget::Agent(_) => {
            let client = build_direct_pool(conn)?.pooled_table();
            let schema = resolve_agent_schema(&client, table)?;
            Ok((schema, client))
        }
    }
}
