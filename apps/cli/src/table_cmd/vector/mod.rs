//! Vector operator commands over mTLS and signed queries through the public edge.

mod parse;
mod specs;

use self::parse::{CmdKind, VectorCmd, parse_vector_cmd};
use super::{TableBackend, resolve_table};
use crate::{output::OutputFormat, remote::ConnectionFlags, text};
use contracts::table::{
    MultiVectorIndexSpec, PayloadIndexSpec, SparseIndexSpec, TableId, VectorIndexSpec,
    VectorSearchPort,
};
use model::{Error, Result};
use serde::Serialize;
use std::ffi::OsString;
use transport::PooledTableClient;

const VECTOR_USAGE: &str = "usage:
  gamja table vector create <table> --namespace <ns> [--pk <attr[:string|number|binary]>] [--sk <attr[:string|number|binary]>] [--partitions <n>] [--dense <name:attr:dim[:cosine|dot|l2][:float32|float16|int8|rabitq4][:nlist]>] [--sparse <name:attr[:bm25[:unicode|pretokenized][:k1_millis:b_millis]|:dot[:unicode|pretokenized]]>] [--payload <name:attr:keyword|numeric|bool|tagset>] [--multivec <name:attr:dim[:cosine|dot|l2][:float32|float16|int8|rabitq4]>] [--dry-run]
  gamja table vector describe <table>
  gamja table vector search <table> --addr <url> --index <idx> (--text <query> | --vector <csv|json>) [--top-k <n>] [--filter <expression>] [--nprobe <n>] [--consistent-read] [--no-item]
  gamja table vector hybrid <table> [--addr <url>] [--dense-index <idx>] [--dense-vector <csv|json>] [--sparse-index <idx>] [--sparse-vector <id:w,...|json>] [--text <query>] [--fusion <rrf|linear|weighted_linear>] [--rrf-k <k> (rrf only)] [--dense-weight <w> (linear only)] [--sparse-weight <w> (linear only)] [--filter <json>] [--top-k <n>] [--nprobe <n>] [--ef-search <n>] [--consistent-read] [--no-item] [--explain]
  gamja table vector multivec <table> --index <idx> (--vectors <json|v1;v2> | --text <query> --addr <url>) [--filter <json>] [--top-k <n>] [--consistent-read] [--no-item] [--explain]";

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

pub(super) fn run(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
    global: &crate::output::GlobalFlags,
) -> Result<()> {
    let [sub, table_os, rest @ ..] = args else {
        return Err(invalid(VECTOR_USAGE));
    };
    let table = text(table_os)?;
    let kind = match sub.to_str() {
        Some("describe") if rest.is_empty() => return cmd_describe(conn, table, format),
        Some("create") => CmdKind::Create,
        Some("search") => CmdKind::Search,
        Some("hybrid") => CmdKind::Hybrid,
        Some("multivec") => CmdKind::Multivec,
        _ => return Err(invalid(VECTOR_USAGE)),
    };
    match parse_vector_cmd(kind, table, TableId(1), rest)? {
        VectorCmd::Public(addr, op, body) => {
            let client = crate::edge_client_for(
                &addr,
                global.context.as_deref(),
                global.ca_file.as_deref(),
            )?;
            let service = transport::public_client::ServiceId::GamjaVector;
            let request = http::Request::post("/")
                .header(
                    contracts::headers::amz::TARGET,
                    service
                        .amz_target(op)
                        .ok_or_else(|| invalid("invalid vector operation"))?,
                )
                .header(http::header::CONTENT_TYPE, "application/x-amz-json-1.0")
                .body(serde_json::to_vec(&body).map_err(Error::backend)?.into())
                .map_err(Error::backend)?;
            let response = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(client.call(service, request))
                .map_err(Error::backend)?;
            format.present(
                &response
                    .json::<serde_json::Value>()
                    .map_err(Error::backend)?,
            )
        }
        VectorCmd::Create(req, true) => format.present(&serde_json::json!({
            "dry_run": true,
            "request": req,
        })),
        VectorCmd::Create(req, false) => {
            format.present(&conn.connect_controller()?.create_table(&req)?)
        }
        VectorCmd::Hybrid(mut req) => run_vector_query(conn, table, |id, c| {
            req.table_id = id;
            format.present(&c.hybrid_query(&req)?)
        }),
        VectorCmd::Multivec(mut req) => run_vector_query(conn, table, |id, c| {
            req.table_id = id;
            format.present(&c.multi_vector_query(&req)?)
        }),
    }
}

fn cmd_describe(conn: &ConnectionFlags, table: &str, format: OutputFormat) -> Result<()> {
    let (schema, _) = resolve_table(conn, table)?;
    format.present(&VectorDescribeView {
        table_id: schema.id.get(),
        name: schema.name,
        dense_indexes: schema.vector_indexes,
        sparse_indexes: schema.sparse_indexes,
        payload_indexes: schema.payload_indexes,
        multi_vector_indexes: schema.multi_vector_indexes,
    })
}

fn run_vector_query(
    conn: &ConnectionFlags,
    table: &str,
    exec: impl FnOnce(TableId, &PooledTableClient) -> Result<()>,
) -> Result<()> {
    let (schema, backend) = resolve_table(conn, table)?;
    schema.id.validate()?;
    let client = match backend {
        TableBackend::Controller(ctrl, dir) => {
            let client = conn
                .build_controller_agent_pool(&ctrl)?
                .pooled_table_with_controller(ctrl);
            client.put_cached_directory(dir)?;
            client
        }
        TableBackend::Agent(pool) => pool.pooled_table(),
    };
    exec(schema.id, &client)
}
