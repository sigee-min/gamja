//! Operator `gamja table` subcommands (`list`, `describe`, `split-partition`, `compact-vectors`, `vector`)
//! over `ControllerClient` (`:7443` mTLS) and `AgentPool` (`:7000` mTLS).

mod vector;

use crate::{
    ArgCursor, decode_hex, number,
    output::OutputFormat,
    remote::{ConnectionFlags, RemoteTarget},
    text,
};
use contracts::table::{
    AttributeType, CompactVectorsReq, KeyScalar, PartitionDirectoryPort, PartitionId,
    PartitionRange, TableId, TableMetricsSnapshot, TableName, TablePort, TableSchema,
    VectorSearchPort,
};
use model::{Error, Result};
use std::{collections::BTreeSet, ffi::OsString};
use transport::{
    AgentPool, ControllerClient, DescribeTableReply, DescribeTableRequest, ListTablesRequest,
    ListTablesScope, SplitPartitionRequest,
};

const TABLE_USAGE: &str = "usage:
  gamja table list [--platform] [--limit <n>] [--start-after <table-name>]
  gamja table describe <table>
  gamja table split-partition <table> <partition-id> [--split-key <value> | --split-key-hex <hex>] [--expected-epoch <n>]
  gamja table compact-vectors <table> <index> [--partition-id <id>]
  gamja table vector <create|describe|hybrid|multivec> ...";

pub fn run_with_format(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    match args {
        [sub, rest @ ..] if sub == "list" => cmd_list(conn, rest, format),
        [sub, table_os] if sub == "describe" => cmd_describe(conn, text(table_os)?, format),
        [sub, table_os, pid_os, rest @ ..] if sub == "split-partition" => {
            cmd_split_partition(conn, text(table_os)?, number(pid_os)?, rest, format)
        }
        [sub, table_os, index_os, rest @ ..] if sub == "compact-vectors" => {
            cmd_compact_vectors(conn, text(table_os)?, text(index_os)?, rest, format)
        }
        [sub, rest @ ..] if sub == "vector" => vector::run(conn, rest, format),
        _ => Err(Error::InvalidArgument(TABLE_USAGE.into())),
    }
}

fn cmd_list(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    let mut limit: usize = 100;
    let mut exclusive_start_table_name: Option<String> = None;
    let mut scope = ListTablesScope::UserOnly;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--platform" => scope = ListTablesScope::PlatformOnly,
            "--limit" => limit = cursor.next_num("--limit requires a count (1..=256)")?,
            "--start-after" => {
                let name = cursor.next_string("--start-after requires a table name")?;
                TableName::validate_str(&name)?;
                exclusive_start_table_name = Some(name);
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "unknown table list flag (expected --platform, --limit, or --start-after)"
                        .into(),
                ));
            }
        }
    }
    let req = ListTablesRequest {
        exclusive_start_table_name,
        limit,
        scope,
    };
    format.present(&ctrl.list_tables(&req)?)
}

fn cmd_describe(conn: &ConnectionFlags, table: &str, format: OutputFormat) -> Result<()> {
    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => {
            let desc = resolve_controller_table(&ctrl, table)?;
            let metrics = collect_controller_table_metrics(conn, &ctrl, &desc);
            format.present(&serde_json::json!({
                "schema": desc.schema,
                "directory": desc.directory,
                "metrics": metrics,
            }))
        }
        RemoteTarget::Agent(_) => {
            let pool = build_direct_pool(conn)?;
            let client = pool.table_client()?;
            let schema = resolve_agent_schema(&client, table)?;
            let directory = client.get_directory(schema.id)?;
            let metrics = client.table_metrics(schema.id).ok();
            format.present(&serde_json::json!({
                "schema": schema,
                "directory": directory,
                "metrics": metrics,
            }))
        }
    }
}

fn cmd_split_partition(
    conn: &ConnectionFlags,
    table: &str,
    partition_id: u64,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    let desc = resolve_controller_table(&ctrl, table)?;
    let (split_key_raw, split_key_hex, expected_epoch) = parse_split_flags(args)?;
    let split_key = match (split_key_raw, split_key_hex) {
        (Some(_), Some(_)) => {
            return Err(Error::InvalidArgument(
                "specify at most one of --split-key or --split-key-hex".into(),
            ));
        }
        (Some(raw), None) => Some(encode_split_key_for_schema(&desc.schema, &raw)?),
        (None, Some(hex)) => Some(decode_variable_hex(&hex)?),
        (None, None) => None,
    };
    let req = SplitPartitionRequest {
        table_id: desc.schema.id,
        partition_id: PartitionId(partition_id),
        split_key,
        expected_epoch,
    };
    format.present(&ctrl.split_partition(&req)?)
}

fn cmd_compact_vectors(
    conn: &ConnectionFlags,
    table: &str,
    index_name: &str,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let partition_id = parse_compact_flags(args)?;
    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => {
            let desc = resolve_controller_table(&ctrl, table)?;
            let req = CompactVectorsReq {
                table_id: desc.schema.id,
                index_name: index_name.to_owned(),
                partition_id,
            };
            format.present(&ctrl.compact_table_vectors(&req)?)
        }
        RemoteTarget::Agent(_) => {
            let pool = build_direct_pool(conn)?;
            let client = pool.table_client()?;
            let schema = resolve_agent_schema(&client, table)?;
            let req = CompactVectorsReq {
                table_id: schema.id,
                index_name: index_name.to_owned(),
                partition_id,
            };
            format.present(&client.compact_vectors(&req)?)
        }
    }
}

pub(super) fn parse_split_flags(
    args: &[OsString],
) -> Result<(Option<String>, Option<String>, Option<u64>)> {
    let mut split_key: Option<String> = None;
    let mut split_key_hex: Option<String> = None;
    let mut expected_epoch: Option<u64> = None;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--split-key" => split_key = Some(cursor.next_string("--split-key requires a value")?),
            "--split-key-hex" => {
                split_key_hex = Some(cursor.next_string("--split-key-hex requires hex bytes")?);
            }
            "--expected-epoch" => {
                expected_epoch = Some(cursor.next_num("--expected-epoch requires a number")?);
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "unknown split-partition flag (expected --split-key, --split-key-hex, or --expected-epoch)".into(),
                ));
            }
        }
    }
    Ok((split_key, split_key_hex, expected_epoch))
}

pub(super) fn parse_compact_flags(args: &[OsString]) -> Result<Option<PartitionId>> {
    match args {
        [] => Ok(None),
        [flag, pid] if flag == "--partition-id" => {
            let parsed = PartitionId(number(pid)?);
            parsed.validate()?;
            Ok(Some(parsed))
        }
        _ => Err(Error::InvalidArgument(
            "unknown compact-vectors flag (expected --partition-id <id>)".into(),
        )),
    }
}

fn resolve_by_name_or_id<T>(
    table: &str,
    by_name: impl FnOnce(&str) -> Result<T>,
    by_id: impl FnOnce(TableId) -> Result<T>,
) -> Result<T> {
    if TableName::validate_str(table).is_ok() {
        match by_name(table) {
            Ok(val) => return Ok(val),
            Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
    }
    if let Ok(raw_id) = table.trim().parse::<u64>()
        && raw_id > 0
    {
        return by_id(TableId(raw_id));
    }
    TableName::validate_str(table)?;
    Err(Error::NotFound)
}

pub(super) fn resolve_controller_table(
    ctrl: &ControllerClient,
    table: &str,
) -> Result<DescribeTableReply> {
    resolve_by_name_or_id(
        table,
        |name| ctrl.describe_table(&DescribeTableRequest::by_name(name)),
        |id| ctrl.describe_table(&DescribeTableRequest::by_id(id)),
    )
}

pub(super) fn resolve_agent_schema(
    client: &impl PartitionDirectoryPort,
    table: &str,
) -> Result<TableSchema> {
    resolve_by_name_or_id(
        table,
        |name| client.get_table_schema_by_name(&TableName::parse(name)?),
        |id| client.get_table_schema(id),
    )
}

pub(super) fn encode_split_key_for_schema(schema: &TableSchema, raw: &str) -> Result<Vec<u8>> {
    if let Some(hex) = raw.strip_prefix("hex:") {
        return decode_variable_hex(hex);
    }
    let scalar = match schema.key_schema.partition_key.kind {
        AttributeType::String => KeyScalar::String(raw.to_owned()),
        AttributeType::Number => KeyScalar::Number(raw.to_owned()),
        AttributeType::Binary => KeyScalar::Binary(raw.as_bytes().to_vec()),
    };
    scalar.encode_order_key()
}

pub(super) fn decode_variable_hex(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim().strip_prefix("0x").unwrap_or(input.trim());
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) || !trimmed.is_ascii() {
        return Err(Error::InvalidArgument(
            "split key hex must be non-empty even-length ASCII hex".into(),
        ));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    for pair in trimmed.as_bytes().as_chunks::<2>().0 {
        let chunk_str = std::str::from_utf8(pair)
            .map_err(|e| Error::invalid_input("invalid split key hex", e))?;
        let byte = decode_hex::<1>(chunk_str, "invalid split key hex")?[0];
        out.push(byte);
    }
    Ok(out)
}

pub(super) fn build_controller_agent_pool(
    conn: &ConnectionFlags,
    ctrl: &ControllerClient,
) -> Result<AgentPool> {
    conn.build_controller_agent_pool(ctrl)
}

pub(super) fn build_direct_pool(conn: &ConnectionFlags) -> Result<AgentPool> {
    conn.build_direct_agent_pool()
}

fn collect_controller_table_metrics(
    conn: &ConnectionFlags,
    ctrl: &ControllerClient,
    desc: &DescribeTableReply,
) -> Option<TableMetricsSnapshot> {
    let pool = build_controller_agent_pool(conn, ctrl).ok()?;
    aggregate_group_metrics(&pool, desc.schema.id, &desc.directory.partitions)
}

fn aggregate_group_metrics(
    pool: &AgentPool,
    table_id: TableId,
    partitions: &[PartitionRange],
) -> Option<TableMetricsSnapshot> {
    let mut seen_groups = BTreeSet::new();
    let mut agg: Option<TableMetricsSnapshot> = None;
    for part in partitions {
        if !seen_groups.insert(part.group_id) {
            continue;
        }
        let Ok(client) = pool.table_client_for_group(part.group_id) else {
            continue;
        };
        let Ok(snap) = client.table_metrics(table_id) else {
            continue;
        };
        agg = Some(match agg {
            None => snap,
            Some(mut cur) => {
                cur.item_count = cur.item_count.saturating_add(snap.item_count);
                cur.total_bytes = cur.total_bytes.saturating_add(snap.total_bytes);
                cur.read_ops_total = cur.read_ops_total.saturating_add(snap.read_ops_total);
                cur.write_ops_total = cur.write_ops_total.saturating_add(snap.write_ops_total);
                cur.vector_queries_total = cur
                    .vector_queries_total
                    .saturating_add(snap.vector_queries_total);
                cur.cdc_events_pending = cur
                    .cdc_events_pending
                    .saturating_add(snap.cdc_events_pending);
                cur.captured_at_ms = cur.captured_at_ms.max(snap.captured_at_ms);
                cur
            }
        });
    }
    agg
}
