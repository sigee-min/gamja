//! Operator `gamja table` subcommands (`list`, `describe`, `split-partition`, `compact-vectors`, `vector`)
//! over `ControllerClient` (`:7443` mTLS) and `AgentPool` (`:7000` mTLS).

mod vector;

use crate::remote::{ConnectionFlags, RemoteTarget};
use crate::{ArgCursor, number, output::OutputFormat, text};
use contracts::table::{
    AttributeType, CompactVectorsReq, KeyScalar, PartitionDirectoryPort,
    PartitionDirectorySnapshot, PartitionId, PartitionRange, ReplicaGroupId, TableId,
    TableMetricsSnapshot, TableName, TablePort, TableSchema, VectorSearchPort,
};
use model::{Error, Result, hex::decode_vec};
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
  gamja table vector <create|describe|search|hybrid|multivec> ...";

pub fn run_with_format(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
    global: &crate::output::GlobalFlags,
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
        [sub, rest @ ..] if sub == "vector" => vector::run(conn, rest, format, global),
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
    let (schema, backend) = resolve_table(conn, table)?;
    let (directory, metrics) = match backend {
        TableBackend::Controller(ctrl, dir) => {
            let metrics = (!dir.partitions.is_empty())
                .then(|| conn.build_controller_agent_pool(&ctrl).ok())
                .flatten()
                .and_then(|pool| {
                    aggregate_group_metrics(
                        &dir.partitions,
                        |g| pool.table_client_for_group(g),
                        |c| c.table_metrics(schema.id),
                    )
                });
            (dir, metrics)
        }
        TableBackend::Agent(pool) => {
            let client = pool.table_client()?;
            (
                client.get_directory(schema.id)?,
                client.table_metrics(schema.id).ok(),
            )
        }
    };
    format.present(&describe_payload(&schema, &directory, metrics))
}

fn describe_payload(
    schema: &impl serde::Serialize,
    directory: &PartitionDirectorySnapshot,
    metrics: Option<TableMetricsSnapshot>,
) -> serde_json::Value {
    serde_json::json!({ "schema": schema, "directory": directory, "metrics": metrics })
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
    let (schema, backend) = resolve_table(conn, table)?;
    let req = CompactVectorsReq {
        table_id: schema.id,
        index_name: index_name.to_owned(),
        partition_id,
    };
    let resp = match backend {
        TableBackend::Controller(ctrl, _) => ctrl.compact_table_vectors(&req)?,
        TableBackend::Agent(pool) => pool.table_client()?.compact_vectors(&req)?,
    };
    format.present(&resp)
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

pub(super) enum TableBackend {
    Controller(ControllerClient, PartitionDirectorySnapshot),
    Agent(AgentPool),
}

pub(super) fn resolve_table(
    conn: &ConnectionFlags,
    table: &str,
) -> Result<(TableSchema, TableBackend)> {
    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => {
            let desc = resolve_controller_table(&ctrl, table)?;
            Ok((desc.schema, TableBackend::Controller(ctrl, desc.directory)))
        }
        RemoteTarget::Agent(_) => {
            let pool = conn.build_direct_agent_pool()?;
            let client = pool.table_client()?;
            let schema = resolve_by_name_or_id(
                table,
                |name| client.get_table_schema_by_name(&TableName::parse(name)?),
                |id| client.get_table_schema(id),
            )?;
            Ok((schema, TableBackend::Agent(pool)))
        }
    }
}

fn resolve_controller_table(ctrl: &ControllerClient, table: &str) -> Result<DescribeTableReply> {
    resolve_by_name_or_id(
        table,
        |name| ctrl.describe_table(&DescribeTableRequest::by_name(name)),
        |id| ctrl.describe_table(&DescribeTableRequest::by_id(id)),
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
    let trimmed = input.trim();
    let trimmed = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) || !trimmed.is_ascii() {
        return Err(Error::InvalidArgument(
            "split key hex must be non-empty even-length ASCII hex".into(),
        ));
    }
    decode_vec(trimmed).map_err(|_| Error::InvalidArgument("invalid split key hex".into()))
}

fn aggregate_group_metrics<T>(
    partitions: &[PartitionRange],
    mut client_for_group: impl FnMut(ReplicaGroupId) -> Result<T>,
    mut fetch_metrics: impl FnMut(T) -> Result<TableMetricsSnapshot>,
) -> Option<TableMetricsSnapshot> {
    let mut seen_groups = BTreeSet::new();
    let mut agg: Option<TableMetricsSnapshot> = None;
    for part in partitions {
        if !seen_groups.insert(part.group_id) {
            continue;
        }
        let client = client_for_group(part.group_id).ok()?;
        let snap = fetch_metrics(client).ok()?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::render_value;

    const G1: ReplicaGroupId = ReplicaGroupId([1; 16]);
    const G2: ReplicaGroupId = ReplicaGroupId([2; 16]);

    fn snap(item_count: u64, captured_at_ms: u64) -> TableMetricsSnapshot {
        let n = item_count;
        TableMetricsSnapshot {
            table_id: TableId(42),
            item_count: n,
            total_bytes: n,
            read_ops_total: n,
            write_ops_total: n,
            vector_queries_total: n,
            cdc_events_pending: n,
            captured_at_ms,
        }
    }

    #[test]
    fn aggregate_group_metrics_requires_complete_coverage() {
        let pt = |id, group_id| PartitionRange {
            id: PartitionId(id),
            table_id: TableId(42),
            start_key: vec![],
            end_key: None,
            group_id,
            epoch: 1,
        };
        let p = [pt(1, G1), pt(2, G1), pt(3, G2)];
        let run = |parts: &[PartitionRange], c: [bool; 2], m: [Option<TableMetricsSnapshot>; 2]| {
            let mut seen = Vec::new();
            let got = aggregate_group_metrics(
                parts,
                |g| {
                    seen.push(g);
                    c[usize::from(g == G2)].then_some(g).ok_or(Error::NotFound)
                },
                |g| m[usize::from(g == G2)].ok_or(Error::NotFound),
            );
            (got, seen)
        };
        let (s7, s11) = (Some(snap(7, 100)), Some(snap(11, 250)));
        assert_eq!(
            run(&p, [true, true], [s7, s11]),
            (Some(snap(18, 250)), vec![G1, G2])
        );
        assert_eq!(run(&[], [true, true], [s7, s11]), (None, vec![]));
        assert_eq!(
            run(&[pt(1, G1)], [true, true], [Some(snap(0, 5)), s11]).0,
            Some(snap(0, 5))
        );
        let max = Some(snap(u64::MAX, 300));
        assert_eq!(run(&p, [true, true], [max, Some(snap(5, 100))]).0, max);
        for (name, c, m, want_seen) in [
            ("client_first", [false, true], [s7, s11], vec![G1]),
            ("client_last", [true, false], [s7, s11], vec![G1, G2]),
            ("rpc_first", [true, true], [None, s11], vec![G1]),
            ("rpc_last", [true, true], [s7, None], vec![G1, G2]),
            ("all_client_fail", [false, false], [None, None], vec![G1]),
            ("all_rpc_fail", [true, true], [None, None], vec![G1]),
        ] {
            assert_eq!(run(&p, c, m), (None, want_seen), "{name}");
        }
        let s = serde_json::json!({ "id": 42, "name": "orders" });
        let dir = PartitionDirectorySnapshot {
            table_id: TableId(42),
            epoch: 1,
            partitions: p.into(),
        };
        for metrics in [Some(snap(18, 250)), None] {
            let out =
                render_value(OutputFormat::Json, &describe_payload(&s, &dir, metrics)).unwrap();
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(
                (&v["schema"]["id"], &v["directory"]["epoch"]),
                (&serde_json::json!(42), &serde_json::json!(1))
            );
            assert_eq!(v["metrics"], serde_json::to_value(metrics).unwrap());
        }
    }
}
