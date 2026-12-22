//! Guarded Table & Vector admin operations (`table_split_partition`, `table_compact_vectors`)
//! executed under `AdminGuard`'s 4-layer confirmation + audit pattern.

use contracts::{
    controller::{AdminOpReply, AuditListRequest},
    table::{
        CompactVectorsReq, MAX_BOUNDARY_BYTES, PartitionDirectoryPort, PartitionId, TableId,
        TableName, VectorSearchPort, validate_table_selector_str,
    },
};
use model::{Error, Result, hex::decode_vec};
use transport::{AgentPool, ControllerClient, DescribeTableRequest, SplitPartitionRequest};

pub(crate) fn validate_split_args(
    table: &str,
    partition_id: u64,
    split_key_hex: Option<&str>,
    expected_epoch: Option<u64>,
) -> Result<()> {
    validate_table_selector_str(table)?;
    PartitionId(partition_id).validate()?;
    if let Some(hex) = split_key_hex {
        let _ = decode_variable_hex(hex)?;
    }
    if matches!(expected_epoch, Some(0)) {
        return Err(Error::InvalidArgument(
            "expected_epoch must be nonzero".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_compact_args(
    table: &str,
    index_name: &str,
    partition_id: Option<u64>,
) -> Result<()> {
    validate_table_selector_str(table)?;
    TableName::validate_str(index_name)?;
    if let Some(pid) = partition_id {
        PartitionId(pid).validate()?;
    }
    Ok(())
}

fn decode_variable_hex(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    let trimmed = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) || !trimmed.is_ascii() {
        return Err(Error::InvalidArgument(
            "split_key_hex must be non-empty even-length ASCII hex".into(),
        ));
    }
    if trimmed.len() / 2 > MAX_BOUNDARY_BYTES {
        return Err(Error::InvalidArgument(
            "split_key_hex exceeds 2048 byte boundary limit".into(),
        ));
    }
    decode_vec(trimmed).map_err(|_| Error::InvalidArgument("invalid split_key_hex".into()))
}

fn resolve_controller_table_id(ctrl: &ControllerClient, table: &str) -> Result<TableId> {
    if TableName::validate_str(table).is_ok() {
        match ctrl.describe_table(&DescribeTableRequest::by_name(table)) {
            Ok(reply) => return Ok(reply.schema.id),
            Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
    }
    if let Ok(raw) = table.trim().parse::<u64>()
        && raw > 0
    {
        return Ok(ctrl
            .describe_table(&DescribeTableRequest::by_id(TableId(raw)))?
            .schema
            .id);
    }
    Err(Error::NotFound)
}

pub(crate) fn execute_split(
    controller: Option<&ControllerClient>,
    table: &str,
    partition_id: u64,
    split_key_hex: Option<&str>,
    expected_epoch: Option<u64>,
) -> Result<AdminOpReply> {
    let ctrl = controller.ok_or(Error::InvalidArgument(
        "partition split requires gamja-controller".into(),
    ))?;
    let table_id = resolve_controller_table_id(ctrl, table)?;
    let split_key = split_key_hex.map(decode_variable_hex).transpose()?;
    let req = SplitPartitionRequest {
        table_id,
        partition_id: PartitionId(partition_id),
        split_key,
        expected_epoch,
    };
    let reply = ctrl.split_partition(&req)?;
    let (audit_seq, audit_hash) = latest_controller_audit_head(ctrl);
    Ok(AdminOpReply {
        ok: true,
        audit_seq,
        audit_hash,
        outcome: "ok".to_owned(),
        detail: format!(
            "split partition {} -> lower={} upper={} epoch={}",
            partition_id, reply.lower_partition.id, reply.upper_partition.id, reply.epoch
        ),
        payload_json: serde_json::to_string(&reply).ok(),
    })
}

pub(crate) struct CompactOpOutcome {
    pub ok: bool,
    pub outcome: String,
    pub detail: String,
    pub payload_json: Option<String>,
    pub controller_audit_head: Option<(u64, [u8; 32])>,
}

pub(crate) fn execute_compact(
    controller: Option<&ControllerClient>,
    pool: &AgentPool,
    table: &str,
    index_name: &str,
    partition_id: Option<u64>,
) -> Result<CompactOpOutcome> {
    if let Some(ctrl) = controller {
        let table_id = resolve_controller_table_id(ctrl, table)?;
        let req = CompactVectorsReq {
            table_id,
            index_name: index_name.to_owned(),
            partition_id: partition_id.map(PartitionId),
        };
        let resp = ctrl.compact_table_vectors(&req)?;
        let head = latest_controller_audit_head(ctrl);
        return Ok(CompactOpOutcome {
            ok: true,
            outcome: "ok".to_owned(),
            detail: format!(
                "compacted {} vector(s) into {} byte segment(s)",
                resp.compacted_vectors, resp.segment_bytes
            ),
            payload_json: serde_json::to_string(&resp).ok(),
            controller_audit_head: Some(head),
        });
    }

    let client = pool.table_client()?;
    let table_id = resolve_agent_table_id(&client, table)?;
    let req = CompactVectorsReq {
        table_id,
        index_name: index_name.to_owned(),
        partition_id: partition_id.map(PartitionId),
    };
    match client.compact_vectors(&req) {
        Ok(resp) => Ok(CompactOpOutcome {
            ok: true,
            outcome: "ok".to_owned(),
            detail: format!(
                "compacted {} vector(s) into {} byte segment(s)",
                resp.compacted_vectors, resp.segment_bytes
            ),
            payload_json: serde_json::to_string(&resp).ok(),
            controller_audit_head: None,
        }),
        Err(err) => Ok(CompactOpOutcome {
            ok: false,
            outcome: "failed".to_owned(),
            detail: err.to_string(),
            payload_json: None,
            controller_audit_head: None,
        }),
    }
}

fn resolve_agent_table_id(client: &impl PartitionDirectoryPort, table: &str) -> Result<TableId> {
    if let Ok(name) = TableName::parse(table) {
        match client.get_table_schema_by_name(&name) {
            Ok(schema) => return Ok(schema.id),
            Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
    }
    if let Ok(raw) = table.trim().parse::<u64>()
        && raw > 0
    {
        return Ok(client.get_table_schema(TableId(raw))?.id);
    }
    Err(Error::NotFound)
}

fn latest_controller_audit_head(ctrl: &ControllerClient) -> (u64, [u8; 32]) {
    ctrl.list_audit(&AuditListRequest {
        after_seq: u64::MAX.saturating_sub(1),
        limit: 1,
    })
    .map_or((0, [0; 32]), |r| (r.head_seq, r.head_hash))
}
