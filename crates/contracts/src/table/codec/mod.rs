//! Compact deterministic binary wire codecs (`GJTB01`) for internal `:7000` Table RPCs.

mod batch;
pub use batch::BatchGetBudget;
mod cdc;
mod decision;
pub use decision::DecisionEvidence;
mod frame;
mod hybrid;
mod input;
use input::FrameInput;
pub use input::decode_attribute_chunks_with_limit;
mod platform;
mod req_dec;
mod req_enc;
mod resp;
mod schema;

pub use cdc::encoded_cdc_record_wire_bytes;
pub(crate) use frame::{Reader, Writer};
use frame::{
    decode_framed, decode_framed_with_limits, encode_framed, encode_framed_into_with_limits,
};
pub use platform::{
    decode_ensure_platform_tables_reply, decode_ensure_platform_tables_request,
    decode_platform_rpc_request, decode_platform_rpc_response,
    decode_platform_rpc_response_versioned, encode_ensure_platform_tables_reply,
    encode_ensure_platform_tables_request, encode_platform_rpc_request,
    encode_platform_rpc_request_versioned, encode_platform_rpc_response,
    encode_platform_rpc_response_versioned,
};
pub use req_enc::{TableWireVersion, encode_rpc_request_versioned};
pub use resp::{decode_rpc_response, decode_rpc_response_versioned, encode_rpc_response_versioned};

use super::{
    dto::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, CompactVectorsReq, CompactVectorsResp, PollCdcReq, PollCdcResp,
        PrepareTransactReq, PrepareTransactResp, TableMetricsSnapshot, TransactWriteAction,
        TransactWriteReq, TransactWriteResp, VectorQueryReq, VectorQueryResp,
    },
    dto_gsi::ApplyGsiBatchReq,
    dto_hybrid::{HybridQueryReq, HybridQueryResp, MultiVectorQueryReq, MultiVectorQueryResp},
    expr::{
        DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, PutItemReq, PutItemResp, QueryReq,
        QueryResp, ScanReq, ScanResp, UpdateItemReq, UpdateItemResp,
    },
    item::{AttributeValue, Item, MAX_ITEM_BYTES},
    partition::{PartitionDirectorySnapshot, PartitionRange},
    schema::{TableId, TableName, TableSchema, TableSchemaUpdate, TableSpec},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// 6-byte magic header prefixing every internal Table binary wire frame.
pub const TABLE_WIRE_MAGIC: &[u8; 6] = &model::binary::Magic::TableWire.as_6();

/// Maximum encoded wire frame size accepted on standard user decode (8 MiB).
pub const MAX_WIRE_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Maximum encoded wire frame size accepted on `PlatformManaged` RPC decode (24 MiB).
pub const MAX_PLATFORM_WIRE_FRAME_BYTES: usize = 24 * 1024 * 1024;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameKind {
    AttributeValue = 1,
    TableSchema = 2,
    PartitionRange = 3,
    PartitionDirectory = 4,
    RpcRequest = 5,
    RpcResponse = 6,
    TransactAction = 7,
    EnsurePlatformReq = 8,
    EnsurePlatformReply = 9,
    TableSchemaV2 = 10,
    TableSchemaV3 = 11,
    // Earlier tags lacked the authority deadline or durable replica routes.
    Decision = 14,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum TableRpcRequest {
    Decision(super::decision::DecisionRequest),
    PutItem(PutItemReq),
    GetItem(GetItemReq),
    UpdateItem(UpdateItemReq),
    DeleteItem(DeleteItemReq),
    Query(QueryReq),
    Scan(ScanReq),
    BatchGet(BatchGetReq),
    BatchWrite(BatchWriteReq),
    TransactWrite(TransactWriteReq),
    TransactWriteBefore(TransactWriteReq, u64),
    PrepareTransact(PrepareTransactReq),
    CommitTransact(CommitTransactReq),
    AbortTransact(AbortTransactReq),
    VectorQuery(VectorQueryReq),
    CompactVectors(CompactVectorsReq),
    GetTableSchema(TableId),
    GetTableSchemaByName(TableName),
    GetDirectory(TableId),
    RouteKey {
        table_id: TableId,
        pk_bytes: Vec<u8>,
    },
    PollCdc(PollCdcReq),

    GetMetrics(TableId),
    HybridQuery(HybridQueryReq),
    MultiVectorQuery(MultiVectorQueryReq),
    /// Id-less `CreateTable`; the table catalog owner assigns the id (#889).
    CreateTable(Box<TableSpec>),
    UpdateTableSchema {
        table_id: TableId,
        expected_schema_version: u64,
        update: TableSchemaUpdate,
    },
    ListTables,
    DeleteTable(TableId),
    ApplyGsiBatch(ApplyGsiBatchReq),
    /// Data-plane RPC fenced against one or more authorized `(TableId, incarnation_fingerprint)` pairs.
    Fenced {
        fences: Vec<(TableId, u64)>,
        inner: Box<TableRpcRequest>,
    },
}

const TRANSACT_BEFORE_TAG: u8 = 34;
// Reject pre-epoch projection batches at the wire boundary.
const EPOCH_GSI_TAG: u8 = 35;

/// Maximum number of `(TableId, incarnation_fingerprint)` entries in a single fenced table RPC.
pub const MAX_SCHEMA_FENCES: usize = 128;

impl TableRpcRequest {
    /// Returns the underlying unfenced request when wrapped in [`TableRpcRequest::Fenced`].
    #[inline]
    pub fn unwrap_fenced(&self) -> &Self {
        match self {
            Self::Fenced { inner, .. } => inner.as_ref(),
            other => other,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum TableRpcResponse {
    Decision(super::decision::DecisionReply),
    PutItem(PutItemResp),
    GetItem(GetItemResp),
    UpdateItem(UpdateItemResp),
    DeleteItem(DeleteItemResp),
    Query(QueryResp),
    Scan(ScanResp),
    BatchGet(BatchGetResp),
    BatchWrite(BatchWriteResp),
    TransactWrite(TransactWriteResp),
    PrepareTransact(PrepareTransactResp),
    Ack,
    VectorQuery(VectorQueryResp),
    CompactVectors(CompactVectorsResp),
    TableSchema(Box<TableSchema>),
    DirectorySnapshot(PartitionDirectorySnapshot),
    PartitionRange(PartitionRange),
    PollCdc(PollCdcResp),
    Metrics(TableMetricsSnapshot),
    HybridQuery(HybridQueryResp),
    MultiVectorQuery(MultiVectorQueryResp),
    TableList(Vec<TableSchema>),
}

pub fn encode_attribute_value(val: &AttributeValue) -> Result<Vec<u8>> {
    val.validate()?;
    encode_framed(FrameKind::AttributeValue, |w| w.write_attr(val, 0))
}

/// Encodes an `Item` directly into `out` in `GJTB01` `AttributeValue::M` format without cloning.
pub fn encode_item_into(item: &Item, out: &mut Vec<u8>) -> Result<()> {
    encode_item_into_with_limit(item, MAX_ITEM_BYTES, out)
}

/// Encodes an `Item` directly into `out` in `GJTB01` `AttributeValue::M` format enforcing `max_bytes`.
pub fn encode_item_into_with_limit(item: &Item, max_bytes: usize, out: &mut Vec<u8>) -> Result<()> {
    // The outer map is wire framing. Only nested maps consume item bytes and depth.
    encode_framed_into_with_limits(
        FrameKind::AttributeValue,
        out,
        frame_cap_for_item_limit(max_bytes),
        max_bytes,
        |w| {
            w.u8(6);
            w.write_item(item)
        },
    )
}

/// Read the map tag followed by the same top-level item used in table requests.
pub fn decode_item_with_limit(bytes: &[u8], limit: usize) -> Result<Item> {
    decode_item_input(bytes.into(), limit)
}

pub fn decode_item_chunks_with_limit(chunks: &[bytes::Bytes], limit: usize) -> Result<Item> {
    decode_item_input(FrameInput::from_chunks(chunks)?, limit)
}

fn decode_item_input(bytes: FrameInput<'_>, limit: usize) -> Result<Item> {
    decode_framed_with_limits(
        bytes,
        FrameKind::AttributeValue,
        frame_cap_for_item_limit(limit),
        limit,
        |r| {
            if r.u8()? != 6 {
                return Err(Error::corruption(
                    "expected map attribute for encoded table item",
                ));
            }
            r.read_item()
        },
    )
}

pub fn decode_attribute_value(bytes: &[u8]) -> Result<AttributeValue> {
    decode_attribute_value_with_limit(bytes, MAX_ITEM_BYTES)
}

/// Decodes a `GJTB01`-framed `AttributeValue` enforcing an explicit byte cap (`400 KiB` or `16 MiB`).
pub fn decode_attribute_value_with_limit(bytes: &[u8], max_bytes: usize) -> Result<AttributeValue> {
    decode_attribute_input(bytes.into(), max_bytes)
}

fn decode_attribute_input(bytes: FrameInput<'_>, max_bytes: usize) -> Result<AttributeValue> {
    decode_framed_with_limits(
        bytes,
        FrameKind::AttributeValue,
        frame_cap_for_item_limit(max_bytes),
        max_bytes,
        |r| {
            let val = r.read_attr(0)?;
            val.validate_with_limit(max_bytes)?;
            Ok(val)
        },
    )
}

/// Encodes a `TransactWriteAction` directly into `out` in `GJTB01` format without `serde_json`.
pub fn encode_transact_action_into(action: &TransactWriteAction, out: &mut Vec<u8>) -> Result<()> {
    encode_transact_action_into_with_limit(action, MAX_ITEM_BYTES, out)
}

/// Encode an action using the same item and frame limits as its RPC class.
pub fn encode_transact_action_into_with_limit(
    action: &TransactWriteAction,
    limit: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    action.validate_with_limit(limit)?;
    encode_framed_into_with_limits(
        FrameKind::TransactAction,
        out,
        frame_cap_for_item_limit(limit),
        limit,
        |w| w.write_tx_action(action),
    )
}

/// Decodes a `GJTB01`-framed `TransactWriteAction`.
pub fn decode_transact_action(bytes: &[u8]) -> Result<TransactWriteAction> {
    decode_transact_action_with_limit(bytes, MAX_ITEM_BYTES)
}

/// Decode a prepared action using the class persisted with its lock.
pub fn decode_transact_action_with_limit(
    bytes: &[u8],
    limit: usize,
) -> Result<TransactWriteAction> {
    decode_framed_with_limits(
        bytes,
        FrameKind::TransactAction,
        frame_cap_for_item_limit(limit),
        limit,
        |r| r.read_tx_action(),
    )
}

/// Computes a canonical, deterministic BLAKE3 digest over a [`TransactWriteReq`] using
/// length-prefixed `GJTB01` binary action frames instead of JSON serialization.
pub fn hash_transact_write_req(req: &TransactWriteReq) -> Result<[u8; 32]> {
    hash_transact_write_req_with_limit(req, MAX_ITEM_BYTES)
}

/// The limit controls admission only. It is never included in the digest.
pub fn hash_transact_write_req_with_limit(
    req: &TransactWriteReq,
    limit: usize,
) -> Result<[u8; 32]> {
    hash_with_scratch(
        req,
        limit,
        &mut model::binary::BinaryWriter::with_capacity(128),
    )
}

fn hash_with_scratch(
    req: &TransactWriteReq,
    limit: usize,
    writer: &mut model::binary::BinaryWriter,
) -> Result<[u8; 32]> {
    use super::dto::{MAX_REQ_TOKEN_BYTES, MAX_TRANSACT_WRITE_ITEMS};
    use model::binary::{Endian, Magic};
    use std::io::Write;

    const TX_REQ_HASH_MAGIC: &[u8; 6] = &Magic::TableTxReqHash.as_6();
    let mut sink = model::io::Blake3Sink::new();
    writer.as_mut_vec().clear();
    writer.write_bytes(TX_REQ_HASH_MAGIC);
    writer.write_opt_str_u16(
        req.client_request_token.as_deref(),
        MAX_REQ_TOKEN_BYTES,
        "client_request_token",
        Endian::Big,
    )?;
    writer.write_len_u32(
        req.items.len(),
        MAX_TRANSACT_WRITE_ITEMS,
        "transact_write_items",
        Endian::Big,
    )?;
    sink.write_all(writer.as_bytes())?;
    // Reuse the bounded header allocation for each independently framed action.
    let action_buf = writer.as_mut_vec();
    for action in &req.items {
        action_buf.clear();
        encode_transact_action_into_with_limit(action, limit, action_buf)?;
        let len = model::binary::checked_u32_len(action_buf.len(), "transact_write_action")?;
        sink.write_all(&len.to_be_bytes())?;
        sink.write_all(action_buf)?;
    }
    Ok(sink.finalize_bytes())
}

pub fn encode_table_schema(schema: &TableSchema) -> Result<Vec<u8>> {
    schema.validate()?;
    encode_framed(FrameKind::TableSchemaV3, |w| w.write_schema_v3(schema))
}

pub fn decode_table_schema(bytes: &[u8]) -> Result<TableSchema> {
    if bytes.len() > MAX_WIRE_FRAME_BYTES || bytes.len() < TABLE_WIRE_MAGIC.len() + 1 {
        return Err(Error::corruption("invalid table wire frame size"));
    }
    if &bytes[..6] != TABLE_WIRE_MAGIC {
        return Err(Error::corruption("invalid table wire magic"));
    }

    let mut r = Reader {
        buf: (&bytes[7..]).into(),
        max_item_bytes: MAX_ITEM_BYTES,
    };
    let schema = match bytes[6] {
        k if k == FrameKind::TableSchema as u8 => r.read_schema_v1()?,
        k if k == FrameKind::TableSchemaV2 as u8 => r.read_schema_v2()?,
        k if k == FrameKind::TableSchemaV3 as u8 => r.read_schema_v3()?,
        _ => return Err(Error::corruption("unexpected table wire frame kind")),
    };
    if r.buf.len() != 0 {
        return Err(Error::corruption("trailing bytes in table wire frame"));
    }
    schema.validate()?;
    Ok(schema)
}

pub fn encode_partition_range(range: &PartitionRange) -> Result<Vec<u8>> {
    range.validate()?;
    encode_framed(FrameKind::PartitionRange, |w| w.write_partition(range))
}

pub fn decode_partition_range(bytes: &[u8]) -> Result<PartitionRange> {
    decode_framed(bytes, FrameKind::PartitionRange, |r| {
        let range = r.read_partition()?;
        range.validate()?;
        Ok(range)
    })
}

pub fn encode_partition_directory(dir: &PartitionDirectorySnapshot) -> Result<Vec<u8>> {
    dir.validate()?;
    encode_framed(FrameKind::PartitionDirectory, |w| w.write_directory(dir))
}

pub fn decode_partition_directory(bytes: &[u8]) -> Result<PartitionDirectorySnapshot> {
    decode_framed(bytes, FrameKind::PartitionDirectory, |r| {
        let dir = r.read_directory()?;
        dir.validate()?;
        Ok(dir)
    })
}

pub fn encode_rpc_request(req: &TableRpcRequest) -> Result<Vec<u8>> {
    encode_framed(FrameKind::RpcRequest, |w| w.write_rpc_req(req))
}

pub fn decode_rpc_request(bytes: &[u8]) -> Result<TableRpcRequest> {
    decode_framed(bytes, FrameKind::RpcRequest, |r| r.read_rpc_req())
}

pub fn encode_rpc_response(resp: &TableRpcResponse) -> Result<Vec<u8>> {
    encode_framed(FrameKind::RpcResponse, |w| w.write_rpc_resp(resp))
}

/// Maximum encoded frame size for the selected logical item limit.
pub const fn frame_cap_for_item_limit(max_item_bytes: usize) -> usize {
    if max_item_bytes <= MAX_ITEM_BYTES {
        MAX_WIRE_FRAME_BYTES
    } else {
        MAX_PLATFORM_WIRE_FRAME_BYTES
    }
}

#[cfg(test)]
mod digest_tests {
    use super::*;
    use crate::table::MAX_TRANSACT_WRITE_ITEMS;
    use model::binary::BinaryWriter;
    use std::sync::Arc;

    #[test]
    fn digest_scratch_stops_growing_after_largest_action() -> Result<()> {
        let large = Arc::new(TransactWriteAction::Put {
            table_id: TableId(1),
            item: Item::from([("data".into(), AttributeValue::B(vec![0; 399 * 1024]))]),
            condition: None,
        });
        let mut req = TransactWriteReq {
            client_request_token: None,
            items: vec![large.clone()],
        };
        let mut scratch = BinaryWriter::new();
        hash_with_scratch(&req, MAX_ITEM_BYTES, &mut scratch)?;
        // Vec retains its peak capacity across clear() and subsequent smaller frames.
        let peak = scratch.as_mut_vec().capacity();
        assert!(scratch.len() >= 399 * 1024);
        let small = Arc::new(TransactWriteAction::Delete {
            table_id: TableId(1),
            key: crate::table::TableKey {
                pk: crate::table::KeyScalar::String("key".into()),
                sk: None,
            },
            condition: None,
        });
        for count in [4, 16, MAX_TRANSACT_WRITE_ITEMS] {
            req.items.resize(count, small.clone());
            req.items[count - 2] = large.clone();
            hash_with_scratch(&req, MAX_ITEM_BYTES, &mut scratch)?;
            assert_eq!(scratch.as_mut_vec().capacity(), peak);
        }
        Ok(())
    }
}
