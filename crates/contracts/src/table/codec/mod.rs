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
    decode_platform_rpc_request, decode_platform_rpc_response, encode_ensure_platform_tables_reply,
    encode_ensure_platform_tables_request, encode_platform_rpc_request,
    encode_platform_rpc_response,
};
pub use resp::{TableRpcResponse, decode_rpc_response};

use super::{
    dto::{
        AbortTransactReq, BatchGetReq, BatchWriteReq, CommitTransactReq, CompactVectorsReq,
        PollCdcReq, PrepareTransactReq, TransactWriteAction, TransactWriteReq, VectorQueryReq,
    },
    dto_gsi::ApplyGsiBatchReq,
    dto_hybrid::{HybridQueryReq, MultiVectorQueryReq},
    expr::{DeleteItemReq, GetItemReq, PutItemReq, QueryReq, ScanReq, UpdateItemReq},
    item::{AttributeValue, Item, MAX_ITEM_BYTES},
    partition::{PartitionDirectorySnapshot, PartitionRange},
    schema::{MAX_BOUNDARY_BYTES, TableId, TableName, TableSchema, TableSchemaUpdate, TableSpec},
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
    PartitionRange = 3,
    PartitionDirectory = 4,
    RpcRequest = 5,
    RpcResponse = 6,
    TransactAction = 7,
    EnsurePlatformReq = 8,
    EnsurePlatformReply = 9,
    // Retired schema tags 2 and 10 are reserved.
    TableSchema = 11,
    // Earlier tags lacked the authority deadline or durable replica routes.
    Decision = 14,
}

// Declaration order is Serde order. Each field names its reader. A tuple's
// optional second field is a wire prefix (the transaction deadline).
macro_rules! table_requests {
    ($w:ident, $r:ident; $(
        $(#[$attr:meta])* $tag:literal => $variant:ident
        $(($value:ident: $ty:ty = $read:expr $(, $prefix:ident: $pty:ty = $first:expr)?))?
        $({ $($field:ident: $fty:ty = $get:expr),+ $(,)? })?
        => $write:expr;
    )*) => {
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub enum TableRpcRequest {
            $( $(#[$attr])* $variant $(($ty $(, $pty)?))? $({ $($field: $fty),+ })?, )*
        }

        impl Writer<'_> {
            pub(crate) fn write_rpc_req(&mut self, req: &TableRpcRequest) -> Result<()> {
                let $w = self;
                match req {
                    $( TableRpcRequest::$variant $(($value $(, $prefix)?))? $({ $($field),+ })? => {
                        $w.u8($tag);
                        $write
                    } )*
                }
            }
        }

        impl Reader<'_> {
            pub(crate) fn read_rpc_req(&mut self) -> Result<TableRpcRequest> {
                let $r = self;
                match $r.u8()? {
                    $( $tag => {
                        $($(let $prefix = $first?;)?)?
                        Ok(TableRpcRequest::$variant $(($read? $(, $prefix)?))?
                            $({ $($field: $get?),+ })?)
                    } )*
                    _ => Err(Error::corruption("unknown table RPC request tag")),
                }
            }
        }
    };
}

table_requests! {
    w, r;
    32 => Decision(v: super::decision::DecisionRequest = r.read_decision_request())
        => w.write_decision_request(v);
    0 => PutItem(v: PutItemReq = r.read_put_item())
        => w.write_put_item(v);
    1 => GetItem(v: GetItemReq = r.read_get_item())
        => w.write_get_item(v);
    2 => UpdateItem(v: UpdateItemReq = r.read_update_item())
        => w.write_update_item(v);
    3 => DeleteItem(v: DeleteItemReq = r.read_delete_item())
        => w.write_delete_item(v);
    4 => Query(v: QueryReq = r.read_query())
        => w.write_query(v);
    5 => Scan(v: ScanReq = r.read_scan())
        => w.write_scan(v);
    33 => BatchGet(v: BatchGetReq = r.read_batch_get())
        => w.write_batch_get(v);
    7 => BatchWrite(v: BatchWriteReq = r.read_batch_write())
        => w.write_batch_write(v);
    8 => TransactWrite(v: TransactWriteReq = r.read_transact_write())
        => w.write_transact_write(v);
    34 => TransactWriteBefore(v: TransactWriteReq = r.read_transact_write(), before: u64 = r.u64()) => {
        w.u64(*before);
        w.write_transact_write(v)
    };
    9 => PrepareTransact(v: PrepareTransactReq = r.read_prepare_transact())
        => w.write_prepare_transact(v);
    10 => CommitTransact(v: CommitTransactReq = r.read_commit_transact())
        => w.write_transact_decision(v.decision_id, v.table_id, v.tx_id, v.partition_id);
    11 => AbortTransact(v: AbortTransactReq = r.read_abort_transact())
        => w.write_transact_decision(v.decision_id, v.table_id, v.tx_id, v.partition_id);
    12 => VectorQuery(v: VectorQueryReq = r.read_vector_query())
        => w.write_vector_query(v);
    13 => CompactVectors(v: CompactVectorsReq = r.read_compact_vectors())
        => w.write_compact_vectors(v);
    14 => GetTableSchema(id: TableId = r.read_table_id()) => w.write_table_id_req(*id);
    15 => GetTableSchemaByName(name: TableName = TableName::parse(&r.str(255)?))
        => w.str(name.as_str());
    16 => GetDirectory(id: TableId = r.read_table_id()) => w.write_table_id_req(*id);
    17 => RouteKey {
        table_id: TableId = r.read_table_id(),
        pk_bytes: Vec<u8> = r.bytes(MAX_BOUNDARY_BYTES),
    } => w.write_route_key(*table_id, pk_bytes);
    18 => PollCdc(v: PollCdcReq = r.read_poll_cdc())
        => w.write_poll_cdc(v);
    20 => GetMetrics(id: TableId = r.read_table_id()) => w.write_table_id_req(*id);
    21 => HybridQuery(v: HybridQueryReq = r.read_hybrid_query_req())
        => w.write_hybrid_query_req(v);
    22 => MultiVectorQuery(v: MultiVectorQueryReq = r.read_multi_vector_query_req())
        => w.write_multi_vector_query_req(v);
    /// Id-less `CreateTable`; the table catalog owner assigns the id (#889).
    30 => CreateTable(spec: Box<TableSpec> = r.read_table_spec().and_then(|spec| {
        spec.validate()?;
        Ok(Box::new(spec))
    })) => {
        spec.validate()?;
        w.write_table_spec(spec)
    };
    31 => UpdateTableSchema {
        table_id: TableId = r.read_table_id(),
        expected_schema_version: u64 = r.u64(),
        update: TableSchemaUpdate = r.read_table_schema_update(),
    } => {
        w.write_table_id_req(*table_id)?;
        w.u64(*expected_schema_version);
        w.write_table_schema_update(update)
    };
    24 => ListTables => Ok(());
    25 => DeleteTable(id: TableId = r.read_table_id()) => w.write_table_id_req(*id);
    35 => ApplyGsiBatch(v: ApplyGsiBatchReq = r.read_apply_gsi_batch())
        => w.write_apply_gsi_batch(v);
    /// Data-plane RPC fenced against one or more authorized `(TableId, incarnation_fingerprint)` pairs.
    27 => Fenced {
        fences: Vec<(TableId, u64)> = r.read_fences(),
        inner: Box<TableRpcRequest> = r.read_fenced_inner(),
    } => w.write_fenced(fences, inner);
}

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
    encode_framed(FrameKind::TableSchema, |w| w.write_schema(schema))
}

pub fn decode_table_schema(bytes: &[u8]) -> Result<TableSchema> {
    decode_framed(bytes, FrameKind::TableSchema, |r| {
        let schema = r.read_schema()?;
        schema.validate()?;
        Ok(schema)
    })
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
