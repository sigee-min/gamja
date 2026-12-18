//! Compact deterministic binary wire codecs (`GJTB01`) for internal `:7000` Table RPCs.
//!
//! One unified operation table declares each RPC's request tag, response tag, wire layout,
//! `TryFrom<TableRpcResponse>` extractor, and `(TableId, is_write)` target collector.

mod batch;
pub use batch::BatchGetBudget;
mod decision;
pub use decision::DecisionEvidence;
mod frame;
pub use frame::decode_attribute_chunks_with_limit;
use frame::{
    FrameInput, decode_framed, decode_framed_with_limits, encode_framed,
    encode_framed_into_with_limits,
};
pub(crate) use frame::{Reader, WireCodec, Writer};
mod payloads;
pub use payloads::encoded_cdc_record_wire_bytes;

use super::{
    decision::{DecisionReply, DecisionRequest},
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
    item::{
        AttributeValue, Item, MAX_ITEM_BYTES, MAX_PLATFORM_ITEM_BYTES, validate_item_with_limit,
    },
    partition::{PartitionDirectorySnapshot, PartitionRange},
    schema::{
        EnsurePlatformTablesReply, EnsurePlatformTablesRequest, MAX_BOUNDARY_BYTES,
        StreamSpecification, TableId, TableName, TableSchema, TableSchemaUpdate, TableSpec,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// 6-byte magic header prefixing every internal Table binary wire frame.
pub const TABLE_WIRE_MAGIC: &[u8; 6] = &model::binary::Magic::TableWire.as_6();

/// Maximum encoded wire frame size accepted on standard user decode (8 MiB).
pub const MAX_WIRE_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Maximum encoded wire frame size accepted on `PlatformManaged` RPC decode (24 MiB).
pub const MAX_PLATFORM_WIRE_FRAME_BYTES: usize = 24 * 1024 * 1024;

/// Maximum number of `(TableId, incarnation_fingerprint)` entries in a single fenced table RPC.
pub const MAX_SCHEMA_FENCES: usize = 128;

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

// One operation table: declaration order is Serde order for both enums, and each row
// keeps request tag, response tag (when owning a response variant), and target extraction together.
macro_rules! table_rpc_contract {
    ($w:ident, $r:ident; $(
        $(#[$attr:meta])*
        $req_tag:literal => $req_var:ident
        $(($val:ident: $ty:ty $(= $dec:expr, $enc:expr)? $(, $pfx:ident: $pty:ty)?))?
        $({ $($f:ident: $fty:ty = $fdec:expr, $fenc:expr),+ $(,)? })?
        | targets: $tgt:expr
        $( => resp $resp_tag:literal => $resp_var:ident $(($rval:ident: $rty:ty $(= $rdec:expr, $renc:expr)?))? )?;
    )*) => {
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub enum TableRpcRequest {
            $( $(#[$attr])* $req_var $(($ty $(, $pty)?))? $({ $($f: $fty),+ })?, )*
        }

        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub enum TableRpcResponse {
            $( $( $resp_var $(($rty))?, )? )*
        }

        impl TableRpcRequest {
            /// Collect `(table_id, is_write)` targets for every table-scoped request variant.
            #[allow(unused_variables)]
            pub fn targets(&self) -> Vec<(TableId, bool)> {
                match self {
                    $( Self::$req_var $(($val $(, $pfx)?))? $({ $($f),+ })? => {
                        $( $( let _ = $pfx; )? )?
                        $tgt
                    } )*
                }
            }

            /// Returns the underlying unfenced request when wrapped in [`TableRpcRequest::Fenced`].
            #[inline]
            pub fn unwrap_fenced(&self) -> &Self {
                match self {
                    Self::Fenced { inner, .. } => inner.as_ref(),
                    other => other,
                }
            }
        }

        impl WireCodec for TableRpcRequest {
            fn wire_encode<B: batch::WireSink>(&self, $w: &mut Writer<'_, B>) -> Result<()> {
                match self {
                    $( Self::$req_var $(($val $(, $pfx)?))? $({ $($f),+ })? => {
                        $w.u8($req_tag);
                        $( $( $pfx.wire_encode($w)?; )? table_rpc_contract!(@enc $w, $val $(, $enc)?); )?
                        $( $( $fenc?; )+ )?
                        Ok(())
                    } )*
                }
            }

            fn wire_decode($r: &mut Reader<'_>) -> Result<Self> {
                match $r.u8()? {
                    $( $req_tag => {
                        $( $( let $pfx = <$pty>::wire_decode($r)?; )? )?
                        Ok(Self::$req_var
                            $( (table_rpc_contract!(@dec $r, $ty $(, $dec)?) $(, $pfx)?) )?
                            $({ $($f: $fdec?),+ })?)
                    } )*
                    _ => Err(Error::corruption("unknown table RPC request tag")),
                }
            }
        }

        impl WireCodec for TableRpcResponse {
            fn wire_encode<B: batch::WireSink>(&self, $w: &mut Writer<'_, B>) -> Result<()> {
                match self {
                    $( $( Self::$resp_var $(($rval))? => {
                        $w.u8($resp_tag);
                        $( table_rpc_contract!(@enc $w, $rval $(, $renc)?); )?
                        Ok(())
                    } )? )*
                }
            }

            fn wire_decode($r: &mut Reader<'_>) -> Result<Self> {
                match $r.u8()? {
                    $( $( $resp_tag => Ok(Self::$resp_var $( (table_rpc_contract!(@dec $r, $rty $(, $rdec)?)) )?), )? )*
                    _ => Err(Error::corruption("unknown table RPC response tag")),
                }
            }
        }

        $( $(
            impl TryFrom<TableRpcResponse> for table_rpc_contract!(@payload $($rty)?) {
                type Error = Error;

                fn try_from(response: TableRpcResponse) -> Result<Self> {
                    match response {
                        TableRpcResponse::$resp_var $(($rval))? => Ok(($($rval)?)),
                        _ => Err(Error::corruption("unexpected table RPC response variant")),
                    }
                }
            }
        )? )*
    };
    (@enc $w:ident, $v:ident) => { $v.wire_encode($w)?; };
    (@enc $w:ident, $v:ident, $enc:expr) => { $enc?; };
    (@dec $r:ident, $ty:ty) => { <$ty>::wire_decode($r)? };
    (@dec $r:ident, $ty:ty, $dec:expr) => { $dec? };
    (@payload $ty:ty) => { $ty };
    (@payload) => { () };
}

fn read_validated_id(r: &mut Reader<'_>) -> Result<TableId> {
    let id = TableId::wire_decode(r)?;
    id.validate()?;
    Ok(id)
}

fn write_validated_id<B: batch::WireSink>(w: &mut Writer<'_, B>, id: TableId) -> Result<()> {
    id.validate()?;
    id.wire_encode(w)
}

fn write_validated_schema<B: batch::WireSink>(
    w: &mut Writer<'_, B>,
    s: &TableSchema,
) -> Result<()> {
    s.validate()?;
    s.wire_encode(w)
}

fn read_validated_schema(r: &mut Reader<'_>) -> Result<TableSchema> {
    let s = TableSchema::wire_decode(r)?;
    s.validate()?;
    Ok(s)
}

fn write_schema_update<B: batch::WireSink>(
    w: &mut Writer<'_, B>,
    update: &TableSchemaUpdate,
) -> Result<()> {
    match update {
        TableSchemaUpdate::SetStreamSpecification(spec) => {
            spec.validate()?;
            w.write_serde(&(0u8, Some(spec)))
        }
    }
}

fn read_schema_update(r: &mut Reader<'_>) -> Result<TableSchemaUpdate> {
    match r.u8()? {
        0 => {
            let spec = r
                .read_serde::<Option<StreamSpecification>>()?
                .ok_or_else(|| Error::corruption("missing stream specification"))?;
            spec.validate()?;
            Ok(TableSchemaUpdate::SetStreamSpecification(spec))
        }
        _ => Err(Error::corruption("unknown table schema update")),
    }
}

fn read_fences(r: &mut Reader<'_>) -> Result<Vec<(TableId, u64)>> {
    let len = r.u32()? as usize;
    if len == 0 || len > MAX_SCHEMA_FENCES {
        return Err(Error::corruption("schema fence count out of bounds"));
    }
    let mut fences = Vec::with_capacity(len);
    for _ in 0..len {
        fences.push((read_validated_id(r)?, r.u64()?));
    }
    Ok(fences)
}

fn write_fences<B: batch::WireSink>(
    w: &mut Writer<'_, B>,
    fences: &[(TableId, u64)],
) -> Result<()> {
    if fences.is_empty() || fences.len() > MAX_SCHEMA_FENCES {
        return Err(Error::InvalidArgument(
            format!(
                "schema fence count {} out of bounds (1..={MAX_SCHEMA_FENCES})",
                fences.len()
            )
            .into(),
        ));
    }
    w.len_u32(fences.len(), "schema fences")?;
    for &(table_id, incarnation) in fences {
        write_validated_id(w, table_id)?;
        w.u64(incarnation);
    }
    Ok(())
}

table_rpc_contract! {
    w, r;
    32 => Decision(v: DecisionRequest = DecisionRequest::decode_checked(r), v.encode_checked(w))
        | targets: Vec::new()
        => resp 26 => Decision(v: DecisionReply = DecisionReply::wire_decode(r), v.encode_checked(w));
    0 => PutItem(v: PutItemReq)
        | targets: vec![(v.table_id, true)]
        => resp 0 => PutItem(v: PutItemResp);
    1 => GetItem(v: GetItemReq)
        | targets: vec![(v.table_id, false)]
        => resp 1 => GetItem(v: GetItemResp);
    2 => UpdateItem(v: UpdateItemReq)
        | targets: vec![(v.table_id, true)]
        => resp 2 => UpdateItem(v: UpdateItemResp);
    3 => DeleteItem(v: DeleteItemReq)
        | targets: vec![(v.table_id, true)]
        => resp 3 => DeleteItem(v: DeleteItemResp);
    4 => Query(v: QueryReq)
        | targets: vec![(v.table_id, false)]
        => resp 4 => Query(v: QueryResp);
    5 => Scan(v: ScanReq)
        | targets: vec![(v.table_id, false)]
        => resp 5 => Scan(v: ScanResp);
    33 => BatchGet(v: BatchGetReq)
        | targets: v.tables.iter().map(|t| (t.table_id, false)).collect()
        => resp 6 => BatchGet(v: BatchGetResp);
    7 => BatchWrite(v: BatchWriteReq)
        | targets: v.tables.iter().map(|t| (t.table_id, true)).collect()
        => resp 7 => BatchWrite(v: BatchWriteResp);
    8 => TransactWrite(v: TransactWriteReq)
        | targets: v.items.iter().map(|a| (a.table_id(), !matches!(a.as_ref(), TransactWriteAction::ConditionCheck { .. }))).collect()
        => resp 8 => TransactWrite(v: TransactWriteResp);
    34 => TransactWriteBefore(v: TransactWriteReq, before: u64)
        | targets: v.items.iter().map(|a| (a.table_id(), !matches!(a.as_ref(), TransactWriteAction::ConditionCheck { .. }))).collect();
    9 => PrepareTransact(v: PrepareTransactReq)
        | targets: vec![(v.action.table_id(), true)]
        => resp 9 => PrepareTransact(v: PrepareTransactResp);
    10 => CommitTransact(v: CommitTransactReq)
        | targets: vec![(v.table_id, true)]
        => resp 10 => Ack;
    11 => AbortTransact(v: AbortTransactReq)
        | targets: vec![(v.table_id, true)];
    12 => VectorQuery(v: VectorQueryReq)
        | targets: vec![(v.table_id, false)]
        => resp 11 => VectorQuery(v: VectorQueryResp);
    13 => CompactVectors(v: CompactVectorsReq)
        | targets: vec![(v.table_id, true)]
        => resp 12 => CompactVectors(v: CompactVectorsResp);
    14 => GetTableSchema(id: TableId = read_validated_id(r), write_validated_id(w, *id))
        | targets: vec![(*id, false)]
        => resp 23 => TableSchema(v: Box<TableSchema> = read_validated_schema(r).map(Box::new), write_validated_schema(w, v));
    15 => GetTableSchemaByName(name: TableName = TableName::parse(&r.str(255)?), w.str(name.as_str()))
        | targets: Vec::new();
    16 => GetDirectory(id: TableId = read_validated_id(r), write_validated_id(w, *id))
        | targets: vec![(*id, false)]
        => resp 14 => DirectorySnapshot(v: PartitionDirectorySnapshot = {
            let d = PartitionDirectorySnapshot::wire_decode(r)?;
            d.validate()?;
            Ok::<_, Error>(d)
        }, {
            v.validate()?;
            v.wire_encode(w)
        });
    17 => RouteKey {
            table_id: TableId = read_validated_id(r), write_validated_id(w, *table_id),
            pk_bytes: Vec<u8> = r.bytes(MAX_BOUNDARY_BYTES), {
                if pk_bytes.len() > MAX_BOUNDARY_BYTES {
                    Err(Error::InvalidArgument("route key exceeds 2048 bytes".into()))
                } else {
                    w.bytes(pk_bytes)
                }
            },
        }
        | targets: vec![(*table_id, false)]
        => resp 15 => PartitionRange(v: PartitionRange = {
            let p = PartitionRange::wire_decode(r)?;
            p.validate()?;
            Ok::<_, Error>(p)
        }, {
            v.validate()?;
            v.wire_encode(w)
        });
    18 => PollCdc(v: PollCdcReq)
        | targets: vec![(v.table_id, false)]
        => resp 25 => PollCdc(v: PollCdcResp);
    20 => GetMetrics(id: TableId = read_validated_id(r), write_validated_id(w, *id))
        | targets: vec![(*id, false)]
        => resp 17 => Metrics(v: TableMetricsSnapshot);
    21 => HybridQuery(v: HybridQueryReq)
        | targets: vec![(v.table_id, false)]
        => resp 18 => HybridQuery(v: HybridQueryResp);
    22 => MultiVectorQuery(v: MultiVectorQueryReq)
        | targets: vec![(v.table_id, false)]
        => resp 19 => MultiVectorQuery(v: MultiVectorQueryResp);
    /// Id-less `CreateTable`; the table catalog owner assigns the id (#889).
    30 => CreateTable(spec: Box<TableSpec> = {
            let s = TableSpec::wire_decode(r)?;
            s.validate()?;
            Ok::<_, Error>(Box::new(s))
        }, {
            spec.validate()?;
            spec.wire_encode(w)
        })
        | targets: Vec::new();
    31 => UpdateTableSchema {
            table_id: TableId = read_validated_id(r), write_validated_id(w, *table_id),
            expected_schema_version: u64 = r.u64(), { w.u64(*expected_schema_version); Ok::<_, Error>(()) },
            update: TableSchemaUpdate = read_schema_update(r), write_schema_update(w, update),
        }
        | targets: vec![(*table_id, true)];
    24 => ListTables
        | targets: Vec::new()
        => resp 24 => TableList(v: Vec<TableSchema> = r.vec(4096, read_validated_schema), w.vec(v, write_validated_schema));
    25 => DeleteTable(id: TableId = read_validated_id(r), write_validated_id(w, *id))
        | targets: vec![(*id, true)];
    35 => ApplyGsiBatch(v: ApplyGsiBatchReq)
        | targets: vec![(v.table_id, true)];
    /// Data-plane RPC fenced against one or more authorized `(TableId, incarnation_fingerprint)` pairs.
    27 => Fenced {
            fences: Vec<(TableId, u64)> = read_fences(r), write_fences(w, fences),
            inner: Box<TableRpcRequest> = {
                let inner = TableRpcRequest::wire_decode(r)?;
                if matches!(inner, TableRpcRequest::Fenced { .. }) {
                    Err(Error::corruption("nested schema incarnation fences are not allowed"))
                } else {
                    Ok(Box::new(inner))
                }
            }, {
                if matches!(inner.as_ref(), TableRpcRequest::Fenced { .. }) {
                    Err(Error::InvalidArgument("nested schema incarnation fences are not allowed".into()))
                } else {
                    inner.wire_encode(w)
                }
            },
        }
        | targets: inner.targets();
}

// -- Framed encode/decode entrypoints ----------------------------------------

pub fn encode_attribute_value(val: &AttributeValue) -> Result<Vec<u8>> {
    val.validate()?;
    encode_framed(FrameKind::AttributeValue, |w| w.write_serde(val))
}

/// Encodes an `Item` directly into `out` in `GJTB01` `AttributeValue::M` format without cloning.
pub fn encode_item_into(item: &Item, out: &mut Vec<u8>) -> Result<()> {
    encode_item_into_with_limit(item, MAX_ITEM_BYTES, out)
}

/// Encodes an `Item` directly into `out` in `GJTB01` `AttributeValue::M` format enforcing `max_bytes`.
pub fn encode_item_into_with_limit(item: &Item, max_bytes: usize, out: &mut Vec<u8>) -> Result<()> {
    validate_item_with_limit(item, max_bytes)?;
    encode_framed_into_with_limits(
        FrameKind::AttributeValue,
        out,
        frame_cap_for_item_limit(max_bytes),
        max_bytes,
        |w| {
            w.u8(6);
            w.write_serde(item)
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
            let item: Item = r.read_serde()?;
            validate_item_with_limit(&item, limit)?;
            Ok(item)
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
            let val: AttributeValue = r.read_serde()?;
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
        |w| action.wire_encode(w),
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
        TransactWriteAction::wire_decode,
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

macro_rules! framed_codec_pair {
    ($enc:ident, $dec:ident, $ty:ty, $kind:expr) => {
        pub fn $enc(v: &$ty) -> Result<Vec<u8>> {
            encode_framed($kind, |w| v.wire_encode(w))
        }
        pub fn $dec(bytes: &[u8]) -> Result<$ty> {
            decode_framed(bytes, $kind, <$ty>::wire_decode)
        }
    };
    ($enc:ident, $dec:ident, $ty:ty, $kind:expr, validated) => {
        pub fn $enc(v: &$ty) -> Result<Vec<u8>> {
            v.validate()?;
            encode_framed($kind, |w| v.wire_encode(w))
        }
        pub fn $dec(bytes: &[u8]) -> Result<$ty> {
            decode_framed(bytes, $kind, |r| {
                let v = <$ty>::wire_decode(r)?;
                v.validate()?;
                Ok(v)
            })
        }
    };
    ($enc:ident, $dec:ident, $ty:ty, $kind:expr, platform) => {
        pub fn $enc(v: &$ty) -> Result<Vec<u8>> {
            let mut buf = Vec::with_capacity(256);
            encode_framed_into_with_limits(
                $kind,
                &mut buf,
                MAX_PLATFORM_WIRE_FRAME_BYTES,
                MAX_PLATFORM_ITEM_BYTES,
                |w| v.wire_encode(w),
            )?;
            Ok(buf)
        }
        pub fn $dec(bytes: &[u8]) -> Result<$ty> {
            decode_framed_with_limits(
                bytes,
                $kind,
                MAX_PLATFORM_WIRE_FRAME_BYTES,
                MAX_PLATFORM_ITEM_BYTES,
                <$ty>::wire_decode,
            )
        }
    };
}

framed_codec_pair!(
    encode_table_schema,
    decode_table_schema,
    TableSchema,
    FrameKind::TableSchema,
    validated
);
framed_codec_pair!(
    encode_partition_range,
    decode_partition_range,
    PartitionRange,
    FrameKind::PartitionRange,
    validated
);
framed_codec_pair!(
    encode_partition_directory,
    decode_partition_directory,
    PartitionDirectorySnapshot,
    FrameKind::PartitionDirectory,
    validated
);
framed_codec_pair!(
    encode_rpc_request,
    decode_rpc_request,
    TableRpcRequest,
    FrameKind::RpcRequest
);
framed_codec_pair!(
    encode_rpc_response,
    decode_rpc_response,
    TableRpcResponse,
    FrameKind::RpcResponse
);
framed_codec_pair!(
    encode_platform_rpc_request,
    decode_platform_rpc_request,
    TableRpcRequest,
    FrameKind::RpcRequest,
    platform
);
framed_codec_pair!(
    encode_platform_rpc_response,
    decode_platform_rpc_response,
    TableRpcResponse,
    FrameKind::RpcResponse,
    platform
);
framed_codec_pair!(
    encode_ensure_platform_tables_request,
    decode_ensure_platform_tables_request,
    EnsurePlatformTablesRequest,
    FrameKind::EnsurePlatformReq
);
framed_codec_pair!(
    encode_ensure_platform_tables_reply,
    decode_ensure_platform_tables_reply,
    EnsurePlatformTablesReply,
    FrameKind::EnsurePlatformReply
);

/// Maximum encoded frame size for the selected logical item limit.
pub const fn frame_cap_for_item_limit(max_item_bytes: usize) -> usize {
    if max_item_bytes <= MAX_ITEM_BYTES {
        MAX_WIRE_FRAME_BYTES
    } else {
        MAX_PLATFORM_WIRE_FRAME_BYTES
    }
}
