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
    dto::{CompactVectorsReq, CompactVectorsResp, TransactWriteAction, TransactWriteReq},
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

/// Typed internal Table RPC operation derived from [`for_each_table_op!`].
pub trait TableRpcOp: Sized {
    const REQ_TAG: u8;
    const IS_WRITE: bool;
    type Resp: TryFrom<TableRpcResponse, Error = Error>;
    fn encode_rpc_frame(&self, fences: &[(TableId, u64)], platform: bool) -> Result<Vec<u8>>;
}

const FENCED_REQ_TAG: u8 = 27;

fn encode_rpc_frame_with_fences(
    fences: &[(TableId, u64)],
    platform: bool,
    write_inner: impl FnOnce(&mut Writer<'_>) -> Result<()>,
) -> Result<Vec<u8>> {
    let (cap, item_cap) = if platform {
        (MAX_PLATFORM_WIRE_FRAME_BYTES, MAX_PLATFORM_ITEM_BYTES)
    } else {
        (MAX_WIRE_FRAME_BYTES, MAX_ITEM_BYTES)
    };
    let mut buf = Vec::with_capacity(if platform { 256 } else { 128 });
    encode_framed_into_with_limits(FrameKind::RpcRequest, &mut buf, cap, item_cap, |w| {
        if !fences.is_empty() {
            w.u8(FENCED_REQ_TAG);
            write_fences(w, fences)?;
        }
        write_inner(w)
    })?;
    Ok(buf)
}

/// Encode a [`TableRpcRequest`] with optional schema fences without cloning the request or fences.
pub fn encode_rpc_request_fenced(
    req: &TableRpcRequest,
    fences: &[(TableId, u64)],
    platform: bool,
) -> Result<Vec<u8>> {
    if !fences.is_empty() && matches!(req, TableRpcRequest::Fenced { .. }) {
        return Err(Error::InvalidArgument(
            "nested schema incarnation fences are not allowed".into(),
        ));
    }
    encode_rpc_frame_with_fences(fences, platform, |w| req.wire_encode(w))
}

const fn assert_unique_tags(tags: &[u8]) {
    let mut i = 0;
    while i < tags.len() {
        let mut j = i + 1;
        while j < tags.len() {
            assert!(tags[i] != tags[j], "duplicate TableRpc wire tag");
            j += 1;
        }
        i += 1;
    }
}

/// Single canonical declaration of common unary Table RPC operations shared across
/// `contracts::table::codec`, `transport::TableClient`, and `transport::server::table`.
///
/// Format per entry:
/// `req_tag => ReqVar(ReqTy) [=> resp resp_tag => RespVar[(RespTy)]] | target_kind, port::method(arg_mode), op_kind;`
#[macro_export]
macro_rules! for_each_table_op {
    ($cb:ident) => {
        $crate::for_each_table_op!($cb,);
    };
    ($cb:ident, $($extra:tt)*) => {
        $cb! {
            $($extra)*
            0  => PutItem($crate::table::PutItemReq) => resp 0 => PutItem($crate::table::PutItemResp) | table_id, table::put_item(ref), write;
            1  => GetItem($crate::table::GetItemReq) => resp 1 => GetItem($crate::table::GetItemResp) | table_id, table::get_item(ref), read;
            2  => UpdateItem($crate::table::UpdateItemReq) => resp 2 => UpdateItem($crate::table::UpdateItemResp) | table_id, table::update_item(ref), write;
            3  => DeleteItem($crate::table::DeleteItemReq) => resp 3 => DeleteItem($crate::table::DeleteItemResp) | table_id, table::delete_item(ref), write;
            4  => Query($crate::table::QueryReq) => resp 4 => Query($crate::table::QueryResp) | table_id, table::query(ref), read;
            5  => Scan($crate::table::ScanReq) => resp 5 => Scan($crate::table::ScanResp) | table_id, scan::scan(ref), read;
            33 => BatchGet($crate::table::BatchGetReq) => resp 6 => BatchGet($crate::table::BatchGetResp) | tables, table::batch_get(ref), read;
            7  => BatchWrite($crate::table::BatchWriteReq) => resp 7 => BatchWrite($crate::table::BatchWriteResp) | tables, table::batch_write(ref), write;
            8  => TransactWrite($crate::table::TransactWriteReq) => resp 8 => TransactWrite($crate::table::TransactWriteResp) | transact, table::transact_write(ref), write;
            9  => PrepareTransact($crate::table::PrepareTransactReq) => resp 9 => PrepareTransact($crate::table::PrepareTransactResp) | action, table::prepare_transact_item(ref), write;
            10 => CommitTransact($crate::table::CommitTransactReq) => resp 10 => Ack | table_id, table::commit_transact(copy), write;
            11 => AbortTransact($crate::table::AbortTransactReq) | table_id, table::abort_transact(copy), write;
            12 => VectorQuery($crate::table::VectorQueryReq) => resp 11 => VectorQuery($crate::table::VectorQueryResp) | table_id, vector::vector_query(ref), vector_full;
            18 => PollCdc($crate::table::PollCdcReq) => resp 25 => PollCdc($crate::table::PollCdcResp) | table_id, stream::poll_cdc(copy), read;
            20 => GetMetrics($crate::table::TableId) => resp 17 => Metrics($crate::table::TableMetricsSnapshot) | self_id, table::table_metrics(val), read;
            21 => HybridQuery($crate::table::HybridQueryReq) => resp 18 => HybridQuery($crate::table::HybridQueryResp) | table_id, vector::hybrid_query(ref), vector_nprobe;
            22 => MultiVectorQuery($crate::table::MultiVectorQueryReq) => resp 19 => MultiVectorQuery($crate::table::MultiVectorQueryResp) | table_id, vector::multi_vector_query(ref), vector_none;
            35 => ApplyGsiBatch($crate::table::ApplyGsiBatchReq) | table_id, stream::apply_gsi_batch(ref), write_gsi;
        }
    };
}

// Consumes `for_each_table_op!` for common unary operations alongside explicit special operations.
macro_rules! table_rpc_contract {
    (
        $w:ident, $r:ident;
        special { $(
            $(#[$sattr:meta])*
            $sreq_tag:literal => $sreq_var:ident
            $(($sval:ident: $sty:ty $(= $sdec:expr, $senc:expr)? $(, $spfx:ident: $spty:ty)?))?
            $({ $($sf:ident: $sfty:ty = $sfdec:expr, $sfenc:expr),+ $(,)? })?
            | targets: $stgt:expr
            $( => resp $sresp_tag:literal => $sresp_var:ident $(($srval:ident: $srty:ty $(= $srdec:expr, $srenc:expr)?))? )?;
        )* }
        $(
            $creq_tag:literal => $creq_var:ident($creq_ty:ty)
            $( => resp $cresp_tag:literal => $cresp_var:ident $(($cresp_ty:ty))? )?
            | $ctgt:ident, $cport:ident::$cmethod:ident($cmode:ident), $ckind:ident;
        )*
    ) => {
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub enum TableRpcRequest {
            $( $creq_var($creq_ty), )*
            $( $(#[$sattr])* $sreq_var $(($sty $(, $spty)?))? $({ $($sf: $sfty),+ })?, )*
        }

        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub enum TableRpcResponse {
            $( $( $cresp_var $(($cresp_ty))?, )? )*
            $( $( $sresp_var $(($srty))?, )? )*
        }

        impl TableRpcRequest {
            /// Collect `(table_id, is_write)` targets for every table-scoped request variant.
            #[allow(unused_variables)]
            pub fn targets(&self) -> Vec<(TableId, bool)> {
                match self {
                    $( Self::$creq_var(v) => table_rpc_contract!(@target $ctgt, $ckind, v), )*
                    $( Self::$sreq_var $(($sval $(, $spfx)?))? $({ $($sf),+ })? => {
                        $( $( let _ = $spfx; )? )?
                        $stgt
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
                    $( Self::$creq_var(v) => {
                        $w.u8($creq_tag);
                        v.wire_encode($w)
                    } )*
                    $( Self::$sreq_var $(($sval $(, $spfx)?))? $({ $($sf),+ })? => {
                        $w.u8($sreq_tag);
                        $( $( $spfx.wire_encode($w)?; )? table_rpc_contract!(@enc $w, $sval $(, $senc)?); )?
                        $( $( $sfenc?; )+ )?
                        Ok(())
                    } )*
                }
            }

            fn wire_decode($r: &mut Reader<'_>) -> Result<Self> {
                match $r.u8()? {
                    $( $creq_tag => Ok(Self::$creq_var(<$creq_ty>::wire_decode($r)?)), )*
                    $( $sreq_tag => {
                        $( $( let $spfx = <$spty>::wire_decode($r)?; )? )?
                        Ok(Self::$sreq_var
                            $( (table_rpc_contract!(@dec $r, $sty $(, $sdec)?) $(, $spfx)?) )?
                            $({ $($sf: $sfdec?),+ })?)
                    } )*
                    _ => Err(Error::corruption("unknown table RPC request tag")),
                }
            }
        }

        impl WireCodec for TableRpcResponse {
            fn wire_encode<B: batch::WireSink>(&self, $w: &mut Writer<'_, B>) -> Result<()> {
                match self {
                    $( $( Self::$cresp_var $( (table_rpc_contract!(@bind $cresp_ty, v)) )? => {
                        $w.u8($cresp_tag);
                        $( table_rpc_contract!(@enc_common $w, $cresp_ty, v); )?
                        Ok(())
                    } )? )*
                    $( $( Self::$sresp_var $(($srval))? => {
                        $w.u8($sresp_tag);
                        $( table_rpc_contract!(@enc $w, $srval $(, $srenc)?); )?
                        Ok(())
                    } )? )*
                }
            }

            fn wire_decode($r: &mut Reader<'_>) -> Result<Self> {
                match $r.u8()? {
                    $( $( $cresp_tag => Ok(Self::$cresp_var $( (<$cresp_ty>::wire_decode($r)?) )?), )? )*
                    $( $( $sresp_tag => Ok(Self::$sresp_var $( (table_rpc_contract!(@dec $r, $srty $(, $srdec)?)) )?), )? )*
                    _ => Err(Error::corruption("unknown table RPC response tag")),
                }
            }
        }

        $(
            impl TableRpcOp for $creq_ty {
                const REQ_TAG: u8 = $creq_tag;
                const IS_WRITE: bool = table_rpc_contract!(@is_write $ckind);
                type Resp = table_rpc_contract!(@payload $($($cresp_ty)?)?);

                fn encode_rpc_frame(&self, fences: &[(TableId, u64)], platform: bool) -> Result<Vec<u8>> {
                    encode_rpc_frame_with_fences(fences, platform, |w| {
                        w.u8(Self::REQ_TAG);
                        self.wire_encode(w)
                    })
                }
            }
        )*

        const _: () = {
            assert_unique_tags(&[$( $creq_tag, )* $( $sreq_tag, )*]);
            assert_unique_tags(&[$( $( $cresp_tag, )? )* $( $( $sresp_tag, )? )*]);
        };

        $( $(
            impl TryFrom<TableRpcResponse> for table_rpc_contract!(@payload $($cresp_ty)?) {
                type Error = Error;

                fn try_from(response: TableRpcResponse) -> Result<Self> {
                    match response {
                        TableRpcResponse::$cresp_var $( (table_rpc_contract!(@bind $cresp_ty, v)) )? => {
                            Ok(table_rpc_contract!(@ret_val $($cresp_ty, v)?))
                        }
                        _ => Err(Error::corruption("unexpected table RPC response variant")),
                    }
                }
            }
        )? )*

        $( $(
            impl TryFrom<TableRpcResponse> for table_rpc_contract!(@payload $($srty)?) {
                type Error = Error;

                fn try_from(response: TableRpcResponse) -> Result<Self> {
                    match response {
                        TableRpcResponse::$sresp_var $(($srval))? => Ok(($($srval)?)),
                        _ => Err(Error::corruption("unexpected table RPC response variant")),
                    }
                }
            }
        )? )*
    };
    (@is_write write) => { true };
    (@is_write write_gsi) => { true };
    (@is_write $other:ident) => { false };
    (@target table_id, $kind:ident, $v:ident) => { vec![($v.table_id, table_rpc_contract!(@is_write $kind))] };
    (@target self_id, $kind:ident, $v:ident) => { vec![(*$v, table_rpc_contract!(@is_write $kind))] };
    (@target tables, $kind:ident, $v:ident) => {
        $v.tables.iter().map(|t| (t.table_id, table_rpc_contract!(@is_write $kind))).collect()
    };
    (@target action, $kind:ident, $v:ident) => {
        vec![($v.action.table_id(), table_rpc_contract!(@is_write $kind))]
    };
    (@target transact, $kind:ident, $v:ident) => {
        $v.items
            .iter()
            .map(|a| (a.table_id(), !matches!(a.as_ref(), TransactWriteAction::ConditionCheck { .. })))
            .collect()
    };
    (@bind $_ty:ty, $v:ident) => { $v };
    (@enc_common $w:ident, $_ty:ty, $v:ident) => { $v.wire_encode($w)?; };
    (@ret_val $_ty:ty, $v:ident) => { $v };
    (@ret_val) => { () };
    (@enc $w:ident, $v:ident) => { $v.wire_encode($w)?; };
    (@enc $w:ident, $v:ident, $enc:expr) => { $enc?; };
    (@dec $r:ident, $ty:ty) => { <$ty>::wire_decode($r)? };
    (@dec $r:ident, $ty:ty, $dec:expr) => { $dec? };
    (@payload $ty:ty) => { $ty };
    (@payload) => { () };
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
        fences.push((TableId::wire_decode(r)?, r.u64()?));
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
        table_id.wire_encode(w)?;
        w.u64(incarnation);
    }
    Ok(())
}

for_each_table_op!(table_rpc_contract,
    w, r;
    special {
        32 => Decision(v: DecisionRequest = DecisionRequest::decode_checked(r), v.encode_checked(w))
            | targets: Vec::new()
            => resp 26 => Decision(v: DecisionReply = DecisionReply::wire_decode(r), v.encode_checked(w));
        34 => TransactWriteBefore(v: TransactWriteReq, before: u64)
            | targets: v.items.iter().map(|a| (a.table_id(), !matches!(a.as_ref(), TransactWriteAction::ConditionCheck { .. }))).collect();
        13 => CompactVectors(v: CompactVectorsReq)
            | targets: vec![(v.table_id, true)]
            => resp 12 => CompactVectors(v: CompactVectorsResp);
        14 => GetTableSchema(id: TableId)
            | targets: vec![(*id, false)]
            => resp 23 => TableSchema(v: Box<TableSchema>);
        15 => GetTableSchemaByName(name: TableName = TableName::parse(&r.str(255)?), w.str(name.as_str()))
            | targets: Vec::new();
        16 => GetDirectory(id: TableId)
            | targets: vec![(*id, false)]
            => resp 14 => DirectorySnapshot(v: PartitionDirectorySnapshot);
        17 => RouteKey {
                table_id: TableId = TableId::wire_decode(r), table_id.wire_encode(w),
                pk_bytes: Vec<u8> = r.bytes(MAX_BOUNDARY_BYTES), {
                    if pk_bytes.len() > MAX_BOUNDARY_BYTES {
                        Err(Error::InvalidArgument("route key exceeds 2048 bytes".into()))
                    } else {
                        w.bytes(pk_bytes)
                    }
                },
            }
            | targets: vec![(*table_id, false)]
            => resp 15 => PartitionRange(v: PartitionRange);
        /// Id-less `CreateTable`; the table catalog owner assigns the id (#889).
        30 => CreateTable(spec: Box<TableSpec>)
            | targets: Vec::new();
        31 => UpdateTableSchema {
                table_id: TableId = TableId::wire_decode(r), table_id.wire_encode(w),
                expected_schema_version: u64 = r.u64(), { w.u64(*expected_schema_version); Ok::<_, Error>(()) },
                update: TableSchemaUpdate = read_schema_update(r), write_schema_update(w, update),
            }
            | targets: vec![(*table_id, true)];
        24 => ListTables
            | targets: Vec::new()
            => resp 24 => TableList(v: Vec<TableSchema> = r.vec(4096, TableSchema::wire_decode), w.vec(v, |w, s| s.wire_encode(w)));
        25 => DeleteTable(id: TableId)
            | targets: vec![(*id, true)];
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
);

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
    FrameKind::TableSchema
);
framed_codec_pair!(
    encode_partition_range,
    decode_partition_range,
    PartitionRange,
    FrameKind::PartitionRange
);
framed_codec_pair!(
    encode_partition_directory,
    decode_partition_directory,
    PartitionDirectorySnapshot,
    FrameKind::PartitionDirectory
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::{
        ApplyGsiBatchReq, AttributeValue, BatchGetReq, BatchGetTableKeys, BatchWriteReq,
        DeleteItemReq, GetItemReq, GetItemResp, Item, KeyCondition, KeyScalar, PartitionId,
        PollCdcReq, PutItemReq, PutItemResp, QueryReq, ReturnValues, ScanReq, TableKey,
        TransactWriteReq, UpdateItemReq, VectorQueryReq,
    };
    use std::collections::BTreeMap;

    fn sample_put() -> PutItemReq {
        let mut item: Item = BTreeMap::new();
        item.insert("pk".into(), AttributeValue::S("user-1".into()));
        PutItemReq {
            table_id: TableId(7),
            item,
            condition: None,
            return_values: ReturnValues::None,
        }
    }

    fn sample_query() -> QueryReq {
        QueryReq {
            table_id: TableId(7),
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :p".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":p".into(),
                    AttributeValue::S("user-1".into()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 10,
            exclusive_start_key: None,
        }
    }

    fn sample_batch_get() -> BatchGetReq {
        BatchGetReq {
            tables: vec![BatchGetTableKeys {
                table_id: TableId(7),
                keys: vec![TableKey {
                    pk: KeyScalar::String("user-1".into()),
                    sk: None,
                }],
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            }],
            page_bytes: Some(65_536),
        }
    }

    fn assert_frame_parity<Op: TableRpcOp>(
        op: &Op,
        wrap: TableRpcRequest,
        fences: &[(TableId, u64)],
    ) {
        let owned = encode_rpc_request(&wrap).unwrap();
        let direct = op.encode_rpc_frame(&[], false).unwrap();
        assert_eq!(direct, owned);
        assert_eq!(decode_rpc_request(&direct).unwrap(), wrap);

        let owned_fenced = encode_rpc_request(&TableRpcRequest::Fenced {
            fences: fences.to_vec(),
            inner: Box::new(wrap.clone()),
        })
        .unwrap();
        let direct_fenced = op.encode_rpc_frame(fences, false).unwrap();
        assert_eq!(direct_fenced, owned_fenced);
        assert_eq!(
            decode_rpc_request(&direct_fenced).unwrap(),
            decode_rpc_request(&owned_fenced).unwrap()
        );

        assert_eq!(
            op.encode_rpc_frame(&[], true).unwrap(),
            encode_platform_rpc_request(&wrap).unwrap()
        );
    }

    #[test]
    fn table_rpc_op_frames_are_byte_identical_unfenced_fenced_and_platform() {
        let fences = [(TableId(7), 0x1234_5678_9abc_def0u64)];
        let put = sample_put();
        let query = sample_query();
        let batch = sample_batch_get();
        assert_frame_parity(&put, TableRpcRequest::PutItem(put.clone()), &fences);
        assert_frame_parity(&query, TableRpcRequest::Query(query.clone()), &fences);
        assert_frame_parity(&batch, TableRpcRequest::BatchGet(batch.clone()), &fences);
    }

    #[test]
    fn mispaired_request_tag_and_write_classification_are_detected() {
        let put = sample_put();
        let mut frame = put.encode_rpc_frame(&[], false).unwrap();
        // Byte 7 is the request variant tag right after 6-byte magic + 1-byte FrameKind.
        assert_eq!(frame[7], PutItemReq::REQ_TAG);
        // Deliberately mispair PutItem payload with GetItem tag.
        frame[7] = GetItemReq::REQ_TAG;
        assert!(decode_rpc_request(&frame).is_err());

        // Mismatched response variant fails TryFrom.
        let wrong_resp = TableRpcResponse::GetItem(GetItemResp { item: None });
        assert!(PutItemResp::try_from(wrong_resp).is_err());

        // Independent read/write classification check.
        const {
            assert!(PutItemReq::IS_WRITE);
            assert!(UpdateItemReq::IS_WRITE);
            assert!(DeleteItemReq::IS_WRITE);
            assert!(BatchWriteReq::IS_WRITE);
            assert!(TransactWriteReq::IS_WRITE);
            assert!(ApplyGsiBatchReq::IS_WRITE);
            assert!(!GetItemReq::IS_WRITE);
            assert!(!QueryReq::IS_WRITE);
            assert!(!ScanReq::IS_WRITE);
            assert!(!BatchGetReq::IS_WRITE);
            assert!(!VectorQueryReq::IS_WRITE);
            assert!(!PollCdcReq::IS_WRITE);
        }

        // TableRpcRequest::targets() agrees with TableRpcOp::IS_WRITE.
        let put_targets = TableRpcRequest::PutItem(put).targets();
        assert_eq!(put_targets, vec![(TableId(7), true)]);
        let poll_targets = TableRpcRequest::PollCdc(PollCdcReq {
            table_id: TableId(7),
            partition_id: PartitionId(1),
            after_sequence: 0,
            limit: 1,
        })
        .targets();
        assert_eq!(poll_targets, vec![(TableId(7), false)]);
    }

    #[cfg(feature = "object")]
    #[test]
    fn branch_table_op_borrowed_encoding_matches_owned_and_rejects_mismatched_reply() {
        use crate::table::{
            BranchTableOp, BranchTableRpcReq, BranchTableRpcResp, TableBranchContext,
            encode_branch_table_rpc_req,
        };
        let put = sample_put();
        let ctx = TableBranchContext {
            branch_name: Some("dev".into()),
            as_of_ms: None,
        };
        let borrowed = encode_branch_table_rpc_req(put.as_branch_rpc_req(&ctx)).unwrap();
        let owned =
            encode_branch_table_rpc_req(&BranchTableRpcReq::PutItem { req: put, ctx }).unwrap();
        assert_eq!(borrowed, owned);
        assert!(
            PutItemReq::decode_branch_rpc_resp(BranchTableRpcResp::GetItem(GetItemResp {
                item: None
            }))
            .is_err()
        );
    }
}
