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

const FENCED_TAG: u8 = 27;

const fn rpc_limits(platform: bool) -> (usize, usize) {
    if platform {
        (MAX_PLATFORM_WIRE_FRAME_BYTES, MAX_PLATFORM_ITEM_BYTES)
    } else {
        (MAX_WIRE_FRAME_BYTES, MAX_ITEM_BYTES)
    }
}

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

/// Single canonical declaration of common unary Table RPC operations shared across
/// `contracts::table::codec`, `transport::TableClient`, and `transport::server::table`.
///
/// Format per entry:
/// `req_tag => ReqVar(ReqTy) [=> resp resp_tag => RespVar[(RespTy)]] | target_kind, port::method(arg_mode), op_kind;`
#[macro_export]
macro_rules! for_each_table_op {
    ($cb:path) => {
        $crate::for_each_table_op!($cb,);
    };
    ($cb:path, $($extra:tt)*) => {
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

/// Derives port declarations and mechanical adapters directly from [`for_each_table_op!`].
#[macro_export]
macro_rules! for_each_table_port_op {
    ($mode:ident $(, $($arg:tt)*)?) => {
        $crate::for_each_table_op!($crate::table_port_op_emit, $mode, ($($($arg)*)?););
    };
}

#[macro_export]
#[doc(hidden)]
macro_rules! table_port_op_emit {
    ($mode:ident, $args:tt; $(
        $tag:literal => $var:ident($req:ty) $(=> resp $rtag:literal => $rvar:ident $(($resp:ty))?)?
        | $tgt:ident, $port:ident::$m:ident($pm:ident), $k:ident;
    )*) => {
        $($crate::table_port_op_emit!(
            @$mode $args; $port, $m, $pm, $k, $tgt, $req,
            $crate::table_port_op_emit!(@r $($($resp)?)?)
        );)*
    };
    (@decl ($p:ident); $p2:ident, $m:ident, $pm:ident, $k:ident, $t:ident, $req:ty, $ret:ty) => {
        $crate::table_port_op_emit!(@p $p, $p2; $crate::table_port_op_emit!(@d $m, $pm, $k, $req, $ret););
    };
    (@fwd ($p:ident, $f:path); $p2:ident, $m:ident, val, $k:ident, $t:ident, $req:ty, $ret:ty) => { $crate::table_port_op_emit!(@p $p, $p2; fn $m(&self, r: $req) -> model::Result<$ret> { $f(self)?.$m(r) }); };
    (@fwd ($p:ident, $f:path); $p2:ident, $m:ident, $pm:ident, $k:ident, $t:ident, $req:ty, $ret:ty) => { $crate::table_port_op_emit!(@p $p, $p2; fn $m(&self, r: &$req) -> model::Result<$ret> { $f(self)?.$m(r) }); };
    (@timed (table, $rd:ident, $wr:ident); table, $m:ident, val, read, $t:ident, $req:ty, $ret:ty) => { fn $m(&self, r: $req) -> model::Result<$ret> { self.$rd(|e| e.$m(r)) } };
    (@timed (table, $rd:ident, $wr:ident); table, $m:ident, $pm:ident, read, $t:ident, $req:ty, $ret:ty) => { fn $m(&self, r: &$req) -> model::Result<$ret> { self.$rd(|e| e.$m(r)) } };
    (@timed (table, $rd:ident, $wr:ident); table, $m:ident, $pm:ident, write, $t:ident, $req:ty, $ret:ty) => { fn $m(&self, r: &$req) -> model::Result<$ret> { self.$wr(|e| e.$m(r)) } };
    (@timed (vector, $vq:ident); vector, $m:ident, $pm:ident, vector_full, $t:ident, $req:ty, $ret:ty) => { fn $m(&self, r: &$req) -> model::Result<$ret> { self.$vq(r.oversample, r.nprobe, |e| e.$m(r)) } };
    (@timed (vector, $vq:ident); vector, $m:ident, $pm:ident, vector_nprobe, $t:ident, $req:ty, $ret:ty) => { fn $m(&self, r: &$req) -> model::Result<$ret> { self.$vq(None, r.nprobe, |e| e.$m(r)) } };
    (@timed (vector, $vq:ident); vector, $m:ident, $pm:ident, vector_none, $t:ident, $req:ty, $ret:ty) => { fn $m(&self, r: &$req) -> model::Result<$ret> { self.$vq(None, None, |e| e.$m(r)) } };
    (@routed (table, $rt:ident, $op:ident); table, $m:ident, ref, write, table_id, $req:ty, $ret:ty) => { fn $m(&self, r: &$req) -> model::Result<$ret> { self.$op(r.table_id, true, |t| t.$m(r)) } };
    (@routed (table, $rt:ident, $op:ident); table, $m:ident, ref, read, table_id, $req:ty, $ret:ty) => { fn $m(&self, r: &$req) -> model::Result<$ret> { self.$op(r.table_id, false, |t| t.$m(r)) } };
    (@routed (table, $rt:ident, $op:ident); table, $m:ident, val, read, self_id, $req:ty, $ret:ty) => { fn $m(&self, r: $req) -> model::Result<$ret> { self.$rt(r)?.$m(r) } };
    (@routed (vector, $rt:ident); vector, $m:ident, ref, $k:ident, table_id, $req:ty, $ret:ty) => { fn $m(&self, r: &$req) -> model::Result<$ret> { self.$rt(r.table_id)?.$m(r) } };
    (@$mode:ident $args:tt; $($other:tt)*) => {};
    (@d $m:ident, val, $k:ident, $req:ty, $ret:ty) => { fn $m(&self, req: $req) -> model::Result<$ret>; };
    (@d $m:ident, $pm:ident, vector_nprobe, $req:ty, $ret:ty) => { $crate::table_port_op_emit!(@u $m, $req, $ret); };
    (@d $m:ident, $pm:ident, vector_none, $req:ty, $ret:ty) => { $crate::table_port_op_emit!(@u $m, $req, $ret); };
    (@d $m:ident, $pm:ident, write_gsi, $req:ty, $ret:ty) => { $crate::table_port_op_emit!(@u $m, $req, $ret); };
    (@d $m:ident, $pm:ident, $k:ident, $req:ty, $ret:ty) => { fn $m(&self, req: &$req) -> model::Result<$ret>; };
    (@u $m:ident, $req:ty, $ret:ty) => { fn $m(&self, _req: &$req) -> model::Result<$ret> { Err(model::Error::InvalidArgument(concat!(stringify!($m), " is not supported").into())) } };
    (@p table, table; $($t:tt)*) => { $($t)* };
    (@p scan, scan; $($t:tt)*) => { $($t)* };
    (@p vector, vector; $($t:tt)*) => { $($t)* };
    (@p stream, stream; $($t:tt)*) => { $($t)* };
    (@p $a:ident, $b:ident; $($t:tt)*) => {};
    (@r $ty:ty) => { $ty };
    (@r) => { () };
}

// Consumes `for_each_table_op!` for common unary operations alongside explicit special operations.
macro_rules! table_rpc_contract {
    (
        $w:ident, $r:ident;
        special { $(
            $(#[$sattr:meta])*
            $sreq_tag:literal => $sreq_var:ident
            $(($sval:ident: $sty:ty => $skind:ident $srefty:ty $(= $sdec:expr, $senc:expr)? $(, $spfx:ident: $spty:ty)?))?
            $({ $($sf:ident: $sfty:ty => $sfkind:ident $sfrefty:ty = $sfdec:expr, $sfenc:expr),+ $(,)? })?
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
            /// Data-plane RPC fenced against one or more authorized `(TableId, incarnation_fingerprint)` pairs.
            Fenced {
                fences: Vec<(TableId, u64)>,
                inner: Box<TableRpcRequest>,
            },
        }

        /// Borrowed single-operation view derived from the same `for_each_table_op!` declaration.
        #[derive(Clone, Copy, Debug)]
        pub enum TableRpcRequestRef<'a> {
            $( $creq_var(&'a $creq_ty), )*
            $( $sreq_var $(($srefty $(, $spty)?))? $({ $($sf: $sfrefty),+ })?, )*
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
                    $( Self::$sreq_var $(($sval $(, $spfx)?))? $({ $($sf),+ })? => $stgt, )*
                    Self::Fenced { inner, .. } => inner.targets(),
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

        impl TableRpcRequestRef<'_> {
            /// Clamps response frame cap to any `BatchGet` page grant on this request.
            pub const fn response_limit(&self, cap: usize) -> usize {
                match self {
                    Self::BatchGet(b) => match b.page_bytes {
                        Some(grant) if (grant as usize) < cap => grant as usize,
                        _ => cap,
                    },
                    _ => cap,
                }
            }

            fn encode_wire<B: batch::WireSink>(&self, $w: &mut Writer<'_, B>) -> Result<()> {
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
        }

        impl WireCodec for TableRpcRequest {
            fn wire_encode<B: batch::WireSink>(&self, $w: &mut Writer<'_, B>) -> Result<()> {
                let op = match self {
                    $( Self::$creq_var(v) => TableRpcRequestRef::$creq_var(v), )*
                    $( Self::$sreq_var $(($sval $(, $spfx)?))? $({ $($sf),+ })? => {
                        TableRpcRequestRef::$sreq_var
                            $( (table_rpc_contract!(@as_ref $skind, $sval) $(, *$spfx)?) )?
                            $({ $($sf: table_rpc_contract!(@as_ref $sfkind, $sf)),+ })?
                    } )*
                    Self::Fenced { fences, inner } => {
                        if matches!(inner.as_ref(), Self::Fenced { .. }) {
                            return Err(Error::InvalidArgument(
                                "nested schema incarnation fences are not allowed".into(),
                            ));
                        }
                        $w.u8(FENCED_TAG);
                        write_fences($w, fences)?;
                        return inner.wire_encode($w);
                    }
                };
                op.encode_wire($w)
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
                    FENCED_TAG => {
                        let fences = read_fences($r)?;
                        let inner = Self::wire_decode($r)?;
                        if matches!(inner, Self::Fenced { .. }) {
                            return Err(Error::corruption(
                                "nested schema incarnation fences are not allowed",
                            ));
                        }
                        Ok(Self::Fenced {
                            fences,
                            inner: Box::new(inner),
                        })
                    }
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

        $( $( table_rpc_contract!(@try_from $cresp_var $(($cresp_ty))?); )? )*
        $( $( table_rpc_contract!(@try_from $sresp_var $(($srty))?); )? )*
    };
    (@try_from $var:ident $(($ty:ty))?) => {
        impl TryFrom<TableRpcResponse> for table_rpc_contract!(@payload $($ty)?) {
            type Error = Error;
            fn try_from(response: TableRpcResponse) -> Result<Self> {
                match response {
                    TableRpcResponse::$var $( (table_rpc_contract!(@bind $ty, v)) )? => {
                        Ok(table_rpc_contract!(@ret_val $($ty, v)?))
                    }
                    _ => Err(Error::corruption("unexpected table RPC response variant")),
                }
            }
        }
    };
    (@as_ref copy, $v:ident) => { *$v };
    (@as_ref deref, $v:ident) => { $v.as_ref() };
    (@as_ref slice, $v:ident) => { $v.as_slice() };
    (@as_ref ref, $v:ident) => { $v };
    (@is_write write) => { true };
    (@is_write write_gsi) => { true };
    (@is_write $other:ident) => { false };
    (@target table_id, $k:ident, $v:ident) => { vec![($v.table_id, table_rpc_contract!(@is_write $k))] };
    (@target self_id, $k:ident, $v:ident) => { vec![(*$v, table_rpc_contract!(@is_write $k))] };
    (@target tables, $k:ident, $v:ident) => { $v.tables.iter().map(|t| (t.table_id, table_rpc_contract!(@is_write $k))).collect() };
    (@target action, $k:ident, $v:ident) => { vec![($v.action.table_id(), table_rpc_contract!(@is_write $k))] };
    (@target transact, $k:ident, $v:ident) => { transact_targets($v) };
    (@bind $_ty:ty, $v:ident) => { $v };
    (@enc_common $w:ident, $_ty:ty, $v:ident) => { $v.wire_encode($w)?; };
    (@ret_val $_ty:ty, $v:ident) => { $v };
    (@ret_val) => { () };
    (@enc $w:ident, $v:ident $(, $enc:expr)?) => { table_rpc_contract!(@enc_opt $w, $v $(, $enc)?); };
    (@enc_opt $w:ident, $v:ident) => { $v.wire_encode($w)?; };
    (@enc_opt $w:ident, $v:ident, $enc:expr) => { $enc?; };
    (@dec $r:ident, $ty:ty) => { <$ty>::wire_decode($r)? };
    (@dec $r:ident, $ty:ty, $dec:expr) => { $dec? };
    (@payload $ty:ty) => { $ty };
    (@payload) => { () };
}

fn transact_targets(v: &TransactWriteReq) -> Vec<(TableId, bool)> {
    v.items
        .iter()
        .map(|a| {
            (
                a.table_id(),
                !matches!(a.as_ref(), TransactWriteAction::ConditionCheck { .. }),
            )
        })
        .collect()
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
        32 => Decision(v: DecisionRequest => ref &'a DecisionRequest = DecisionRequest::decode_checked(r), v.encode_checked(w))
            | targets: Vec::new()
            => resp 26 => Decision(v: DecisionReply = DecisionReply::wire_decode(r), v.encode_checked(w));
        34 => TransactWriteBefore(v: TransactWriteReq => ref &'a TransactWriteReq, before: u64)
            | targets: transact_targets(v);
        13 => CompactVectors(v: CompactVectorsReq => ref &'a CompactVectorsReq)
            | targets: vec![(v.table_id, true)]
            => resp 12 => CompactVectors(v: CompactVectorsResp);
        14 => GetTableSchema(id: TableId => copy TableId)
            | targets: vec![(*id, false)]
            => resp 23 => TableSchema(v: Box<TableSchema>);
        15 => GetTableSchemaByName(name: TableName => ref &'a TableName = TableName::parse(&r.str(255)?), w.str(name.as_str()))
            | targets: Vec::new();
        16 => GetDirectory(id: TableId => copy TableId)
            | targets: vec![(*id, false)]
            => resp 14 => DirectorySnapshot(v: PartitionDirectorySnapshot);
        17 => RouteKey {
                table_id: TableId => copy TableId = TableId::wire_decode(r), table_id.wire_encode(w),
                pk_bytes: Vec<u8> => slice &'a [u8] = r.bytes(MAX_BOUNDARY_BYTES), {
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
        30 => CreateTable(spec: Box<TableSpec> => deref &'a TableSpec)
            | targets: Vec::new();
        31 => UpdateTableSchema {
                table_id: TableId => copy TableId = TableId::wire_decode(r), table_id.wire_encode(w),
                expected_schema_version: u64 => copy u64 = r.u64(), { w.u64(*expected_schema_version); Ok::<_, Error>(()) },
                update: TableSchemaUpdate => ref &'a TableSchemaUpdate = read_schema_update(r), write_schema_update(w, update),
            }
            | targets: vec![(*table_id, true)];
        24 => ListTables
            | targets: Vec::new()
            => resp 24 => TableList(v: Vec<TableSchema> = r.vec(4096, TableSchema::wire_decode), w.vec(v, |w, s| s.wire_encode(w)));
        25 => DeleteTable(id: TableId => copy TableId)
            | targets: vec![(*id, true)];
    }
);

/// Encodes a borrowed Table RPC request and optional schema fences directly into one bounded
/// `GJTB01` frame without cloning the request or boxing a `Fenced` wrapper.
pub fn encode_rpc_request_ref(
    req: TableRpcRequestRef<'_>,
    fences: &[(TableId, u64)],
    platform: bool,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(if platform { 256 } else { 128 });
    req.encode_into(fences, platform, &mut out)?;
    Ok(out)
}

impl TableRpcRequestRef<'_> {
    /// Appends this borrowed request and optional fences onto `out`, rolling back on error.
    pub fn encode_into(
        &self,
        fences: &[(TableId, u64)],
        platform: bool,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let (max_frame, max_item) = rpc_limits(platform);
        encode_framed_into_with_limits(FrameKind::RpcRequest, out, max_frame, max_item, |w| {
            if !fences.is_empty() {
                w.u8(FENCED_TAG);
                write_fences(w, fences)?;
            }
            self.encode_wire(w)
        })
    }

    /// Validates this borrowed request against item and frame limits without allocating a buffer.
    pub fn validate(&self, platform: bool) -> Result<()> {
        let (max_frame, max_item) = rpc_limits(platform);
        let mut len = TABLE_WIRE_MAGIC.len() + 1;
        self.encode_wire(&mut Writer::into_sink(&mut len, max_item))?;
        frame::check_frame_limit(len, max_frame)
    }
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
    use super::dto::{MAX_REQ_TOKEN_BYTES, MAX_TRANSACT_WRITE_ITEMS};
    use model::binary::{Endian, Magic};
    use std::io::Write;

    const TX_REQ_HASH_MAGIC: &[u8; 6] = &Magic::TableTxReqHash.as_6();
    let mut writer = model::binary::BinaryWriter::with_capacity(128);
    let mut sink = model::io::Blake3Sink::new();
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

fn encode_with_limits(
    kind: FrameKind,
    platform: bool,
    f: impl FnOnce(&mut Writer<'_>) -> Result<()>,
) -> Result<Vec<u8>> {
    let (max_frame, max_item) = rpc_limits(platform);
    let mut buf = Vec::with_capacity(if platform { 256 } else { 128 });
    encode_framed_into_with_limits(kind, &mut buf, max_frame, max_item, f)?;
    Ok(buf)
}

macro_rules! framed_codec_pairs {
    ($( $enc:ident, $dec:ident, $ty:ty, $kind:expr, $plat:expr; )+) => { $(
        pub fn $enc(v: &$ty) -> Result<Vec<u8>> {
            encode_with_limits($kind, $plat, |w| v.wire_encode(w))
        }
        pub fn $dec(bytes: &[u8]) -> Result<$ty> {
            let (max_frame, max_item) = rpc_limits($plat);
            decode_framed_with_limits(bytes, $kind, max_frame, max_item, <$ty>::wire_decode)
        }
    )+ };
}

framed_codec_pairs! {
    encode_table_schema, decode_table_schema, TableSchema, FrameKind::TableSchema, false;
    encode_partition_range, decode_partition_range, PartitionRange, FrameKind::PartitionRange, false;
    encode_partition_directory, decode_partition_directory, PartitionDirectorySnapshot, FrameKind::PartitionDirectory, false;
    encode_rpc_request, decode_rpc_request, TableRpcRequest, FrameKind::RpcRequest, false;
    encode_rpc_response, decode_rpc_response, TableRpcResponse, FrameKind::RpcResponse, false;
    encode_platform_rpc_request, decode_platform_rpc_request, TableRpcRequest, FrameKind::RpcRequest, true;
    encode_platform_rpc_response, decode_platform_rpc_response, TableRpcResponse, FrameKind::RpcResponse, true;
    encode_ensure_platform_tables_request, decode_ensure_platform_tables_request, EnsurePlatformTablesRequest, FrameKind::EnsurePlatformReq, false;
    encode_ensure_platform_tables_reply, decode_ensure_platform_tables_reply, EnsurePlatformTablesReply, FrameKind::EnsurePlatformReply, false;
}

/// Maximum encoded frame size for the selected logical item limit.
pub const fn frame_cap_for_item_limit(max_item_bytes: usize) -> usize {
    if max_item_bytes <= MAX_ITEM_BYTES {
        MAX_WIRE_FRAME_BYTES
    } else {
        MAX_PLATFORM_WIRE_FRAME_BYTES
    }
}

#[test]
fn query_selection_wire() -> Result<()> {
    use super::QuerySelection::{All, Declared, Specific};
    use crate::binary_serde::{WireInput, decode_prefix, encode_into};
    use std::collections::BTreeMap;
    let config = frame::table_wire_config(MAX_ITEM_BYTES);
    for selection in [Declared, Specific("#n".into()), All] {
        let mut bytes = Vec::new();
        let names = BTreeMap::from([("#n".to_owned(), "note".to_owned())]);
        let tail = (names, true, false, 7u32, None::<super::TableKey>);
        encode_into(&mut bytes, &(&selection, &tail), config)?;
        let binary = decode_prefix::<Option<String>>(&mut WireInput::from_slice(&bytes), config);
        let json = serde_json::to_value(&selection).unwrap();
        let old = serde_json::from_value::<Option<String>>(json.clone());
        assert_eq!(
            serde_json::from_value::<super::QuerySelection>(json).unwrap(),
            selection
        );
        if selection == All {
            assert!(binary.is_err() && old.is_err());
        } else {
            let expr = old.unwrap();
            assert_eq!(expr.as_deref(), selection.expression());
            let mut expected = Vec::new();
            encode_into(&mut expected, &(expr, tail), config)?;
            assert_eq!(bytes, expected);
            assert_eq!(binary?.as_deref(), selection.expression());
        }
    }
    Ok(())
}
