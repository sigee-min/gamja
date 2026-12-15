//! Binary `GJTB01` wire codecs for `PlatformManaged` RPC frames and `EnsurePlatformTables`.

use super::{
    FrameKind, MAX_PLATFORM_WIRE_FRAME_BYTES, TableRpcRequest, TableRpcResponse, decode_framed,
    decode_framed_with_limits, encode_framed, encode_framed_into_with_limits,
};
use crate::table::{
    item::MAX_PLATFORM_ITEM_BYTES,
    schema::{
        EnsurePlatformTableSpec, EnsurePlatformTablesReply, EnsurePlatformTablesRequest,
        EnsuredPlatformTable, MAX_ENSURE_PLATFORM_TABLES, PlatformService, TableId,
    },
};
use model::Result;

/// Encodes a `TableRpcRequest` for `PlatformManaged` tables using the `16 MiB` item bound.
pub fn encode_platform_rpc_request(req: &TableRpcRequest) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);
    encode_framed_into_with_limits(
        FrameKind::RpcRequest,
        &mut buf,
        MAX_PLATFORM_WIRE_FRAME_BYTES,
        MAX_PLATFORM_ITEM_BYTES,
        |w| w.write_rpc_req(req),
    )?;
    Ok(buf)
}

/// Decodes a `TableRpcRequest` for `PlatformManaged` tables using the `16 MiB` item bound.
pub fn decode_platform_rpc_request(bytes: &[u8]) -> Result<TableRpcRequest> {
    decode_framed_with_limits(
        bytes,
        FrameKind::RpcRequest,
        MAX_PLATFORM_WIRE_FRAME_BYTES,
        MAX_PLATFORM_ITEM_BYTES,
        |r| r.read_rpc_req(),
    )
}

/// Encodes a `TableRpcResponse` for `PlatformManaged` tables using the `16 MiB` item bound.
pub fn encode_platform_rpc_response(resp: &TableRpcResponse) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);
    encode_framed_into_with_limits(
        FrameKind::RpcResponse,
        &mut buf,
        MAX_PLATFORM_WIRE_FRAME_BYTES,
        MAX_PLATFORM_ITEM_BYTES,
        |w| w.write_rpc_resp(resp),
    )?;
    Ok(buf)
}

/// Decodes a `TableRpcResponse` for `PlatformManaged` tables using the `16 MiB` item bound.
pub fn decode_platform_rpc_response(bytes: &[u8]) -> Result<TableRpcResponse> {
    decode_framed_with_limits(
        bytes,
        FrameKind::RpcResponse,
        MAX_PLATFORM_WIRE_FRAME_BYTES,
        MAX_PLATFORM_ITEM_BYTES,
        |r| r.read_rpc_resp(),
    )
}

/// Encodes an `EnsurePlatformTablesRequest` into a `GJTB01` wire frame.
pub fn encode_ensure_platform_tables_request(req: &EnsurePlatformTablesRequest) -> Result<Vec<u8>> {
    req.validate()?;
    encode_framed(FrameKind::EnsurePlatformReq, |w| {
        w.vec(&req.tables, |w, spec| {
            w.str(&spec.name)?;
            w.u8(spec.service.to_tag());
            w.write_key_schema(&spec.key_schema)?;
            w.vec(&spec.lsis, |w, lsi| {
                w.str(&lsi.name)?;
                w.write_key_attr(&lsi.sort_key)?;
                w.write_projection(&lsi.projection)
            })?;
            w.vec(&spec.gsis, |w, gsi| {
                w.str(&gsi.name)?;
                w.write_key_schema(&gsi.key_schema)?;
                w.write_projection(&gsi.projection)
            })?;
            w.opt(spec.ttl.as_ref(), |w, ttl| {
                w.str(&ttl.attr_name)?;
                w.bool(ttl.enabled);
                Ok(())
            })
        })
    })
}

/// Decodes a `GJTB01`-framed `EnsurePlatformTablesRequest`.
pub fn decode_ensure_platform_tables_request(bytes: &[u8]) -> Result<EnsurePlatformTablesRequest> {
    decode_framed(bytes, FrameKind::EnsurePlatformReq, |r| {
        let req = EnsurePlatformTablesRequest {
            tables: r.vec(MAX_ENSURE_PLATFORM_TABLES, |r| {
                Ok(EnsurePlatformTableSpec {
                    name: r.str(255)?,
                    service: PlatformService::from_tag(r.u8()?)?,
                    key_schema: r.read_key_schema()?,
                    lsis: r.read_lsis()?,
                    gsis: r.read_gsis()?,
                    ttl: r.read_opt_ttl()?,
                })
            })?,
        };
        req.validate()?;
        Ok(req)
    })
}

/// Encodes an `EnsurePlatformTablesReply` into a `GJTB01` wire frame.
pub fn encode_ensure_platform_tables_reply(reply: &EnsurePlatformTablesReply) -> Result<Vec<u8>> {
    reply.validate()?;
    encode_framed(FrameKind::EnsurePlatformReply, |w| {
        w.vec(&reply.tables, |w, entry| {
            w.u64(entry.table_id.0);
            w.str(&entry.name)?;
            w.u8(entry.service.to_tag());
            w.bool(entry.created);
            Ok(())
        })
    })
}

/// Decodes a `GJTB01`-framed `EnsurePlatformTablesReply`.
pub fn decode_ensure_platform_tables_reply(bytes: &[u8]) -> Result<EnsurePlatformTablesReply> {
    decode_framed(bytes, FrameKind::EnsurePlatformReply, |r| {
        let reply = EnsurePlatformTablesReply {
            tables: r.vec(MAX_ENSURE_PLATFORM_TABLES, |r| {
                Ok(EnsuredPlatformTable {
                    table_id: TableId(r.u64()?),
                    name: r.str(255)?,
                    service: PlatformService::from_tag(r.u8()?)?,
                    created: r.bool()?,
                })
            })?,
        };
        reply.validate()?;
        Ok(reply)
    })
}
