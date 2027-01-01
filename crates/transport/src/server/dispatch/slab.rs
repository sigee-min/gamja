//! `:7000` `RpcServiceExtension` handlers for direct `1-hop` `SlabFabric` shard transport.

use crate::{
    client::slab::{
        PATH_SLAB_APPEND_BATCH, PATH_SLAB_APPEND_STRIPE, PATH_SLAB_COPY_STRIPE,
        PATH_SLAB_DESCRIBE_SLAB, PATH_SLAB_LIST_SLABS, PATH_SLAB_READ_RANGE,
        PATH_SLAB_REPAIR_RANGE, PATH_SLAB_SURVEY_SLAB,
    },
    rpc::frame::QosTier,
    server::{
        CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy,
        ExtensionRoute, Gate, MultiplexRouter, RpcServiceExtension,
    },
    wire::{
        MAX_SLAB_INLINE_STRIPE_BYTES as MAX_STRIPE_BODY_BYTES,
        MAX_SLAB_STRIPE_HEADER_BYTES as MAX_STRIPE_HEADER_BYTES,
    },
};
use bytes::Bytes;
use contracts::{
    replication::ReplicaId,
    slab::{MAX_SEGMENT_HEADER_BYTES, SLAB_LIST_PAGE, SlabAppendItem, SlabRef, SlabShardIo},
};
use model::{
    Error, Result,
    binary::{BinaryReader, Endian},
    io::Class,
};
use pki::PeerRole;
use std::sync::Arc;

const MAX_BATCH_ITEMS: usize = 4096;

/// Background describes one node serves at once, of its eight RPC workers.
const SURVEYS: usize = 2;
/// Askers that wait for one of those turns, served in the order they came.
const SURVEY_QUEUE: usize = 32;
/// Below the shortest request limit a caller can be configured with.
const SURVEY_WAIT: std::time::Duration = std::time::Duration::from_millis(50);

/// Storage-agnostic server handler implemented by `gamja-agent` over `BlockTransport`.
pub trait SlabRpcHandler: SlabShardIo + 'static {
    fn describe_slab(&self, replica: ReplicaId, slab_id: SlabRef) -> Result<Vec<u8>>;

    /// The survey reply: a state byte, then the description if there is one.
    fn survey_slab(&self, replica: ReplicaId, slab_id: SlabRef) -> Result<Vec<u8>>;

    /// One ascending page of the slabs a disk of this node holds, above `after`.
    fn list_slabs(&self, replica: ReplicaId, after: SlabRef) -> Result<Vec<SlabRef>>;
}

/// `:7000` extension plugin mounting `/v1/slab/*` direct shard read/write routes
/// restricted to storage peers (`PeerRole::Agent`) by default (`SF-15`).
pub struct SlabRpcExtension {
    handler: Arc<dyn SlabRpcHandler>,
    rbac: ExtensionRbacPolicy,
}

impl SlabRpcExtension {
    pub fn new(handler: Arc<dyn SlabRpcHandler>) -> Self {
        Self {
            handler,
            rbac: ExtensionRbacPolicy::roles([PeerRole::Agent]),
        }
    }

    pub fn with_rbac(mut self, rbac: ExtensionRbacPolicy) -> Self {
        self.rbac = rbac;
        self
    }
}

fn slab_route<F>(
    path: &str,
    qos: QosTier,
    io_class: Class,
    max_body_bytes: usize,
    rbac: ExtensionRbacPolicy,
    handler: &Arc<dyn SlabRpcHandler>,
    op: F,
) -> ExtensionRoute
where
    F: Fn(&dyn SlabRpcHandler, &[u8]) -> Result<Bytes> + Send + Sync + 'static,
{
    let handler = Arc::clone(handler);
    let op = Arc::new(op);
    let custom: Arc<dyn CustomRouteHandler> =
        Arc::new(move |ctx: ExtensionContext| -> CustomRouteFuture {
            let handler = Arc::clone(&handler);
            let op = Arc::clone(&op);
            Box::pin(async move { op(handler.as_ref(), &ctx.body) })
        });
    ExtensionRoute::new(path, rbac, custom)
        .with_qos(qos)
        .with_io_class(io_class)
        .with_max_body_bytes(max_body_bytes)
        .with_blocking_polls(|| Error::backend_message("slab RPC worker task failed"))
}

impl RpcServiceExtension for SlabRpcExtension {
    fn name(&self) -> &str {
        "slab-shard-transport"
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        let max_msg = crate::wire::MAX_MESSAGE;
        let mount =
            |path, qos, io_class, max_body, op: fn(&dyn SlabRpcHandler, &[u8]) -> Result<Bytes>| {
                slab_route(
                    path,
                    qos,
                    io_class,
                    max_body,
                    self.rbac.clone(),
                    &self.handler,
                    op,
                )
            };
        for route in [
            mount(
                PATH_SLAB_APPEND_STRIPE,
                QosTier::P1,
                Class::Other,
                max_msg,
                |handler, body| {
                    let mut r = BinaryReader::new(body, "slab_append_stripe");
                    let item = read_append_item(&mut r)?;
                    r.finish()?;
                    let offset = handler.append_stripe(
                        item.replica,
                        item.slab_id,
                        item.shard_index,
                        item.segment_header,
                        item.stripe_header,
                        item.data,
                    )?;
                    Ok(Bytes::copy_from_slice(&offset.to_be_bytes()))
                },
            ),
            mount(
                PATH_SLAB_COPY_STRIPE,
                QosTier::P1,
                Class::Background,
                max_msg,
                |handler, body| {
                    let mut r = BinaryReader::new(body, "slab_copy_stripe");
                    let item = read_append_item(&mut r)?;
                    r.finish()?;
                    let offset = handler.copy_stripe(
                        item.replica,
                        item.slab_id,
                        item.shard_index,
                        item.segment_header,
                        item.stripe_header,
                        item.data,
                    )?;
                    Ok(Bytes::copy_from_slice(&offset.to_be_bytes()))
                },
            ),
            mount(
                PATH_SLAB_APPEND_BATCH,
                QosTier::P1,
                Class::Other,
                max_msg,
                |handler, body| {
                    let mut r = BinaryReader::new(body, "slab_append_batch");
                    let count = r.read_u32_be()? as usize;
                    if count == 0 || count > MAX_BATCH_ITEMS {
                        return Err(Error::Corruption(
                            "invalid slab append_batch item count".into(),
                        ));
                    }
                    let mut items = Vec::with_capacity(count.min(64));
                    for _ in 0..count {
                        items.push(read_append_item(&mut r)?);
                    }
                    r.finish()?;
                    let offsets = handler.append_batch(&items)?;
                    if offsets.len() != count {
                        return Err(Error::backend_message(
                            "slab append_batch offset count mismatch",
                        ));
                    }
                    let mut out = Vec::with_capacity(count * 8);
                    for off in offsets {
                        out.extend_from_slice(&off.to_be_bytes());
                    }
                    Ok(Bytes::from(out))
                },
            ),
            mount(
                PATH_SLAB_READ_RANGE,
                QosTier::P1,
                Class::Other,
                256,
                |handler, body| {
                    let mut r = BinaryReader::new(body, "slab_read_range");
                    let (replica, slab_id, shard_index) = read_shard_target(&mut r)?;
                    let offset = r.read_u64_be()?;
                    let len = r.read_u32_be()? as usize;
                    r.finish()?;
                    Ok(Bytes::from(handler.read_range(
                        replica,
                        slab_id,
                        shard_index,
                        offset,
                        len,
                    )?))
                },
            ),
            mount(
                PATH_SLAB_REPAIR_RANGE,
                QosTier::P1,
                Class::Background,
                max_msg,
                |handler, body| {
                    let mut r = BinaryReader::new(body, "slab_repair_range");
                    let (replica, slab_id, shard_index) = read_shard_target(&mut r)?;
                    let offset = r.read_u64_be()?;
                    let data =
                        r.read_bytes_u32(MAX_STRIPE_BODY_BYTES, "slab_repair_data", Endian::Big)?;
                    r.finish()?;
                    handler.repair_range(replica, slab_id, shard_index, offset, data)?;
                    Ok(Bytes::new())
                },
            ),
            mount(
                PATH_SLAB_DESCRIBE_SLAB,
                QosTier::P1,
                Class::Other,
                256,
                |handler, body| {
                    let mut r = BinaryReader::new(body, "slab_describe_slab");
                    let replica = ReplicaId(r.read_bytes::<16>()?);
                    // `SlabRef::ZERO` is the liveness probe; it names no bytes.
                    let slab_id = SlabRef::from_bytes(r.read_bytes()?)?;
                    r.finish()?;
                    Ok(Bytes::from(handler.describe_slab(replica, slab_id)?))
                },
            ),
            mount(
                PATH_SLAB_SURVEY_SLAB,
                QosTier::P2,
                Class::Background,
                256,
                |handler, body| {
                    let mut r = BinaryReader::new(body, "slab_survey_slab");
                    let replica = ReplicaId(r.read_bytes::<16>()?);
                    let slab_id = SlabRef::from_bytes(r.read_bytes()?)?;
                    r.finish()?;
                    Ok(Bytes::from(handler.survey_slab(replica, slab_id)?))
                },
            )
            // A turned-away asker hears the busy state byte, not an error.
            .with_gate(Gate::new(SURVEYS, SURVEY_QUEUE, SURVEY_WAIT, &[0])),
            mount(
                PATH_SLAB_LIST_SLABS,
                QosTier::P1,
                Class::Background,
                256,
                |handler, body| {
                    let mut r = BinaryReader::new(body, "slab_list_slabs");
                    let replica = ReplicaId(r.read_bytes::<16>()?);
                    let after = SlabRef::from_bytes(r.read_bytes()?)?;
                    r.finish()?;
                    let page = handler.list_slabs(replica, after)?;
                    let ids = page.iter().take(SLAB_LIST_PAGE);
                    Ok(ids.flat_map(|slab| slab.to_bytes()).collect())
                },
            ),
        ] {
            router.register(route)?;
        }
        Ok(())
    }
}

fn read_shard_target(r: &mut BinaryReader<'_>) -> Result<(ReplicaId, SlabRef, u8)> {
    let replica = ReplicaId(r.read_bytes::<16>()?);
    let slab_id = SlabRef::read(r)?;
    let shard_index = r.read_u8()?;
    Ok((replica, slab_id, shard_index))
}

fn read_append_item<'a>(r: &mut BinaryReader<'a>) -> Result<SlabAppendItem<'a>> {
    let (replica, slab_id, shard_index) = read_shard_target(r)?;
    let segment_header =
        r.read_bytes_u16(MAX_SEGMENT_HEADER_BYTES, "slab_segment_header", Endian::Big)?;
    let stripe_header =
        r.read_bytes_u16(MAX_STRIPE_HEADER_BYTES, "slab_stripe_header", Endian::Big)?;
    let data = r.read_bytes_u32(MAX_STRIPE_BODY_BYTES, "slab_stripe_data", Endian::Big)?;
    Ok(SlabAppendItem {
        replica,
        slab_id,
        shard_index,
        segment_header,
        stripe_header,
        data,
    })
}
