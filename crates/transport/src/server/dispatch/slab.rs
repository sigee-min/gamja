//! `:7000` `RpcServiceExtension` handlers for direct `1-hop` `SlabFabric` shard transport.

use crate::{
    client::{
        SlabAppendItem,
        slab::{
            PATH_SLAB_APPEND_BATCH, PATH_SLAB_APPEND_STRIPE, PATH_SLAB_DELETE_SHARD,
            PATH_SLAB_DESCRIBE_SLAB, PATH_SLAB_READ_RANGE, PATH_SLAB_REPAIR_RANGE,
        },
    },
    rpc::frame::QosTier,
    server::{
        CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy,
        ExtensionRoute, MultiplexRouter, RpcServiceExtension,
    },
    wire::{
        MAX_SLAB_HEADER_BYTES as MAX_HEADER_BYTES,
        MAX_SLAB_INLINE_STRIPE_BYTES as MAX_STRIPE_BODY_BYTES,
    },
};
use bytes::Bytes;
use contracts::{replication::ReplicaId, slab::SlabId};
use model::{
    Error, Result,
    binary::{BinaryReader, Endian},
    io::Class,
};
use pki::PeerRole;
use std::sync::Arc;

const MAX_BATCH_ITEMS: usize = 4096;

/// Storage-agnostic server handler implemented by `gamja-agent` over `BlockTransport`.
pub trait SlabRpcHandler: Send + Sync + 'static {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64>;

    fn append_batch(&self, items: &[SlabAppendItem<'_>]) -> Result<Vec<u64>> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(self.append_stripe(
                item.replica,
                item.slab_id,
                item.shard_index,
                item.segment_header,
                item.stripe_header,
                item.data,
            )?);
        }
        Ok(out)
    }

    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>>;

    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()>;

    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()>;

    fn describe_slab(&self, replica: ReplicaId, slab_id: SlabId) -> Result<Vec<u8>>;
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
            Box::pin(async move {
                tokio::task::spawn_blocking(move || op(handler.as_ref(), &ctx.body))
                    .await
                    .map_err(|_| Error::backend_message("slab RPC worker task failed"))?
            })
        });
    ExtensionRoute::new(path, rbac, custom)
        .with_qos(qos)
        .with_io_class(io_class)
        .with_max_body_bytes(max_body_bytes)
}

impl RpcServiceExtension for SlabRpcExtension {
    fn name(&self) -> &str {
        "slab-shard-transport"
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        let routes: [ExtensionRoute; 6] = [
            slab_route(
                PATH_SLAB_APPEND_STRIPE,
                QosTier::P1,
                Class::Other,
                crate::wire::MAX_MESSAGE,
                self.rbac.clone(),
                &self.handler,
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
            slab_route(
                PATH_SLAB_APPEND_BATCH,
                QosTier::P1,
                Class::Other,
                crate::wire::MAX_MESSAGE,
                self.rbac.clone(),
                &self.handler,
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
            slab_route(
                PATH_SLAB_READ_RANGE,
                QosTier::P1,
                Class::Other,
                256,
                self.rbac.clone(),
                &self.handler,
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
            slab_route(
                PATH_SLAB_REPAIR_RANGE,
                QosTier::P1,
                Class::Background,
                crate::wire::MAX_MESSAGE,
                self.rbac.clone(),
                &self.handler,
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
            slab_route(
                PATH_SLAB_DELETE_SHARD,
                QosTier::P2,
                Class::Background,
                256,
                self.rbac.clone(),
                &self.handler,
                |handler, body| {
                    let mut r = BinaryReader::new(body, "slab_delete_shard");
                    let (replica, slab_id, shard_index) = read_shard_target(&mut r)?;
                    r.finish()?;
                    handler.delete_shard(replica, slab_id, shard_index)?;
                    Ok(Bytes::new())
                },
            ),
            slab_route(
                PATH_SLAB_DESCRIBE_SLAB,
                QosTier::P1,
                Class::Other,
                256,
                self.rbac.clone(),
                &self.handler,
                |handler, body| {
                    let mut r = BinaryReader::new(body, "slab_describe_slab");
                    let replica = ReplicaId(r.read_bytes::<16>()?);
                    let slab_id = SlabId(r.read_u64_be()?);
                    r.finish()?;
                    Ok(Bytes::from(handler.describe_slab(replica, slab_id)?))
                },
            ),
        ];
        for route in routes {
            router.register(route)?;
        }
        Ok(())
    }
}

fn read_shard_target(r: &mut BinaryReader<'_>) -> Result<(ReplicaId, SlabId, u8)> {
    let replica = ReplicaId(r.read_bytes::<16>()?);
    let slab_id = SlabId(r.read_u64_be()?);
    let shard_index = r.read_u8()?;
    Ok((replica, slab_id, shard_index))
}

fn read_append_item<'a>(r: &mut BinaryReader<'a>) -> Result<SlabAppendItem<'a>> {
    let (replica, slab_id, shard_index) = read_shard_target(r)?;
    let segment_header = r.read_bytes_u16(MAX_HEADER_BYTES, "slab_segment_header", Endian::Big)?;
    let stripe_header = r.read_bytes_u16(MAX_HEADER_BYTES, "slab_stripe_header", Endian::Big)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        client::{ClientConfig, SlabClient},
        server::{MultiplexServices, ServerConfig, start_multiplex_tls},
    };
    use pki::{CaAuthority, LeafCertSpec, generate_keypair_and_pop, now_secs};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    struct StubHandler;

    impl SlabRpcHandler for StubHandler {
        fn append_stripe(
            &self,
            _replica: ReplicaId,
            _slab_id: SlabId,
            _shard_index: u8,
            _segment_header: &[u8],
            _stripe_header: &[u8],
            _data: &[u8],
        ) -> Result<u64> {
            Ok(42)
        }

        fn read_range(
            &self,
            _replica: ReplicaId,
            _slab_id: SlabId,
            _shard_index: u8,
            _offset: u64,
            len: usize,
        ) -> Result<Vec<u8>> {
            Ok(vec![0u8; len])
        }

        fn repair_range(
            &self,
            _replica: ReplicaId,
            _slab_id: SlabId,
            _shard_index: u8,
            _offset: u64,
            _data: &[u8],
        ) -> Result<()> {
            Ok(())
        }

        fn delete_shard(
            &self,
            _replica: ReplicaId,
            _slab_id: SlabId,
            _shard_index: u8,
        ) -> Result<()> {
            Ok(())
        }

        fn describe_slab(&self, _replica: ReplicaId, _slab_id: SlabId) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }
    }

    fn sign_peer(
        ca: &CaAuthority,
        serial: u64,
        role: PeerRole,
        node: &str,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = generate_keypair_and_pop(|_| vec![])?;
        let dns = ["localhost".to_owned()];
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let signed = ca.sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id: node,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now_secs(),
            ttl_secs: 3600,
        })?;
        Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    }

    #[test]
    fn slab_append_stripe_and_batch_reject_non_agent_peers_and_allow_agent() -> Result<()> {
        let (mat, ca) = CaAuthority::generate("slab-rbac-test-ca", now_secs())?;
        let ca_pem = mat.cert_pem.into_bytes();
        let (srv_cert, srv_key) = sign_peer(&ca, 1, PeerRole::Agent, "agent-srv")?;
        let (agent_cert, agent_key) = sign_peer(&ca, 2, PeerRole::Agent, "agent-cli")?;
        let (s3_cert, s3_key) = sign_peer(&ca, 3, PeerRole::GatewayS3, "gw-s3")?;

        let srv = start_multiplex_tls(
            ServerConfig::mtls(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            MultiplexServices::builder()
                .with_extension(&SlabRpcExtension::new(Arc::new(StubHandler)))?
                .build(),
            &srv_cert,
            &srv_key,
            &ca_pem,
        )?;

        let mut s3_cfg = ClientConfig::mtls(srv.address());
        s3_cfg.timeout = Duration::from_secs(5);
        let s3_tls = pki::tls::client(&ca_pem, &s3_cert, &s3_key)?;
        let s3_client = SlabClient::with_tls_config(s3_cfg, Some(s3_tls))?;
        let err = s3_client
            .append_stripe(ReplicaId([1; 16]), SlabId(1), 0, b"hdr", b"st_hdr", b"data")
            .unwrap_err();
        assert!(
            matches!(err, Error::Unauthorized),
            "expected GatewayS3 to be rejected on /v1/slab/append_stripe, got {err:?}"
        );

        let mut agent_cfg = ClientConfig::mtls(srv.address());
        agent_cfg.timeout = Duration::from_secs(5);
        let agent_tls = pki::tls::client(&ca_pem, &agent_cert, &agent_key)?;
        let agent_client = SlabClient::with_tls_config(agent_cfg, Some(agent_tls))?;
        let offset = agent_client.append_stripe(
            ReplicaId([1; 16]),
            SlabId(1),
            0,
            b"hdr",
            b"st_hdr",
            b"data",
        )?;
        assert_eq!(offset, 42);

        let offsets = agent_client.append_batch(&[
            SlabAppendItem {
                replica: ReplicaId([1; 16]),
                slab_id: SlabId(1),
                shard_index: 0,
                segment_header: b"hdr",
                stripe_header: b"st_hdr",
                data: b"data1",
            },
            SlabAppendItem {
                replica: ReplicaId([1; 16]),
                slab_id: SlabId(1),
                shard_index: 0,
                segment_header: b"",
                stripe_header: b"st_hdr2",
                data: b"data2",
            },
        ])?;
        assert_eq!(offsets, vec![42, 42]);
        Ok(())
    }
}
