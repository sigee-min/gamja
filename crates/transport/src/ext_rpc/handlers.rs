//! `:7000` `RpcServiceExtension` handlers for `/v1/branch/*`, `/v1/projection/*`,
//! `/v1/autorag/*`, `/v1/shield/*`, `/v1/events/*`, `/v1/rdb/*`, and `/v1/stack/*`.

use super::{
    AutoRagService, BranchService, BranchTableService, ExtRpcBinding, PATH_AUTORAG_ADMIN,
    PATH_AUTORAG_EVENT, PATH_AUTORAG_READ, PATH_SHIELD_ADMIN, PATH_SHIELD_EVENT, PATH_SHIELD_READ,
    ProjectionService, ShieldRpcReq, ShieldRpcResp, ShieldService, StackBranchService,
};
use crate::{
    rpc::frame::QosTier,
    server::{
        CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy,
        ExtensionRoute, MultiplexRouter, RpcServiceExtension,
    },
    wire::MAX_MESSAGE,
};
use bytes::Bytes;
use contracts::{
    auto_rag::rpc::{AutoRagRpcReq, AutoRagRpcResp},
    branch_rpc::{
        BranchRpcReq, BranchRpcResp, PATH_BRANCH_CALL, PATH_BRANCH_STACK, StackBranchRpcReq,
        StackBranchRpcResp,
    },
    projection_rpc::{
        PATH_PROJECTION_READ, PATH_PROJECTION_WRITE, ProjectionRpcReq, ProjectionRpcResp,
    },
    table::{BranchTableRpcReq, BranchTableRpcResp, PATH_BRANCH_TABLE_CALL},
};
use model::{Error, Result, io::Class};
use pki::PeerRole;
use std::sync::Arc;

pub(super) const CONTROL_ROLES: [PeerRole; 3] =
    [PeerRole::Agent, PeerRole::Controller, PeerRole::Console];

pub(super) const ADMIN_ROLES: [PeerRole; 4] = [
    PeerRole::Agent,
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
];

const AUTORAG_ROLES: [PeerRole; 5] = [
    PeerRole::Agent,
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::GatewayS3,
];

const ALL_GATEWAY_AND_CONTROL_ROLES: [PeerRole; 12] = [
    PeerRole::Agent,
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::GatewayS3,
    PeerRole::GatewayNfs,
    PeerRole::GatewayRegistry,
    PeerRole::GatewayWebdav,
    PeerRole::GatewayTable,
    PeerRole::GatewaySqs,
    PeerRole::GatewayRdb,
    PeerRole::GatewayFunction,
    PeerRole::GatewayKvstore,
];

/// Generic `:7000` [`RpcServiceExtension`] backed by a service handler `Arc<H>`.
pub struct ServiceExtension<H: ?Sized>(pub Arc<H>);

impl<H: ?Sized> Clone for ServiceExtension<H> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<H: ?Sized> ServiceExtension<H> {
    pub fn new(handler: Arc<H>) -> Self {
        Self(handler)
    }
}

pub(super) trait ExtService: Send + Sync + 'static {
    const NAME: &'static str;
    fn register_routes(handler: &Arc<Self>, router: &mut MultiplexRouter) -> Result<()>;
}

impl<H: ExtService + ?Sized> RpcServiceExtension for ServiceExtension<H> {
    fn name(&self) -> &str {
        H::NAME
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        H::register_routes(&self.0, router)
    }
}

pub(super) fn wire_route<Req, Resp, F>(
    path: &str,
    qos: QosTier,
    io_class: Class,
    rbac: ExtensionRbacPolicy,
    decode: fn(&[u8]) -> Result<Req>,
    encode: fn(&Resp) -> Result<Vec<u8>>,
    handler: F,
) -> ExtensionRoute
where
    Req: Send + 'static,
    Resp: Send + 'static,
    F: Fn(Option<PeerRole>, Req) -> Result<Resp> + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    let custom: Arc<dyn CustomRouteHandler> =
        Arc::new(move |ctx: ExtensionContext| -> CustomRouteFuture {
            let h = Arc::clone(&handler);
            Box::pin(async move {
                tokio::task::spawn_blocking(move || {
                    let req = decode(&ctx.body)?;
                    encode(&h(ctx.peer.map(|peer| peer.role), req)?)
                })
                .await
                .map_err(|_| Error::OutcomeUnknown("extension RPC blocking task panicked".into()))?
                .map(Bytes::from)
            })
        });
    ExtensionRoute::new(path, rbac, custom)
        .with_qos(qos)
        .with_io_class(io_class)
        .with_max_body_bytes(MAX_MESSAGE)
}

pub(super) type SyncRouteSpec<Req> = (
    &'static str,
    QosTier,
    Class,
    &'static [PeerRole],
    fn(Option<PeerRole>, &Req) -> bool,
);

pub(super) fn register_sync_routes<B, H>(
    router: &mut MultiplexRouter,
    handler: &Arc<H>,
    call: fn(&H, B::Req) -> Result<B::Resp>,
    routes: &[SyncRouteSpec<B::Req>],
) -> Result<()>
where
    B: ExtRpcBinding,
    H: Send + Sync + ?Sized + 'static,
{
    for &(path, qos, io_class, roles, allow) in routes {
        let h = Arc::clone(handler);
        router.register(wire_route(
            path,
            qos,
            io_class,
            ExtensionRbacPolicy::roles(roles.iter().copied()),
            B::decode_req,
            B::encode_resp,
            move |role, req| {
                if B::rpc_path(&req) != path || !allow(role, &req) {
                    return Err(Error::Unauthorized);
                }
                call(h.as_ref(), req)
            },
        ))?;
    }
    Ok(())
}

/// Sync handler implemented by `gamja-agent` for `/v1/branch/*`.
pub trait BranchRpcHandler: Send + Sync + 'static {
    fn handle_branch(&self, req: BranchRpcReq) -> Result<BranchRpcResp>;
    fn handle_table_branch(&self, req: BranchTableRpcReq) -> Result<BranchTableRpcResp>;
    fn handle_stack_branch(&self, req: StackBranchRpcReq) -> Result<StackBranchRpcResp>;
}

/// `:7000` extension mounting `/v1/branch/call`, `/v1/branch/table`, and `/v1/branch/stack`.
pub type BranchRpcExtension = ServiceExtension<dyn BranchRpcHandler>;

impl ExtService for dyn BranchRpcHandler {
    const NAME: &'static str = "branch-rpc";

    fn register_routes(handler: &Arc<Self>, router: &mut MultiplexRouter) -> Result<()> {
        register_sync_routes::<BranchService, _>(
            router,
            handler,
            BranchRpcHandler::handle_branch,
            &[(
                PATH_BRANCH_CALL,
                QosTier::P0,
                Class::Control,
                &[
                    PeerRole::Agent,
                    PeerRole::Controller,
                    PeerRole::Console,
                    PeerRole::CliAdmin,
                    PeerRole::GatewayS3,
                    PeerRole::GatewayTable,
                ],
                |role, req| {
                    !(matches!(req, BranchRpcReq::CreateBranch(c) if c.owner.is_some())
                        && role != Some(PeerRole::Console))
                },
            )],
        )?;
        register_sync_routes::<BranchTableService, _>(
            router,
            handler,
            BranchRpcHandler::handle_table_branch,
            &[(
                PATH_BRANCH_TABLE_CALL,
                QosTier::P1,
                Class::Other,
                &[
                    PeerRole::Agent,
                    PeerRole::Controller,
                    PeerRole::Console,
                    PeerRole::GatewayTable,
                ],
                |role, req| {
                    !(matches!(req, BranchTableRpcReq::Gsi(_) | BranchTableRpcReq::Fork(_))
                        && role != Some(PeerRole::Agent))
                },
            )],
        )?;
        register_sync_routes::<StackBranchService, _>(
            router,
            handler,
            BranchRpcHandler::handle_stack_branch,
            &[(
                PATH_BRANCH_STACK,
                QosTier::P0,
                Class::Control,
                &[PeerRole::Console, PeerRole::CliAdmin],
                |_, _| true,
            )],
        )
    }
}

/// Sync handler implemented by `gamja-agent` for `/v1/projection/*`.
pub trait ProjectionRpcHandler: Send + Sync + 'static {
    fn handle(&self, req: ProjectionRpcReq) -> Result<ProjectionRpcResp>;
}

/// `:7000` extension mounting `/v1/projection/read` and `/v1/projection/write`.
pub type ProjectionRpcExtension = ServiceExtension<dyn ProjectionRpcHandler>;

impl ExtService for dyn ProjectionRpcHandler {
    const NAME: &'static str = "projection-rpc";

    fn register_routes(handler: &Arc<Self>, router: &mut MultiplexRouter) -> Result<()> {
        register_sync_routes::<ProjectionService, _>(
            router,
            handler,
            ProjectionRpcHandler::handle,
            &[
                (
                    PATH_PROJECTION_READ,
                    QosTier::P0,
                    Class::Control,
                    &[
                        PeerRole::Agent,
                        PeerRole::Controller,
                        PeerRole::Console,
                        PeerRole::CliAdmin,
                        PeerRole::GatewayNfs,
                    ],
                    |role, req| match req {
                        ProjectionRpcReq::Origin(_) => {
                            matches!(role, Some(PeerRole::Console | PeerRole::CliAdmin))
                        }
                        ProjectionRpcReq::Inspect(_) => {
                            role.is_some_and(|r| ADMIN_ROLES.contains(&r))
                        }
                        _ => true,
                    },
                ),
                (
                    PATH_PROJECTION_WRITE,
                    QosTier::P0,
                    Class::Control,
                    &ADMIN_ROLES,
                    |role, req| match req {
                        ProjectionRpcReq::CreateOverlay(..) => {
                            matches!(role, Some(PeerRole::Console | PeerRole::CliAdmin))
                        }
                        _ => true,
                    },
                ),
            ],
        )
    }
}

/// Sync handler implemented by `gamja-agent` for `/v1/autorag/*`.
pub trait AutoRagRpcHandler: Send + Sync + 'static {
    fn handle(&self, req: AutoRagRpcReq) -> Result<AutoRagRpcResp>;
}

/// `:7000` extension mounting `/v1/autorag/{read,event,admin}`.
pub type AutoRagRpcExtension = ServiceExtension<dyn AutoRagRpcHandler>;

impl ExtService for dyn AutoRagRpcHandler {
    const NAME: &'static str = "autorag-rpc";

    fn register_routes(handler: &Arc<Self>, router: &mut MultiplexRouter) -> Result<()> {
        register_sync_routes::<AutoRagService, _>(
            router,
            handler,
            AutoRagRpcHandler::handle,
            &[
                (
                    PATH_AUTORAG_READ,
                    QosTier::P0,
                    Class::Control,
                    &AUTORAG_ROLES,
                    |role, req| {
                        role != Some(PeerRole::GatewayS3)
                            || matches!(req, AutoRagRpcReq::GetBucketAutoIndex { .. })
                    },
                ),
                (
                    PATH_AUTORAG_EVENT,
                    QosTier::P2,
                    Class::Background,
                    &[
                        PeerRole::Agent,
                        PeerRole::Controller,
                        PeerRole::Console,
                        PeerRole::GatewayS3,
                    ],
                    |_, _| true,
                ),
                (
                    PATH_AUTORAG_ADMIN,
                    QosTier::P0,
                    Class::Control,
                    &AUTORAG_ROLES,
                    |role, req| match req {
                        AutoRagRpcReq::PutBucketAutoIndex(_)
                        | AutoRagRpcReq::ReconcileBucketAutoIndex { .. }
                        | AutoRagRpcReq::DeleteBucketAutoIndex { .. } => true,
                        _ if role == Some(PeerRole::GatewayS3) => false,
                        AutoRagRpcReq::Mutate { .. } | AutoRagRpcReq::Provider { .. } => {
                            role == Some(PeerRole::Console)
                        }
                        _ => true,
                    },
                ),
            ],
        )
    }
}

/// Sync handler implemented by `gamja-agent` for `/v1/shield/*`.
pub trait ShieldRpcHandler: Send + Sync + 'static {
    fn handle(&self, req: ShieldRpcReq) -> Result<ShieldRpcResp>;
}

/// `:7000` extension mounting `/v1/shield/{read,event,admin}`.
pub type ShieldRpcExtension = ServiceExtension<dyn ShieldRpcHandler>;

impl ExtService for dyn ShieldRpcHandler {
    const NAME: &'static str = "shield-rpc";

    fn register_routes(handler: &Arc<Self>, router: &mut MultiplexRouter) -> Result<()> {
        register_sync_routes::<ShieldService, _>(
            router,
            handler,
            ShieldRpcHandler::handle,
            &[
                (
                    PATH_SHIELD_READ,
                    QosTier::P0,
                    Class::Control,
                    &ALL_GATEWAY_AND_CONTROL_ROLES,
                    |_, _| true,
                ),
                (
                    PATH_SHIELD_EVENT,
                    QosTier::P0,
                    Class::Control,
                    &ALL_GATEWAY_AND_CONTROL_ROLES,
                    |_, _| true,
                ),
                (
                    PATH_SHIELD_ADMIN,
                    QosTier::P0,
                    Class::Control,
                    &CONTROL_ROLES,
                    |_, _| true,
                ),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::auto_rag::CreateAutoRagPolicyReq;
    use pki::PeerPrincipal;

    struct RejectIfReached;

    impl AutoRagRpcHandler for RejectIfReached {
        fn handle(&self, _req: AutoRagRpcReq) -> Result<AutoRagRpcResp> {
            Ok(AutoRagRpcResp::Unit)
        }
    }

    #[tokio::test]
    async fn s3_identity_cannot_use_global_auto_rag_operations() -> Result<()> {
        let mut router = MultiplexRouter::new();
        AutoRagRpcExtension::new(Arc::new(RejectIfReached)).register(&mut router)?;
        let policy = CreateAutoRagPolicyReq {
            policy_id: "custom".into(),
            source_bucket: "docs".into(),
            prefix_filter: String::new(),
            target_table: "docs_rag".into(),
            vector_index_name: None,
            sparse_index_name: None,
            chunk_tokens: 128,
            chunk_overlap: 16,
            sparse_bm25: true,
            provider_id: None,
            max_object_bytes: 1024,
            enabled: true,
        }
        .into_policy(1)?;
        for (path, req, allowed) in [
            (
                PATH_AUTORAG_ADMIN,
                AutoRagRpcReq::UpsertPolicy(policy.clone()),
                false,
            ),
            (
                PATH_AUTORAG_ADMIN,
                AutoRagRpcReq::EnsureTableAndUpsertPolicy {
                    table_id: contracts::table::TableId(1),
                    policy,
                },
                false,
            ),
            (
                PATH_AUTORAG_ADMIN,
                AutoRagRpcReq::DeletePolicy {
                    policy_id: "custom".into(),
                },
                false,
            ),
            (
                PATH_AUTORAG_ADMIN,
                AutoRagRpcReq::ReplayDlq {
                    policy_id: None,
                    entry_id: None,
                    limit: 1,
                },
                false,
            ),
            (PATH_AUTORAG_ADMIN, AutoRagRpcReq::DrainNow, false),
            (PATH_AUTORAG_READ, AutoRagRpcReq::ListPolicies, false),
            (
                PATH_AUTORAG_ADMIN,
                AutoRagRpcReq::DeleteBucketAutoIndex {
                    bucket: "docs".into(),
                },
                true,
            ),
            (
                PATH_AUTORAG_READ,
                AutoRagRpcReq::GetBucketAutoIndex {
                    bucket: "docs".into(),
                },
                true,
            ),
        ] {
            let result = router
                .get(path)
                .unwrap()
                .handler()
                .handle(ExtensionContext {
                    path: path.into(),
                    headers: Default::default(),
                    peer: Some(PeerPrincipal {
                        fingerprint: [1; 16],
                        role: PeerRole::GatewayS3,
                        node_id: "gw-s3".into(),
                    }),
                    fingerprint: Some([1; 16]),
                    body: contracts::auto_rag::rpc::encode_autorag_rpc_req(&req)?.into(),
                })
                .await;
            if allowed {
                assert!(result.is_ok(), "{req:?}: {result:?}");
            } else {
                assert!(
                    matches!(result, Err(Error::Unauthorized)),
                    "{req:?}: {result:?}"
                );
            }
        }
        Ok(())
    }

    struct ProjectionStub {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl ProjectionRpcHandler for ProjectionStub {
        fn handle(&self, req: ProjectionRpcReq) -> Result<ProjectionRpcResp> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match req {
                ProjectionRpcReq::List => Ok(ProjectionRpcResp::List(Vec::new())),
                _ => Ok(ProjectionRpcResp::Unit),
            }
        }
    }

    fn start_projection_mtls(
        name: &str,
    ) -> Result<(Arc<ProjectionStub>, crate::ServerHandle, crate::AgentPool)> {
        use std::net::{Ipv4Addr, SocketAddr};
        let stub = Arc::new(ProjectionStub {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let pair = crate::tests::mtls_pair(name, PeerRole::Agent, PeerRole::Console)?;
        let services = crate::MultiplexServices::default()
            .with_extension(&ProjectionRpcExtension::new(stub.clone()))?;
        let server = crate::start_multiplex_tls(
            crate::ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            services,
            &pair.srv_cert,
            &pair.srv_key,
            &pair.ca_pem,
        )?;
        let pool = crate::AgentPool::direct(
            crate::AgentEndpoint::direct(server.address()),
            crate::AgentPoolConfig::mtls(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?,
        )?;
        Ok((stub, server, pool))
    }

    #[test]
    fn projection_rpc_succeeds_over_mtls_peer() -> Result<()> {
        let (stub, server, pool) = start_projection_mtls("ext-rpc-proj-ok")?;
        let client = super::super::ProjectionClient::from_pool(pool);
        assert_eq!(
            client.call(&ProjectionRpcReq::List)?,
            ProjectionRpcResp::List(Vec::new())
        );
        assert_eq!(stub.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        server.shutdown()
    }

    #[test]
    fn projection_rpc_rejects_wrong_path_before_handler() -> Result<()> {
        let (stub, server, pool) = start_projection_mtls("ext-rpc-proj-wrong-path")?;
        let conn = pool.primary_connection()?;
        let body = contracts::projection_rpc::encode_projection_rpc_req(&ProjectionRpcReq::List)?;
        let err = conn
            .raw_binary(
                "/v1/projection/write",
                body,
                contracts::rpc_wire::MAX_EXT_RPC_WIRE_BYTES,
            )
            .unwrap_err();
        assert!(
            matches!(err, Error::Unauthorized),
            "expected Unauthorized for wrong path, got {err:?}"
        );
        assert_eq!(
            stub.calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "wrong path must reject before invoking handler"
        );
        server.shutdown()
    }
}
