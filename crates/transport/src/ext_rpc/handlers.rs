//! `:7000` `RpcServiceExtension` handlers for `/v1/branch/*`, `/v1/projection/*`,
//! `/v1/autorag/*`, `/v1/shield/*`, `/v1/events/*`, `/v1/rdb/*`, and `/v1/stack/*`.

use super::{
    ExtRpcBinding, PATH_SHIELD_ADMIN, PATH_SHIELD_EVENT, PATH_SHIELD_READ, ShieldRpcReq,
    ShieldRpcResp, ShieldService,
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

pub(super) fn extension_route(
    path: &str,
    qos: QosTier,
    io_class: Class,
    rbac: ExtensionRbacPolicy,
    custom: Arc<dyn CustomRouteHandler>,
) -> ExtensionRoute {
    ExtensionRoute::new(path, rbac, custom)
        .with_qos(qos)
        .with_io_class(io_class)
        .with_max_body_bytes(MAX_MESSAGE)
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
                let req = decode(&ctx.body)?;
                encode(&h(ctx.peer.map(|peer| peer.role), req)?).map(Bytes::from)
            })
        });
    extension_route(path, qos, io_class, rbac, custom).with_blocking_polls(|| {
        Error::OutcomeUnknown("extension RPC blocking task panicked".into())
    })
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

crate::cfg_items! {
    all(feature = "object", feature = "block") => {
        use super::{BranchService, BranchTableService, StackBranchService};
        use contracts::branch_rpc::{
            BranchRpcReq, BranchRpcResp, PATH_BRANCH_CALL, PATH_BRANCH_STACK, StackBranchRpcReq,
            StackBranchRpcResp,
        };
        use contracts::table::{BranchTableRpcReq, BranchTableRpcResp, PATH_BRANCH_TABLE_CALL};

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
    }
    feature = "files" => {
        use super::ProjectionService;
        use contracts::projection_rpc::{
            PATH_PROJECTION_READ, PATH_PROJECTION_WRITE, ProjectionRpcReq, ProjectionRpcResp,
        };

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
    }
    feature = "table" => {
        use super::{AutoRagService, PATH_AUTORAG_EMBED_QUERY, PATH_AUTORAG_ADMIN, PATH_AUTORAG_EVENT, PATH_AUTORAG_READ};
        use contracts::auto_rag::rpc::{AutoRagRpcReq, AutoRagRpcResp};

        const AUTORAG_ROLES: [PeerRole; 5] = [
            PeerRole::Agent,
            PeerRole::Controller,
            PeerRole::Console,
            PeerRole::CliAdmin,
            PeerRole::GatewayS3,
        ];

        /// Sync handler implemented by `gamja-agent` for `/v1/autorag/*`.
        pub trait AutoRagRpcHandler: Send + Sync + 'static {
            fn handle(&self, req: AutoRagRpcReq) -> Result<AutoRagRpcResp>;
        }

        /// `:7000` extension mounting `/v1/autorag/*`.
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
                            PATH_AUTORAG_EMBED_QUERY,
                            QosTier::P0,
                            Class::Control,
                            &[PeerRole::GatewayTable],
                            |role, _| role == Some(PeerRole::GatewayTable),
                        ),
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
    }
}
