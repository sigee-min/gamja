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

    #[test]
    fn ext_rpc_end_to_end_routes_and_path_mismatch_rejection() -> Result<()> {
        use super::super::{
            AutoRagClient, BranchClient, BranchTableClient, LiveEventsClient,
            LiveEventsRpcExtension, LiveEventsRpcHandler, PATH_LIVE_EVENTS_POLL,
            PATH_LIVE_EVENTS_PUBLISH, ProjectionClient, ShieldClient,
        };
        use crate::{
            AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig,
            start_multiplex_tls,
        };
        use contracts::{
            auto_rag::rpc::AutoRagQueueStats,
            branch_stack::{StackAuthContext, StackBranchError},
            events::{
                CloudEvent, EventSeverity, LiveEventsPollRequest, LiveEventsPollResponse,
                LiveEventsRpcReq, LiveEventsRpcResp, TraceCloudEvent, TraceEventData,
                TraceEventType,
            },
            rpc_wire::MAX_EXT_RPC_WIRE_BYTES,
            table::{BranchTableRpcReqRef, TableBranchContext},
            unified_view::{DeleteProjectionReq, ProjectionId},
        };
        use std::{
            collections::BTreeMap,
            net::{Ipv4Addr, SocketAddr},
            sync::atomic::{AtomicUsize, Ordering},
        };

        struct StubService {
            calls: AtomicUsize,
        }

        impl StubService {
            fn bump(&self) {
                self.calls.fetch_add(1, Ordering::SeqCst);
            }
        }

        impl BranchRpcHandler for StubService {
            fn handle_branch(&self, req: BranchRpcReq) -> Result<BranchRpcResp> {
                self.bump();
                match req {
                    BranchRpcReq::ListBranches { .. } => Ok(BranchRpcResp::Branches(Vec::new())),
                    _ => Ok(BranchRpcResp::Unit),
                }
            }

            fn handle_table_branch(&self, _req: BranchTableRpcReq) -> Result<BranchTableRpcResp> {
                self.bump();
                Ok(BranchTableRpcResp::GetItem(contracts::table::GetItemResp {
                    item: None,
                }))
            }

            fn handle_stack_branch(&self, _req: StackBranchRpcReq) -> Result<StackBranchRpcResp> {
                self.bump();
                Ok(StackBranchRpcResp::Stack(Err(
                    StackBranchError::StackNotFound("none".into()),
                )))
            }
        }

        impl ProjectionRpcHandler for StubService {
            fn handle(&self, req: ProjectionRpcReq) -> Result<ProjectionRpcResp> {
                self.bump();
                match req {
                    ProjectionRpcReq::List => Ok(ProjectionRpcResp::List(Vec::new())),
                    ProjectionRpcReq::Delete(_) => Ok(ProjectionRpcResp::Unit),
                    _ => Ok(ProjectionRpcResp::Unit),
                }
            }
        }

        impl AutoRagRpcHandler for StubService {
            fn handle(&self, req: AutoRagRpcReq) -> Result<AutoRagRpcResp> {
                self.bump();
                match req {
                    AutoRagRpcReq::QueueStats => {
                        Ok(AutoRagRpcResp::QueueStats(AutoRagQueueStats::default()))
                    }
                    AutoRagRpcReq::EnqueueEvent { .. } => Ok(AutoRagRpcResp::Unit),
                    AutoRagRpcReq::DrainNow => Ok(AutoRagRpcResp::Drained(3)),
                    _ => Ok(AutoRagRpcResp::Unit),
                }
            }
        }

        impl ShieldRpcHandler for StubService {
            fn handle(&self, req: ShieldRpcReq) -> Result<ShieldRpcResp> {
                self.bump();
                match req {
                    ShieldRpcReq::ListEvents => Ok(ShieldRpcResp::Events(Vec::new())),
                    _ => Ok(ShieldRpcResp::Unit),
                }
            }
        }

        impl LiveEventsRpcHandler for StubService {
            fn handle(&self, req: LiveEventsRpcReq) -> Result<LiveEventsRpcResp> {
                self.bump();
                match req {
                    LiveEventsRpcReq::PublishBatch { events } => Ok(LiveEventsRpcResp::Published {
                        accepted: events.len() as u32,
                        latest_seq: 1,
                        dropped_total: 0,
                    }),
                    LiveEventsRpcReq::Poll(_) => {
                        Ok(LiveEventsRpcResp::Poll(LiveEventsPollResponse {
                            events: Vec::new(),
                            next_seq: 1,
                            latest_seq: 1,
                            ring_id: "ring-1".into(),
                            start_after_seq: 0,
                            resume_gap: false,
                            dropped_total: 0,
                        }))
                    }
                }
            }
        }

        let stub = Arc::new(StubService {
            calls: AtomicUsize::new(0),
        });
        let pair = crate::tests::mtls_pair("ext-rpc-contract", PeerRole::Agent, PeerRole::Console)?;
        let services = MultiplexServices::default()
            .with_extension(&BranchRpcExtension::new(stub.clone()))?
            .with_extension(&ProjectionRpcExtension::new(stub.clone()))?
            .with_extension(&AutoRagRpcExtension::new(stub.clone()))?
            .with_extension(&ShieldRpcExtension::new(stub.clone()))?
            .with_extension(&LiveEventsRpcExtension::new(stub.clone()))?;
        let server = start_multiplex_tls(
            ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            services,
            &pair.srv_cert,
            &pair.srv_key,
            &pair.ca_pem,
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(server.address()),
            AgentPoolConfig::mtls(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?,
        )?;
        let conn = pool.primary_connection()?;

        // 1. Normal successful calls across every migrated route family.
        let branch = BranchClient::from_pool(pool.clone());
        assert_eq!(
            branch.call(&BranchRpcReq::ListBranches { scope: None })?,
            BranchRpcResp::Branches(Vec::new())
        );
        assert!(matches!(
            branch.stack_call(&StackBranchRpcReq::Get {
                ctx: StackAuthContext {
                    account: "acct".into(),
                    owner: contracts::BranchOwner::local_admin(),
                    principal: "console".into(),
                    region: "us-east-1".into(),
                },
                name: "s1".into(),
            })?,
            StackBranchRpcResp::Stack(Err(StackBranchError::StackNotFound(_)))
        ));
        let branch_table = BranchTableClient::from_pool(pool.clone());
        let table_ctx = TableBranchContext::default();
        let table_name = "items".to_owned();
        assert_eq!(
            branch_table.call(BranchTableRpcReqRef::DescribeTable {
                ctx: &table_ctx,
                table_name: &table_name,
            })?,
            BranchTableRpcResp::GetItem(contracts::table::GetItemResp { item: None })
        );

        let projection = ProjectionClient::from_pool(pool.clone());
        assert_eq!(
            projection.call(&ProjectionRpcReq::List)?,
            ProjectionRpcResp::List(Vec::new())
        );
        let del_proj = ProjectionRpcReq::Delete(DeleteProjectionReq {
            projection_id: ProjectionId::parse("proj-1")?,
        });
        assert_eq!(projection.call(&del_proj)?, ProjectionRpcResp::Unit);

        let autorag = AutoRagClient::from_pool(pool.clone());
        assert_eq!(
            autorag.call(&AutoRagRpcReq::QueueStats)?,
            AutoRagRpcResp::QueueStats(AutoRagQueueStats::default())
        );
        let event = CloudEvent {
            specversion: "1.0".into(),
            id: "evt-1".into(),
            source: "gamja://s3".into(),
            event_type: "gamja.object.created".into(),
            subject: "docs/a.txt".into(),
            time_ms: 1,
            tenant_id: Some("acct".into()),
            severity: EventSeverity::Info,
            data: serde_json::json!({}),
        };
        let enqueue_req = AutoRagRpcReq::EnqueueEvent {
            event: event.clone(),
            dataset_hint_id: None,
        };
        assert_eq!(autorag.call(&enqueue_req)?, AutoRagRpcResp::Unit);
        assert_eq!(
            autorag.call(&AutoRagRpcReq::DrainNow)?,
            AutoRagRpcResp::Drained(3)
        );

        let shield = ShieldClient::from_pool(pool.clone());
        assert_eq!(
            shield.call(&ShieldRpcReq::ListEvents)?,
            ShieldRpcResp::Events(Vec::new())
        );
        let record_event = ShieldRpcReq::RecordEvent(event);
        assert_eq!(shield.call(&record_event)?, ShieldRpcResp::Unit);
        let unquarantine = ShieldRpcReq::Unquarantine {
            principal_id: "user-1".into(),
        };
        assert_eq!(shield.call(&unquarantine)?, ShieldRpcResp::Unit);

        let live_events = LiveEventsClient::from_pool(pool.clone());
        let trace_event = TraceCloudEvent {
            specversion: "1.0".into(),
            id: "tr-1".into(),
            source: "gamja://test".into(),
            event_type: TraceEventType::FunctionInvocationStarted,
            subject: "k".into(),
            time: "2026-01-01T00:00:00Z".into(),
            datacontenttype: "application/json".into(),
            data: TraceEventData::for_function("acct", "ns", "fn1", "ok"),
        };
        assert_eq!(
            live_events.publish_batch(vec![trace_event.clone()])?,
            (1, 1, 0)
        );
        let poll_req = LiveEventsPollRequest {
            account: "acct".into(),
            namespace: "ns".into(),
            types_glob: None,
            function_name: None,
            after: None,
            limit: 10,
            tail_only: false,
        };
        assert_eq!(
            live_events
                .poll_all_nodes(&poll_req, &BTreeMap::new())?
                .len(),
            1
        );

        // 2. Real RPC path/route mismatches must be rejected with Unauthorized before handler runs.
        let calls_before = stub.calls.load(Ordering::SeqCst);
        let mismatches: [(&str, Vec<u8>); 9] = [
            (
                PATH_PROJECTION_READ,
                ProjectionService::encode_req(&del_proj)?,
            ),
            (
                PATH_PROJECTION_WRITE,
                ProjectionService::encode_req(&ProjectionRpcReq::List)?,
            ),
            (
                PATH_AUTORAG_READ,
                AutoRagService::encode_req(&AutoRagRpcReq::DrainNow)?,
            ),
            (
                PATH_AUTORAG_EVENT,
                AutoRagService::encode_req(&AutoRagRpcReq::QueueStats)?,
            ),
            (
                PATH_AUTORAG_ADMIN,
                AutoRagService::encode_req(&enqueue_req)?,
            ),
            (PATH_SHIELD_READ, ShieldService::encode_req(&unquarantine)?),
            (
                PATH_SHIELD_ADMIN,
                ShieldService::encode_req(&ShieldRpcReq::ListEvents)?,
            ),
            (
                PATH_LIVE_EVENTS_PUBLISH,
                contracts::events::encode_live_events_req(&LiveEventsRpcReq::Poll(poll_req))?,
            ),
            (
                PATH_LIVE_EVENTS_POLL,
                contracts::events::encode_live_events_req(&LiveEventsRpcReq::PublishBatch {
                    events: vec![trace_event],
                })?,
            ),
        ];
        for (wrong_path, body) in mismatches {
            let err = conn
                .raw_binary(wrong_path, body, MAX_EXT_RPC_WIRE_BYTES)
                .unwrap_err();
            assert!(
                matches!(err, Error::Unauthorized),
                "expected Unauthorized for mismatched path {wrong_path}, got {err:?}"
            );
        }
        assert_eq!(
            stub.calls.load(Ordering::SeqCst),
            calls_before,
            "mismatched path must reject before invoking handler"
        );

        server.shutdown()
    }
}
