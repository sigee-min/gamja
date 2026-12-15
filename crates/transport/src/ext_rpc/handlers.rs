//! `:7000` `RpcServiceExtension` handlers for `/v1/branch/*`, `/v1/projection/*`,
//! `/v1/autorag/*`, and `/v1/shield/*`.

use super::{
    PATH_AUTORAG_ADMIN, PATH_AUTORAG_EVENT, PATH_AUTORAG_READ, PATH_SHIELD_ADMIN,
    PATH_SHIELD_EVENT, PATH_SHIELD_READ, ShieldRpcReq, ShieldRpcResp, decode_shield_rpc_req,
    encode_shield_rpc_resp,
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
    auto_rag::rpc::{
        AutoRagRpcReq, AutoRagRpcResp, decode_autorag_rpc_req, encode_autorag_rpc_resp,
    },
    branch_rpc::{
        BranchRpcReq, BranchRpcResp, PATH_BRANCH_CALL, PATH_BRANCH_STACK, StackBranchRpcReq,
        StackBranchRpcResp, decode_branch_rpc_req, decode_stack_branch_rpc_req,
        encode_branch_rpc_resp, encode_stack_branch_rpc_resp,
    },
    projection_rpc::{
        PATH_PROJECTION_READ, PATH_PROJECTION_WRITE, ProjectionRpcReq, ProjectionRpcResp,
        decode_projection_rpc_req, encode_projection_rpc_resp,
    },
    table::{
        BranchTableRpcReq, BranchTableRpcResp, PATH_BRANCH_TABLE_CALL, decode_branch_table_rpc_req,
        encode_branch_table_rpc_resp,
    },
};
use model::{Error, Result, io::Class};
use pki::PeerRole;
use std::sync::Arc;

async fn run_blocking<F>(f: F) -> Result<Bytes>
where
    F: FnOnce() -> Result<Vec<u8>> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| Error::OutcomeUnknown("extension RPC blocking task panicked".into()))?
        .map(Bytes::from)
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
    wire_route_with_headers(
        path,
        qos,
        io_class,
        rbac,
        decode,
        encode,
        move |role, _, req| handler(role, req),
    )
}

fn wire_route_with_headers<Req, Resp, F>(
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
    F: Fn(Option<PeerRole>, &http::HeaderMap, Req) -> Result<Resp> + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    let custom: Arc<dyn CustomRouteHandler> =
        Arc::new(move |ctx: ExtensionContext| -> CustomRouteFuture {
            let h = Arc::clone(&handler);
            Box::pin(run_blocking(move || {
                let req = decode(&ctx.body)?;
                let resp = h(ctx.peer.map(|peer| peer.role), &ctx.headers, req)?;
                encode(&resp)
            }))
        });
    ExtensionRoute::new(path, rbac, custom)
        .with_qos(qos)
        .with_io_class(io_class)
        .with_max_body_bytes(MAX_MESSAGE)
}

/// Sync handler implemented by `gamja-agent` for `/v1/branch/*`.
pub trait BranchRpcHandler: Send + Sync + 'static {
    fn handle_branch(&self, req: BranchRpcReq) -> Result<BranchRpcResp>;
    fn handle_table_branch(&self, req: BranchTableRpcReq) -> Result<BranchTableRpcResp>;
    fn handle_stack_branch(&self, req: StackBranchRpcReq) -> Result<StackBranchRpcResp>;
}

/// `:7000` extension mounting `/v1/branch/call`, `/v1/branch/table`, and `/v1/branch/stack`.
pub struct BranchRpcExtension {
    handler: Arc<dyn BranchRpcHandler>,
}

impl BranchRpcExtension {
    pub fn new(handler: Arc<dyn BranchRpcHandler>) -> Self {
        Self { handler }
    }
}

impl RpcServiceExtension for BranchRpcExtension {
    fn name(&self) -> &str {
        "branch-rpc"
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        let h = Arc::clone(&self.handler);
        router.register(wire_route(
            PATH_BRANCH_CALL,
            QosTier::P0,
            Class::Control,
            ExtensionRbacPolicy::roles([
                PeerRole::Agent,
                PeerRole::Controller,
                PeerRole::Console,
                PeerRole::CliAdmin,
                PeerRole::GatewayS3,
                PeerRole::GatewayTable,
            ]),
            decode_branch_rpc_req,
            encode_branch_rpc_resp,
            move |role, req| {
                if (matches!(&req, BranchRpcReq::CreateBranch(create) if create.owner.is_some())
                    || matches!(
                        req,
                        BranchRpcReq::AdoptLegacyOwner { .. }
                            | BranchRpcReq::OwnerInventory
                            | BranchRpcReq::InspectOrphan(_)
                            | BranchRpcReq::FinalizeOrphan(_)
                            | BranchRpcReq::ConfirmRetirement(_)
                    ))
                    && role != Some(PeerRole::Console)
                {
                    return Err(Error::Unauthorized);
                }
                h.handle_branch(req)
            },
        ))?;

        let ht = Arc::clone(&self.handler);
        router.register(wire_route(
            PATH_BRANCH_TABLE_CALL,
            QosTier::P1,
            Class::Other,
            ExtensionRbacPolicy::roles([
                PeerRole::Agent,
                PeerRole::Controller,
                PeerRole::Console,
                PeerRole::GatewayTable,
            ]),
            decode_branch_table_rpc_req,
            encode_branch_table_rpc_resp,
            move |role, req| {
                if matches!(req, BranchTableRpcReq::Gsi(_) | BranchTableRpcReq::Fork(_))
                    && role != Some(PeerRole::Agent)
                {
                    return Err(Error::Unauthorized);
                }
                ht.handle_table_branch(req)
            },
        ))?;

        let hs = Arc::clone(&self.handler);
        router.register(wire_route(
            PATH_BRANCH_STACK,
            QosTier::P0,
            Class::Control,
            ExtensionRbacPolicy::roles([PeerRole::Console, PeerRole::CliAdmin]),
            decode_stack_branch_rpc_req,
            encode_stack_branch_rpc_resp,
            move |_, req| hs.handle_stack_branch(req),
        ))?;
        Ok(())
    }
}

/// Sync handler implemented by `gamja-agent` for `/v1/projection/*`.
pub trait ProjectionRpcHandler: Send + Sync + 'static {
    fn qualified_owners(&self) -> bool {
        false
    }
    fn handle(&self, req: ProjectionRpcReq) -> Result<ProjectionRpcResp>;
}

/// `:7000` extension mounting `/v1/projection/read` and `/v1/projection/write`.
pub struct ProjectionRpcExtension {
    handler: Arc<dyn ProjectionRpcHandler>,
}

impl ProjectionRpcExtension {
    pub fn new(handler: Arc<dyn ProjectionRpcHandler>) -> Self {
        Self { handler }
    }
}

impl RpcServiceExtension for ProjectionRpcExtension {
    fn name(&self) -> &str {
        "projection-rpc"
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        let hr = Arc::clone(&self.handler);
        router.register(wire_route_with_headers(
            PATH_PROJECTION_READ,
            QosTier::P0,
            Class::Control,
            ExtensionRbacPolicy::roles([
                PeerRole::Agent,
                PeerRole::Controller,
                PeerRole::Console,
                PeerRole::CliAdmin,
                PeerRole::GatewayNfs,
            ]),
            decode_projection_rpc_req,
            encode_projection_rpc_resp,
            move |role, headers, req| match req {
                ProjectionRpcReq::Get(_)
                    if headers
                        .get(contracts::projection_rpc::PROJECTION_FEATURE_PROBE)
                        .is_some_and(|v| v == contracts::controller::BRANCH_QUALIFIED_OWNER_V1) =>
                {
                    Ok(ProjectionRpcResp::QualifiedOwners(hr.qualified_owners()))
                }
                ProjectionRpcReq::Origin(_)
                    if matches!(role, Some(PeerRole::Console | PeerRole::CliAdmin)) =>
                {
                    hr.handle(req)
                }
                ProjectionRpcReq::Inspect(_)
                    if matches!(
                        role,
                        Some(
                            PeerRole::Console
                                | PeerRole::CliAdmin
                                | PeerRole::Agent
                                | PeerRole::Controller
                        )
                    ) =>
                {
                    hr.handle(req)
                }
                ProjectionRpcReq::List | ProjectionRpcReq::Get(_) => hr.handle(req),
                _ => Err(Error::Unauthorized),
            },
        ))?;

        let hw = Arc::clone(&self.handler);
        router.register(wire_route(
            PATH_PROJECTION_WRITE,
            QosTier::P0,
            Class::Control,
            ExtensionRbacPolicy::roles([
                PeerRole::Agent,
                PeerRole::Controller,
                PeerRole::Console,
                PeerRole::CliAdmin,
            ]),
            decode_projection_rpc_req,
            encode_projection_rpc_resp,
            move |role, req| match req {
                ProjectionRpcReq::CreateOverlay(..)
                    if matches!(role, Some(PeerRole::Console | PeerRole::CliAdmin)) =>
                {
                    hw.handle(req)
                }
                ProjectionRpcReq::Create(_)
                | ProjectionRpcReq::Delete(_)
                | ProjectionRpcReq::DeleteBound(..) => hw.handle(req),
                _ => Err(Error::Unauthorized),
            },
        ))?;
        Ok(())
    }
}

/// Sync handler implemented by `gamja-agent` for `/v1/autorag/*`.
pub trait AutoRagRpcHandler: Send + Sync + 'static {
    fn handle(&self, req: AutoRagRpcReq) -> Result<AutoRagRpcResp>;
}

/// `:7000` extension mounting `/v1/autorag/{read,event,admin}`.
pub struct AutoRagRpcExtension {
    handler: Arc<dyn AutoRagRpcHandler>,
}

impl AutoRagRpcExtension {
    pub fn new(handler: Arc<dyn AutoRagRpcHandler>) -> Self {
        Self { handler }
    }
}

impl RpcServiceExtension for AutoRagRpcExtension {
    fn name(&self) -> &str {
        "autorag-rpc"
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        let hr = Arc::clone(&self.handler);
        router.register(wire_route(
            PATH_AUTORAG_READ,
            QosTier::P0,
            Class::Control,
            ExtensionRbacPolicy::roles([
                PeerRole::Agent,
                PeerRole::Controller,
                PeerRole::Console,
                PeerRole::CliAdmin,
                PeerRole::GatewayS3,
            ]),
            decode_autorag_rpc_req,
            encode_autorag_rpc_resp,
            move |role, req| match req {
                AutoRagRpcReq::GetBucketAutoIndex { .. } => hr.handle(req),
                _ if role == Some(PeerRole::GatewayS3) => Err(Error::Unauthorized),
                AutoRagRpcReq::ListPolicies
                | AutoRagRpcReq::GetStatus { .. }
                | AutoRagRpcReq::GetStatuses { .. }
                | AutoRagRpcReq::ListAllDlq { .. }
                | AutoRagRpcReq::ListPolicyDlq { .. }
                | AutoRagRpcReq::QueueStats => hr.handle(req),
                _ => Err(Error::Unauthorized),
            },
        ))?;

        let he = Arc::clone(&self.handler);
        router.register(wire_route(
            PATH_AUTORAG_EVENT,
            QosTier::P2,
            Class::Background,
            ExtensionRbacPolicy::roles([
                PeerRole::Agent,
                PeerRole::Controller,
                PeerRole::Console,
                PeerRole::GatewayS3,
            ]),
            decode_autorag_rpc_req,
            encode_autorag_rpc_resp,
            move |_, req| match req {
                AutoRagRpcReq::EnqueueEvent { .. } => he.handle(req),
                _ => Err(Error::Unauthorized),
            },
        ))?;

        let ha = Arc::clone(&self.handler);
        router.register(wire_route(
            PATH_AUTORAG_ADMIN,
            QosTier::P0,
            Class::Control,
            ExtensionRbacPolicy::roles([
                PeerRole::Agent,
                PeerRole::Controller,
                PeerRole::Console,
                PeerRole::CliAdmin,
                PeerRole::GatewayS3,
            ]),
            decode_autorag_rpc_req,
            encode_autorag_rpc_resp,
            move |role, req| match req {
                AutoRagRpcReq::PutBucketAutoIndex(_)
                | AutoRagRpcReq::ReconcileBucketAutoIndex { .. }
                | AutoRagRpcReq::DeleteBucketAutoIndex { .. } => ha.handle(req),
                _ if role == Some(PeerRole::GatewayS3) => Err(Error::Unauthorized),
                AutoRagRpcReq::Mutate { .. } | AutoRagRpcReq::Provider { .. }
                    if role == Some(PeerRole::Console) =>
                {
                    ha.handle(req)
                }
                AutoRagRpcReq::UpsertPolicy(_)
                | AutoRagRpcReq::EnsureTableAndUpsertPolicy { .. }
                | AutoRagRpcReq::DeletePolicy { .. }
                | AutoRagRpcReq::ReplayDlq { .. }
                | AutoRagRpcReq::DrainNow => ha.handle(req),
                _ => Err(Error::Unauthorized),
            },
        ))?;
        Ok(())
    }
}

/// Sync handler implemented by `gamja-agent` for `/v1/shield/*`.
pub trait ShieldRpcHandler: Send + Sync + 'static {
    fn handle(&self, req: ShieldRpcReq) -> Result<ShieldRpcResp>;
}

/// `:7000` extension mounting `/v1/shield/{read,event,admin}`.
pub struct ShieldRpcExtension {
    handler: Arc<dyn ShieldRpcHandler>,
}

impl ShieldRpcExtension {
    pub fn new(handler: Arc<dyn ShieldRpcHandler>) -> Self {
        Self { handler }
    }
}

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

impl RpcServiceExtension for ShieldRpcExtension {
    fn name(&self) -> &str {
        "shield-rpc"
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        let hr = Arc::clone(&self.handler);
        router.register(wire_route(
            PATH_SHIELD_READ,
            QosTier::P0,
            Class::Control,
            ExtensionRbacPolicy::roles(ALL_GATEWAY_AND_CONTROL_ROLES),
            decode_shield_rpc_req,
            encode_shield_rpc_resp,
            move |_, req| match req {
                ShieldRpcReq::Status
                | ShieldRpcReq::GetPolicy
                | ShieldRpcReq::ListQuarantine
                | ShieldRpcReq::ListEvents => hr.handle(req),
                _ => Err(Error::Unauthorized),
            },
        ))?;

        let he = Arc::clone(&self.handler);
        router.register(wire_route(
            PATH_SHIELD_EVENT,
            QosTier::P0,
            Class::Control,
            ExtensionRbacPolicy::roles(ALL_GATEWAY_AND_CONTROL_ROLES),
            decode_shield_rpc_req,
            encode_shield_rpc_resp,
            move |_, req| match req {
                ShieldRpcReq::RecordEvent(_) => he.handle(req),
                _ => Err(Error::Unauthorized),
            },
        ))?;

        let ha = Arc::clone(&self.handler);
        router.register(wire_route(
            PATH_SHIELD_ADMIN,
            QosTier::P0,
            Class::Control,
            ExtensionRbacPolicy::roles([PeerRole::Agent, PeerRole::Controller, PeerRole::Console]),
            decode_shield_rpc_req,
            encode_shield_rpc_resp,
            move |_, req| match req {
                ShieldRpcReq::UpdatePolicy(_)
                | ShieldRpcReq::Quarantine(_)
                | ShieldRpcReq::Unquarantine { .. }
                | ShieldRpcReq::ReplaceQuarantineList(_)
                | ShieldRpcReq::WormSeal(_)
                | ShieldRpcReq::WormRestore(_)
                | ShieldRpcReq::WormDelete { .. } => ha.handle(req),
                _ => Err(Error::Unauthorized),
            },
        ))?;
        Ok(())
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
}
