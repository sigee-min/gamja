//! HTTP/1.1 JSON-over-mTLS `:7443` router for `gamja-controller`.
//!
//! Every route is decoded once via [`contracts::controller::ControllerRoute`] and
//! dispatched exhaustively after enforcing its revocation freshness gate.

mod discovery;
pub(crate) mod guarded_op;
mod heartbeat;
mod heartbeat_state;
mod response;

pub(crate) use contracts::controller::RevocationGate;
pub(crate) use guarded_op::{GuardedMutation, run_guarded_op};
pub(crate) use response::{
    dispatch_consensus_with_roles, dispatch_decoded, error_json, error_response,
    extract_request_id, ok_binary, ok_json, ok_json_arcs, parse_binary_body,
    propose_error_response, require_roles, run_blocking,
};

use crate::{
    admin_proxy::{self, AdminExecuteError},
    api_pki::{
        handle_enroll, handle_issue_token, handle_list_audit, handle_list_certs,
        handle_list_tokens, handle_renew, handle_revoke_cert, handle_revoke_token,
    },
    consensus::{ConsensusEngine, ReadConsistency},
    enroll_k8s::{K8sEnrollConfig, handle_enroll_k8s},
    failover,
    ops_api::{
        self, OPS_ADMIN_ROLES, OPS_CONSOLE_ONLY_ROLES, OPS_EVENT_INGEST_ROLES, OPS_READ_ROLES,
        lifecycle, mutations,
    },
    ops_telemetry,
    planes::EphemeralControlPlane,
    store::PeerCertCheck,
    svc::{autopilot, ops as ops_svc, shield::ShieldService},
    table_api::{
        self, TABLE_ADMIN_ROLES, TABLE_MUTATE_ROLES, TABLE_READ_ROLES, crud, generations,
        platform_ids, publication,
    },
    table_split::execute_split_partition,
    tree,
};
use contracts::{
    controller::{
        AdminOpRequest, AuditListRequest, ConsensusHeartbeat, ControllerRoute, DrainNodeRequest,
        EnrollK8sRequest, EnrollRequest, ForceRecoverRequest, IssuedCertListRequest, JoinTokenSpec,
        MAX_FULL_RESYNC_RECORDS, NodeDescriptor, PeerRole, PlacementPolicyRecord, ReadIndexRequest,
        RenewRequest, RevokeCertRequest, RevokeJoinTokenRequest, VoteRequest, binary_codec,
    },
    replication::{QuorumReplica, ReplicaId, ReplicatedBatch},
    security_shield::ShieldPolicyUpdate,
};
use model::cache::ShardedCache;
use parking_lot::Mutex;
use pki::PeerPrincipal;
use serde::{Serialize, de::DeserializeOwned};
use std::sync::Arc;
use transport::{
    ControllerHandler, ControllerHttpRequest, ControllerHttpResponse, DeleteWormRequest,
    QuarantineRequest, RestoreWormRequest, SealWormRequest, SplitPartitionRequest,
    UnquarantineRequest,
    control::{
        PlacementPolicyGetRequest, PromotionAuditRequest, TelemetryQueryRequest,
        TreePositionRequest, UpgradeTargetRequest,
    },
};

const ADMIN_ROLES: &[PeerRole] = &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin];
/// Dedicated CliAdmin-only role set for peer certificate metadata lookup and revocation.
const PKI_CERT_ADMIN_ROLES: &[PeerRole] = &[PeerRole::CliAdmin];
const READ_AND_AGENT_ROLES: &[PeerRole] = &[
    PeerRole::Agent,
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::GatewayS3,
    PeerRole::CsiController,
];
const SNAPSHOT_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::Agent,
    PeerRole::CsiController,
];

pub(crate) struct ApiState {
    pub(crate) consensus: Arc<ConsensusEngine>,
    pub(crate) ephemeral: Arc<dyn EphemeralControlPlane>,
    pub(crate) k8s_enroll: Option<K8sEnrollConfig>,
    /// Serializes CA serial allocation + leaf signing + quorum commit so concurrent enrollments
    /// never collide on `next_serial`.
    pub(crate) ca_sign_lock: Mutex<()>,
    /// Bounded sharded cache of static [`NodeDescriptor`] metadata keyed by `ReplicaId` +
    /// `descriptor_hash` for steady-state binary heartbeat batches.
    reports: ShardedCache<ReplicaId, Option<(u64, String, contracts::replication::ElectionReport)>>,
    pub(crate) descriptor_cache: ShardedCache<ReplicaId, (u64, NodeDescriptor)>,
}

impl ApiState {
    fn new(consensus: Arc<ConsensusEngine>) -> Arc<Self> {
        let ephemeral = Arc::clone(consensus.ephemeral());
        let k8s_enroll = K8sEnrollConfig::load_for_state_dir(&consensus.config().state_dir);
        Arc::new(Self {
            consensus,
            ephemeral,
            k8s_enroll,
            ca_sign_lock: Mutex::new(()),
            reports: ShardedCache::new(MAX_FULL_RESYNC_RECORDS),
            descriptor_cache: ShardedCache::new(MAX_FULL_RESYNC_RECORDS),
        })
    }
}

/// Build the async [`ControllerHandler`] mounted on `:7443`.
pub fn build_handler(consensus: Arc<ConsensusEngine>) -> Arc<ControllerHandler> {
    let state = ApiState::new(consensus);
    Arc::new(move |req: ControllerHttpRequest| {
        let state = Arc::clone(&state);
        Box::pin(async move { handle_request(state, req).await })
    })
}

pub(crate) async fn enforce_peer_cert_revocation(
    consensus: &Arc<ConsensusEngine>,
    peer: Option<&pki::LeafCertIdentity>,
    gate: RevocationGate,
) -> std::result::Result<(), ControllerHttpResponse> {
    if gate == RevocationGate::Skip {
        return Ok(());
    }
    let Some(peer) = peer else {
        return Ok(());
    };
    check_peer_cert_local(consensus, peer)?;
    match gate {
        RevocationGate::Skip | RevocationGate::LocalOnly => {}
        RevocationGate::LeaderWrite => {
            let term = consensus.require_leader().map_err(propose_error_response)?;
            if consensus.barrier_committed_term() != Some(term.0) {
                // Commit a term barrier through Raft group-commit so every revocation committed
                // in prior terms is applied locally before admitting writes or dedup replies,
                // without consuming a linearizable read permit.
                let engine = Arc::clone(consensus);
                let barrier = tokio::task::spawn_blocking(move || {
                    engine.propose(crate::store::ControllerCommand::Noop {})
                })
                .await
                .map_err(|_| error_json(500, "leader barrier worker failed"))?;
                if let Err(err) = barrier {
                    return Err(propose_error_response(err));
                }
            }
            check_peer_cert_local(consensus, peer)?;
        }
        RevocationGate::LinearizableRead => {
            if let Err(err) = consensus
                .require_read_async(ReadConsistency::Linearizable)
                .await
            {
                return Err(propose_error_response(err));
            }
            check_peer_cert_local(consensus, peer)?;
        }
    }
    Ok(())
}

fn check_peer_cert_local(
    consensus: &ConsensusEngine,
    peer: &pki::LeafCertIdentity,
) -> std::result::Result<(), ControllerHttpResponse> {
    match consensus.store().check_peer_cert(peer) {
        Ok(PeerCertCheck::Active) => Ok(()),
        Ok(PeerCertCheck::Revoked) => {
            Err(error_json(401, "peer certificate has been revoked").with_close_connection())
        }
        Ok(PeerCertCheck::IssuerMismatch) => Err(error_json(
            401,
            "peer certificate issuer does not match active CA",
        )
        .with_close_connection()),
        Ok(PeerCertCheck::IdentityMismatch) => Err(error_json(
            401,
            "peer certificate identity does not match issuance record",
        )
        .with_close_connection()),
        Err(err) => Err(error_response(err)),
    }
}

async fn handle_request(
    state: Arc<ApiState>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    let route = ControllerRoute::from_path(&req.path);
    let gate = route.map_or(
        RevocationGate::LinearizableRead,
        ControllerRoute::revocation_gate,
    );
    if let Err(resp) = enforce_peer_cert_revocation(&state.consensus, req.peer.as_ref(), gate).await
    {
        return resp;
    }
    let Some(route) = route else {
        return error_json(404, "unknown controller API path");
    };
    Dispatch { state, req }.run(route).await
}

fn json_result<T: Serialize>(res: model::Result<T>) -> ControllerHttpResponse {
    match res {
        Ok(val) => ok_json(&val),
        Err(err) => error_response(err),
    }
}

fn json_arcs_result<T: Serialize>(res: model::Result<Vec<Arc<T>>>) -> ControllerHttpResponse {
    match res {
        Ok(val) => ok_json_arcs(&val),
        Err(err) => error_response(err),
    }
}

struct Dispatch {
    state: Arc<ApiState>,
    req: ControllerHttpRequest,
}

impl Dispatch {
    async fn roles_only<F>(
        self,
        roles: &[PeerRole],
        label: &'static str,
        handler: F,
    ) -> ControllerHttpResponse
    where
        F: FnOnce(&ApiState) -> ControllerHttpResponse + Send + 'static,
    {
        if let Err(resp) = require_roles(self.req.peer_principal(), roles) {
            return resp;
        }
        let state = self.state;
        run_blocking(label, move || handler(&state)).await
    }

    async fn consensus_rpc<Req, F>(self, label: &'static str, handler: F) -> ControllerHttpResponse
    where
        Req: DeserializeOwned + Send + 'static,
        F: FnOnce(&ConsensusEngine, Req) -> ControllerHttpResponse + Send + 'static,
    {
        let c = Arc::clone(&self.state.consensus);
        dispatch_consensus_with_roles(
            &self.state.consensus,
            self.req,
            &[PeerRole::Controller],
            label,
            move |_, body| handler(&c, body),
        )
        .await
    }

    async fn with_req_id<Req, F>(
        self,
        roles: &[PeerRole],
        label: &'static str,
        handler: F,
    ) -> ControllerHttpResponse
    where
        Req: DeserializeOwned + Send + 'static,
        F: FnOnce(&ApiState, PeerPrincipal, Req, Option<String>) -> ControllerHttpResponse
            + Send
            + 'static,
    {
        let state = self.state;
        dispatch_decoded(
            self.req,
            roles,
            label,
            |r| {
                let (rid, stripped) = extract_request_id(&r.body).map_err(error_response)?;
                let body: Req =
                    transport::http_json::parse_json_body(&stripped).map_err(error_response)?;
                Ok((body, rid))
            },
            move |peer, (body, rid)| handler(&state, peer, body, rid),
        )
        .await
    }

    async fn optional<Req, F>(
        self,
        roles: &[PeerRole],
        label: &'static str,
        handler: F,
    ) -> ControllerHttpResponse
    where
        Req: DeserializeOwned + Default + Send + 'static,
        F: FnOnce(&ApiState, PeerPrincipal, Req) -> ControllerHttpResponse + Send + 'static,
    {
        let state = self.state;
        dispatch_decoded(
            self.req,
            roles,
            label,
            |r| transport::http_json::parse_optional_json_body(&r.body).map_err(error_response),
            move |peer, body| handler(&state, peer, body),
        )
        .await
    }

    async fn write<Req, F>(
        self,
        roles: &[PeerRole],
        label: &'static str,
        handler: F,
    ) -> ControllerHttpResponse
    where
        Req: DeserializeOwned + Send + 'static,
        F: FnOnce(&ConsensusEngine, PeerPrincipal, Req) -> ControllerHttpResponse + Send + 'static,
    {
        let c = Arc::clone(&self.state.consensus);
        dispatch_decoded(
            self.req,
            roles,
            label,
            |r| transport::http_json::parse_json_body(&r.body).map_err(error_response),
            move |peer, body| handler(&c, peer, body),
        )
        .await
    }

    async fn read_role<Req, F>(
        self,
        roles: &[PeerRole],
        label: &'static str,
        handler: F,
    ) -> ControllerHttpResponse
    where
        Req: DeserializeOwned + Send + 'static,
        F: FnOnce(&ConsensusEngine, PeerRole, Req) -> ControllerHttpResponse + Send + 'static,
    {
        let c = Arc::clone(&self.state.consensus);
        dispatch_decoded(
            self.req,
            roles,
            label,
            |r| transport::http_json::parse_json_body(&r.body).map_err(error_response),
            move |peer, body| handler(&c, peer.role, body),
        )
        .await
    }

    async fn binary<Req, F>(
        self,
        roles: &[PeerRole],
        label: &'static str,
        decode: fn(&[u8]) -> model::Result<Req>,
        handler: F,
    ) -> ControllerHttpResponse
    where
        Req: Send + 'static,
        F: FnOnce(&ApiState, PeerPrincipal, Req) -> ControllerHttpResponse + Send + 'static,
    {
        let state = self.state;
        dispatch_decoded(
            self.req,
            roles,
            label,
            |r| parse_binary_body(r, decode),
            move |peer, body| handler(&state, peer, body),
        )
        .await
    }

    async fn ops_read<F>(self, roles: &[PeerRole], handler: F) -> ControllerHttpResponse
    where
        F: FnOnce(&ConsensusEngine) -> ControllerHttpResponse,
    {
        if let Err(resp) = ops_api::require_readable(&self.state.consensus, &self.req, roles).await
        {
            return resp;
        }
        handler(&self.state.consensus)
    }

    async fn ops_read_blocking<F>(
        self,
        roles: &[PeerRole],
        label: &'static str,
        handler: F,
    ) -> ControllerHttpResponse
    where
        F: FnOnce(&ConsensusEngine) -> ControllerHttpResponse + Send + 'static,
    {
        if let Err(resp) = ops_api::require_readable(&self.state.consensus, &self.req, roles).await
        {
            return resp;
        }
        let c = Arc::clone(&self.state.consensus);
        run_blocking(label, move || handler(&c)).await
    }

    async fn shield<Req, F>(
        self,
        label: &'static str,
        validate: fn(&Req) -> model::Result<()>,
        op: F,
    ) -> ControllerHttpResponse
    where
        Req: DeserializeOwned + Send + 'static,
        F: FnOnce(&ShieldService<'_>, Req) -> ControllerHttpResponse + Send + 'static,
    {
        let c = Arc::clone(&self.state.consensus);
        dispatch_decoded(
            self.req,
            OPS_ADMIN_ROLES,
            label,
            |r| transport::http_json::parse_json_body(&r.body).map_err(error_response),
            move |peer, body: Req| {
                if let Err(err) = validate(&body) {
                    return error_response(err);
                }
                if let Err(err) = c.require_leader() {
                    return propose_error_response(err);
                }
                let svc = ShieldService::new(&c, peer.node_id, peer.role);
                op(&svc, body)
            },
        )
        .await
    }

    async fn run(self, route: ControllerRoute) -> ControllerHttpResponse {
        macro_rules! route_rows {
            (
                $(
                    $variant:ident => $kind:ident $args:tt
                ),+ $(,)?
            ) => {
                match route {
                    $(ControllerRoute::$variant => route_rows!(@arm self, $kind $args),)+
                }
            };
            (@arm $d:ident, consensus ($label:literal, $h:expr)) => { $d.consensus_rpc($label, $h).await };
            (@arm $d:ident, roles ($roles:expr, $label:literal, $h:expr)) => { $d.roles_only($roles, $label, $h).await };
            (@arm $d:ident, req_id ($roles:expr, $label:literal, $h:expr)) => { $d.with_req_id($roles, $label, $h).await };
            (@arm $d:ident, optional ($roles:expr, $label:literal, $h:expr)) => { $d.optional($roles, $label, $h).await };
            (@arm $d:ident, write ($roles:expr, $label:literal, $h:expr)) => { $d.write($roles, $label, $h).await };
            (@arm $d:ident, read_role ($roles:expr, $label:literal, $h:expr)) => { $d.read_role($roles, $label, $h).await };
            (@arm $d:ident, binary ($roles:expr, $label:literal, $dec:expr, $h:expr)) => { $d.binary($roles, $label, $dec, $h).await };
            (@arm $d:ident, ops_read ($roles:expr, $h:expr)) => { $d.ops_read($roles, $h).await };
            (@arm $d:ident, ops_read_blocking ($roles:expr, $label:literal, $h:expr)) => { $d.ops_read_blocking($roles, $label, $h).await };
            (@arm $d:ident, shield ($label:literal, $val:expr, $h:expr)) => { $d.shield($label, $val, $h).await };
            (@arm $d:ident, custom $body:block) => { $body };
        }

        route_rows! {
            // Consensus (4)
            ConsensusVote => consensus("consensus vote worker failed", |c, b: VoteRequest| json_result(c.handle_vote(b))),
            ConsensusHeartbeat => consensus("consensus heartbeat worker failed", |c, b: ConsensusHeartbeat| json_result(c.handle_heartbeat(b))),
            ConsensusReadIndex => custom {
                if let Err(resp) = require_roles(self.req.peer_principal(), &[PeerRole::Controller]) {
                    return resp;
                }
                let body: ReadIndexRequest = match transport::http_json::parse_json_body(&self.req.body) {
                    Ok(v) => v,
                    Err(err) => return error_response(err),
                };
                match self.state.consensus.handle_read_index_async(body).await {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => propose_error_response(err),
                }
            },
            ConsensusReplicate => consensus("consensus replicate worker failed", |c, b: ReplicatedBatch| json_result(c.replicate_batch(&b))),

            // PKI & audit (9)
            Enroll => custom {
                let body: EnrollRequest = match transport::http_json::parse_json_body(&self.req.body) {
                    Ok(v) => v,
                    Err(err) => return error_response(err),
                };
                run_blocking("enroll worker failed", move || handle_enroll(&self.state, body)).await
            },
            EnrollK8s => custom {
                let peer_ip = self.req.remote_addr.map(|addr| addr.ip());
                let body: EnrollK8sRequest = match transport::http_json::parse_json_body(&self.req.body) {
                    Ok(v) => v,
                    Err(err) => return error_response(err),
                };
                run_blocking("enroll-k8s worker failed", move || handle_enroll_k8s(&self.state, body, peer_ip)).await
            },
            Renew => custom {
                let Some(peer) = self.req.peer else {
                    return error_json(401, "mTLS SPIFFE peer certificate required");
                };
                let body: RenewRequest = match transport::http_json::parse_json_body(&self.req.body) {
                    Ok(v) => v,
                    Err(err) => return error_response(err),
                };
                run_blocking("renew worker failed", move || handle_renew(&self.state, peer, body)).await
            },
            TokensIssue => req_id(ADMIN_ROLES, "token issue worker failed", |s, p, b: JoinTokenSpec, r| handle_issue_token(s, p, b, r)),
            TokensList => roles(ADMIN_ROLES, "token list worker failed", handle_list_tokens),
            TokensRevoke => req_id(ADMIN_ROLES, "token revoke worker failed", |s, p, b: RevokeJoinTokenRequest, r| handle_revoke_token(s, p, b, r)),
            CertsList => optional(PKI_CERT_ADMIN_ROLES, "cert list worker failed", |s, _, b: IssuedCertListRequest| handle_list_certs(s, b)),
            CertsRevoke => req_id(PKI_CERT_ADMIN_ROLES, "cert revoke worker failed", |s, p, b: RevokeCertRequest, r| handle_revoke_cert(s, p, b, r)),
            AuditList => optional(ADMIN_ROLES, "audit list worker failed", |s, _, b: AuditListRequest| handle_list_audit(s, b)),

            // Discovery (2)
            WatchDelta => custom {
                let Some(peer) = self.req.peer.clone() else {
                    return error_json(401, "mTLS SPIFFE peer certificate required");
                };
                match parse_binary_body(&self.req, binary_codec::decode_watch_topology_delta_request) {
                    Ok(body) => {
                        discovery::handle_watch_delta(
                            self.state,
                            peer,
                            body,
                            self.req.content_type.eq_ignore_ascii_case(contracts::controller::WATCH_BINARY_CONTENT_TYPE),
                        )
                        .await
                    }
                    Err(resp) => resp,
                }
            },
            ClusterSnapshot => roles(SNAPSHOT_ROLES, "snapshot worker failed", discovery::handle_cluster_snapshot),

            // Topology, heartbeat & autopilot (11)
            TreePosition => optional(READ_AND_AGENT_ROLES, "tree-position worker failed", |s, p, b: TreePositionRequest| tree::handle_tree_position(&s.consensus, &p, b)),
            LivenessDelta => binary(&[PeerRole::Agent], "liveness-delta worker failed", binary_codec::decode_liveness_delta_request, |s, p, b| tree::handle_liveness_delta(&s.consensus, &p, b)),
            PromotionAudit => write(&[PeerRole::Agent, PeerRole::Controller], "promotion-audit worker failed", |c, p, b: PromotionAuditRequest| failover::handle_promotion_audit(c, &p, b)),
            Drain => write(ADMIN_ROLES, "drain worker failed", |c, p, b: DrainNodeRequest| autopilot::handle_drain(c, &p, b)),
            PlacementPolicyUpsert => write(ADMIN_ROLES, "placement-policy worker failed", |c, p, b: PlacementPolicyRecord| autopilot::handle_upsert_placement_policy(c, &p, b)),
            PlacementPolicyErasure => write(ADMIN_ROLES, "erasure policy worker failed", |c, p, b| autopilot::handle_update_erasure_policy(c, &p, b)),
            PlacementPolicyGet => optional(READ_AND_AGENT_ROLES, "placement-policy get worker failed", |s, _, b: PlacementPolicyGetRequest| autopilot::handle_get_placement_policy(&s.consensus, b)),
            ErasureStatus => roles(READ_AND_AGENT_ROLES, "erasure-status worker failed", |s| autopilot::handle_erasure_status(&s.consensus)),
            EventsList => roles(ADMIN_ROLES, "events worker failed", |s| autopilot::handle_list_events(&s.consensus)),
            Heartbeat => binary(&[PeerRole::Agent], "heartbeat worker failed", binary_codec::decode_heartbeat_batch_request, |s, p, b| {
                heartbeat::handle_agent_heartbeat_batch(s, p, b, |cmd| s.consensus.propose(cmd))
            }),
            AdminForceRecover => write(ADMIN_ROLES, "force-recover worker failed", |c, p, b: ForceRecoverRequest| match failover::execute_force_recover(c, &p, b) {
                Ok(reply) => ok_json(&reply),
                Err(err) => propose_error_response(err),
            }),

            // Admin execute (1)
            AdminExecute => req_id(ADMIN_ROLES, "admin execute worker failed", |s, p, b: AdminOpRequest, r| match admin_proxy::execute_admin_op(&s.consensus, &p, b, r) {
                Ok(reply) => ok_json(&reply),
                Err(AdminExecuteError::Forbidden(msg)) => error_json(403, msg),
                Err(AdminExecuteError::Propose(err)) => propose_error_response(err),
            }),

            // Tables & generations (16)
            TablePublication => write(&[PeerRole::Agent], "publication worker failed", publication::dispatch),
            TablesCreate => write(TABLE_MUTATE_ROLES, "table create worker failed", crud::handle_create_table),
            TablesUpdate => write(TABLE_MUTATE_ROLES, "table update worker failed", crud::handle_update_table_schema),
            TablesDescribe => read_role(TABLE_READ_ROLES, "table describe worker failed", crud::handle_describe_table),
            TablesList => custom { table_api::handle_list_tables(&self.state.consensus, self.req).await },
            TablesDelete => write(TABLE_MUTATE_ROLES, "table delete worker failed", crud::handle_delete_table),
            TablesDirectory => read_role(TABLE_READ_ROLES, "table directory worker failed", crud::handle_table_directory),
            TablesSplit => write(TABLE_ADMIN_ROLES, "table split worker failed", |c, p, b: SplitPartitionRequest| match execute_split_partition(c, &p, b) {
                Ok(reply) => ok_json(&reply),
                Err(err) => propose_error_response(err),
            }),
            TablesCompact => read_role(TABLE_ADMIN_ROLES, "table compact worker failed", crud::handle_compact_vectors),
            TablesPlatformEnsure => write(platform_ids::PLATFORM_TABLE_ID_ROLES, "platform table ensure worker failed", platform_ids::handle_ensure_platform_table),
            TablesPlatformAdopt => write(platform_ids::PLATFORM_TABLE_ID_ROLES, "platform table adopt worker failed", platform_ids::handle_adopt_platform_tables),
            TablesBoundRagCreate => write(generations::GENERATION_OWNER_ROLES, "bound generation create failed", generations::create_bound),
            TablesBoundRagDrop => write(generations::GENERATION_OWNER_ROLES, "bound generation drop failed", generations::drop_bound),
            TablesGenerationCreate => write(generations::GENERATION_OWNER_ROLES, "table generation create worker failed", generations::handle_create_generation_table),
            TablesGenerationSwap => write(generations::GENERATION_OWNER_ROLES, "table generation swap worker failed", generations::handle_swap_table_generation),
            TablesGenerationDrop => write(generations::GENERATION_OWNER_ROLES, "table generation drop worker failed", generations::handle_drop_generation_table),

            // Ops events & hooks (9)
            EventsOutbox => custom { lifecycle::handle_outbox(&self.state.consensus, self.req).await },
            EventsIngest => write(OPS_EVENT_INGEST_ROLES, "ingest event worker failed", mutations::handle_ingest_outbox_event),
            EventsReplay => custom { lifecycle::handle_replay_outbox(&self.state.consensus, self.req).await },
            HooksList => ops_read(OPS_ADMIN_ROLES, |c| json_result(c.store().list_hooks())),
            HooksUpsert => write(OPS_ADMIN_ROLES, "hook upsert worker failed", mutations::handle_upsert_hook),
            HooksDelete => write(OPS_ADMIN_ROLES, "hook delete worker failed", mutations::handle_delete_hook),
            HooksDlqList => custom { lifecycle::handle_list_hook_dlq(&self.state.consensus, self.req).await },
            HooksDlqReplay => custom { lifecycle::handle_replay_hook_dlq(&self.state.consensus, self.req).await },
            HooksTest => custom { lifecycle::handle_test_hook(&self.state.consensus, self.req).await },

            // Ops diagnostics, policies & auth (17)
            OpsTelemetry => custom {
                if let Err(resp) = require_roles(self.req.peer_principal(), OPS_READ_ROLES) {
                    return resp;
                }
                let body: TelemetryQueryRequest = match transport::http_json::parse_optional_json_body(&self.req.body) {
                    Ok(v) => v,
                    Err(err) => return error_response(err),
                };
                self.ops_read(OPS_READ_ROLES, move |c| json_result(ops_telemetry::build_cluster_telemetry(c, body.window))).await
            },
            OpsDoctor => ops_read_blocking(OPS_ADMIN_ROLES, "doctor worker failed", |c| json_result(ops_svc::build_doctor_report(c))),
            OpsPreflight => ops_read_blocking(OPS_ADMIN_ROLES, "preflight worker failed", |c| json_result(ops_svc::build_preflight_report(c))),
            OpsTopologyPlan => ops_read(OPS_READ_ROLES, |c| json_result(ops_svc::build_topology_plan(c))),
            OpsUpgradePlan => custom {
                if let Err(resp) = require_roles(self.req.peer_principal(), OPS_ADMIN_ROLES) {
                    return resp;
                }
                let body: UpgradeTargetRequest = match transport::http_json::parse_json_body(&self.req.body) {
                    Ok(v) => v,
                    Err(err) => return error_response(err),
                };
                if let Err(err) = body.validate() {
                    return error_response(err);
                }
                self.ops_read(OPS_ADMIN_ROLES, move |c| json_result(ops_svc::build_upgrade_plan(c, &body.target_version))).await
            },
            OpsUpgradeVerify => write(OPS_ADMIN_ROLES, "upgrade verify worker failed", |c, peer, body: UpgradeTargetRequest| {
                if let Err(err) = body.validate() {
                    return error_response(err);
                }
                match ops_svc::verify_and_activate_upgrade(c, &peer, &body.target_version) {
                    Ok(report) => ok_json(&report),
                    Err(err) => propose_error_response(err),
                }
            }),
            OpsRuntimeLimits => ops_read(OPS_READ_ROLES, |c| ok_json(&c.store().runtime_limits())),
            OpsQuotasUpsert => write(OPS_ADMIN_ROLES, "quota upsert worker failed", mutations::handle_upsert_quota),
            OpsQuotasList => ops_read(OPS_READ_ROLES, |c| json_arcs_result(c.store().list_tenant_quotas())),
            OpsIlmUpsert => write(OPS_ADMIN_ROLES, "ilm upsert worker failed", mutations::handle_upsert_ilm),
            OpsIlmList => ops_read(OPS_READ_ROLES, |c| json_arcs_result(c.store().list_ilm_policies())),
            OpsStorageProfileUpsert => write(OPS_ADMIN_ROLES, "storage profile upsert worker failed", mutations::handle_upsert_storage_profile),
            OpsStorageProfileList => ops_read(OPS_READ_ROLES, |c| json_arcs_result(c.store().list_storage_profiles())),
            OpsStorageProfileGet => custom {
                if let Err(resp) = require_roles(self.req.peer_principal(), OPS_READ_ROLES) {
                    return resp;
                }
                let body: contracts::ops::StorageProfileGetRequest = match transport::http_json::parse_json_body(&self.req.body) {
                    Ok(v) => v,
                    Err(err) => return error_response(err),
                };
                if let Err(err) = body.validate() {
                    return error_response(err);
                }
                self.ops_read(OPS_READ_ROLES, move |c| match c.store().get_storage_profile(&body.profile_id) {
                    Ok(Some(p)) => ok_json(&*p),
                    Ok(None) => error_response(model::Error::NotFound),
                    Err(err) => error_response(err),
                }).await
            },
            OpsStorageProfileDelete => write(OPS_ADMIN_ROLES, "storage profile delete worker failed", mutations::handle_delete_storage_profile),
            OpsStorageProfileBind => write(OPS_ADMIN_ROLES, "storage profile bind worker failed", mutations::handle_bind_bucket_profile),
            OpsStorageProfileBindingsList => ops_read(OPS_READ_ROLES, |c| json_arcs_result(c.store().list_bucket_profile_bindings())),
            OpsBackupsScheduleUpsert => write(OPS_ADMIN_ROLES, "backup schedule upsert worker failed", mutations::handle_upsert_schedule),
            OpsBackupsScheduleList => ops_read(OPS_READ_ROLES, |c| json_arcs_result(c.store().list_snapshot_schedules())),
            OpsAuthGet => ops_read(OPS_ADMIN_ROLES, |c| ok_json(&c.store().external_auth_config())),
            OpsAuthRuntime => ops_read(OPS_CONSOLE_ONLY_ROLES, |c| ok_json(&c.store().external_auth_runtime_config())),
            OpsAuthUpsert => write(OPS_ADMIN_ROLES, "external auth upsert worker failed", mutations::handle_upsert_external_auth),
            OpsAuthScimRotate => write(OPS_ADMIN_ROLES, "scim token rotate worker failed", |c, p, _: serde_json::Value| mutations::handle_rotate_scim_token(c, p)),

            // Ops shield (7)
            OpsShieldStatus => custom {
                let peer = match require_roles(self.req.peer_principal(), OPS_READ_ROLES) {
                    Ok(p) => p.clone(),
                    Err(resp) => return resp,
                };
                let c = Arc::clone(&self.state.consensus);
                run_blocking("shield status worker failed", move || {
                    json_result(ShieldService::new(&c, peer.node_id, peer.role).status())
                })
                .await
            },
            OpsShieldPolicy => shield("shield policy worker failed", |_| Ok(()), |s, b: ShieldPolicyUpdate| json_result(s.update_policy(b))),
            OpsShieldWormSeal => shield("shield worm seal worker failed", |_| Ok(()), |s, b: SealWormRequest| json_result(s.seal_worm_snapshot(&b))),
            OpsShieldWormRestore => shield("shield worm restore worker failed", |_| Ok(()), |s, b: RestoreWormRequest| json_result(s.restore_worm_snapshot(&b))),
            OpsShieldWormDelete => shield("shield worm delete worker failed", DeleteWormRequest::validate, |s, b: DeleteWormRequest| match s.delete_worm_lock(&b.lock_id) {
                Ok(lock) => ok_json(&lock),
                Err(model::Error::Unauthorized) => error_json(403, "WORM lock is immutable before retain_until_ms"),
                Err(err) => error_response(err),
            }),
            OpsShieldQuarantine => shield("shield quarantine worker failed", |_| Ok(()), |s, b: QuarantineRequest| json_result(s.quarantine_principal(&b))),
            OpsShieldUnquarantine => shield("shield unquarantine worker failed", UnquarantineRequest::validate, |s, b: UnquarantineRequest| json_result(s.unquarantine_principal(&b.principal_id))),
        }
    }
}
