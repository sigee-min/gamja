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
    dispatch_binary_with_roles, dispatch_consensus_with_roles, dispatch_optional_with_roles,
    dispatch_with_roles, dispatch_with_roles_request_id, error_json, error_response, ok_binary,
    ok_json, ok_json_arcs, parse_binary_body, propose_error_response, require_roles, run_blocking,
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
        lifecycle, limits, mutations, shield,
    },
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
    control::{PlacementPolicyGetRequest, PromotionAuditRequest, TreePositionRequest},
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
                    engine.propose(crate::store::ControllerCommand::Noop)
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

#[cfg(test)]
pub(crate) async fn dispatch_route_for_test(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    let Some(route) = ControllerRoute::from_path(&req.path) else {
        return error_json(404, "unknown controller API path");
    };
    Dispatch {
        state: ApiState::new(Arc::clone(consensus)),
        req,
    }
    .run(route)
    .await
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
        dispatch_with_roles_request_id(self.req, roles, label, move |peer, body, rid| {
            handler(&state, peer, body, rid)
        })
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
        dispatch_optional_with_roles(self.req, roles, label, move |peer, body| {
            handler(&state, peer, body)
        })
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
        dispatch_with_roles(self.req, roles, label, move |peer, body| {
            handler(&c, peer, body)
        })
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
        dispatch_with_roles(self.req, roles, label, move |peer, body| {
            handler(&c, peer.role, body)
        })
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
        shield::dispatch_admin_command(&self.state.consensus, self.req, label, validate, op).await
    }

    async fn run(self, route: ControllerRoute) -> ControllerHttpResponse {
        use ControllerRoute as R;
        match route {
            // Consensus (4)
            R::ConsensusVote => {
                self.consensus_rpc("consensus vote worker failed", |c, b: VoteRequest| {
                    json_result(c.handle_vote(b))
                })
                .await
            }
            R::ConsensusHeartbeat => {
                self.consensus_rpc(
                    "consensus heartbeat worker failed",
                    |c, b: ConsensusHeartbeat| json_result(c.handle_heartbeat(b)),
                )
                .await
            }
            R::ConsensusReadIndex => {
                if let Err(resp) = require_roles(self.req.peer_principal(), &[PeerRole::Controller])
                {
                    return resp;
                }
                let body: ReadIndexRequest =
                    match transport::http_json::parse_json_body(&self.req.body) {
                        Ok(v) => v,
                        Err(err) => return error_response(err),
                    };
                match self.state.consensus.handle_read_index_async(body).await {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => propose_error_response(err),
                }
            }
            R::ConsensusReplicate => {
                self.consensus_rpc(
                    "consensus replicate worker failed",
                    |c, b: ReplicatedBatch| json_result(c.replicate_batch(&b)),
                )
                .await
            }

            // PKI & audit (9)
            R::Enroll => {
                let body: EnrollRequest =
                    match transport::http_json::parse_json_body(&self.req.body) {
                        Ok(v) => v,
                        Err(err) => return error_response(err),
                    };
                run_blocking("enroll worker failed", move || {
                    handle_enroll(&self.state, body)
                })
                .await
            }
            R::EnrollK8s => {
                let peer_ip = self.req.remote_addr.map(|addr| addr.ip());
                let body: EnrollK8sRequest =
                    match transport::http_json::parse_json_body(&self.req.body) {
                        Ok(v) => v,
                        Err(err) => return error_response(err),
                    };
                run_blocking("enroll-k8s worker failed", move || {
                    handle_enroll_k8s(&self.state, body, peer_ip)
                })
                .await
            }
            R::Renew => {
                let Some(peer) = self.req.peer else {
                    return error_json(401, "mTLS SPIFFE peer certificate required");
                };
                let body: RenewRequest = match transport::http_json::parse_json_body(&self.req.body)
                {
                    Ok(v) => v,
                    Err(err) => return error_response(err),
                };
                run_blocking("renew worker failed", move || {
                    handle_renew(&self.state, peer, body)
                })
                .await
            }
            R::TokensIssue => {
                self.with_req_id(
                    ADMIN_ROLES,
                    "token issue worker failed",
                    |s, p, b: JoinTokenSpec, r| handle_issue_token(s, p, b, r),
                )
                .await
            }
            R::TokensList => {
                self.roles_only(ADMIN_ROLES, "token list worker failed", handle_list_tokens)
                    .await
            }
            R::TokensRevoke => {
                self.with_req_id(
                    ADMIN_ROLES,
                    "token revoke worker failed",
                    |s, p, b: RevokeJoinTokenRequest, r| handle_revoke_token(s, p, b, r),
                )
                .await
            }
            R::CertsList => {
                self.optional(
                    PKI_CERT_ADMIN_ROLES,
                    "cert list worker failed",
                    |s, _, b: IssuedCertListRequest| handle_list_certs(s, b),
                )
                .await
            }
            R::CertsRevoke => {
                self.with_req_id(
                    PKI_CERT_ADMIN_ROLES,
                    "cert revoke worker failed",
                    |s, p, b: RevokeCertRequest, r| handle_revoke_cert(s, p, b, r),
                )
                .await
            }
            R::AuditList => {
                self.optional(
                    ADMIN_ROLES,
                    "audit list worker failed",
                    |s, _, b: AuditListRequest| handle_list_audit(s, b),
                )
                .await
            }

            // Discovery (2)
            R::WatchDelta => {
                let Some(peer) = self.req.peer.clone() else {
                    return error_json(401, "mTLS SPIFFE peer certificate required");
                };
                match parse_binary_body(
                    &self.req,
                    binary_codec::decode_watch_topology_delta_request,
                ) {
                    Ok(body) => {
                        discovery::handle_watch_delta(
                            self.state,
                            peer,
                            body,
                            self.req.content_type.eq_ignore_ascii_case(
                                contracts::controller::WATCH_BINARY_CONTENT_TYPE,
                            ),
                        )
                        .await
                    }
                    Err(resp) => resp,
                }
            }
            R::ClusterSnapshot => {
                self.roles_only(
                    SNAPSHOT_ROLES,
                    "snapshot worker failed",
                    discovery::handle_cluster_snapshot,
                )
                .await
            }

            // Topology, heartbeat & autopilot (11)
            R::TreePosition => {
                self.optional(
                    READ_AND_AGENT_ROLES,
                    "tree-position worker failed",
                    |s, p, b: TreePositionRequest| tree::handle_tree_position(&s.consensus, &p, b),
                )
                .await
            }
            R::LivenessDelta => {
                dispatch_binary_with_roles(
                    self.req,
                    &[PeerRole::Agent],
                    "liveness-delta worker failed",
                    binary_codec::decode_liveness_delta_request,
                    move |peer, body| {
                        tree::handle_liveness_delta(&self.state.consensus, &peer, body)
                    },
                )
                .await
            }
            R::PromotionAudit => {
                self.write(
                    &[PeerRole::Agent, PeerRole::Controller],
                    "promotion-audit worker failed",
                    |c, p, b: PromotionAuditRequest| failover::handle_promotion_audit(c, &p, b),
                )
                .await
            }
            R::Drain => {
                self.write(
                    ADMIN_ROLES,
                    "drain worker failed",
                    |c, p, b: DrainNodeRequest| autopilot::handle_drain(c, &p, b),
                )
                .await
            }
            R::PlacementPolicyUpsert => {
                self.write(
                    ADMIN_ROLES,
                    "placement-policy worker failed",
                    |c, p, b: PlacementPolicyRecord| {
                        autopilot::handle_upsert_placement_policy(c, &p, b)
                    },
                )
                .await
            }
            R::PlacementPolicyErasure => {
                self.write(ADMIN_ROLES, "erasure policy worker failed", |c, p, b| {
                    autopilot::handle_update_erasure_policy(c, &p, b)
                })
                .await
            }
            R::PlacementPolicyGet => {
                self.optional(
                    READ_AND_AGENT_ROLES,
                    "placement-policy get worker failed",
                    |s, _, b: PlacementPolicyGetRequest| {
                        autopilot::handle_get_placement_policy(&s.consensus, b)
                    },
                )
                .await
            }
            R::ErasureStatus => {
                self.roles_only(READ_AND_AGENT_ROLES, "erasure-status worker failed", |s| {
                    autopilot::handle_erasure_status(&s.consensus)
                })
                .await
            }
            R::EventsList => {
                self.roles_only(ADMIN_ROLES, "events worker failed", |s| {
                    autopilot::handle_list_events(&s.consensus)
                })
                .await
            }
            R::Heartbeat => {
                dispatch_binary_with_roles(
                    self.req,
                    &[PeerRole::Agent],
                    "heartbeat worker failed",
                    binary_codec::decode_heartbeat_batch_request,
                    move |peer, body| {
                        heartbeat::handle_agent_heartbeat_batch(&self.state, peer, body, |cmd| {
                            self.state.consensus.propose(cmd)
                        })
                    },
                )
                .await
            }
            R::AdminForceRecover => {
                self.write(
                    ADMIN_ROLES,
                    "force-recover worker failed",
                    |c, p, b: ForceRecoverRequest| match failover::execute_force_recover(c, &p, b) {
                        Ok(reply) => ok_json(&reply),
                        Err(err) => propose_error_response(err),
                    },
                )
                .await
            }

            // Admin execute (1)
            R::AdminExecute => {
                self.with_req_id(
                    ADMIN_ROLES,
                    "admin execute worker failed",
                    |s, p, b: AdminOpRequest, r| match admin_proxy::execute_admin_op(
                        &s.consensus,
                        &p,
                        b,
                        r,
                    ) {
                        Ok(reply) => ok_json(&reply),
                        Err(AdminExecuteError::Forbidden(msg)) => error_json(403, msg),
                        Err(AdminExecuteError::Propose(err)) => propose_error_response(err),
                    },
                )
                .await
            }

            // Tables & generations (16)
            R::TablePublication => {
                self.write(
                    &[PeerRole::Agent],
                    "publication worker failed",
                    publication::dispatch,
                )
                .await
            }
            R::TablesCreate => {
                self.write(
                    TABLE_MUTATE_ROLES,
                    "table create worker failed",
                    crud::handle_create_table,
                )
                .await
            }
            R::TablesUpdate => {
                self.write(
                    TABLE_MUTATE_ROLES,
                    "table update worker failed",
                    crud::handle_update_table_schema,
                )
                .await
            }
            R::TablesDescribe => {
                self.read_role(
                    TABLE_READ_ROLES,
                    "table describe worker failed",
                    crud::handle_describe_table,
                )
                .await
            }
            R::TablesList => table_api::handle_list_tables(&self.state.consensus, self.req).await,
            R::TablesDelete => {
                self.write(
                    TABLE_MUTATE_ROLES,
                    "table delete worker failed",
                    crud::handle_delete_table,
                )
                .await
            }
            R::TablesDirectory => {
                self.read_role(
                    TABLE_READ_ROLES,
                    "table directory worker failed",
                    crud::handle_table_directory,
                )
                .await
            }
            R::TablesSplit => {
                self.write(
                    TABLE_ADMIN_ROLES,
                    "table split worker failed",
                    |c, p, b: SplitPartitionRequest| match execute_split_partition(c, &p, b) {
                        Ok(reply) => ok_json(&reply),
                        Err(err) => propose_error_response(err),
                    },
                )
                .await
            }
            R::TablesCompact => {
                self.read_role(
                    TABLE_ADMIN_ROLES,
                    "table compact worker failed",
                    crud::handle_compact_vectors,
                )
                .await
            }
            R::TablesPlatformEnsure => {
                self.write(
                    platform_ids::PLATFORM_TABLE_ID_ROLES,
                    "platform table ensure worker failed",
                    platform_ids::handle_ensure_platform_table,
                )
                .await
            }
            R::TablesPlatformAdopt => {
                self.write(
                    platform_ids::PLATFORM_TABLE_ID_ROLES,
                    "platform table adopt worker failed",
                    platform_ids::handle_adopt_platform_tables,
                )
                .await
            }
            R::TablesBoundRagCreate => {
                self.write(
                    generations::GENERATION_OWNER_ROLES,
                    "bound generation create failed",
                    generations::create_bound,
                )
                .await
            }
            R::TablesBoundRagDrop => {
                self.write(
                    generations::GENERATION_OWNER_ROLES,
                    "bound generation drop failed",
                    generations::drop_bound,
                )
                .await
            }
            R::TablesGenerationCreate => {
                self.write(
                    generations::GENERATION_OWNER_ROLES,
                    "table generation create worker failed",
                    generations::handle_create_generation_table,
                )
                .await
            }
            R::TablesGenerationSwap => {
                self.write(
                    generations::GENERATION_OWNER_ROLES,
                    "table generation swap worker failed",
                    generations::handle_swap_table_generation,
                )
                .await
            }
            R::TablesGenerationDrop => {
                self.write(
                    generations::GENERATION_OWNER_ROLES,
                    "table generation drop worker failed",
                    generations::handle_drop_generation_table,
                )
                .await
            }

            // Ops events & hooks (9)
            R::EventsOutbox => lifecycle::handle_outbox(&self.state.consensus, self.req).await,
            R::EventsIngest => {
                self.write(
                    OPS_EVENT_INGEST_ROLES,
                    "ingest event worker failed",
                    mutations::handle_ingest_outbox_event,
                )
                .await
            }
            R::EventsReplay => {
                lifecycle::handle_replay_outbox(&self.state.consensus, self.req).await
            }
            R::HooksList => {
                self.ops_read(OPS_ADMIN_ROLES, |c| json_result(c.store().list_hooks()))
                    .await
            }
            R::HooksUpsert => {
                self.write(
                    OPS_ADMIN_ROLES,
                    "hook upsert worker failed",
                    mutations::handle_upsert_hook,
                )
                .await
            }
            R::HooksDelete => {
                self.write(
                    OPS_ADMIN_ROLES,
                    "hook delete worker failed",
                    mutations::handle_delete_hook,
                )
                .await
            }
            R::HooksDlqList => {
                lifecycle::handle_list_hook_dlq(&self.state.consensus, self.req).await
            }
            R::HooksDlqReplay => {
                lifecycle::handle_replay_hook_dlq(&self.state.consensus, self.req).await
            }
            R::HooksTest => lifecycle::handle_test_hook(&self.state.consensus, self.req).await,

            // Ops diagnostics, policies & auth (17)
            R::OpsTelemetry => limits::handle_telemetry(&self.state.consensus, self.req).await,
            R::OpsDoctor => {
                self.ops_read_blocking(OPS_ADMIN_ROLES, "doctor worker failed", |c| {
                    json_result(ops_svc::build_doctor_report(c))
                })
                .await
            }
            R::OpsPreflight => {
                self.ops_read_blocking(OPS_ADMIN_ROLES, "preflight worker failed", |c| {
                    json_result(ops_svc::build_preflight_report(c))
                })
                .await
            }
            R::OpsTopologyPlan => {
                self.ops_read(OPS_READ_ROLES, |c| {
                    json_result(ops_svc::build_topology_plan(c))
                })
                .await
            }
            R::OpsUpgradePlan => limits::handle_upgrade_plan(&self.state.consensus, self.req).await,
            R::OpsUpgradeVerify => {
                limits::handle_upgrade_verify(&self.state.consensus, self.req).await
            }
            R::OpsRuntimeLimits => {
                self.ops_read(OPS_READ_ROLES, |c| ok_json(&c.store().runtime_limits()))
                    .await
            }
            R::OpsQuotasUpsert => {
                self.write(
                    OPS_ADMIN_ROLES,
                    "quota upsert worker failed",
                    mutations::handle_upsert_quota,
                )
                .await
            }
            R::OpsQuotasList => {
                self.ops_read(OPS_READ_ROLES, |c| {
                    json_arcs_result(c.store().list_tenant_quotas())
                })
                .await
            }
            R::OpsIlmUpsert => {
                self.write(
                    OPS_ADMIN_ROLES,
                    "ilm upsert worker failed",
                    mutations::handle_upsert_ilm,
                )
                .await
            }
            R::OpsIlmList => {
                self.ops_read(OPS_READ_ROLES, |c| {
                    json_arcs_result(c.store().list_ilm_policies())
                })
                .await
            }
            R::OpsBackupsScheduleUpsert => {
                self.write(
                    OPS_ADMIN_ROLES,
                    "backup schedule upsert worker failed",
                    mutations::handle_upsert_schedule,
                )
                .await
            }
            R::OpsBackupsScheduleList => {
                self.ops_read(OPS_READ_ROLES, |c| {
                    json_arcs_result(c.store().list_snapshot_schedules())
                })
                .await
            }
            R::OpsAuthGet => {
                self.ops_read(OPS_ADMIN_ROLES, |c| {
                    ok_json(&c.store().external_auth_config())
                })
                .await
            }
            R::OpsAuthRuntime => {
                self.ops_read(OPS_CONSOLE_ONLY_ROLES, |c| {
                    ok_json(&c.store().external_auth_runtime_config())
                })
                .await
            }
            R::OpsAuthUpsert => {
                self.write(
                    OPS_ADMIN_ROLES,
                    "external auth upsert worker failed",
                    mutations::handle_upsert_external_auth,
                )
                .await
            }
            R::OpsAuthScimRotate => {
                self.write(
                    OPS_ADMIN_ROLES,
                    "scim token rotate worker failed",
                    |c, p, _: serde_json::Value| mutations::handle_rotate_scim_token(c, p),
                )
                .await
            }

            // Ops shield (7)
            R::OpsShieldStatus => {
                shield::handle_shield_status(&self.state.consensus, self.req).await
            }
            R::OpsShieldPolicy => {
                self.shield(
                    "shield policy worker failed",
                    shield::no_pre_validation,
                    |s, b: ShieldPolicyUpdate| shield::map_shield_result(s.update_policy(b)),
                )
                .await
            }
            R::OpsShieldWormSeal => {
                self.shield(
                    "shield worm seal worker failed",
                    shield::no_pre_validation,
                    |s, b: SealWormRequest| shield::map_shield_result(s.seal_worm_snapshot(&b)),
                )
                .await
            }
            R::OpsShieldWormRestore => {
                self.shield(
                    "shield worm restore worker failed",
                    shield::no_pre_validation,
                    |s, b: RestoreWormRequest| {
                        shield::map_shield_result(s.restore_worm_snapshot(&b))
                    },
                )
                .await
            }
            R::OpsShieldWormDelete => {
                self.shield(
                    "shield worm delete worker failed",
                    DeleteWormRequest::validate,
                    |s, b: DeleteWormRequest| match s.delete_worm_lock(&b.lock_id) {
                        Ok(lock) => ok_json(&lock),
                        Err(err) => shield::map_delete_worm_error(err),
                    },
                )
                .await
            }
            R::OpsShieldQuarantine => {
                self.shield(
                    "shield quarantine worker failed",
                    shield::no_pre_validation,
                    |s, b: QuarantineRequest| shield::map_shield_result(s.quarantine_principal(&b)),
                )
                .await
            }
            R::OpsShieldUnquarantine => {
                self.shield(
                    "shield unquarantine worker failed",
                    UnquarantineRequest::validate,
                    |s, b: UnquarantineRequest| {
                        shield::map_shield_result(s.unquarantine_principal(&b.principal_id))
                    },
                )
                .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ca::CaRootRecord,
        config::{
            ControllerConfig, DEFAULT_FAILOVER_CHECK_INTERVAL_MS, DEFAULT_FAILOVER_GRACE_MS,
            DEFAULT_STATE_CAPACITY_BYTES,
        },
        election_timing::{
            DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS,
            DEFAULT_HEARTBEAT_INTERVAL_MS,
        },
        store::{ControllerCommand, ControllerStore},
    };
    use contracts::{
        controller::{IssuedJoinToken, derive_join_token_id},
        replication::{ReplicaGroupId, ReplicaId},
    };
    use pki::LeafCertIdentity;
    use std::net::{Ipv4Addr, SocketAddr};
    use tempfile::{TempDir, tempdir};
    use zeroize::Zeroizing;

    fn test_consensus_with_ca(
        cluster_id: &str,
        group_seed: u8,
        next_serial: u64,
    ) -> (
        TempDir,
        Arc<ConsensusEngine>,
        CaRootRecord,
        pki::CaAuthority,
        u64,
    ) {
        let dir = tempdir().unwrap();
        let (gid, rid) = (ReplicaGroupId([group_seed; 16]), ReplicaId([1; 16]));
        let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
        let cfg = ControllerConfig {
            cluster_id: cluster_id.into(),
            group_id: gid,
            replica_id: rid,
            node_id: "ctrl-1".into(),
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 7443)),
            advertise_addr: "https://127.0.0.1:7443".into(),
            metrics_bind: None,
            state_dir: dir.path().to_path_buf(),
            peers: vec![],
            cert_dns_names: vec![],
            cert_ip_addrs: vec![],
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
            election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
            failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
            failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
            state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
            allow_loopback_hooks: false,
        };
        let eng = ConsensusEngine::new(cfg, store, vec![], vec![], Zeroizing::new(vec![])).unwrap();
        let now_s = pki::now_secs();
        let (ca_mat, ca_auth) = pki::CaAuthority::generate(cluster_id, now_s).unwrap();
        let ca_root = CaRootRecord {
            cluster_id: ca_mat.cluster_id,
            root_cert_pem: ca_mat.cert_pem,
            root_key_pkcs8_der: ca_mat.key_pkcs8_der.to_vec(),
            ski: ca_mat.ski,
            ca_sha256_pin: ca_mat.sha256_pin,
            next_serial,
        };
        eng.propose(ControllerCommand::InitCa {
            root: Box::new(ca_root.clone()),
        })
        .unwrap();
        (dir, eng, ca_root, ca_auth, now_s)
    }

    #[tokio::test]
    async fn api_request_id_dedup_caches_admin_reply_and_prevents_duplicate_join_tokens() {
        let (_dir, eng, _ca_root, ca_auth, _now_s) =
            test_consensus_with_ca("api-dedup-test", 44, 1);
        let handler = build_handler(Arc::clone(&eng));
        let peer = Some(
            pki::test_support::peer_identity(Some(&ca_auth), PeerRole::CliAdmin, "cli-1").unwrap(),
        );

        let mut admin_val = serde_json::to_value(&AdminOpRequest {
            on_behalf_of: "cli-1".into(),
            confirmation_digest: "0000000000000000000000000000000000000000000000000000000000000000"
                .into(),
            op: contracts::controller::AdminOpKind::AdjustScrubIops {
                target_node_id: "node-1".into(),
                iops_limit: 500,
            },
        })
        .unwrap();
        admin_val
            .as_object_mut()
            .unwrap()
            .insert("request_id".into(), serde_json::json!("admin-req-1"));
        let admin_body = serde_json::to_vec(&admin_val).unwrap();
        let r1 = handler(ControllerHttpRequest {
            path: ControllerRoute::AdminExecute.path().into(),
            content_type: "application/json".into(),
            body: admin_body.clone(),
            peer: peer.clone(),
            remote_addr: None,
        })
        .await;
        assert_eq!(r1.status, 200);
        let r2 = handler(ControllerHttpRequest {
            path: ControllerRoute::AdminExecute.path().into(),
            content_type: "application/json".into(),
            body: admin_body,
            peer: peer.clone(),
            remote_addr: None,
        })
        .await;
        assert_eq!(r2.status, 200);
        assert_eq!(r2.body, r1.body);
        assert_eq!(eng.store().list_audit(0, 32).unwrap().0.len(), 1);

        let tok_body = serde_json::to_vec(&serde_json::json!({
            "role": "agent",
            "node_hint": "agent-1",
            "ttl_secs": 3600,
            "max_uses": 1,
            "request_id": "tok-req-1"
        }))
        .unwrap();
        let t1 = handler(ControllerHttpRequest {
            path: ControllerRoute::TokensIssue.path().into(),
            content_type: "application/json".into(),
            body: tok_body.clone(),
            peer: peer.clone(),
            remote_addr: None,
        })
        .await;
        assert_eq!(t1.status, 200);
        let issued: IssuedJoinToken = serde_json::from_slice(&t1.body).unwrap();
        assert_eq!(
            issued.summary.token_id,
            derive_join_token_id("tok-req-1").unwrap()
        );

        let t2 = handler(ControllerHttpRequest {
            path: ControllerRoute::TokensIssue.path().into(),
            content_type: "application/json".into(),
            body: tok_body,
            peer,
            remote_addr: None,
        })
        .await;
        assert_eq!(t2.status, 409);
        assert_eq!(eng.store().list_join_tokens().unwrap().len(), 1);
        assert_eq!(eng.store().list_audit(0, 32).unwrap().0.len(), 2);

        eng.shutdown();
    }

    #[tokio::test]
    async fn cli_admin_only_cert_ops_and_cli_admin_token_issuance_guards() {
        let (_dir, eng, ca_root, ca_auth, now_s) =
            test_consensus_with_ca("api-rbac-cert-test", 45, 2);

        let kp = pki::generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
        let (_, target_rec) = crate::ca::sign_workload_leaf(
            &ca_root,
            &pki::LeafCertSpec {
                serial: 2,
                role: PeerRole::Agent,
                node_id: "agent-target",
                dns_names: &[],
                ip_addrs: &[],
                pubkey_sec1: &kp.pubkey_sec1,
                ttl_secs: pki::LEAF_CERT_TTL_SECS,
                now_unix_secs: now_s,
            },
        )
        .unwrap();
        eng.propose(ControllerCommand::RenewCert {
            cert_record: Box::new(target_rec.clone()),
            source_cert: None,
            audit: Box::new(crate::audit::AuditInput {
                timestamp_ms: now_s * 1_000,
                actor: "agent-target".into(),
                actor_role: PeerRole::Agent,
                action: "cert_enroll".into(),
                target: "agent:agent-target".into(),
                confirmation_digest: None,
                outcome: "ok".into(),
                detail: "serial=2".into(),
            }),
        })
        .unwrap();

        let handler = build_handler(Arc::clone(&eng));
        let mk_peer = |role: PeerRole, node_id: &str| {
            pki::test_support::peer_identity(Some(&ca_auth), role, node_id).unwrap()
        };
        let post =
            |peer: Option<LeafCertIdentity>, route: ControllerRoute, body: serde_json::Value| {
                let h = Arc::clone(&handler);
                async move {
                    h(ControllerHttpRequest {
                        path: route.path().into(),
                        content_type: "application/json".into(),
                        body: serde_json::to_vec(&body).unwrap(),
                        peer,
                        remote_addr: None,
                    })
                    .await
                }
            };

        let revoke_payload = serde_json::json!({
            "issuer_ca_sha256_pin": model::hex::encode(&ca_root.ca_sha256_pin),
            "serial": target_rec.serial,
            "role": "agent",
            "node_id": target_rec.node_id,
            "fingerprint": model::hex::encode(&target_rec.fingerprint),
            "reason": "unauthorized test",
        });

        let audit_before = eng.store().raft_meta().audit_head_seq;

        assert_eq!(
            post(None, ControllerRoute::CertsList, serde_json::json!({}))
                .await
                .status,
            401
        );
        assert_eq!(
            post(None, ControllerRoute::CertsRevoke, revoke_payload.clone())
                .await
                .status,
            401
        );
        for role in [
            PeerRole::Controller,
            PeerRole::Console,
            PeerRole::Autopilot,
            PeerRole::Agent,
            PeerRole::GatewayS3,
        ] {
            let p = mk_peer(role, "non-cli-caller");
            assert_eq!(
                post(
                    Some(p.clone()),
                    ControllerRoute::CertsList,
                    serde_json::json!({})
                )
                .await
                .status,
                403,
                "role {role:?} must be denied /v1/ctrl/certs/list"
            );
            assert_eq!(
                post(
                    Some(p),
                    ControllerRoute::CertsRevoke,
                    revoke_payload.clone()
                )
                .await
                .status,
                403,
                "role {role:?} must be denied /v1/ctrl/certs/revoke"
            );
        }
        assert!(
            !eng.store()
                .get_issued_cert(target_rec.serial)
                .unwrap()
                .unwrap()
                .revoked
        );
        assert_eq!(eng.store().raft_meta().audit_head_seq, audit_before);

        let cli_peer = mk_peer(PeerRole::CliAdmin, "ops-cli");
        let ctrl_peer = mk_peer(PeerRole::Controller, "ctrl-1");
        let console_peer = mk_peer(PeerRole::Console, "console-1");

        let cli_tok_body = serde_json::json!({
            "role": "cli_admin",
            "node_hint": "ops-2",
            "ttl_secs": 300,
            "max_uses": 1,
            "request_id": "cli-direct-rid-1"
        });
        assert_eq!(
            post(
                Some(cli_peer.clone()),
                ControllerRoute::TokensIssue,
                cli_tok_body.clone()
            )
            .await
            .status,
            200
        );

        let cli_admin_exec_body = serde_json::json!({
            "on_behalf_of": "bootstrap-admin",
            "confirmation_digest": "0000000000000000000000000000000000000000000000000000000000000000",
            "request_id": "cli-admin-exec-rid-1",
            "op": {
                "kind": "issue_join_token",
                "role": "cli_admin",
                "node_hint": "ops-3",
                "ttl_secs": 300,
                "max_uses": 1
            }
        });
        assert_eq!(
            post(
                Some(cli_peer.clone()),
                ControllerRoute::AdminExecute,
                cli_admin_exec_body.clone()
            )
            .await
            .status,
            200
        );

        let tokens_after_cli = eng.store().list_join_tokens().unwrap().len();
        let audit_after_cli = eng.store().raft_meta().audit_head_seq;
        assert_eq!(tokens_after_cli, 2);

        for denied_peer in [&ctrl_peer, &console_peer] {
            for rid in ["fresh-denied-rid", "cli-direct-rid-1"] {
                let body = serde_json::json!({
                    "role": "cli_admin",
                    "node_hint": "ops-2",
                    "ttl_secs": 300,
                    "max_uses": 1,
                    "request_id": rid
                });
                assert_eq!(
                    post(
                        Some(denied_peer.clone()),
                        ControllerRoute::TokensIssue,
                        body
                    )
                    .await
                    .status,
                    403
                );
            }
            for rid in ["fresh-admin-denied-rid", "cli-admin-exec-rid-1"] {
                let mut body = cli_admin_exec_body.clone();
                body["request_id"] = serde_json::json!(rid);
                assert_eq!(
                    post(
                        Some(denied_peer.clone()),
                        ControllerRoute::AdminExecute,
                        body
                    )
                    .await
                    .status,
                    403
                );
            }
        }
        assert_eq!(
            eng.store().list_join_tokens().unwrap().len(),
            tokens_after_cli
        );
        assert_eq!(eng.store().raft_meta().audit_head_seq, audit_after_cli);

        for (i, caller) in [&ctrl_peer, &console_peer].into_iter().enumerate() {
            assert_eq!(
                post(
                    Some(caller.clone()),
                    ControllerRoute::TokensIssue,
                    serde_json::json!({
                        "role": "agent",
                        "node_hint": format!("agent-ok-direct-{i}"),
                        "ttl_secs": 300,
                        "max_uses": 1
                    }),
                )
                .await
                .status,
                200
            );
            assert_eq!(
                post(
                    Some(caller.clone()),
                    ControllerRoute::AdminExecute,
                    serde_json::json!({
                        "on_behalf_of": "operator",
                        "confirmation_digest": "1111111111111111111111111111111111111111111111111111111111111111",
                        "op": {
                            "kind": "issue_join_token",
                            "role": "gateway_s3",
                            "node_hint": format!("gw-ok-exec-{i}"),
                            "ttl_secs": 300,
                            "max_uses": 1
                        }
                    }),
                )
                .await
                .status,
                200
            );
        }
        assert_eq!(
            eng.store().list_join_tokens().unwrap().len(),
            tokens_after_cli + 4
        );

        let list_resp = post(
            Some(cli_peer.clone()),
            ControllerRoute::CertsList,
            serde_json::json!({}),
        )
        .await;
        assert_eq!(list_resp.status, 200);
        let mut revoke_with_rid = revoke_payload.clone();
        revoke_with_rid["request_id"] = serde_json::json!("cert-rev-dedup-1");
        let rev1 = post(
            Some(cli_peer.clone()),
            ControllerRoute::CertsRevoke,
            revoke_with_rid.clone(),
        )
        .await;
        assert_eq!(rev1.status, 200);
        let rev1_parsed: contracts::controller::RevokeCertReply =
            serde_json::from_slice(&rev1.body).unwrap();
        assert_eq!(
            rev1_parsed.status,
            contracts::controller::RevokeCertStatus::Revoked
        );
        assert!(rev1_parsed.audit_seq.is_some());

        let rev_replay = post(
            Some(cli_peer.clone()),
            ControllerRoute::CertsRevoke,
            revoke_with_rid,
        )
        .await;
        assert_eq!(rev_replay.status, 200);
        assert_eq!(rev_replay.body, rev1.body);

        let rev2 = post(Some(cli_peer), ControllerRoute::CertsRevoke, revoke_payload).await;
        assert_eq!(rev2.status, 200);
        let rev2_parsed: contracts::controller::RevokeCertReply =
            serde_json::from_slice(&rev2.body).unwrap();
        assert_eq!(
            rev2_parsed.status,
            contracts::controller::RevokeCertStatus::AlreadyRevoked
        );
        assert!(rev2_parsed.audit_seq.is_none());

        eng.shutdown();
    }
}
