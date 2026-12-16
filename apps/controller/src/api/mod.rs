//! HTTP/1.1 JSON-over-mTLS `:7443` router for `gamja-controller`.
//!
//! Routes:
//! - `/v1/ctrl/enroll` (public TLS + join token + PoP -> quorum commit)
//! - `/v1/ctrl/renew` (mTLS -> PoP -> quorum commit)
//! - `/v1/ctrl/watch-delta` (mTLS binary incremental topology long-poll up to 15s)
//! - `/v1/ctrl/heartbeat` (mTLS `Agent|Controller` -> quorum commit)
//! - `/v1/ctrl/cluster/snapshot` (mTLS -> `ClusterSnapshot`)
//! - `/v1/ctrl/tokens/{issue,list,revoke}` (mTLS `Controller|Console|CliAdmin`; `CliAdmin` token issuance requires `CliAdmin`)
//! - `/v1/ctrl/certs/{list,revoke}` (mTLS `CliAdmin` ONLY)
//! - `/v1/ctrl/audit` (mTLS `Controller|Console|CliAdmin`, read-only immutable)
//! - `/v1/ctrl/admin/execute` (mTLS `Controller|Console|CliAdmin` -> audited admin proxy)
//! - `/v1/ctrl/consensus/{vote,heartbeat}` (mTLS `Controller` ONLY)

mod discovery;
pub(crate) mod guarded_op;
mod heartbeat;
mod heartbeat_state;
mod response;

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
    planes::EphemeralControlPlane,
    store::PeerCertCheck,
    svc::autopilot,
    tree,
};
use contracts::{
    controller::{
        AdminOpRequest, AuditListRequest, ConsensusHeartbeat, DrainNodeRequest, EnrollK8sRequest,
        EnrollRequest, ForceRecoverRequest, IssuedCertListRequest, JoinTokenSpec,
        MAX_FULL_RESYNC_RECORDS, NodeDescriptor, PeerRole, PlacementPolicyRecord, ReadIndexRequest,
        RenewRequest, RevokeCertRequest, RevokeJoinTokenRequest, VoteRequest, binary_codec,
    },
    replication::{QuorumReplica, ReplicaId, ReplicatedBatch},
};
use model::cache::ShardedCache;
use parking_lot::Mutex;
use std::sync::Arc;
use transport::{
    ControllerHandler, ControllerHttpRequest, ControllerHttpResponse,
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

/// Build the async [`ControllerHandler`] mounted on `:7443`.
pub fn build_handler(consensus: Arc<ConsensusEngine>) -> Arc<ControllerHandler> {
    let ephemeral = Arc::clone(consensus.ephemeral());
    let k8s_enroll = K8sEnrollConfig::load_for_state_dir(&consensus.config().state_dir);
    let state = Arc::new(ApiState {
        consensus,
        ephemeral,
        k8s_enroll,
        ca_sign_lock: Mutex::new(()),
        descriptor_cache: ShardedCache::new(MAX_FULL_RESYNC_RECORDS),
    });
    Arc::new(move |req: ControllerHttpRequest| {
        let state = state.clone();
        Box::pin(async move { handle_request(state, req).await })
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RevocationGate {
    /// Unauthenticated enrollment routes (`/v1/ctrl/enroll`, `/v1/ctrl/enroll-k8s`).
    Skip,
    /// Raft consensus RPCs: verify against the local store only so Raft replication and
    /// heartbeats are never blocked by linearizable read admission.
    LocalOnly,
    /// Leader-only write routes: verify local cert state and quorum-backed leadership with a
    /// committed term barrier, without consuming a linearizable read permit so read load
    /// cannot starve leader writes.
    LeaderWrite,
    /// Read routes (leader or follower): confirm linearizable Raft freshness before verifying
    /// certificate revocation state against `ISSUED_CERTS_TABLE`.
    LinearizableRead,
}

fn revocation_gate_for_path(raw_path: &str) -> RevocationGate {
    let path = raw_path
        .split_once('?')
        .map_or(raw_path, |(prefix, _)| prefix);
    match path {
        "/v1/ctrl/enroll" | "/v1/ctrl/enroll-k8s" => RevocationGate::Skip,
        "/v1/ctrl/consensus/vote"
        | "/v1/ctrl/consensus/heartbeat"
        | "/v1/ctrl/consensus/read-index"
        | "/v1/ctrl/consensus/replicate" => RevocationGate::LocalOnly,
        "/v1/ctrl/renew"
        | "/v1/ctrl/tokens/issue"
        | "/v1/ctrl/tokens/revoke"
        | "/v1/ctrl/certs/revoke"
        | "/v1/ctrl/promotion-audit"
        | "/v1/ctrl/drain"
        | "/v1/ctrl/placement-policy"
        | "/v1/ctrl/placement-policy/erasure"
        | "/v1/ctrl/heartbeat"
        | "/v1/ctrl/admin/force-recover"
        | "/v1/ctrl/admin/execute"
        | transport::control::TABLE_PUBLICATION_PATH
        | "/v1/ctrl/tables/create"
        | "/v1/ctrl/tables/update"
        | "/v1/ctrl/tables/delete"
        | "/v1/ctrl/tables/split"
        | "/v1/ctrl/tables/compact"
        | transport::ENSURE_PLATFORM_TABLE_PATH
        | transport::ADOPT_PLATFORM_TABLES_PATH
        | transport::CREATE_BOUND_RAG_PATH
        | transport::DROP_BOUND_RAG_PATH
        | transport::CREATE_GENERATION_TABLE_PATH
        | transport::SWAP_TABLE_GENERATION_PATH
        | transport::DROP_GENERATION_TABLE_PATH
        | contracts::events::OUTBOX_INGEST_PATH
        | "/v1/ctrl/hooks/upsert"
        | "/v1/ctrl/hooks/delete"
        | "/v1/ctrl/hooks/dlq/replay"
        | "/v1/ctrl/hooks/test"
        | "/v1/ctrl/ops/quotas/upsert"
        | "/v1/ctrl/ops/ilm/upsert"
        | "/v1/ctrl/ops/backups/schedule/upsert"
        | "/v1/ctrl/ops/auth/upsert"
        | "/v1/ctrl/ops/auth/scim/rotate"
        | "/v1/ctrl/ops/shield/policy"
        | "/v1/ctrl/ops/shield/worm/seal"
        | "/v1/ctrl/ops/shield/worm/restore"
        | "/v1/ctrl/ops/shield/worm/delete"
        | "/v1/ctrl/ops/shield/quarantine"
        | "/v1/ctrl/ops/shield/unquarantine" => RevocationGate::LeaderWrite,
        _ => RevocationGate::LinearizableRead,
    }
}

pub(crate) async fn enforce_peer_cert_revocation(
    consensus: &Arc<ConsensusEngine>,
    peer: Option<&pki::PeerPrincipal>,
    peer_cert: Option<&pki::LeafCertIdentity>,
    gate: RevocationGate,
) -> std::result::Result<(), ControllerHttpResponse> {
    if gate == RevocationGate::Skip {
        return Ok(());
    }
    let Some(peer) = peer else {
        return Ok(());
    };
    check_peer_cert_local(consensus, peer, peer_cert)?;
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
            check_peer_cert_local(consensus, peer, peer_cert)?;
        }
        RevocationGate::LinearizableRead => {
            if let Err(err) = consensus
                .require_read_async(ReadConsistency::Linearizable)
                .await
            {
                return Err(propose_error_response(err));
            }
            check_peer_cert_local(consensus, peer, peer_cert)?;
        }
    }
    Ok(())
}

fn check_peer_cert_local(
    consensus: &ConsensusEngine,
    peer: &pki::PeerPrincipal,
    peer_cert: Option<&pki::LeafCertIdentity>,
) -> std::result::Result<(), ControllerHttpResponse> {
    match consensus.store().check_peer_cert(peer, peer_cert) {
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
    let gate = revocation_gate_for_path(&req.path);
    if let Err(resp) = enforce_peer_cert_revocation(
        &state.consensus,
        req.peer.as_ref(),
        req.peer_cert.as_ref(),
        gate,
    )
    .await
    {
        return resp;
    }

    match req.path.as_str() {
        "/v1/ctrl/consensus/vote"
        | "/v1/ctrl/consensus/heartbeat"
        | "/v1/ctrl/consensus/read-index"
        | "/v1/ctrl/consensus/replicate" => handle_consensus_route(state, req).await,

        "/v1/ctrl/enroll"
        | "/v1/ctrl/enroll-k8s"
        | "/v1/ctrl/renew"
        | "/v1/ctrl/tokens/issue"
        | "/v1/ctrl/tokens/list"
        | "/v1/ctrl/tokens/revoke"
        | "/v1/ctrl/certs/list"
        | "/v1/ctrl/certs/revoke"
        | "/v1/ctrl/audit" => handle_pki_and_audit_route(state, req).await,

        "/v1/ctrl/watch-delta" | "/v1/ctrl/cluster/snapshot" => {
            handle_discovery_route(state, req).await
        }

        "/v1/ctrl/tree-position"
        | "/v1/ctrl/liveness-delta"
        | "/v1/ctrl/promotion-audit"
        | "/v1/ctrl/drain"
        | "/v1/ctrl/placement-policy"
        | "/v1/ctrl/placement-policy/erasure"
        | "/v1/ctrl/placement-policy/get"
        | "/v1/ctrl/erasure-status"
        | "/v1/ctrl/events"
        | "/v1/ctrl/heartbeat"
        | "/v1/ctrl/admin/force-recover" => handle_topology_and_autopilot_route(state, req).await,

        "/v1/ctrl/admin/execute" => handle_admin_execute_route(state, req).await,

        path if path.starts_with("/v1/ctrl/tables/") => {
            crate::table_api::handle_request(&state.consensus, req).await
        }
        path if is_ops_route(path) => crate::ops_api::handle_request(&state.consensus, req).await,
        _ => error_json(404, "unknown controller API path"),
    }
}

fn is_ops_route(path: &str) -> bool {
    path.starts_with("/v1/ctrl/events/")
        || path.starts_with("/v1/ctrl/hooks/")
        || path.starts_with("/v1/ctrl/ops/")
}

async fn dispatch_roles_only<F>(
    req: ControllerHttpRequest,
    allowed_roles: &[PeerRole],
    worker_label: &'static str,
    handler: F,
) -> ControllerHttpResponse
where
    F: FnOnce() -> ControllerHttpResponse + Send + 'static,
{
    if let Err(resp) = require_roles(req.peer.as_ref(), allowed_roles) {
        return resp;
    }
    run_blocking(worker_label, handler).await
}

async fn handle_consensus_route(
    state: Arc<ApiState>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match req.path.as_str() {
        "/v1/ctrl/consensus/vote" => {
            let consensus = Arc::clone(&state.consensus);
            dispatch_consensus_with_roles(
                &state.consensus,
                req,
                &[PeerRole::Controller],
                "consensus vote worker failed",
                move |_, body: VoteRequest| match consensus.handle_vote(body) {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => error_response(err),
                },
            )
            .await
        }
        "/v1/ctrl/consensus/heartbeat" => {
            let consensus = Arc::clone(&state.consensus);
            dispatch_consensus_with_roles(
                &state.consensus,
                req,
                &[PeerRole::Controller],
                "consensus heartbeat worker failed",
                move |_, body: ConsensusHeartbeat| match consensus.handle_heartbeat(body) {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => error_response(err),
                },
            )
            .await
        }
        "/v1/ctrl/consensus/read-index" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), &[PeerRole::Controller]) {
                return resp;
            }
            let body: ReadIndexRequest = match transport::http_json::parse_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            match state.consensus.handle_read_index_async(body).await {
                Ok(reply) => ok_json(&reply),
                Err(err) => propose_error_response(err),
            }
        }
        "/v1/ctrl/consensus/replicate" => {
            let consensus = Arc::clone(&state.consensus);
            dispatch_consensus_with_roles(
                &state.consensus,
                req,
                &[PeerRole::Controller],
                "consensus replicate worker failed",
                move |_, body: ReplicatedBatch| match consensus.replicate_batch(&body) {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => error_response(err),
                },
            )
            .await
        }
        _ => error_json(404, "unknown controller API path"),
    }
}

async fn handle_pki_and_audit_route(
    state: Arc<ApiState>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match req.path.as_str() {
        "/v1/ctrl/enroll" => {
            let body: EnrollRequest = match transport::http_json::parse_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            run_blocking("enroll worker failed", move || handle_enroll(&state, body)).await
        }
        "/v1/ctrl/enroll-k8s" => {
            let peer_ip = req.remote_addr.map(|addr| addr.ip());
            let body: EnrollK8sRequest = match transport::http_json::parse_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            run_blocking("enroll-k8s worker failed", move || {
                handle_enroll_k8s(&state, body, peer_ip)
            })
            .await
        }
        "/v1/ctrl/renew" => {
            let Some(peer) = req.peer else {
                return error_json(401, "mTLS SPIFFE peer certificate required");
            };
            let peer_cert = req.peer_cert;
            let body: RenewRequest = match transport::http_json::parse_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            run_blocking("renew worker failed", move || {
                handle_renew(&state, peer, peer_cert, body)
            })
            .await
        }
        "/v1/ctrl/tokens/issue" => {
            dispatch_with_roles_request_id(
                req,
                ADMIN_ROLES,
                "token issue worker failed",
                move |peer, body: JoinTokenSpec, rid| handle_issue_token(&state, peer, body, rid),
            )
            .await
        }
        "/v1/ctrl/tokens/list" => {
            dispatch_roles_only(req, ADMIN_ROLES, "token list worker failed", move || {
                handle_list_tokens(&state)
            })
            .await
        }
        "/v1/ctrl/tokens/revoke" => {
            dispatch_with_roles_request_id(
                req,
                ADMIN_ROLES,
                "token revoke worker failed",
                move |peer, body: RevokeJoinTokenRequest, rid| {
                    handle_revoke_token(&state, peer, body, rid)
                },
            )
            .await
        }
        "/v1/ctrl/certs/list" => {
            dispatch_optional_with_roles(
                req,
                PKI_CERT_ADMIN_ROLES,
                "cert list worker failed",
                move |_, body: IssuedCertListRequest| handle_list_certs(&state, body),
            )
            .await
        }
        "/v1/ctrl/certs/revoke" => {
            dispatch_with_roles_request_id(
                req,
                PKI_CERT_ADMIN_ROLES,
                "cert revoke worker failed",
                move |peer, body: RevokeCertRequest, rid| {
                    handle_revoke_cert(&state, peer, body, rid)
                },
            )
            .await
        }
        "/v1/ctrl/audit" => {
            dispatch_optional_with_roles(
                req,
                ADMIN_ROLES,
                "audit list worker failed",
                move |_, body: AuditListRequest| handle_list_audit(&state, body),
            )
            .await
        }
        _ => error_json(404, "unknown controller API path"),
    }
}

async fn handle_discovery_route(
    state: Arc<ApiState>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match req.path.as_str() {
        "/v1/ctrl/watch-delta" => {
            let Some(peer) = req.peer.clone() else {
                return error_json(401, "mTLS SPIFFE peer certificate required");
            };
            let peer_cert = req.peer_cert.clone();
            match parse_binary_body(&req, binary_codec::decode_watch_topology_delta_request) {
                Ok(body) => {
                    discovery::handle_watch_delta(
                        state,
                        peer,
                        peer_cert,
                        body,
                        req.content_type
                            .eq_ignore_ascii_case(contracts::controller::WATCH_BINARY_CONTENT_TYPE),
                    )
                    .await
                }
                Err(resp) => resp,
            }
        }
        "/v1/ctrl/cluster/snapshot" => {
            dispatch_roles_only(req, SNAPSHOT_ROLES, "snapshot worker failed", move || {
                discovery::handle_cluster_snapshot(&state)
            })
            .await
        }
        _ => error_json(404, "unknown controller API path"),
    }
}

async fn handle_topology_and_autopilot_route(
    state: Arc<ApiState>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match req.path.as_str() {
        "/v1/ctrl/tree-position" => {
            dispatch_optional_with_roles(
                req,
                READ_AND_AGENT_ROLES,
                "tree-position worker failed",
                move |peer, body: TreePositionRequest| {
                    tree::handle_tree_position(&state.consensus, &peer, body)
                },
            )
            .await
        }
        "/v1/ctrl/liveness-delta" => {
            dispatch_binary_with_roles(
                req,
                &[PeerRole::Agent],
                "liveness-delta worker failed",
                binary_codec::decode_liveness_delta_request,
                move |peer, body| tree::handle_liveness_delta(&state.consensus, &peer, body),
            )
            .await
        }
        "/v1/ctrl/promotion-audit" => {
            dispatch_with_roles(
                req,
                &[PeerRole::Agent, PeerRole::Controller],
                "promotion-audit worker failed",
                move |peer, body: PromotionAuditRequest| {
                    failover::handle_promotion_audit(&state.consensus, &peer, body)
                },
            )
            .await
        }
        "/v1/ctrl/drain" => {
            dispatch_with_roles(
                req,
                ADMIN_ROLES,
                "drain worker failed",
                move |peer, body: DrainNodeRequest| {
                    autopilot::handle_drain(&state.consensus, &peer, body)
                },
            )
            .await
        }
        "/v1/ctrl/placement-policy" => {
            dispatch_with_roles(
                req,
                ADMIN_ROLES,
                "placement-policy worker failed",
                move |peer, body: PlacementPolicyRecord| {
                    autopilot::handle_upsert_placement_policy(&state.consensus, &peer, body)
                },
            )
            .await
        }
        "/v1/ctrl/placement-policy/erasure" => {
            dispatch_with_roles(
                req,
                ADMIN_ROLES,
                "erasure policy worker failed",
                move |peer, body| {
                    autopilot::handle_update_erasure_policy(&state.consensus, &peer, body)
                },
            )
            .await
        }
        "/v1/ctrl/placement-policy/get" => {
            dispatch_optional_with_roles(
                req,
                READ_AND_AGENT_ROLES,
                "placement-policy get worker failed",
                move |_, body: PlacementPolicyGetRequest| {
                    autopilot::handle_get_placement_policy(&state.consensus, body)
                },
            )
            .await
        }
        "/v1/ctrl/erasure-status" => {
            dispatch_roles_only(
                req,
                READ_AND_AGENT_ROLES,
                "erasure-status worker failed",
                move || autopilot::handle_erasure_status(&state.consensus),
            )
            .await
        }
        "/v1/ctrl/events" => {
            dispatch_roles_only(req, ADMIN_ROLES, "events worker failed", move || {
                autopilot::handle_list_events(&state.consensus)
            })
            .await
        }
        "/v1/ctrl/heartbeat" => {
            dispatch_binary_with_roles(
                req,
                &[PeerRole::Agent],
                "heartbeat worker failed",
                binary_codec::decode_heartbeat_batch_request,
                move |peer, body| {
                    heartbeat::handle_agent_heartbeat_batch(&state, peer, body, |command| {
                        state.consensus.propose(command)
                    })
                },
            )
            .await
        }
        "/v1/ctrl/admin/force-recover" => {
            dispatch_with_roles(
                req,
                ADMIN_ROLES,
                "force-recover worker failed",
                move |peer, body: ForceRecoverRequest| match failover::execute_force_recover(
                    &state.consensus,
                    &peer,
                    body,
                ) {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => propose_error_response(err),
                },
            )
            .await
        }
        _ => error_json(404, "unknown controller API path"),
    }
}

async fn handle_admin_execute_route(
    state: Arc<ApiState>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_with_roles_request_id(
        req,
        ADMIN_ROLES,
        "admin execute worker failed",
        move |peer, body: AdminOpRequest, rid| match admin_proxy::execute_admin_op(
            &state.consensus,
            &peer,
            body,
            rid,
        ) {
            Ok(reply) => ok_json(&reply),
            Err(AdminExecuteError::Forbidden(msg)) => error_json(403, msg),
            Err(AdminExecuteError::Propose(err)) => propose_error_response(err),
        },
    )
    .await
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
    use pki::PeerPrincipal;
    use std::net::{Ipv4Addr, SocketAddr};
    use tempfile::tempdir;
    use zeroize::Zeroizing;

    #[tokio::test]
    async fn api_request_id_dedup_caches_admin_reply_and_prevents_duplicate_join_tokens() {
        let dir = tempdir().unwrap();
        let (gid, rid) = (ReplicaGroupId([44; 16]), ReplicaId([1; 16]));
        let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
        let cfg = ControllerConfig {
            cluster_id: "api-dedup-test".into(),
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
        eng.propose(ControllerCommand::InitCa {
            root: Box::new(CaRootRecord {
                cluster_id: "api-dedup-test".into(),
                root_cert_pem: "pem".into(),
                root_key_pkcs8_der: vec![1, 2, 3],
                ski: [4; 20],
                ca_sha256_pin: [5; 32],
                next_serial: 1,
            }),
        })
        .unwrap();

        let handler = build_handler(Arc::clone(&eng));
        let peer = Some(PeerPrincipal {
            fingerprint: [7; 16],
            role: PeerRole::CliAdmin,
            node_id: "cli-1".into(),
        });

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
            path: "/v1/ctrl/admin/execute".into(),
            content_type: "application/json".into(),
            body: admin_body.clone(),
            peer: peer.clone(),
            peer_cert: None,
            fingerprint: Some([7; 16]),
            remote_addr: None,
        })
        .await;
        assert_eq!(r1.status, 200);
        let r2 = handler(ControllerHttpRequest {
            path: "/v1/ctrl/admin/execute".into(),
            content_type: "application/json".into(),
            body: admin_body,
            peer: peer.clone(),
            peer_cert: None,
            fingerprint: Some([7; 16]),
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
            path: "/v1/ctrl/tokens/issue".into(),
            content_type: "application/json".into(),
            body: tok_body.clone(),
            peer: peer.clone(),
            peer_cert: None,
            fingerprint: Some([7; 16]),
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
            path: "/v1/ctrl/tokens/issue".into(),
            content_type: "application/json".into(),
            body: tok_body,
            peer,
            peer_cert: None,
            fingerprint: Some([7; 16]),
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
        let dir = tempdir().unwrap();
        let (gid, rid) = (ReplicaGroupId([45; 16]), ReplicaId([1; 16]));
        let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
        let cfg = ControllerConfig {
            cluster_id: "api-rbac-cert-test".into(),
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
        let (ca_mat, _) = pki::CaAuthority::generate("api-rbac-cert-test", now_s).unwrap();
        let ca_root = CaRootRecord {
            cluster_id: ca_mat.cluster_id.clone(),
            root_cert_pem: ca_mat.cert_pem.clone(),
            root_key_pkcs8_der: ca_mat.key_pkcs8_der.to_vec(),
            ski: ca_mat.ski,
            ca_sha256_pin: ca_mat.sha256_pin,
            next_serial: 2,
        };
        eng.propose(ControllerCommand::InitCa {
            root: Box::new(ca_root.clone()),
        })
        .unwrap();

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
        let mk_peer = |role: PeerRole, node_id: &str, fp: u8| PeerPrincipal {
            fingerprint: [fp; 16],
            role,
            node_id: node_id.into(),
        };
        let post = |peer: Option<PeerPrincipal>, path: &str, body: serde_json::Value| {
            let h = Arc::clone(&handler);
            let path = path.to_owned();
            async move {
                h(ControllerHttpRequest {
                    path,
                    content_type: "application/json".into(),
                    body: serde_json::to_vec(&body).unwrap(),
                    fingerprint: peer.as_ref().map(|p| p.fingerprint),
                    peer,
                    peer_cert: None,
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

        // Requirement A: every non-CliAdmin role (including Controller and Console) is denied
        // /v1/ctrl/certs/list and /v1/ctrl/certs/revoke with 403 and zero state or audit change.
        assert_eq!(
            post(None, "/v1/ctrl/certs/list", serde_json::json!({}))
                .await
                .status,
            401
        );
        assert_eq!(
            post(None, "/v1/ctrl/certs/revoke", revoke_payload.clone())
                .await
                .status,
            401
        );
        for (idx, role) in [
            PeerRole::Controller,
            PeerRole::Console,
            PeerRole::Autopilot,
            PeerRole::Agent,
            PeerRole::GatewayS3,
        ]
        .into_iter()
        .enumerate()
        {
            let p = mk_peer(role, "non-cli-caller", 10 + idx as u8);
            assert_eq!(
                post(
                    Some(p.clone()),
                    "/v1/ctrl/certs/list",
                    serde_json::json!({})
                )
                .await
                .status,
                403,
                "role {role:?} must be denied /v1/ctrl/certs/list"
            );
            assert_eq!(
                post(Some(p), "/v1/ctrl/certs/revoke", revoke_payload.clone())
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

        // Requirement B: CliAdmin succeeds issuing a CliAdmin token on BOTH paths (with request_id).
        let cli_peer = mk_peer(PeerRole::CliAdmin, "ops-cli", 1);
        let ctrl_peer = mk_peer(PeerRole::Controller, "ctrl-1", 2);
        let console_peer = mk_peer(PeerRole::Console, "console-1", 3);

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
                "/v1/ctrl/tokens/issue",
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
                "/v1/ctrl/admin/execute",
                cli_admin_exec_body.clone()
            )
            .await
            .status,
            200
        );

        let tokens_after_cli = eng.store().list_join_tokens().unwrap().len();
        let audit_after_cli = eng.store().raft_meta().audit_head_seq;
        assert_eq!(tokens_after_cli, 2);

        // Controller and Console are denied CliAdmin tokens on BOTH paths — both with fresh
        // request_id and when replaying CliAdmin's earlier request_id (and even with
        // on_behalf_of="bootstrap-admin" in the body).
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
                    post(Some(denied_peer.clone()), "/v1/ctrl/tokens/issue", body)
                        .await
                        .status,
                    403
                );
            }
            for rid in ["fresh-admin-denied-rid", "cli-admin-exec-rid-1"] {
                let mut body = cli_admin_exec_body.clone();
                body["request_id"] = serde_json::json!(rid);
                assert_eq!(
                    post(Some(denied_peer.clone()), "/v1/ctrl/admin/execute", body)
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

        // Controller and Console STILL issue non-CliAdmin tokens on BOTH paths.
        for (i, caller) in [&ctrl_peer, &console_peer].into_iter().enumerate() {
            assert_eq!(
                post(
                    Some(caller.clone()),
                    "/v1/ctrl/tokens/issue",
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
                    "/v1/ctrl/admin/execute",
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

        // CliAdmin succeeds on /v1/ctrl/certs/list and /v1/ctrl/certs/revoke (including dedup replay).
        let list_resp = post(
            Some(cli_peer.clone()),
            "/v1/ctrl/certs/list",
            serde_json::json!({}),
        )
        .await;
        assert_eq!(list_resp.status, 200);
        let mut revoke_with_rid = revoke_payload.clone();
        revoke_with_rid["request_id"] = serde_json::json!("cert-rev-dedup-1");
        let rev1 = post(
            Some(cli_peer.clone()),
            "/v1/ctrl/certs/revoke",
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

        // Exact request_id replay returns identical Revoked reply without a new audit entry.
        let rev_replay = post(
            Some(cli_peer.clone()),
            "/v1/ctrl/certs/revoke",
            revoke_with_rid,
        )
        .await;
        assert_eq!(rev_replay.status, 200);
        assert_eq!(rev_replay.body, rev1.body);

        // Fresh request without request_id returns AlreadyRevoked.
        let rev2 = post(Some(cli_peer), "/v1/ctrl/certs/revoke", revoke_payload).await;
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
