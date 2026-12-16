use super::{
    ApiState,
    response::{error_response, ok_json, propose_error_response, run_blocking},
};
use crate::consensus::ConsensusEngine;
use contracts::{
    controller::{
        AgentRecord, ControllerPeerStatus, ReplicaGroupRecord, WatchTopologyDeltaReply,
        WatchTopologyDeltaRequest,
    },
    replication::{AuthorityTerm, ReplicaId},
};
use pki::now_ms;
use serde::Serialize;
use std::{sync::Arc, time::Duration};
use transport::ControllerHttpResponse;

fn serialize_arc_slice<T: Serialize, S: serde::Serializer>(
    items: &&[Arc<T>],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut seq = serializer.serialize_seq(Some(items.len()))?;
    for item in *items {
        seq.serialize_element(item.as_ref())?;
    }
    seq.end()
}

#[derive(Serialize)]
struct ClusterSnapshotView<'a> {
    cluster_id: &'a str,
    revision: u64,
    term: AuthorityTerm,
    committed_order: u64,
    applied_order: u64,
    leader_id: ReplicaId,
    leader_addr: &'a str,
    quorum_size: usize,
    controllers: &'a [ControllerPeerStatus],
    #[serde(serialize_with = "serialize_arc_slice")]
    agents: &'a [Arc<AgentRecord>],
    #[serde(serialize_with = "serialize_arc_slice")]
    replica_groups: &'a [Arc<ReplicaGroupRecord>],
    ca_sha256_pin: &'a str,
    active_join_tokens: usize,
    issued_certs_count: usize,
    audit_head_seq: u64,
    audit_head_hash: &'a str,
    captured_at_ms: u64,
}

async fn wait_for_revision(consensus: &ConsensusEngine, since_revision: u64, wait_timeout_ms: u64) {
    let mut rx = consensus.subscribe_revision();
    let current = *rx.borrow();
    if wait_timeout_ms == 0 || current > since_revision {
        return;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_timeout_ms);
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let wait_slice = (deadline - now).min(Duration::from_millis(250));
        match tokio::time::timeout(wait_slice, rx.changed()).await {
            Ok(Ok(())) => {
                if *rx.borrow() > since_revision {
                    break;
                }
            }
            Ok(Err(_)) => break,
            Err(_) => {
                if !consensus.has_active_quorum() {
                    break;
                }
            }
        }
    }
}

pub(super) async fn handle_watch_delta(
    state: Arc<ApiState>,
    peer: pki::PeerPrincipal,
    peer_cert: Option<pki::LeafCertIdentity>,
    req: WatchTopologyDeltaRequest,
    include_features: bool,
) -> ControllerHttpResponse {
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    // Watch-delta converges by revision; a lease-window-old topology is acceptable.
    if let Err(err) = state
        .consensus
        .require_read(crate::consensus::ReadConsistency::Lease)
    {
        return propose_error_response(err);
    }
    if req.snapshot_cursor.is_none() {
        wait_for_revision(&state.consensus, req.since_revision, req.wait_timeout_ms).await;
    }
    if let Err(resp) = super::enforce_peer_cert_revocation(
        &state.consensus,
        Some(&peer),
        peer_cert.as_ref(),
        super::RevocationGate::LinearizableRead,
    )
    .await
    {
        return resp;
    }
    // Recheck the bounded lease after long polling before serving topology deltas.
    let (_, leader_id, leader_addr) = match state
        .consensus
        .require_read(crate::consensus::ReadConsistency::Lease)
    {
        Ok(v) => v,
        Err(err) => return propose_error_response(err),
    };
    let consensus = state.consensus.clone();
    let ephemeral = state.ephemeral.clone();
    run_blocking("watch-delta worker failed", move || {
        let query_since = if req.snapshot_cursor.is_some() {
            0
        } else {
            req.since_revision
        };
        let (revision, epoch, delta, full_snapshot, gate) = match ephemeral.watch_topology_delta(
            consensus.as_ref(),
            query_since,
            req.max_delta_entries,
        ) {
            Ok(res) => res,
            Err(err) => return error_response(err),
        };
        let reply = WatchTopologyDeltaReply {
            revision,
            epoch,
            leader_id,
            leader_addr: leader_addr.to_string(),
            delta,
            full_snapshot,
            active_features: gate
                .filter(|_| include_features)
                .map(|g| g.active_features.clone()),
            next_snapshot_cursor: None,
        };
        if reply.full_snapshot.is_some() {
            let cursor = req
                .snapshot_cursor
                .filter(|c| c.snapshot_revision == reply.revision);
            return match contracts::controller::binary_codec::encode_full_resync_page(
                &reply, cursor,
            ) {
                Ok((frame, _)) => super::response::ok_binary_bytes(frame),
                Err(err) => error_response(err),
            };
        }
        match contracts::controller::binary_codec::encode_watch_topology_delta_reply(&reply) {
            Ok(frame) => super::response::ok_binary_bytes(frame),
            Err(_) if reply.delta.is_some() => {
                // Covered incremental delta exceeded the binary frame budget; fall back cleanly
                // to the bounded paged full-resync path instead of failing closed.
                let (full_rev, full_epoch, full_delta, full_snap, gate) =
                    match ephemeral.watch_topology_delta(consensus.as_ref(), 0, None) {
                        Ok(res) => res,
                        Err(err) => return error_response(err),
                    };
                let full_reply = WatchTopologyDeltaReply {
                    revision: full_rev,
                    epoch: full_epoch,
                    leader_id,
                    leader_addr: leader_addr.to_string(),
                    delta: full_delta,
                    full_snapshot: full_snap,
                    active_features: gate
                        .filter(|_| include_features)
                        .map(|g| g.active_features.clone()),
                    next_snapshot_cursor: None,
                };
                match contracts::controller::binary_codec::encode_full_resync_page(
                    &full_reply,
                    None,
                ) {
                    Ok((frame, _)) => super::response::ok_binary_bytes(frame),
                    Err(err) => error_response(err),
                }
            }
            Err(err) => error_response(err),
        }
    })
    .await
}

pub(super) fn handle_cluster_snapshot(state: &ApiState) -> ControllerHttpResponse {
    let (_, leader_id, leader_addr) = match state
        .consensus
        .require_read(crate::consensus::ReadConsistency::Linearizable)
    {
        Ok(v) => v,
        Err(err) => return propose_error_response(err),
    };
    let now_ms = now_ms();
    let store = state.consensus.store();
    let meta = store.raft_meta();
    let ca_pin = match store.get_ca_root() {
        Ok(Some(ca)) => ca.ca_sha256_pin,
        Ok(None) => [0u8; 32],
        Err(err) => return error_response(err),
    };
    let agents = state.ephemeral.merge_agents(&store.agents_snapshot());
    let replica_groups = match store.list_replica_groups_arc() {
        Ok(g) => g,
        Err(err) => return error_response(err),
    };
    let (active_join_tokens, issued_certs_count) = match store.token_and_cert_counts(now_ms) {
        Ok(c) => c,
        Err(err) => return error_response(err),
    };
    let controllers = state.consensus.controller_statuses();
    let ca_sha256_pin = model::hex::encode(&ca_pin);
    let audit_head_hash = model::hex::encode(&meta.audit_head_hash);
    ok_json(&ClusterSnapshotView {
        cluster_id: &state.consensus.config().cluster_id,
        revision: meta.revision,
        term: AuthorityTerm(meta.current_term),
        committed_order: meta.committed_order,
        applied_order: meta.applied_order,
        leader_id,
        leader_addr: &leader_addr,
        quorum_size: state.consensus.config().quorum(),
        controllers: &controllers,
        agents: &agents,
        replica_groups: &replica_groups,
        ca_sha256_pin: &ca_sha256_pin,
        active_join_tokens,
        issued_certs_count,
        audit_head_seq: meta.audit_head_seq,
        audit_head_hash: &audit_head_hash,
        captured_at_ms: now_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        agent::NodeState,
        controller::ClusterSnapshot,
        replication::{ReplicaGroupId, ReplicaRole},
    };
    use std::collections::BTreeMap;

    #[test]
    fn zero_clone_discovery_views_match_contract_wire_json_byte_for_byte() {
        let rid = ReplicaId([7; 16]);
        let gid = ReplicaGroupId([9; 16]);
        let agent = AgentRecord {
            replica_id: rid,
            pool_id: "aa".repeat(16),
            node_id: "node-1".into(),
            rack: "rack-a".into(),
            rpc_addr: "127.0.0.1:7000".into(),
            metrics_addr: Some("127.0.0.1:9100".into()),
            role: ReplicaRole::Primary,
            node_state: NodeState::Active,
            last_heartbeat_ms: 42_000,
            last_status: None,
            zone: Some("az-1".into()),
            media_class: None,
            tier_role: None,
            labels: BTreeMap::from([("tier".into(), "hot".into())]),
            primary_affinity: Some(10),
        };
        let group = ReplicaGroupRecord {
            group_id: gid,
            leader_replica: rid,
            term: AuthorityTerm(3),
            members: vec![rid],
            erasure: None,
            last_promotion_ms: 41_000,
            sub_quorum_fail_closed: false,
        };
        let agent_arcs = vec![Arc::new(agent.clone())];
        let group_arcs = vec![Arc::new(group.clone())];

        let controllers = vec![ControllerPeerStatus {
            replica_id: rid,
            node_id: "ctrl-1".into(),
            addr: "https://127.0.0.1:7443".into(),
            is_leader: true,
            reachable: true,
            durable_order: 99,
        }];
        let ca_pin = [0xab; 32];
        let audit_hash = [0xcd; 32];
        let expected_snap = ClusterSnapshot {
            cluster_id: "test-cluster".into(),
            revision: 11,
            term: AuthorityTerm(4),
            committed_order: 99,
            applied_order: 99,
            leader_id: rid,
            leader_addr: "https://127.0.0.1:7443".into(),
            quorum_size: 1,
            controllers: controllers.clone(),
            agents: vec![agent],
            replica_groups: vec![group],
            ca_sha256_pin: ca_pin,
            active_join_tokens: 2,
            issued_certs_count: 5,
            audit_head_seq: 17,
            audit_head_hash: audit_hash,
            captured_at_ms: 42_500,
        };
        let ca_hex = model::hex::encode(&ca_pin);
        let audit_hex = model::hex::encode(&audit_hash);
        let view_snap = ClusterSnapshotView {
            cluster_id: "test-cluster",
            revision: 11,
            term: AuthorityTerm(4),
            committed_order: 99,
            applied_order: 99,
            leader_id: rid,
            leader_addr: "https://127.0.0.1:7443",
            quorum_size: 1,
            controllers: &controllers,
            agents: &agent_arcs,
            replica_groups: &group_arcs,
            ca_sha256_pin: &ca_hex,
            active_join_tokens: 2,
            issued_certs_count: 5,
            audit_head_seq: 17,
            audit_head_hash: &audit_hex,
            captured_at_ms: 42_500,
        };
        let snap_bytes = serde_json::to_vec(&view_snap).unwrap();
        assert_eq!(snap_bytes, serde_json::to_vec(&expected_snap).unwrap());
        let decoded_snap: ClusterSnapshot = serde_json::from_slice(&snap_bytes).unwrap();
        assert_eq!(decoded_snap, expected_snap);
    }
}
