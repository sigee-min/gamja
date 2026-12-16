//! Regression tests for the leader+term fence on outbox replay dispatch (#566).

use super::{ConsensusEngine, ConsensusRole, ProposeError, peers::PeerRpcTransport};
use crate::{
    config::{ControllerConfig, ControllerPeerConfig},
    store::{ControllerCommand, ControllerStore},
};
use contracts::{
    controller::{
        ConsensusHeartbeat, ConsensusHeartbeatReply, PeerRole, ReadIndexReply, ReadIndexRequest,
        VoteReply, VoteRequest,
    },
    events::{CloudEvent, EventSeverity, HookEventFilter, HookTargetPreset, HookUpsertRequest},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicateReply, ReplicatedBatch},
};
use model::{Error, Result};
use pki::PeerPrincipal;
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use transport::ControllerHttpRequest;

const FOLLOWER_LEADER_ADDR: &str = "https://127.0.0.1:7442";

/// Peers never answer: a single-node engine is used, so this is only a type witness.
struct UnreachablePeers;

impl PeerRpcTransport for UnreachablePeers {
    fn request_vote(
        &self,
        _: &ControllerPeerConfig,
        _: &VoteRequest,
        _: Duration,
    ) -> Result<VoteReply> {
        Err(Error::ResourceExhausted("peer unreachable".into()))
    }

    fn heartbeat(
        &self,
        _: &ControllerPeerConfig,
        _: &ConsensusHeartbeat,
        _: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        Err(Error::ResourceExhausted("peer unreachable".into()))
    }

    fn read_index(
        &self,
        _: &ControllerPeerConfig,
        _: &ReadIndexRequest,
        _: Duration,
    ) -> Result<ReadIndexReply> {
        Err(Error::resource_exhausted(
            "ReadIndex not routed in this test",
        ))
    }

    fn replicate_batch(
        &self,
        _: &ControllerPeerConfig,
        _: &ReplicatedBatch,
        _: Duration,
    ) -> Result<ReplicateReply> {
        Err(Error::ResourceExhausted("peer unreachable".into()))
    }
}

fn test_config(state_dir: &Path, gid: ReplicaGroupId, rid: ReplicaId) -> ControllerConfig {
    ControllerConfig {
        cluster_id: "outbox-fence-test".into(),
        group_id: gid,
        replica_id: rid,
        node_id: "ctrl-1".into(),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 7443)),
        advertise_addr: "https://127.0.0.1:7443".into(),
        metrics_bind: None,
        state_dir: state_dir.to_path_buf(),
        peers: vec![],
        cert_dns_names: vec![],
        cert_ip_addrs: vec![],
        heartbeat_interval_ms: 500,
        election_timeout_min_ms: 1500,
        election_timeout_max_ms: 3000,
        failover_grace_ms: 5000,
        failover_check_interval_ms: 1000,
        state_capacity_bytes: 16 * 1024 * 1024,
        allow_loopback_hooks: true,
    }
}

fn leader_engine(dir: &Path) -> Arc<ConsensusEngine> {
    let gid = ReplicaGroupId([66; 16]);
    let rid = ReplicaId([1; 16]);
    let store = Arc::new(ControllerStore::open(dir, gid, rid).unwrap());
    store.set_allow_loopback_hooks(true);
    let eng = ConsensusEngine::with_test_transport(
        test_config(dir, gid, rid),
        store,
        Arc::new(UnreachablePeers),
    )
    .unwrap();
    assert!(eng.require_leader().is_ok(), "single-node engine leads");
    eng
}

/// Demote to a follower of another controller at `term`.
fn become_follower(eng: &ConsensusEngine, term: u64) {
    eng.step_down_to_term(
        term,
        Some(ReplicaId([2; 16])),
        Some(Arc::from(FOLLOWER_LEADER_ADDR)),
    )
    .unwrap();
}

/// Re-elect this node as leader of a strictly newer `term`.
fn relead_at(eng: &ConsensusEngine, term: u64) {
    eng.store()
        .persist_term_and_vote(term, Some(eng.config().replica_id))
        .unwrap();
    let mut st = eng.state.lock();
    st.current_term = term;
    st.role = ConsensusRole::Leader;
    st.leader_id = Some(eng.config().replica_id);
    st.leader_addr = Some(Arc::clone(&eng.advertise_addr));
}

fn propose_ok(eng: &ConsensusEngine, cmd: ControllerCommand) {
    eng.propose(cmd).unwrap().into_result().unwrap();
}

fn register(eng: &ConsensusEngine, id: &str, url: String) {
    propose_ok(
        eng,
        ControllerCommand::UpsertHook {
            hook: Box::new(HookUpsertRequest {
                id: id.into(),
                name: "Replay Hook".into(),
                preset: HookTargetPreset::Webhook,
                url,
                secret: None,
                dedup_window_secs: 0,
                filter: HookEventFilter::default(),
                enabled: true,
            }),
            audit: Box::new(crate::audit::AuditInput {
                timestamp_ms: 100,
                actor: "test".into(),
                actor_role: PeerRole::CliAdmin,
                action: "hook_upsert".into(),
                target: id.into(),
                confirmation_digest: None,
                outcome: "ok".into(),
                detail: "test".into(),
            }),
        },
    );
}

fn seed_hook_and_events(eng: &ConsensusEngine, url: String, events: u64) {
    register(eng, "replay-hook", url);
    for seq in 1..=events {
        propose_ok(
            eng,
            ControllerCommand::RecordOutboxEvent {
                event: Box::new(CloudEvent::new(
                    format!("evt-{seq}"),
                    "ctrl",
                    "io.gamja.test",
                    seq,
                    "subj",
                    EventSeverity::Info,
                    serde_json::json!({ "seq": seq }),
                )),
                created_at_ms: seq,
            },
        );
    }
}

// Test-only stub webhook; transient accept errors simply end the stub.
#[allow(clippy::disallowed_methods)]
async fn counting_webhook() -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_c);
            tokio::spawn(async move {
                let _ = stream.read(&mut [0u8; 4096]).await;
                hits.fetch_add(1, Ordering::SeqCst);
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    (format!("http://{addr}/hook"), hits, srv)
}

fn replay_request(hook_id: Option<&str>) -> ControllerHttpRequest {
    let body = serde_json::json!({ "from_seq": 1, "hook_id": hook_id, "limit": 16 });
    let peer = PeerPrincipal {
        role: PeerRole::CliAdmin,
        node_id: "cli-1".into(),
        fingerprint: [7; 16],
    };
    ControllerHttpRequest {
        path: "/v1/ctrl/events/replay".into(),
        content_type: "application/json".into(),
        body: serde_json::to_vec(&body).unwrap(),
        fingerprint: Some(peer.fingerprint),
        peer: Some(peer),
        peer_cert: None,
        remote_addr: None,
    }
}

#[test]
fn leader_term_fence_rejects_followers_and_superseded_terms() {
    let dir = tempfile::tempdir().unwrap();
    let eng = leader_engine(dir.path());
    let term = eng.require_leader().unwrap();

    // Current leader in its own term passes the fence.
    eng.require_leader_term(term).unwrap();

    // A leader re-elected into a newer term rejects effects authorized by the old term.
    relead_at(&eng, term.get() + 1);
    let current = eng.require_leader().unwrap();
    assert_eq!(current, AuthorityTerm(term.get() + 1));
    assert!(matches!(
        eng.require_leader_term(term),
        Err(ProposeError::NotLeader(_))
    ));
    eng.require_leader_term(current).unwrap();

    // A follower rejects even the term it observes, redirecting to the leader.
    become_follower(&eng, current.get() + 1);
    match eng.require_leader_term(AuthorityTerm(current.get() + 1)) {
        Err(ProposeError::NotLeader(redirect)) => {
            assert_eq!(redirect.leader_addr.as_deref(), Some(FOLLOWER_LEADER_ADDR));
        }
        other => panic!("follower must fail closed, got {other:?}"),
    }
    eng.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_term_dispatch_is_fenced_before_any_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let eng = leader_engine(dir.path());
    let (url, hits, srv) = counting_webhook().await;
    seed_hook_and_events(&eng, url, 2);
    let stale = eng.require_leader().unwrap();
    relead_at(&eng, stale.get() + 1);

    let records = eng.store().replay_outbox_events(1, None, 16).unwrap();
    assert_eq!(records.len(), 2);
    let err = eng
        .ephemeral()
        .hooks()
        .dispatch_outbox_records(&eng, stale, &records, Some("replay-hook"))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::ResourceExhausted(_)), "{err:?}");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "no delivery under a stale term"
    );
    eng.shutdown();
    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_with_hook_redirects_on_follower_and_dispatches_on_leader() {
    let fixture = super::read_tests::NetworkFixture::with_loopback_hooks();
    fixture.elect(0);
    let leader = &fixture.nodes[0];
    let follower = &fixture.nodes[1];
    let (url, hits, srv) = counting_webhook().await;
    seed_hook_and_events(leader, url, 2);
    let term = leader.require_leader().unwrap();
    leader.send_leader_heartbeats(term);

    // Current leader: dispatches every replayed record, then reports success.
    let resp = crate::ops_api::handle_request(leader, replay_request(Some("replay-hook"))).await;
    assert_eq!(resp.status, 200);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "leader delivers each record"
    );

    // Follower with a readable view: a dispatching replay is redirected, never a 200.
    let resp = crate::ops_api::handle_request(follower, replay_request(Some("replay-hook"))).await;
    assert_eq!(
        resp.status, 421,
        "follower must redirect a dispatching replay"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2, "follower never delivers");

    // Read-only replay (no hook) stays servable from the follower via ReadIndex.
    let resp = crate::ops_api::handle_request(follower, replay_request(None)).await;
    assert_eq!(resp.status, 200);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn term_change_fences_retries_and_queued_targets_then_resumes() {
    let dir = tempfile::tempdir().unwrap();
    let eng = leader_engine(dir.path());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    seed_hook_and_events(&eng, url.clone(), 1);
    for i in 0..16 {
        register(&eng, &format!("fanout-{i:02}"), url.clone());
    }
    let records = eng.store().hook_dispatch_batch(0, 1).unwrap();
    let term = eng.require_leader().unwrap();
    let hooks = eng.ephemeral().hooks();
    let transfer = async {
        // Hold the entire admission window in flight. The seventeenth
        // registration must still be queued when the first 503 arrives.
        let mut active = Vec::new();
        for _ in 0..16 {
            let (mut socket, _) = streaming::net::accept_resilient(&listener).await;
            let mut buf = [0; 4096];
            assert!(socket.read(&mut buf).await.unwrap() > 0);
            active.push(socket);
        }
        become_follower(&eng, term.get() + 1);
        for mut socket in active {
            socket
                .write_all(b"HTTP/1.1 503 Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        }
    };
    let (result, ()) = tokio::join!(
        hooks.dispatch_outbox_records(&eng, term, &records, None),
        transfer
    );
    assert!(result.is_err());
    assert!(eng.store().test_dlq_payloads().unwrap().is_empty());
    assert!(eng.store().hook_record_pinned(records[0].seq));
    // Close the old endpoint. Any retry or newly admitted sibling would
    // have left another connection in the accept queue.
    let listener = listener.into_std().unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    drop(listener);
    relead_at(&eng, term.get() + 2);
    let (url, hits, server) = counting_webhook().await;
    for registration in eng.store().hook_registrations().1 {
        register(&eng, &registration.hook.id, url.clone());
    }
    let current = eng.require_leader().unwrap();
    for _ in 0..2 {
        hooks
            .dispatch_outbox_records(&eng, current, &records, None)
            .await
            .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 17);
    }
    eng.shutdown();
    server.abort();
}
