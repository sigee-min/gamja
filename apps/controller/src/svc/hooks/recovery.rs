use super::{
    tests::{commit_store_cmd, make_test_outbox_event},
    *,
};
use crate::{audit::AuditInput, store::HookTarget};
use contracts::{
    controller::PeerRole,
    events::HookUpsertRequest,
    replication::{ReplicaGroupId, ReplicaId},
};
use hooks::engine::DeliveryProgress;
use std::sync::atomic::AtomicUsize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

fn open(dir: &tempfile::TempDir) -> Arc<ControllerStore> {
    let store = Arc::new(
        ControllerStore::open(dir.path(), ReplicaGroupId([70; 16]), ReplicaId([71; 16])).unwrap(),
    );
    store.set_allow_loopback_hooks(true);
    store
}

fn audit(id: &str) -> Box<AuditInput> {
    Box::new(AuditInput {
        timestamp_ms: 1,
        actor: "test".into(),
        actor_role: PeerRole::CliAdmin,
        action: "hook_upsert".into(),
        target: id.into(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: String::new(),
    })
}

fn register(store: &ControllerStore, id: &str, url: &str) {
    commit_store_cmd(store, &registration(id, url));
}

fn registration(id: &str, url: &str) -> ControllerCommand {
    ControllerCommand::UpsertHook {
        hook: Box::new(HookUpsertRequest {
            id: id.into(),
            name: id.into(),
            url: url.into(),
            preset: Default::default(),
            secret: None,
            enabled: true,
            dedup_window_secs: 600,
            filter: Default::default(),
        }),
        audit: audit(id),
    }
}
fn record(store: &ControllerStore) -> Arc<OutboxEventRecord> {
    let seq = store.raft_meta().outbox_head_seq + 1;
    let mut event = make_test_outbox_event(seq).event;
    event.source = "custom-orchard".into();
    event.event_type = "dev.plum.harvested".into();
    commit_store_cmd(
        store,
        &ControllerCommand::RecordOutboxEvent {
            event: Box::new(event),
            created_at_ms: 1,
        },
    );
    store.list_outbox_events(seq - 1, 1).unwrap().pop().unwrap()
}

async fn progress(store: &Arc<ControllerStore>, rec: &OutboxEventRecord) -> OutboxProgress {
    let writer = store.clone();
    let proposals = Mutex::new(());
    let progress = OutboxProgress {
        active: Arc::new(|| true),
        store: store.clone(),
        source: rec.event.source.clone(),
        seq: rec.seq,
        propose: Arc::new(move |cmd| {
            let _guard = proposals.lock();
            commit_store_cmd(&writer, &cmd);
            Ok(())
        }),
    };
    progress.admit(rec).await.unwrap();
    progress
}

fn engine(store: &ControllerStore) -> HookEngine {
    let e = HookEngine::new(HookDispatcherConfig {
        allow_loopback: true,
        max_retries: 0,
        ..Default::default()
    })
    .unwrap();
    e.install_snapshot(
        store
            .hook_registrations()
            .1
            .iter()
            .map(|r| (&r.hook, r.incarnation)),
    )
    .unwrap();
    e
}

async fn endpoint(status: u16) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    endpoint_with_status(move |_| status).await
}

async fn endpoint_with_status(
    status: impl Fn(usize) -> u16 + Send + 'static,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/events", listener.local_addr().unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let hits = count.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut socket, _) = streaming::net::accept_resilient(&listener).await;
            let mut buf = [0; 4096];
            if socket.read(&mut buf).await.unwrap_or(0) == 0 {
                continue;
            }
            let status = status(hits.fetch_add(1, Ordering::SeqCst));
            let resp = format!(
                "HTTP/1.1 {status} Reply\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        }
    });
    (url, count, task)
}

async fn replay_request(consensus: &Arc<ConsensusEngine>, id: &str, expected: u16) {
    let request = transport::control::HookDlqReplayRequest {
        entry_id: id.into(),
    };
    assert_eq!(request.validate().is_ok(), expected != 400, "{id}");
    let response = crate::ops_api::handle_request(
        consensus,
        transport::ControllerHttpRequest {
            path: "/v1/ctrl/hooks/dlq/replay".into(),
            content_type: "application/json".into(),
            body: serde_json::to_vec(&request).unwrap(),
            fingerprint: Some([1; 16]),
            peer: Some(pki::PeerPrincipal {
                role: PeerRole::CliAdmin,
                node_id: "operator".into(),
                fingerprint: [1; 16],
            }),
            peer_cert: None,
            remote_addr: None,
        },
    )
    .await;
    assert_eq!(
        response.status,
        expected,
        "{id}: {}",
        String::from_utf8_lossy(&response.body)
    );
    if expected == 200 {
        let record: HookDeliveryRecord = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(record.status, HookDeliveryStatus::Delivered);
    }
}

#[tokio::test]
async fn replay_long_outbox_id_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (url, hits, server) =
        endpoint_with_status(|attempt| if attempt == 0 { 503 } else { 200 }).await;
    let hook = "h".repeat(128);
    let entry_id = {
        let store = open(&dir);
        register(&store, &hook, &url);
        let rec = record(&store);
        engine(&store)
            .dispatch_with_progress(&rec.event, 100, progress(&store, &rec).await)
            .await
            .unwrap();
        let entries = store.test_dlq_payloads().unwrap();
        assert_eq!(entries.len(), 1);
        let id = entries[0].entry_id.clone();
        assert_eq!(
            id,
            format!(
                "outbox-{}-{}-{hook}",
                rec.seq,
                store.hook_registrations().1[0].incarnation
            )
        );
        id
    };

    let store = open(&dir);
    let config = serde_json::from_value(serde_json::json!({
        "cluster_id": "dlq-replay", "group_id": store.group_id(), "replica_id": store.replica_id(),
        "node_id": "ctrl-1", "bind": "127.0.0.1:7443", "advertise_addr": "https://127.0.0.1:7443",
        "state_dir": dir.path(), "allow_loopback_hooks": true
    }))
    .unwrap();
    let consensus =
        ConsensusEngine::new(config, store.clone(), vec![], vec![], Default::default()).unwrap();

    // Missing but valid selectors must reach lookup on the controller.
    for (seq, generation) in [(42, 0), (42, 17), (u64::MAX, u64::MAX)] {
        let id = format!("outbox-{seq}-{generation}-{hook}");
        replay_request(&consensus, &id, 404).await;
    }
    let max = format!("outbox-{}-{}-{hook}", u64::MAX, u64::MAX);
    assert_eq!(max.len(), contracts::events::MAX_HOOK_DLQ_ENTRY_ID_BYTES);
    for invalid in ["", "bad/id", "bad id", &format!("{max}x")] {
        replay_request(&consensus, invalid, 400).await;
    }
    replay_request(&consensus, &entry_id, 200).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(store.test_dlq_payloads().unwrap().is_empty());
    consensus.shutdown();
    server.abort();
}

#[tokio::test]
async fn evicted_inflight_failure_survives_rejection_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    register(
        &store,
        "salak",
        &format!("http://{}/events", listener.local_addr().unwrap()),
    );
    let rec = record(&store);
    let capacity = crate::store::MAX_OUTBOX_EVENTS as u64;
    for start in (2..=capacity).step_by(64) {
        let commands = (start..=capacity)
            .take(64)
            .map(|seq| ControllerCommand::RecordOutboxEvent {
                event: Box::new(make_test_outbox_event(seq).event),
                created_at_ms: seq,
            })
            .collect();
        let batch = store
            .stage_leader_batch(AuthorityTerm(1), &ControllerCommand::Batch { commands })
            .unwrap();
        store.apply_committed_up_to(batch.last_order()).unwrap();
    }
    assert_eq!(store.raft_meta().outbox_head_seq, capacity);
    let e = engine(&store);
    let mut p = progress(&store, &rec).await;
    assert_eq!(
        store.hook_dispatch_batch(0, usize::MAX).unwrap().len(),
        OUTBOX_DISPATCH_BATCH_LIMIT
    );
    let rejected = Arc::new(Mutex::new(None));
    let capture = rejected.clone();
    p.propose = Arc::new(move |cmd| {
        *capture.lock() = Some(cmd);
        Err(ProposeError::NoQuorum("reject after eviction".into()))
    });
    let fail = |evict: Option<Arc<ControllerStore>>| {
        let listener = &listener;
        async move {
            let (mut socket, _) = streaming::net::accept_resilient(listener).await;
            let mut buf = [0; 4096];
            assert!(socket.read(&mut buf).await.unwrap() > 0);
            if let Some(store) = evict {
                record(&store);
                assert_eq!(store.list_outbox_events(0, 1).unwrap()[0].seq, 2);
            }
            socket
                .write_all(b"HTTP/1.1 503 Failed\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        }
    };
    let (result, ()) = tokio::join!(
        e.dispatch_with_progress(&rec.event, 10, p),
        fail(Some(store.clone()))
    );
    assert!(result.is_err());
    assert!(store.test_dlq_payloads().unwrap().is_empty());
    drop(store);
    let store = open(&dir);
    let retry = store
        .hook_dispatch_batch(store.outbox_dispatch_cursor(), 1)
        .unwrap();
    assert_eq!(retry[0], rec);
    let cmd = rejected.lock().take().unwrap();
    let retry_engine = engine(&store);
    let p = progress(&store, &retry[0]).await;
    let (result, ()) = tokio::join!(
        retry_engine.dispatch_with_progress(&retry[0].event, 11, p),
        fail(None)
    );
    result.unwrap();
    drop(store);
    let store = open(&dir);
    commit_store_cmd(&store, &cmd);
    engine(&store)
        .dispatch_with_progress(&rec.event, 11, progress(&store, &rec).await)
        .await
        .unwrap();
    let entries = store.test_dlq_payloads().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].event, rec.event);
    assert_eq!(entries[0].last_http_status, Some(503));
    assert_eq!(store.raft_meta().hook_dlq_head_seq, 1);
    commit_store_cmd(
        &store,
        &ControllerCommand::SetOutboxDispatchCursor { seq: rec.seq },
    );
    assert_eq!(store.hook_dispatch_batch(rec.seq, 1).unwrap()[0].seq, 2);
}

#[tokio::test]
async fn open_circuit_commits_without_blocking_healthy_sibling() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let (good, ok, first) = endpoint(204).await;
    let (bad, failed, second) = endpoint(503).await;
    for (id, url) in [("durian", good), ("rambutan", bad)] {
        let mut cmd = registration(id, &url);
        if let ControllerCommand::UpsertHook { hook, .. } = &mut cmd {
            hook.dedup_window_secs = 0;
        }
        commit_store_cmd(&store, &cmd);
    }
    let e = engine(&store);
    for seq in 1..=7 {
        let rec = record(&store);
        let p = progress(&store, &rec).await;
        if seq == 4 {
            let mut reject = p.clone();
            let write = p.propose.clone();
            reject.propose = Arc::new(move |cmd| {
                if let ControllerCommand::CompleteHookTarget {
                    entry: Some(entry), ..
                } = &cmd
                {
                    assert_eq!(entry.attempts, 0);
                    return Err(ProposeError::NoQuorum("reject open circuit".into()));
                }
                write(cmd)
            });
            assert!(
                e.dispatch_with_progress(&rec.event, seq, reject)
                    .await
                    .is_err()
            );
            assert_eq!(store.outbox_dispatch_cursor(), 3);
            assert_eq!(store.test_dlq_payloads().unwrap().len(), 3);
            assert_eq!(ok.load(Ordering::SeqCst), 4);
        }
        e.dispatch_with_progress(&rec.event, seq, p).await.unwrap();
        let entries = store.test_dlq_payloads().unwrap();
        assert_eq!(entries.len() as u64, seq);
        let entry = entries
            .iter()
            .find(|entry| entry.event == rec.event)
            .unwrap();
        assert_eq!(entry.hook_id, "rambutan");
        if seq > 3 {
            assert_eq!(entry.attempts, 0);
            assert_eq!(entry.last_http_status, None);
            assert!(entry.last_error.contains("circuit open"));
        }
        commit_store_cmd(&store, &ControllerCommand::SetOutboxDispatchCursor { seq });
        assert!(!store.hook_record_pinned(seq));
    }
    assert_eq!(ok.load(Ordering::SeqCst), 7);
    assert_eq!(failed.load(Ordering::SeqCst), 3);
    first.abort();
    second.abort();
}

#[tokio::test]
async fn rejected_then_lost_ack_coalesces_and_removal_does_not_resurrect_dlq() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let (url, hits, server) = endpoint(503).await;
    register(&store, "quince", &url);
    let rec = record(&store);
    let e = engine(&store);
    let mut attempt = progress(&store, &rec).await;
    attempt.propose = Arc::new(|_| Err(ProposeError::NoQuorum("rejected".into())));
    let dispatch = |p| e.dispatch_with_progress(&rec.event, 100, p);
    let (a, b) = tokio::join!(dispatch(attempt.clone()), dispatch(attempt));
    assert!(a.is_err() && b.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(e.dedup_cache_len(), 0);
    assert!(store.test_dlq_payloads().unwrap().is_empty());

    let lost = Arc::new(Mutex::new(None));
    let capture = lost.clone();
    let mut retry = progress(&store, &rec).await;
    let write = retry.propose.clone();
    retry.propose = Arc::new(move |cmd| {
        *capture.lock() = Some(cmd.clone());
        write(cmd)?;
        Err(ProposeError::Other(Error::OutcomeUnknown(
            "lost reply".into(),
        )))
    });
    let (a, b) = tokio::join!(dispatch(retry.clone()), dispatch(retry));
    assert!(a.is_ok() && b.is_ok());
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert_eq!(e.dedup_cache_len(), 1);
    let entries = store.test_dlq_payloads().unwrap();
    assert_eq!(entries.len(), 1);
    let cmd = lost.lock().take().unwrap();
    commit_store_cmd(&store, &cmd);
    assert_eq!(store.raft_meta().hook_dlq_head_seq, 1);
    commit_store_cmd(
        &store,
        &ControllerCommand::RemoveHookDlq {
            entry_id: entries[0].entry_id.clone(),
        },
    );
    drop(store);
    let store = open(&dir);
    commit_store_cmd(&store, &cmd);
    assert!(store.test_dlq_payloads().unwrap().is_empty());
    let fresh = engine(&store);
    fresh
        .dispatch_with_progress(&rec.event, 200, progress(&store, &rec).await)
        .await
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    commit_store_cmd(
        &store,
        &ControllerCommand::SetOutboxDispatchCursor { seq: rec.seq },
    );
    commit_store_cmd(&store, &cmd);
    assert!(store.test_dlq_payloads().unwrap().is_empty());
    server.abort();
}

#[tokio::test]
async fn restart_skips_only_acknowledged_siblings() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let (good, ok, first) = endpoint(204).await;
    let (bad, failed, second) = endpoint(502).await;
    register(&store, "apricot", &bad);
    register(&store, "tangelo", &good);
    let rec = record(&store);
    let mut p = progress(&store, &rec).await;
    let write = p.propose.clone();
    p.propose = Arc::new(move |cmd| {
        if matches!(
            cmd,
            ControllerCommand::CompleteHookTarget { entry: Some(_), .. }
        ) {
            return Err(ProposeError::NoQuorum("reject DLQ".into()));
        }
        write(cmd)
    });
    assert!(
        engine(&store)
            .dispatch_with_progress(&rec.event, 100, p)
            .await
            .is_err()
    );
    assert_eq!(store.outbox_dispatch_cursor(), 0);
    let before = store.hook_registrations();
    drop(store);
    let store = open(&dir);
    assert_eq!(store.hook_registrations(), before);
    engine(&store)
        .dispatch_with_progress(&rec.event, 101, progress(&store, &rec).await)
        .await
        .unwrap();
    assert_eq!(ok.load(Ordering::SeqCst), 1);
    assert_eq!(failed.load(Ordering::SeqCst), 2);
    assert_eq!(store.test_dlq_payloads().unwrap().len(), 1);
    first.abort();
    second.abort();
}

#[tokio::test]
async fn cancelled_owner_releases_reservation() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    register(
        &store,
        "loquat",
        &format!("http://{}/events", listener.local_addr().unwrap()),
    );
    let rec = record(&store);
    let e = engine(&store);
    {
        let dispatch = e.dispatch_with_progress(&rec.event, 100, progress(&store, &rec).await);
        tokio::select! {
            result=dispatch=>panic!("completed before cancellation: {result:?}"),
            (socket,_)=streaming::net::accept_resilient(&listener)=>drop(socket),
        }
    }
    tokio::task::yield_now().await;
    assert_eq!(e.dedup_cache_len(), 0);
    drop(listener);
    e.dispatch_with_progress(&rec.event, 101, progress(&store, &rec).await)
        .await
        .unwrap();
    assert_eq!(store.test_dlq_payloads().unwrap().len(), 1);
}

#[tokio::test]
async fn recreate_fences_stale_completions_and_preserves_edits() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let id = "mulberry";
    let url = "https://example.org/first";
    register(&store, id, url);
    let (rev, first) = store.hook_registrations();
    let old = first[0].incarnation;
    assert_eq!(rev, old);
    let legacy = serde_json::to_vec(&first[0].hook).unwrap();
    assert!(serde_json::from_slice::<crate::store::HookRegistration>(&legacy).is_err());
    register(&store, id, "https://example.org/edit");
    let (edited, second) = store.hook_registrations();
    assert!(edited > rev);
    assert_eq!(second[0].incarnation, old);
    let rec = record(&store);
    let p = progress(&store, &rec).await;
    assert!(p.commit(id, old, &mut None).await.unwrap());
    commit_store_cmd(
        &store,
        &ControllerCommand::DeleteHook {
            hook_id: id.into(),
            audit: audit(id),
        },
    );
    register(&store, id, url);
    let new = store.hook_registrations().1[0].incarnation;
    assert!(new > old);
    assert!(!p.completed(id, new));
    for (incarnation, source) in [(old, rec.event.source.clone()), (new, "foreign".into())] {
        let cmd = ControllerCommand::CompleteHookTarget {
            target: Box::new(HookTarget {
                incarnation,
                seq: rec.seq,
                source,
                hook_id: id.into(),
            }),
            entry: None,
        };
        let batch = store.stage_leader_batch(AuthorityTerm(1), &cmd).unwrap();
        let outcomes = store.apply_committed_up_to(batch.last_order()).unwrap();
        assert!(matches!(
            outcomes[0].1,
            crate::store::ApplyOutcome::Rejected { .. }
        ));
    }
    assert!(!p.completed(id, new));
    assert!(p.commit(id, new, &mut None).await.unwrap());
}

#[test]
fn replayed_log_and_snapshot_agree_across_replicas() {
    let dir = tempfile::tempdir().unwrap();
    let leader = open(&dir);
    let id = "pawpaw";
    let cmd = registration(id, "https://example.org/pawpaw");
    let batch = leader.stage_leader_batch(AuthorityTerm(1), &cmd).unwrap();
    let left = tempfile::tempdir().unwrap();
    let right = tempfile::tempdir().unwrap();
    let a = open(&left);
    let b = Arc::new(
        ControllerStore::open(right.path(), ReplicaGroupId([70; 16]), ReplicaId([72; 16])).unwrap(),
    );
    for store in [&a, &b] {
        store.handle_replicate_batch(&batch).unwrap();
        store.apply_committed_up_to(batch.last_order()).unwrap();
        assert_eq!(store.hook_registrations().1[0].incarnation, 1);
    }
    drop(a);
    let a = open(&left);
    assert_eq!(a.hook_registrations(), b.hook_registrations());
    let recreate = ControllerCommand::Batch {
        commands: vec![
            ControllerCommand::DeleteHook {
                hook_id: id.into(),
                audit: audit(id),
            },
            cmd,
        ],
    };
    let next = a.stage_leader_batch(AuthorityTerm(2), &recreate).unwrap();
    b.handle_replicate_batch(&next).unwrap();
    for store in [&a, &b] {
        store.apply_committed_up_to(next.last_order()).unwrap();
        assert_eq!(store.hook_registrations().1[0].incarnation, 3);
    }
    drop(b);
    let b =
        ControllerStore::open(right.path(), ReplicaGroupId([70; 16]), ReplicaId([72; 16])).unwrap();
    assert_eq!(a.hook_registrations(), b.hook_registrations());
}

#[tokio::test]
async fn interrupted_success_and_window_suppression_each_require_a_marker() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let (url, hits, task) = endpoint(200).await;
    let id = "carambola";
    register(&store, id, &url);
    let incarnation = store.hook_registrations().1[0].incarnation;
    let a = record(&store);
    let b = record(&store);
    let e = engine(&store);
    let mut rejected = progress(&store, &a).await;
    rejected.propose = Arc::new(|_| Err(ProposeError::NoQuorum("lost success".into())));
    assert!(
        e.dispatch_with_progress(&a.event, 10, rejected)
            .await
            .is_err()
    );
    assert_eq!(e.dedup_cache_len(), 0);
    let pa = progress(&store, &a).await;
    let pb = progress(&store, &b).await;
    e.dispatch_with_progress(&a.event, 11, pa.clone())
        .await
        .unwrap();
    assert!(pa.completed(id, incarnation));
    assert!(!pb.completed(id, incarnation));
    let reports = e
        .dispatch_with_progress(&b.event, 12, pb.clone())
        .await
        .unwrap();
    assert!(reports[0].suppressed_dedup);
    assert!(pb.completed(id, incarnation));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    commit_store_cmd(
        &store,
        &ControllerCommand::SetOutboxDispatchCursor { seq: a.seq },
    );
    drop((pa, pb, store));
    let store = open(&dir);
    assert!(progress(&store, &b).await.completed(id, incarnation));
    task.abort();
}

#[test]
fn refresh_reconciles_delete_and_apply_resolves_only_the_live_secret() {
    use crate::store::ApplyOutcome;
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let warm = ControllerHooks::new_with_loopback(true).unwrap();
    let id = "fig";
    let url = "https://example.org/events";
    let with_secret = |value: &str| {
        let mut cmd = registration(id, url);
        let ControllerCommand::UpsertHook { hook, .. } = &mut cmd else {
            unreachable!()
        };
        hook.secret = Some(contracts::SecretString::new(value));
        cmd
    };
    let apply_batch = |commands| {
        let cmd = ControllerCommand::Batch { commands };
        let batch = store.stage_leader_batch(AuthorityTerm(1), &cmd).unwrap();
        let results = store.apply_committed_up_to(batch.last_order()).unwrap();
        let ApplyOutcome::Batch(items) = results.into_iter().next().unwrap().1 else {
            panic!("expected batch")
        };
        items
    };
    let original = "synthetic-test-1234";
    let signed = with_secret(original);
    commit_store_cmd(&store, &signed);
    warm.sync_from_store(&store).unwrap();
    let preview = warm.engine.get_hook(id).unwrap().secret_masked.unwrap();
    let masked = with_secret(&preview);
    let redacted = with_secret(contracts::REDACTED);
    // Even a persisted placeholder must fail before the engine can sign.
    for cmd in [&masked, &redacted] {
        let ControllerCommand::UpsertHook { hook, .. } = cmd else {
            unreachable!()
        };
        assert!(warm.engine.install_snapshot([(hook.as_ref(), 1)]).is_err());
    }
    let patch = registration(id, url);
    let edits = apply_batch(vec![patch.clone(), redacted.clone(), masked.clone()]);
    for edit in edits {
        let ApplyOutcome::HookUpserted { config, .. } = edit else {
            panic!("expected preserved signing key")
        };
        assert_eq!(config.secret_masked.as_deref(), Some(preview.as_str()));
    }
    // A literal preview would have the same masked response as the real key.
    let assert_key = |value: &str| {
        assert_eq!(
            store.hook_registrations().1[0].hook.secret,
            Some(contracts::SecretString::new(value))
        );
    };
    assert_key(original);

    let rotated = "rotated-test-5678";
    let rotation = apply_batch(vec![with_secret(rotated), masked.clone(), redacted.clone()]);
    assert!(matches!(
        rotation.as_slice(),
        [
            ApplyOutcome::HookUpserted { .. },
            ApplyOutcome::Rejected { .. },
            ApplyOutcome::HookUpserted { .. },
        ]
    ));
    assert_key(rotated);

    let delete = ControllerCommand::DeleteHook {
        hook_id: id.into(),
        audit: audit(id),
    };
    let items = apply_batch(vec![
        delete.clone(),
        redacted,
        with_secret("****5678"),
        masked,
        patch,
    ]);
    let [
        ApplyOutcome::Ok { .. },
        ApplyOutcome::Rejected { .. },
        ApplyOutcome::Rejected { .. },
        ApplyOutcome::Rejected { .. },
        ApplyOutcome::HookUpserted {
            config: created, ..
        },
    ] = items.as_slice()
    else {
        panic!("unexpected hook outcomes")
    };
    assert!(created.secret_masked.is_none());
    assert!(store.hook_registrations().1[0].hook.secret.is_none());
    warm.sync_from_store(&store).unwrap();
    let cold = ControllerHooks::new_with_loopback(true).unwrap();
    cold.sync_from_store(&store).unwrap();
    assert_eq!(warm.engine.list_hooks(), cold.engine.list_hooks());
    assert_eq!(warm.engine.get_hook(id).as_ref(), Some(created.as_ref()));

    commit_store_cmd(&store, &signed);
    let mut deletion = Some(delete);
    warm.refresh(&store, || {
        let captured = store.hook_registrations();
        if let Some(cmd) = deletion.take() {
            commit_store_cmd(&store, &cmd);
        }
        captured
    })
    .unwrap();
    assert!(warm.engine.list_hooks().is_empty());
    assert_eq!(
        warm.last_synced_hooks_rev.load(Ordering::Acquire),
        store.hook_registrations().0
    );
}

#[tokio::test]
async fn deferred_target_survives_restart_before_cursor_and_probe_closes_circuit() {
    use hooks::{CircuitBreakerConfig, CircuitState};
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let (good, hits, server) = endpoint(204).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/events", listener.local_addr().unwrap());
    for (id, url) in [("healthy", good), ("recovering", url)] {
        let mut cmd = registration(id, &url);
        if let ControllerCommand::UpsertHook { hook, .. } = &mut cmd {
            hook.dedup_window_secs = 0;
        }
        commit_store_cmd(&store, &cmd);
    }
    let e = engine(&store);
    let breaker = CircuitBreakerConfig::default();
    let trip = u64::from(breaker.failure_threshold);
    let respond = |status: u16, cursor: u64| {
        let (listener, store, engine) = (&listener, &store, &e);
        async move {
            let (mut socket, _) = streaming::net::accept_resilient(listener).await;
            assert!(socket.read(&mut [0; 4096]).await.unwrap() > 0);
            assert_eq!(store.outbox_dispatch_cursor(), cursor);
            if status == 204 {
                assert_eq!(
                    engine.circuit_state("recovering"),
                    Some(CircuitState::HalfOpen {
                        probe_in_flight: true
                    })
                );
            }
            let response = format!(
                "HTTP/1.1 {status} Reply\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    };
    for seq in 1..=trip {
        let rec = record(&store);
        let p = progress(&store, &rec).await;
        let (result, ()) = tokio::join!(
            e.dispatch_with_progress(&rec.event, seq, p),
            respond(503, seq - 1)
        );
        result.unwrap();
        commit_store_cmd(&store, &ControllerCommand::SetOutboxDispatchCursor { seq });
    }
    assert_eq!(
        e.circuit_state("recovering"),
        Some(CircuitState::Open { opened_at_ms: trip })
    );
    let deferred = record(&store);
    e.dispatch_with_progress(&deferred.event, trip + 1, progress(&store, &deferred).await)
        .await
        .unwrap();
    let entry = store
        .test_dlq_payloads()
        .unwrap()
        .into_iter()
        .find(|r| r.event == deferred.event)
        .unwrap();
    assert_eq!(entry.attempts, 0);
    assert!(matches!(
        e.replay_dlq_entry_at(&entry, trip + 2).await,
        Err(hooks::HookError::CircuitOpen(_))
    ));
    assert_eq!(
        store.get_hook_dlq(&entry.entry_id).unwrap().as_ref(),
        Some(&entry)
    );
    assert_eq!(store.outbox_dispatch_cursor(), trip);
    let (result, ()) = tokio::join!(
        e.replay_dlq_entry_at(&entry, trip + breaker.cooldown_ms),
        respond(204, trip)
    );
    assert_eq!(
        result.unwrap().record.unwrap().status,
        HookDeliveryStatus::Delivered
    );
    assert_eq!(e.circuit_state("recovering"), Some(CircuitState::Closed));
    // Lose the worker after HTTP and target commits, before cursor advancement.
    drop(e);
    drop(store);
    let store = open(&dir);
    assert_eq!(store.outbox_dispatch_cursor(), trip);
    assert_eq!(
        store.get_hook_dlq(&entry.entry_id).unwrap().as_ref(),
        Some(&entry)
    );
    let rec = store.hook_dispatch_batch(trip, 1).unwrap().pop().unwrap();
    assert_eq!(rec, deferred);
    let reports = engine(&store)
        .dispatch_with_progress(&rec.event, trip + 3, progress(&store, &rec).await)
        .await
        .unwrap();
    assert_eq!(reports.len(), 2);
    assert!(reports.iter().all(|r| r.suppressed_dedup));
    assert_eq!(hits.load(Ordering::SeqCst) as u64, rec.seq);
    assert_eq!(store.raft_meta().hook_dlq_head_seq, rec.seq);
    commit_store_cmd(
        &store,
        &ControllerCommand::SetOutboxDispatchCursor { seq: rec.seq },
    );
    assert_eq!(store.outbox_dispatch_cursor(), rec.seq);
    assert!(!store.hook_record_pinned(rec.seq));
    server.abort();
}

#[tokio::test]
async fn replay_requires_original_registration_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let (url, hits, first) = endpoint(503).await;
    let id = "pear";
    register(&store, id, &url);
    let rec = record(&store);
    engine(&store)
        .dispatch_with_progress(&rec.event, 1, progress(&store, &rec).await)
        .await
        .unwrap();
    let entry = store.test_dlq_payloads().unwrap().pop().unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        entry.incarnation,
        store.hook_registrations().1[0].incarnation
    );
    drop(store);
    let store = open(&dir);
    let entry = store.get_hook_dlq(&entry.entry_id).unwrap().unwrap();
    let (url, hits, second) = endpoint(204).await;
    register(&store, id, &url);
    let mut legacy = serde_json::to_value(entry.as_ref()).unwrap();
    legacy.as_object_mut().unwrap().remove("incarnation");
    assert!(serde_json::from_value::<HookDlqEntry>(legacy).is_err());
    let e = engine(&store);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    e.replay_dlq_entry(&entry).await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    commit_store_cmd(
        &store,
        &ControllerCommand::DeleteHook {
            hook_id: id.into(),
            audit: audit(id),
        },
    );
    register(&store, id, &url);
    assert!(engine(&store).replay_dlq_entry(&entry).await.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.get_hook_dlq(&entry.entry_id).unwrap().as_ref(),
        Some(&entry)
    );
    first.abort();
    second.abort();
}

#[test]
fn pin_decodes_once_per_event_and_compact_failures_validate_exact_body() {
    use crate::store::{ApplyOutcome, OUTBOX_DECODES, PinnedEvent};
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let batch = |commands| {
        let b = store
            .stage_leader_batch(AuthorityTerm(1), &ControllerCommand::Batch { commands })
            .unwrap();
        let outcomes = store.apply_committed_up_to(b.last_order()).unwrap();
        let ApplyOutcome::Batch(results) = &outcomes[0].1 else {
            panic!("expected batch")
        };
        assert!(
            results
                .iter()
                .all(|o| !matches!(o, ApplyOutcome::Rejected { .. }))
        );
    };
    batch(
        (0..100)
            .map(|i| registration(&format!("hook-{i}"), "https://example.org/events"))
            .collect(),
    );
    let registrations = store.hook_registrations().1;
    for seq in 1..=64 {
        let mut event = make_test_outbox_event(seq).event;
        event.data = serde_json::json!("x".repeat(64_000));
        commit_store_cmd(
            &store,
            &ControllerCommand::RecordOutboxEvent {
                event: Box::new(event),
                created_at_ms: 1,
            },
        );
    }
    OUTBOX_DECODES.set(0);
    commit_store_cmd(&store, &ControllerCommand::PinHookBatch { first: 1 });
    let records = store.hook_dispatch_batch(0, 64).unwrap();
    assert_eq!(records.len(), 64);
    assert_eq!(OUTBOX_DECODES.get(), 64);
    let mut expected = Vec::new();
    for rec in &records {
        let mut commands = Vec::new();
        for (i, reg) in registrations.iter().enumerate() {
            let target = Box::new(HookTarget {
                seq: rec.seq,
                source: rec.event.source.clone(),
                hook_id: reg.hook.id.clone(),
                incarnation: reg.incarnation,
            });
            let mut cmd = ControllerCommand::CompleteHookTarget {
                target,
                entry: None,
            };
            assert!(serde_json::to_vec(&cmd).unwrap().len() < 256);
            if rec.seq % 16 == 0 && i == 0 {
                let mut wrong = (**rec).clone();
                wrong.event.data = serde_json::json!("different");
                assert!(store.verify_hook_pin(&wrong).is_err());
                let ControllerCommand::CompleteHookTarget { target, .. } = &cmd else {
                    unreachable!()
                };
                let failure = |event, incarnation| ControllerCommand::CompleteHookTarget {
                    target: target.clone(),
                    entry: Some(Box::new(HookDlqEntry {
                        incarnation,
                        entry_id: String::new(),
                        hook_id: reg.hook.id.clone(),
                        event: PinnedEvent::of(event).unwrap(),
                        attempts: 1,
                        last_error: "HTTP 503".into(),
                        last_http_status: Some(503),
                        failed_at_ms: 1,
                    })),
                };
                for invalid in [
                    failure(&wrong.event, reg.incarnation),
                    failure(&rec.event, reg.incarnation + 1),
                ] {
                    let b = store
                        .stage_leader_batch(AuthorityTerm(1), &invalid)
                        .unwrap();
                    assert!(matches!(
                        store.apply_committed_up_to(b.last_order()).unwrap()[0].1,
                        ApplyOutcome::Rejected { .. }
                    ));
                }
                cmd = failure(&rec.event, reg.incarnation);
                assert!(serde_json::to_vec(&cmd).unwrap().len() < 512);
                let mut wire = serde_json::to_value(&cmd).unwrap();
                assert_eq!(
                    serde_json::from_value::<ControllerCommand>(wire.clone()).unwrap(),
                    cmd
                );
                for invalid in [
                    serde_json::to_value(&rec.event).unwrap(),
                    serde_json::json!(vec![0; 31]),
                    serde_json::json!(vec![0; 33]),
                ] {
                    wire["entry"]["event"] = invalid;
                    assert!(serde_json::from_value::<ControllerCommand>(wire.clone()).is_err());
                }
                expected.push(rec.event.clone());
            }
            commands.push(cmd);
        }
        batch(commands);
    }
    assert_eq!(OUTBOX_DECODES.get(), 64);
    drop(store);
    let store = open(&dir);
    let failures = store.test_dlq_payloads().unwrap();
    assert_eq!(failures.len(), expected.len());
    for event in expected {
        assert!(failures.iter().any(|f| f.event == event));
    }
}

#[test]
fn dlq_pressure_preserves_the_pin_and_paging_never_reads_event_data() {
    use crate::store::{ApplyOutcome, PinnedEvent};
    use contracts::events::HookDlqQuery;
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    register(&store, "orchard", "https://example.org/test");
    let rec = record(&store);
    commit_store_cmd(&store, &ControllerCommand::PinHookBatch { first: 1 });
    let target = HookTarget {
        seq: 1,
        source: rec.event.source.clone(),
        hook_id: "orchard".into(),
        incarnation: store.hook_registrations().1[0].incarnation,
    };
    let mut event = rec.event.clone();
    event.data = serde_json::json!("x".repeat(64000));
    let failure = HookDlqEntry {
        incarnation: target.incarnation,
        entry_id: "failure-000".into(),
        hook_id: target.hook_id.clone(),
        event,
        attempts: 1,
        last_error: "HTTP 503".into(),
        last_http_status: Some(503),
        failed_at_ms: 1,
    };
    let unit = serde_json::to_vec(&failure).unwrap().len() + failure.entry_id.len();
    let mut ids = std::collections::BTreeSet::new();
    for i in 0..100 {
        let mut item = failure.clone();
        item.entry_id = format!("failure-{i:03}");
        let id = item.entry_id.clone();
        let b = store
            .stage_leader_batch(
                AuthorityTerm(1),
                &ControllerCommand::UpsertHookDlq {
                    entry: Box::new(item),
                },
            )
            .unwrap();
        if matches!(
            store.apply_committed_up_to(b.last_order()).unwrap()[0].1,
            ApplyOutcome::Rejected { .. }
        ) {
            break;
        }
        ids.insert(id);
    }
    assert!((2..100).contains(&ids.len()));
    let retained = unit * ids.len();
    assert_eq!(store.retained_hook_bytes(), retained);
    drop(store);
    let store = open(&dir);
    assert_eq!(store.retained_hook_bytes(), retained);
    let mut cursor = None;
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let page = store
            .list_hook_dlq(HookDlqQuery {
                cursor,
                limit: Some(3),
                ..Default::default()
            })
            .unwrap();
        assert!(page.entries.len() <= 3);
        assert!(serde_json::to_vec(&page).unwrap().len() < 2048);
        for entry in page.entries {
            assert!(seen.insert(entry.entry_id));
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen, ids);
    assert_eq!(
        store
            .get_hook_dlq(&failure.entry_id)
            .unwrap()
            .unwrap()
            .event,
        failure.event
    );
    // Attempting another full-size failure cannot install a completion marker.
    let mut pinned = failure
        .clone()
        .map_event(|_| PinnedEvent::of(&rec.event).unwrap());
    pinned.last_error = "e".repeat(64000);
    let complete = ControllerCommand::CompleteHookTarget {
        target: Box::new(target.clone()),
        entry: Some(Box::new(pinned)),
    };
    let b = store
        .stage_leader_batch(AuthorityTerm(1), &complete)
        .unwrap();
    assert!(matches!(
        store.apply_committed_up_to(b.last_order()).unwrap()[0].1,
        ApplyOutcome::Rejected { .. }
    ));
    assert!(store.hook_record_pinned(1));
    assert!(!store.hook_target_complete(&target));
    assert_eq!(store.outbox_dispatch_cursor(), 0);
    assert_eq!(store.retained_hook_bytes(), retained);
    for _ in 0..2 {
        commit_store_cmd(
            &store,
            &ControllerCommand::RemoveHookDlq {
                entry_id: failure.entry_id.clone(),
            },
        );
        assert_eq!(store.retained_hook_bytes(), retained - unit);
    }
    commit_store_cmd(&store, &complete);
    assert!(store.hook_target_complete(&target));
    let bytes = store.retained_hook_bytes();
    drop(store);
    let store = open(&dir);
    commit_store_cmd(&store, &complete);
    assert_eq!(store.retained_hook_bytes(), bytes);
    assert_eq!(store.hook_dlq_count(), ids.len());
}

#[test]
fn committed_hook_admission_survives_restart_without_local_development_settings() {
    let live = tempfile::tempdir().unwrap();
    let cold = tempfile::tempdir().unwrap();
    let leader = open(&live);
    let cmd = registration("local", "http://127.0.0.1:1234/events");
    let batch = leader.stage_leader_batch(AuthorityTerm(1), &cmd).unwrap();
    let follower = open(&cold);
    follower.handle_replicate_batch(&batch).unwrap();
    drop(follower);
    leader.apply_committed_up_to(batch.last_order()).unwrap();
    let follower =
        ControllerStore::open(cold.path(), ReplicaGroupId([70; 16]), ReplicaId([71; 16])).unwrap();
    assert!(!follower.allow_loopback_hooks());
    follower.apply_committed_up_to(batch.last_order()).unwrap();
    assert_eq!(leader.hook_registrations().1.len(), 1);
    assert_eq!(leader.hook_registrations(), follower.hook_registrations());
    assert!(
        ControllerHooks::new()
            .unwrap()
            .sync_from_store(&follower)
            .is_err()
    );
    let denied = follower.stage_leader_batch(AuthorityTerm(2), &cmd).unwrap();
    assert!(matches!(
        follower.apply_committed_up_to(denied.last_order()).unwrap()[0].1,
        crate::store::ApplyOutcome::Rejected { .. }
    ));
    assert_eq!(leader.hook_registrations(), follower.hook_registrations());
}

#[test]
fn rejected_progress_preserves_the_exact_admitted_prefix_across_restart() {
    use ControllerCommand::{PinHookBatch as Pin, SetOutboxDispatchCursor as Advance};
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    register(&store, "orchard", "https://example.org/test");
    let rec = record(&store);
    record(&store);
    commit_store_cmd(&store, &Pin { first: 1 });
    let target = HookTarget {
        seq: 1,
        source: rec.event.source.clone(),
        hook_id: "orchard".into(),
        incarnation: store.hook_registrations().1[0].incarnation,
    };
    commit_store_cmd(
        &store,
        &ControllerCommand::CompleteHookTarget {
            target: Box::new(target.clone()),
            entry: None,
        },
    );
    let pins = store.hook_dispatch_batch(0, 10).unwrap();
    assert_eq!(pins.len(), 2);
    let check = |store: &ControllerStore| {
        assert_eq!(store.hook_dispatch_batch(0, 10).unwrap(), pins);
        assert_eq!(store.outbox_dispatch_cursor(), 0);
        assert!(store.hook_target_complete(&target));
    };
    for command in [
        Pin { first: 2 },
        Advance { seq: 3 },
        Advance { seq: u64::MAX },
    ] {
        let b = store
            .stage_leader_batch(AuthorityTerm(1), &command)
            .unwrap();
        assert!(matches!(
            store.apply_committed_up_to(b.last_order()).unwrap()[0].1,
            crate::store::ApplyOutcome::Rejected { .. }
        ));
        check(&store);
    }
    record(&store);
    let b = store
        .stage_leader_batch(AuthorityTerm(1), &Advance { seq: 3 })
        .unwrap();
    assert!(matches!(
        store.apply_committed_up_to(b.last_order()).unwrap()[0].1,
        crate::store::ApplyOutcome::Rejected { .. }
    ));
    drop(store);
    let store = open(&dir);
    check(&store);
    for command in [
        Pin { first: 1 },
        Advance { seq: 1 },
        Pin { first: 1 },
        Advance { seq: 1 },
    ] {
        commit_store_cmd(&store, &command);
    }
    assert_eq!(store.hook_dispatch_batch(1, 10).unwrap(), pins[1..]);
    commit_store_cmd(&store, &Advance { seq: 2 });
    drop(store);
    let store = open(&dir);
    assert_eq!(store.outbox_dispatch_cursor(), 2);
    assert!(!store.hook_record_pinned(2));
    assert_eq!(store.hook_dispatch_batch(2, 10).unwrap()[0].seq, 3);
}

#[test]
fn lagged_sequence_notifications_share_the_durable_tail() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let mut rx = store.subscribe_outbox();
    for i in 1..=513 {
        let mut event = make_test_outbox_event(i).event;
        if i == 1 || i == 513 {
            event.data = serde_json::json!("z".repeat(64000));
        }
        commit_store_cmd(
            &store,
            &ControllerCommand::RecordOutboxEvent {
                event: Box::new(event),
                created_at_ms: i,
            },
        );
    }
    assert!(matches!(
        rx.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Lagged(1))
    ));
    for seq in 2..=513 {
        assert_eq!(rx.try_recv().unwrap(), seq);
    }
    let tail = store.list_outbox_events(0, 513).unwrap();
    assert_eq!(tail.len(), 513);
    for index in [0, 512] {
        let rec = &tail[index];
        assert_eq!(rec.event.data.as_str().unwrap().len(), 64000);
        assert!(Arc::ptr_eq(
            rec,
            &store.replay_outbox_events(rec.seq, None, 1).unwrap()[0]
        ));
    }
    drop(store);
    assert_eq!(open(&dir).list_outbox_events(0, 513).unwrap(), tail);
}

#[tokio::test]
async fn filters_skip_preparation_and_refresh_does_not_change_the_admitted_order() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let rec = record(&store);
    let (url, hits, server) = endpoint(200).await;
    let hooks = HookEngine::new(HookDispatcherConfig {
        allow_loopback: true,
        ..Default::default()
    })
    .unwrap();
    let ControllerCommand::UpsertHook { hook, .. } = registration("b", &url) else {
        unreachable!()
    };
    let mut catalog = vec![(*hook).clone()];
    for i in 0..1000 {
        let mut miss = (*hook).clone();
        miss.id = format!("m-{i}");
        miss.enabled = i % 2 == 0;
        miss.filter.event_types = vec!["unrelated".into()];
        catalog.push(miss);
    }
    hooks
        .install_snapshot(catalog.iter().map(|h| (h, 1)))
        .unwrap();
    let mut p = progress(&store, &rec).await;
    let refreshed = hooks.clone();
    let invoked = Arc::new(AtomicUsize::new(0));
    let count = invoked.clone();
    p.active = Arc::new(move || {
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            let mut extra = (*hook).clone();
            extra.id = "a".into();
            refreshed
                .install_snapshot([(&extra, 2), (&hook, 1)])
                .unwrap();
        }
        true
    });
    // The admitted incarnation must complete once, even across the catalog swap.
    register(&store, "b", &url);
    let results = hooks
        .dispatch_with_progress(&rec.event, 1, p.clone())
        .await
        .unwrap();
    assert_eq!(results.len(), 501);
    assert_eq!(results[0].hook_id, "b");
    assert!(results[1..].iter().all(|r| r.skipped_filter));
    assert!(results.windows(2).all(|w| w[0].hook_id < w[1].hook_id));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(p.completed("b", 1));
    assert_eq!(hooks.list_hooks().len(), 2);
    assert!(
        invoked.load(Ordering::SeqCst) < 10,
        "filter misses must not prepare delivery"
    );

    server.abort();
}

#[test]
fn hook_state_drains_after_leadership_transfer_and_restart_in_four_groups() {
    use crate::store::PinnedEvent;
    use ControllerCommand::*;
    for shard in 1..=4 {
        let left = tempfile::tempdir().unwrap();
        let right = tempfile::tempdir().unwrap();
        let open_peer = |dir: &tempfile::TempDir, id| {
            ControllerStore::open(dir.path(), ReplicaGroupId([shard; 16]), ReplicaId([id; 16]))
                .unwrap()
        };
        let replicate = |sender: &ControllerStore, peer: &ControllerStore, term, commands| {
            let batch = sender
                .stage_leader_batch(AuthorityTerm(term), &Batch { commands })
                .unwrap();
            peer.handle_replicate_batch(&batch).unwrap();
            for side in [sender, peer] {
                let replies = side.apply_committed_up_to(batch.last_order()).unwrap();
                let crate::store::ApplyOutcome::Batch(items) = &replies[0].1 else {
                    panic!("expected batch")
                };
                assert!(
                    items
                        .iter()
                        .all(|item| !matches!(item, crate::store::ApplyOutcome::Rejected { .. }))
                );
            }
        };
        let a = open_peer(&left, 1);
        let b = open_peer(&right, 2);
        let event = make_test_outbox_event(1).event;
        let target = HookTarget {
            seq: 1,
            source: event.source.clone(),
            hook_id: "orchard".into(),
            incarnation: 1,
        };
        let entry = HookDlqEntry {
            incarnation: 1,
            entry_id: String::new(),
            hook_id: target.hook_id.clone(),
            event: PinnedEvent::of(&event).unwrap(),
            attempts: 1,
            last_error: "HTTP 503".into(),
            last_http_status: Some(503),
            failed_at_ms: 1,
        };
        replicate(
            &a,
            &b,
            1,
            vec![
                registration("orchard", "https://example.org/events"),
                RecordOutboxEvent {
                    event: Box::new(event),
                    created_at_ms: 1,
                },
                PinHookBatch { first: 1 },
                CompleteHookTarget {
                    target: Box::new(target.clone()),
                    entry: Some(Box::new(entry)),
                },
            ],
        );
        drop(b);
        let promoted = open_peer(&right, 2);
        assert!(promoted.hook_target_complete(&target));
        assert!(promoted.hook_record_pinned(1));
        assert!(promoted.retained_hook_bytes() > 0);
        assert_eq!(promoted.retained_hook_bytes(), a.retained_hook_bytes());
        let id = promoted
            .list_hook_dlq(Default::default())
            .unwrap()
            .entries
            .remove(0)
            .entry_id;
        replicate(
            &promoted,
            &a,
            2,
            vec![
                SetOutboxDispatchCursor { seq: 1 },
                RemoveHookDlq { entry_id: id },
            ],
        );
        drop(a);
        drop(promoted);
        for peer in [open_peer(&left, 1), open_peer(&right, 2)] {
            assert_eq!(peer.outbox_dispatch_cursor(), 1);
            peer.assert_hook_progress_drained();
        }
    }
}

#[test]
fn scoped_dead_letters_split_on_encoded_bytes_and_survive_cursor_deletion() {
    use contracts::events::HookDlqQuery;
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let query = HookDlqQuery {
        hook_prefix: "tenant-a.".into(),
        limit: Some(100),
        ..Default::default()
    };
    for i in 0..13 {
        let entry = HookDlqEntry {
            incarnation: 1,
            entry_id: format!("failure-{i:02}"),
            hook_id: if i == 12 {
                "tenant-b.alert"
            } else {
                "tenant-a.alert"
            }
            .into(),
            event: make_test_outbox_event(1).event,
            attempts: 1,
            last_error: "\0".repeat(4097),
            last_http_status: Some(503),
            failed_at_ms: 1,
        };
        commit_store_cmd(
            &store,
            &ControllerCommand::UpsertHookDlq {
                entry: Box::new(entry),
            },
        );
    }
    let page = store.list_hook_dlq(query.clone()).unwrap();
    assert!((1..12).contains(&page.entries.len()));
    assert!(serde_json::to_vec(&page).unwrap().len() <= 256 * 1024);
    let last = page.entries.last().unwrap().entry_id.clone();
    commit_store_cmd(&store, &ControllerCommand::RemoveHookDlq { entry_id: last });
    let next = store
        .list_hook_dlq(HookDlqQuery {
            cursor: page.next_cursor,
            ..query.clone()
        })
        .unwrap();
    assert!(next.next_cursor.is_none());
    assert_eq!(
        page.entries
            .iter()
            .chain(&next.entries)
            .map(|e| e.entry_id.clone())
            .collect::<Vec<_>>(),
        (0..12)
            .map(|i| format!("failure-{i:02}"))
            .collect::<Vec<_>>()
    );
    assert!(
        store
            .list_hook_dlq(HookDlqQuery {
                cursor: Some("tenant-b.alert/failure-12".into()),
                ..query.clone()
            })
            .is_err()
    );
    for limit in [0, 101] {
        assert!(
            store
                .list_hook_dlq(HookDlqQuery {
                    limit: Some(limit),
                    ..query.clone()
                })
                .is_err()
        );
    }
}
