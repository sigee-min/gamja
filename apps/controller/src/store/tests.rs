#![allow(clippy::disallowed_types)]
use super::{
    COMMAND_MUTATION_TAG, ControllerCommand as Cmd, ControllerStore, MAX_CATCHUP_LOG_BYTES,
    commands::{RaftMeta, RotateScimTokenCmd},
    open_or_create_store,
    snapshot::{
        CatalogSnapshotDelta, ControllerReadSnapshot, OpsSnapshotDelta, SecuritySnapshotDelta,
        SnapshotDelta, TopologySnapshotDelta, build_snapshot_from_db,
    },
};
use ::replication::CatchupLog;
use bytes::Bytes;
use contracts::{
    controller::{AgentRecord, ReplicaGroupRecord, TopologyDelta},
    replication::{
        AuthorityTerm, FetchLogRequest, ReplicaGroupId, ReplicaId, ReplicatedBatch, ReplicatedEntry,
    },
    security_shield::ShieldPolicy,
    table::{PartitionDirectorySnapshot, PartitionId, TableId, TableSchema},
};
use model::{ChunkId, Error};
use serde::de::DeserializeOwned;
use std::{
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};
use tempfile::tempdir;

const AUD: &str = r#"{"timestamp_ms":100,"actor":"test","actor_role":"cli_admin","action":"op","target":"t","confirmation_digest":null,"outcome":"ok","detail":"d"}"#;
fn de<T: DeserializeOwned>(s: &str) -> T {
    serde_json::from_str(s).unwrap()
}
fn batch(order: u64, term: u64, len: usize) -> ReplicatedBatch {
    let (payload, prev) = (Bytes::from(vec![b'x'; len]), order.saturating_sub(1));
    let b = ReplicatedBatch {
        group: ReplicaGroupId([7; 16]),
        term: AuthorityTerm(term),
        leader: ReplicaId([1; 16]),
        prev_order: prev,
        prev_term: AuthorityTerm(if prev == 0 { 0 } else { term }),
        entry_term: AuthorityTerm(term),
        leader_commit: prev,
        entries: vec![ReplicatedEntry {
            shard_id: 0,
            order,
            epoch: term,
            origin_incarnation: [1; 16],
            origin_sequence: order,
            mutation: COMMAND_MUTATION_TAG.to_vec(),
            payload_hash: ChunkId::from_bytes(&payload),
            payload,
        }],
    };
    b.validate().unwrap();
    b
}
fn agent_json(id: u8, role: &str, gid: Option<ReplicaGroupId>) -> String {
    let rid = ReplicaId([id; 16]).to_hex();
    let g = gid.map_or_else(|| "null".into(), |x| format!("\"{}\"", x.to_hex()));
    format!(
        r#"{{"replica_id":"{rid}","pool_id":"pool-a","node_id":"node-{id}","rack":"rack-1","rpc_addr":"127.0.0.1:700{id}","role":"{role}","node_state":"active","labels":{{}},"last_heartbeat_ms":100,"last_status":{{"replica_id":"{rid}","pool_id":"pool-a","node_id":"node-{id}","rack":"rack-1","node_state":"active","role":"{role}","group_id":{g},"last_term":1,"last_order":1,"committed_order":1,"applied_order":1,"generation":1,"uptime_secs":1,"version":"0.1.0","rpc_addr":"127.0.0.1:700{id}","disk":{{"capacity_bytes":0,"committed_bytes":0,"reusable_bytes":0,"unallocated_bytes":0,"append_only":false,"oldest_pinned_snapshot_age_secs":0,"pending_free_segments":0,"gc_runs_total":0,"gc_reclaimed_bytes_total":0,"gc_adaptive_threshold_percent":0}},"memory":{{"budget_bytes":0,"used_bytes":0,"peak_bytes":0,"cache_bytes":0,"rss_bytes":0,"s3_fifo_small_entries":0,"s3_fifo_main_entries":0,"s3_fifo_ghost_entries":0,"s3_fifo_hits_total":0,"s3_fifo_misses_total":0,"s3_fifo_promotions_total":0,"elastic_reclaims_total":0,"elastic_reclaimed_bytes_total":0,"memory_denials_total":0}},"activity":{{"transactions":0,"journal_appends":0,"journal_waiters":0,"read_views":0,"write_waiters":0,"draining":false}}}}}}"#
    )
}
fn schema_json(id: u64, name: &str) -> String {
    format!(
        r#"{{"id":{id},"name":"{name}","ownership":"User","key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":null}},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{{"read_capacity_units":0,"write_capacity_units":0}},"created_at_ms":1000,"incarnation":0,"stream_specification":null,"schema_version":0}}"#
    )
}
fn tok_json(id: u8, exp: u64) -> String {
    let tid = format!("{id:02x}").repeat(16);
    let h = format!("[{}]", vec!["5"; 32].join(","));
    format!(
        r#"{{"token_id":"{tid}","secret_hash":{h},"role":"agent","node_hint":"node-1","created_by":"admin","created_at_ms":100,"expires_at_ms":{exp},"max_uses":2,"used_count":0,"revoked":false}}"#
    )
}
fn cert_json(serial: u64, fp: u8, iss: u64, exp: u64) -> String {
    let f = format!("[{}]", vec![fp.to_string(); 16].join(","));
    let key = serde_json::json!(vec![fp; 32]);
    format!(
        r#"{{"serial":{serial},"fingerprint":{f},"role":"agent","node_id":"node-1","dns_names":[],"ip_addrs":[],"issued_at_ms":{iss},"expires_at_ms":{exp},"pubkey_sha256":{key},"revoked":false}}"#
    )
}
fn apply(s: &ControllerStore, cmd: &Cmd) {
    let _ = apply_outcome(s, cmd);
}
fn apply_outcome(s: &ControllerStore, cmd: &Cmd) -> super::ApplyOutcome {
    let b = s.stage_leader_batch(AuthorityTerm(1), cmd).unwrap();
    s.apply_committed_up_to(b.last_order())
        .unwrap()
        .pop()
        .unwrap()
        .1
}
fn apply_j(s: &ControllerStore, raw: &str) {
    apply(s, &de::<Cmd>(raw));
}
fn apply_conflict_j(s: &ControllerStore, raw: &str) {
    let b = s
        .stage_leader_batch(AuthorityTerm(1), &de::<Cmd>(raw))
        .unwrap();
    assert!(matches!(
        s.apply_committed_up_to(b.last_order())
            .unwrap()
            .pop()
            .unwrap()
            .1
            .into_result(),
        Err(Error::Conflict(_))
    ));
}
fn assert_parity(s: &ControllerStore) {
    let (live, g) = (s.snapshot.load_full(), s.lock_inner().unwrap());
    assert_eq!(
        *live,
        build_snapshot_from_db(&s.db, &g.meta, &g.log).unwrap()
    );
}

#[test]
fn catchup_log_persists_appends_truncates_compacts_and_reopens() {
    let dir = tempdir().unwrap();
    let volume_store = open_or_create_store(&dir.path().join("clog.img"), 16 << 20).unwrap();
    let clog_dir = dir.path().join("catchup");
    let log = CatchupLog::open(
        clog_dir.clone(),
        Arc::clone(&volume_store),
        MAX_CATCHUP_LOG_BYTES as u64,
    )
    .unwrap();
    for ord in 1..=3 {
        log.append_with_commit_floor(&batch(ord, 1, 64), 1).unwrap();
    }
    log.truncate_from(2, 1).unwrap();
    assert_eq!(log.last_order(), 1);
    assert!(matches!(log.truncate_from(1, 1), Err(Error::Conflict(_))));
    log.append_with_commit_floor(&batch(2, 2, 64), 1).unwrap();

    let log = CatchupLog::open(
        clog_dir.clone(),
        Arc::clone(&volume_store),
        MAX_CATCHUP_LOG_BYTES as u64,
    )
    .unwrap();
    assert!(log.last_order() == 2 && log.get_batch(2).unwrap().unwrap().term == AuthorityTerm(2));
    for ord in 3..=9 {
        log.append_with_commit_floor(&batch(ord, 2, 700 * 1024), ord - 1)
            .unwrap();
    }
    assert!(log.total_bytes() <= MAX_CATCHUP_LOG_BYTES as u64);
    log.append_with_commit_floor(&batch(10, 2, 128), 9).unwrap();
    let r2 = CatchupLog::open(clog_dir, volume_store, MAX_CATCHUP_LOG_BYTES as u64).unwrap();
    assert!(
        r2.get_batch(1).unwrap().is_none()
            && r2.get_batch(10).unwrap().is_some()
            && r2.total_bytes() <= MAX_CATCHUP_LOG_BYTES as u64
    );
}

#[test]
fn decision_home_survives_lower_group_join_and_controller_reopen() {
    let dir = tempdir().unwrap();
    let open =
        || ControllerStore::open(dir.path(), ReplicaGroupId([9; 16]), ReplicaId([1; 16])).unwrap();
    let home = ReplicaGroupId([71; 16]);
    {
        let store = open();
        for (id, group) in [
            (1, None),
            (2, Some(home)),
            (3, Some(ReplicaGroupId([70; 16]))),
        ] {
            apply_j(
                &store,
                &format!(
                    r#"{{"cmd":"upsert_agent","record":{}}}"#,
                    agent_json(id, "primary", group)
                ),
            );
        }
        let (_, _, _, snapshot, _) = store.watch_topology_delta(1, None, |agents| agents.to_vec());
        let snapshot = snapshot.unwrap();
        assert_eq!(snapshot.replica_groups.len(), 2);
        assert_eq!(snapshot.decision_group, Some(home));
        let (_, _, delta, snapshot, _) =
            store.watch_topology_delta(2, None, |agents| agents.to_vec());
        assert!(snapshot.is_none());
        assert_eq!(
            delta.unwrap().upserted_groups[0].group_id,
            ReplicaGroupId([70; 16])
        );
    }
    let (_, _, _, snapshot, _) = open().watch_topology_delta(0, None, |agents| agents.to_vec());
    assert_eq!(snapshot.unwrap().decision_group, Some(home));
}

#[test]
fn store_dedups_group_wait_free_reads_and_poisoned_mutex_fail_closed() {
    let dir = tempdir().unwrap();
    let (gid, grp, pid) = (
        ReplicaGroupId([9; 16]),
        ReplicaGroupId([10; 16]),
        ReplicaId([1; 16]),
    );
    let store = Arc::new(ControllerStore::open(dir.path(), gid, pid).unwrap());

    for (id, role) in [(2u8, "follower"), (3, "follower"), (1, "primary")] {
        apply_j(
            &store,
            &format!(
                r#"{{"cmd":"upsert_agent","record":{}}}"#,
                agent_json(id, role, Some(grp))
            ),
        );
    }
    let g = store.find_replica_group(grp).unwrap().unwrap();
    assert!(g.members.len() == 3 && g.leader_replica == pid);
    let tid_j = format!("[{}]", vec!["4"; 16].join(","));
    apply_j(
        &store,
        &format!(
            r#"{{"cmd":"issue_join_token","record":{},"audit":{AUD}}}"#,
            tok_json(4, 10_000)
        ),
    );
    apply_j(
        &store,
        &format!(r#"{{"cmd":"revoke_join_token","token_id":{tid_j},"audit":{AUD}}}"#),
    );
    assert!(
        store
            .get_join_token(&[4; 16])
            .unwrap()
            .unwrap()
            .summary
            .revoked
    );

    let ((ent_tx, ent_rx), (rel_tx, rel_rx)) = (mpsc::channel(), mpsc::channel());
    let rel_rx = Arc::new(std::sync::Mutex::new(rel_rx));
    store.lock_inner().unwrap().stage_hook = Some(Arc::new(move || {
        let _ = ent_tx.send(());
        let _ = rel_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
    }));
    let ws = Arc::clone(&store);
    let a4: Cmd = de(&format!(
        r#"{{"cmd":"upsert_agent","record":{}}}"#,
        agent_json(4, "follower", Some(grp))
    ));
    let writer = thread::spawn(move || ws.stage_leader_batch(AuthorityTerm(1), &a4));
    ent_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(store.inner.try_lock().is_err());

    let (rs, (rtx, rrx)) = (Arc::clone(&store), mpsc::channel());
    thread::spawn(move || {
        let ok = rs.raft_meta().applied_order == 5
            && rs.last_log_cursor() == (5, AuthorityTerm(1))
            && rs.list_agents().unwrap().len() == 3
            && rs
                .find_agent_by_node_id("node-1")
                .unwrap()
                .unwrap()
                .replica_id
                == pid
            && rs.find_agent_by_replica_id(pid).unwrap().unwrap().node_id == "node-1"
            && rs.list_replica_groups().unwrap().len() == 1
            && rs.find_replica_group(grp).unwrap().unwrap().leader_replica == pid;
        let _ = rtx.send(ok);
    });
    assert!(rrx.recv_timeout(Duration::from_secs(2)).unwrap());
    rel_tx.send(()).unwrap();
    store
        .apply_committed_up_to(writer.join().unwrap().unwrap().last_order())
        .unwrap();
    assert_eq!(store.list_agents().unwrap().len(), 4);

    let ps = Arc::clone(&store);
    let _ = thread::spawn(move || {
        let _g = ps.inner.lock().unwrap();
        panic!("poison");
    })
    .join();
    let rep_b = ReplicatedBatch {
        group: gid,
        term: AuthorityTerm(1),
        leader: pid,
        prev_order: 1,
        prev_term: AuthorityTerm(1),
        entry_term: AuthorityTerm(1),
        leader_commit: 1,
        entries: vec![batch(2, 1, 16).entries.remove(0)],
    };
    let fl = FetchLogRequest {
        group: gid,
        requester: ReplicaId([2; 16]),
        min_term: AuthorityTerm(1),
        after_order: 0,
        max_entries: 8,
        max_bytes: 1024,
    };
    fn is_unk<T>(r: Result<T, Error>) -> bool {
        matches!(r, Err(Error::OutcomeUnknown(_)))
    }
    assert!(
        store.inner.is_poisoned()
            && is_unk(store.persist_term_and_vote(2, None))
            && is_unk(store.stage_leader_batch(AuthorityTerm(1), &Cmd::Noop))
            && is_unk(store.apply_committed_up_to(2))
            && is_unk(store.handle_replicate_batch(&rep_b))
            && is_unk(store.handle_fetch_log(fl))
            && is_unk(store.fetch_batches_after(0, 8, 1024))
            && store.list_agents().unwrap().len() == 4
            && store.raft_meta().applied_order == 6
    );
}

#[test]
fn snapshot_parity_tables_epoch_fencing_batch_ring_gc_and_arc_sharing() {
    let dir = tempdir().unwrap();
    let (cap, gid, grp, pid) = (
        16 << 20,
        ReplicaGroupId([9; 16]),
        ReplicaGroupId([10; 16]),
        ReplicaId([1; 16]),
    );
    let store = ControllerStore::open_with_capacity(dir.path(), gid, pid, cap).unwrap();
    assert_eq!(store.state_capacity_bytes(), cap);
    store.persist_term_and_vote(1, Some(pid)).unwrap();
    store.set_max_delta_ring(3).unwrap();

    let (phex, ghex) = (pid.to_hex(), grp.to_hex());
    let (ski, pin, t8) = (
        format!("[{}]", vec!["4"; 20].join(",")),
        format!("[{}]", vec!["5"; 32].join(",")),
        format!("[{}]", vec!["8"; 16].join(",")),
    );
    for raw in [
        format!(
            r#"{{"cmd":"init_ca","root":{{"cluster_id":"cluster-1","root_cert_pem":"pem","root_key_pkcs8_der":[1,2,3],"ski":{ski},"ca_sha256_pin":{pin},"next_serial":10}}}}"#
        ),
        format!(
            r#"{{"cmd":"issue_join_token","record":{},"audit":{AUD}}}"#,
            tok_json(8, 10_000)
        ),
        format!(
            r#"{{"cmd":"enroll_cert","token_id":{t8},"now_ms":200,"cert_record":{},"audit":{AUD}}}"#,
            cert_json(10, 6, 200, 20_000)
        ),
        format!(
            r#"{{"cmd":"renew_cert","cert_record":{},"audit":{AUD}}}"#,
            cert_json(11, 7, 300, 30_000)
        ),
        format!(
            r#"{{"cmd":"upsert_agent","record":{}}}"#,
            agent_json(1, "primary", Some(grp))
        ),
        format!(
            r#"{{"cmd":"admin_audit_and_state","audit":{AUD},"agent_state_update":["{phex}","draining"],"group_update":{{"group_id":"{ghex}","leader_replica":"{phex}","term":2,"members":["{phex}"],"erasure":null,"last_promotion_ms":0,"sub_quorum_fail_closed":false}}}}"#
        ),
        format!(
            r#"{{"cmd":"commit_failover_update","group_update":null,"agent_updates":[{{"replica_id":"{phex}","role":"primary","node_state":"active","term":2,"durable_order":7,"heartbeat_ms":500}}],"audit":{AUD}}}"#
        ),
        format!(
            r#"{{"cmd":"set_scrub_iops","config":{{"target_node_id":"node-1","iops_limit":500,"updated_at_ms":100}},"audit":{AUD}}}"#
        ),
        format!(
            r#"{{"cmd":"upsert_shield_policy","expected_policy_revision":0,"policy":{{"enabled":true,"compression_ratio_floor":0.95,"min_burst_ops":32,"min_burst_bytes":1048576,"window_secs":60,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":86400,"exempt_principals":[],"exempt_buckets":[]}},"audit":{AUD}}}"#
        ),
    ] {
        apply_j(&store, &raw);
    }
    assert_parity(&store);
    assert_eq!(store.token_and_cert_counts(250).unwrap(), (1, 2));

    let (ca0, sc0, sh0, fg0, tc0) = (
        store.get_ca_root().unwrap().unwrap(),
        store.get_scrub_iops_limit("node-1").unwrap(),
        store.shield_policy(),
        store.feature_gate(),
        store.table_catalog(),
    );
    apply_j(
        &store,
        &format!(
            r#"{{"cmd":"set_rebalance_throttle","config":{{"target":"rack-a","mbps":100,"updated_at_ms":200}},"audit":{AUD}}}"#
        ),
    );
    assert!(
        Arc::ptr_eq(&ca0, &store.get_ca_root().unwrap().unwrap())
            && Arc::ptr_eq(&sc0, &store.get_scrub_iops_limit("node-1").unwrap())
            && Arc::ptr_eq(&sh0, &store.shield_policy())
            && Arc::ptr_eq(&fg0, &store.feature_gate())
            && Arc::ptr_eq(&tc0, &store.table_catalog())
    );

    let (tid, p1, g1, g2) = (
        store.allocate_table_id().unwrap(),
        store.allocate_partition_id(),
        ReplicaGroupId([0x21; 16]).to_hex(),
        ReplicaGroupId([0x22; 16]).to_hex(),
    );
    let (sj, d1j) = (
        schema_json(tid.get(), "users"),
        format!(
            r#"{{"table_id":{},"epoch":1,"partitions":[{{"id":{},"table_id":{},"start_key":[],"end_key":null,"group_id":"{g1}","epoch":1}}]}}"#,
            tid.get(),
            p1.0,
            tid.get()
        ),
    );
    let ct = format!(
        r#"{{"cmd":"create_table","schema":{sj},"directory":{d1j},"replica_groups":[{{"group_id":"{g1}","leader_replica":"{phex}","term":1,"members":["{phex}"],"erasure":null,"last_promotion_ms":0,"sub_quorum_fail_closed":false}}],"audit":{AUD}}}"#
    );
    apply_j(&store, &ct);
    assert!(
        store.get_table_by_name("users").unwrap() == Some(de::<TableSchema>(&sj))
            && store.get_partition_directory(tid).unwrap()
                == Some(de::<PartitionDirectorySnapshot>(&d1j))
    );
    apply_conflict_j(&store, &ct);

    let p2 = store.allocate_partition_id();
    let r2hex = ReplicaId([2; 16]).to_hex();
    let flip = format!(
        r#"{{"cmd":"flip_partition_directory","table_id":{},"expected_epoch":1,"directory":{{"table_id":{},"epoch":2,"partitions":[{{"id":{},"table_id":{},"start_key":[],"end_key":[109],"group_id":"{g1}","epoch":2}},{{"id":{},"table_id":{},"start_key":[109],"end_key":null,"group_id":"{g2}","epoch":2}}]}},"replica_groups":[{{"group_id":"{g2}","leader_replica":"{r2hex}","term":1,"members":["{r2hex}"],"erasure":null,"last_promotion_ms":0,"sub_quorum_fail_closed":false}}],"audit":{AUD}}}"#,
        tid.get(),
        tid.get(),
        p1.0,
        tid.get(),
        p2.0,
        tid.get()
    );
    apply_j(&store, &flip);
    apply_conflict_j(&store, &flip);
    assert_parity(&store);
    apply_j(
        &store,
        &format!(r#"{{"cmd":"delete_table","table_name":"users","audit":{AUD}}}"#),
    );
    assert!(
        store.get_table_by_name("users").unwrap().is_none()
            && store.get_partition_directory(tid).unwrap().is_none()
            && store.allocate_table_id().unwrap() == TableId(2)
            && store.allocate_partition_id() == PartitionId(3)
    );
    assert_parity(&store);

    let s0 = store.wal_sync_count();
    let bcmds: Vec<Cmd> = (2..=5u8)
        .map(|i| {
            de(&format!(
                r#"{{"cmd":"upsert_agent","record":{}}}"#,
                agent_json(i, "primary", None)
            ))
        })
        .collect();
    let b = store
        .stage_leader_batch(AuthorityTerm(1), &Cmd::Batch { commands: bcmds })
        .unwrap();
    let out = store.apply_committed_up_to(b.last_order()).unwrap();
    assert!(
        matches!(&out[0].1, super::ApplyOutcome::Batch(v) if v.len() == 4)
            && store.wal_sync_count() == s0 + 1
    );
    for i in 6..=8u8 {
        apply_j(
            &store,
            &format!(
                r#"{{"cmd":"upsert_agent","record":{}}}"#,
                agent_json(i, "follower", None)
            ),
        );
    }
    let rev = store.raft_meta().revision;
    let ((_, _, inc, fi, _), (_, _, ov, fo, _)) = (
        store.watch_topology_delta(rev - 2, Some(100), |a| a.to_vec()),
        store.watch_topology_delta(1, Some(100), |a| a.to_vec()),
    );
    assert!(
        !inc.unwrap().requires_full_resync
            && fi.is_none()
            && ov.unwrap().requires_full_resync
            && fo.unwrap().agents.len() == 8
    );

    // Verify watch_topology_delta captures metadata, agents, and groups from one immutable
    // snapshot even if a topology commit races during liveness overlay.
    let (snap_rev, _, _, snap_full, _) = store.watch_topology_delta(0, Some(100), |durable| {
        apply_j(
            &store,
            &format!(
                r#"{{"cmd":"upsert_agent","record":{}}}"#,
                agent_json(9, "follower", None)
            ),
        );
        durable.to_vec()
    });
    assert_eq!(snap_rev, rev);
    assert_eq!(snap_full.unwrap().agents.len(), 8);
    let (meta_after, agents_after, _) = store.topology_snapshot_bundle();
    assert_eq!(meta_after.revision, rev + 1);
    assert_eq!(agents_after.len(), 9);

    apply_j(
        &store,
        &format!(
            r#"{{"cmd":"issue_join_token","record":{},"audit":{AUD}}}"#,
            tok_json(9, 1_000)
        ),
    );
    let t9 = format!("[{}]", vec!["9"; 16].join(","));
    let enroll_expired = format!(
        r#"{{"cmd":"enroll_cert","token_id":{t9},"now_ms":2000,"cert_record":{},"audit":{AUD}}}"#,
        cert_json(12, 9, 2_000, 40_000)
    );
    let assert_expired_rejected = |s: &ControllerStore| {
        let staged = s
            .stage_leader_batch(AuthorityTerm(1), &de::<Cmd>(&enroll_expired))
            .unwrap();
        assert!(matches!(
            s.apply_committed_up_to(staged.last_order())
                .unwrap()
                .pop()
                .unwrap()
                .1,
            super::ApplyOutcome::Rejected {
                kind: super::commands::RejectedKind::Unauthorized,
                ..
            }
        ));
    };
    assert_expired_rejected(&store);
    assert_eq!(store.token_and_cert_counts(2_000).unwrap(), (1, 2));

    drop(store);
    let reopened = ControllerStore::open_with_capacity(dir.path(), gid, pid, cap).unwrap();
    assert_expired_rejected(&reopened);
    let rev_before = reopened.raft_meta().revision;
    apply_j(
        &reopened,
        &format!(
            r#"{{"cmd":"upsert_agent","record":{}}}"#,
            agent_json(10, "follower", None)
        ),
    );
    assert_eq!(reopened.raft_meta().revision, rev_before + 1);
    assert_eq!(reopened.list_agents().unwrap().len(), 10);
    assert_parity(&reopened);
}

#[test]
fn primary_abort_fences_delayed_commit_after_reopen() {
    use contracts::ops::{
        ControllerExternalAuthUpsertReq,
        auth::{PrimaryDecision, PrimaryTransition},
    };
    let dir = tempdir().unwrap();
    let open =
        || ControllerStore::open(dir.path(), ReplicaGroupId([2; 16]), ReplicaId([2; 16])).unwrap();
    let store = open();
    let req: ControllerExternalAuthUpsertReq = de(
        r#"{"expected_revision":0,"change":{"oidc":{"enabled":true,"issuer_url":"https://primary.example.test","client_id":"console"}}}"#,
    );
    let old = store.external_auth_runtime_config();
    let next = req.clone().merge(old.clone(), 100).unwrap();
    let t = PrimaryTransition {
        id: "a".repeat(32),
        expected_revision: 0,
        intended: old.primary_change(&next).unwrap().unwrap(),
    };
    let command = |decision| {
        let mut config = req.clone();
        config.primary_decision = Some(decision);
        Cmd::UpsertExternalAuth {
            config: Box::new(config),
            audit: Box::new(de(&AUD.replace("cli_admin", "console"))),
        }
    };
    let delayed = command(PrimaryDecision::Commit(t.clone()));
    let abort = PrimaryDecision::Abort(t);
    apply(&store, &command(abort.clone()));
    drop(store);
    let reopened = open();
    apply_conflict_j(&reopened, &serde_json::to_string(&delayed).unwrap());
    let current = reopened.external_auth_runtime_config();
    assert_eq!(current.primary_decision, Some(abort));
    assert_eq!(current.config.revision, 1);
    assert_eq!(current.config.oidc, old.config.oidc);
}

#[test]
fn external_auth_masking_scim_rotate_reopen_and_delta_merge_equivalence() {
    let dir = tempdir().unwrap();
    let (gid, rid) = (ReplicaGroupId([2; 16]), ReplicaId([2; 16]));
    let store = ControllerStore::open(dir.path(), gid, rid).unwrap();
    use contracts::ops::{ControllerExternalAuthUpsertReq, ExternalAuthSection};
    let mut req: ControllerExternalAuthUpsertReq = de(
        r#"{"expected_revision":0,"change":{"oidc":{"enabled":true,"preset":"okta","issuer_url":"https://idp.example.com","client_id":"console-app","admin_claim":"groups","admin_value":"cluster-admins"}},"bootstrap_secrets":{"oidc_client_secret":"super-secret-oidc-key-9999","scim_static_bearer_token":"scim_static_initial_token_7777"}}"#,
    );
    let update = |mut r: ControllerExternalAuthUpsertReq| {
        use contracts::ops::auth::{PrimaryDecision, PrimaryTransition};
        let current = store.external_auth_runtime_config();
        if let Ok(next) = r.clone().merge(current.clone(), 100)
            && let Some(intended) = current.primary_change(&next).unwrap()
        {
            r.primary_decision = Some(PrimaryDecision::Commit(PrimaryTransition {
                id: format!("{:032x}", r.expected_revision),
                expected_revision: r.expected_revision,
                intended,
            }));
        }
        Cmd::UpsertExternalAuth {
            config: Box::new(r),
            audit: Box::new(de(&AUD.replace("cli_admin", "console"))),
        }
    };
    apply(&store, &update(req.clone()));
    apply_conflict_j(
        &store,
        &serde_json::to_string(&update(req.clone())).unwrap(),
    );
    apply(
        &store,
        &update(de(
            r#"{"expected_revision":1,"change":{"scim":{"enabled":true}}}"#,
        )),
    );
    let v1 = store.external_auth_config();
    let v1_runtime = store.external_auth_runtime_config();
    assert!(
        v1.oidc.enabled
            && v1.oidc.client_secret_masked.as_deref() == Some("****9999")
            && v1.scim.enabled
            && v1.scim.token_masked.as_deref() == Some("****7777")
            && v1_runtime
                .scim_static_bearer_token
                .as_ref()
                .map(|s| s.expose_secret())
                == Some("scim_static_initial_token_7777")
            && v1.revision == 2
            && v1.workload_oidc_issuers.is_empty()
            && !format!("{:?}", store.external_auth_internal())
                .contains("super-secret-oidc-key-9999")
            && !format!("{:?}", store.external_auth_internal())
                .contains("scim_static_initial_token_7777")
    );

    // Explicit OIDC replacement + SCIM rotation update Controller-owned credentials.
    let mut replace_oidc = req.clone();
    replace_oidc.expected_revision = 2;
    let ExternalAuthSection::Oidc(ref mut o) = replace_oidc.change else {
        unreachable!()
    };
    o.client_secret = Some(contracts::SecretString::new("rotated-oidc-secret-8888"));
    replace_oidc.bootstrap_secrets = None;
    apply(&store, &update(replace_oidc));
    assert_eq!(store.external_auth_config().revision, 3);
    let hash = "ab".repeat(32);
    let scim_raw = "scim_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    apply(
        &store,
        &Cmd::RotateScimToken(Box::new(RotateScimTokenCmd {
            token_hash: hash.clone(),
            token_masked: "scim***cafe".into(),
            static_bearer_token: Some(contracts::SecretString::new(scim_raw)),
            updated_at_ms: 1_700_000_002_000,
            audit: de(AUD),
        })),
    );
    // Blank save carrying STALE bootstrap_secrets must preserve Controller's rotated credentials.
    req.expected_revision = 3;
    let ExternalAuthSection::Oidc(ref mut o) = req.change else {
        unreachable!()
    };
    o.admin_value = "platform-admins".into();
    let rotated = store.external_auth_runtime_config();
    apply_conflict_j(
        &store,
        &serde_json::to_string(&update(req.clone())).unwrap(),
    );
    assert_eq!(store.external_auth_runtime_config(), rotated);
    req.expected_revision = rotated.config.revision;
    apply(&store, &update(req));
    assert_eq!(store.external_auth_config().revision, 5);
    let v3 = store.external_auth_config();
    assert!(
        v3.oidc.client_secret_masked.as_deref() == Some("****8888")
            && v3.oidc.admin_value == "platform-admins"
            && v3.scim.token_masked.as_deref() == Some("scim***cafe")
            && !format!("{:?}", store.external_auth_internal()).contains(scim_raw)
    );
    drop(store);
    let reopened = ControllerStore::open(dir.path(), gid, rid).unwrap();
    let runtime = reopened.external_auth_runtime_config();
    assert!(
        reopened.external_auth_config() == v3
            && reopened.external_auth_internal().scim.token_hash.as_deref() == Some(hash.as_str())
            && runtime
                .oidc_client_secret
                .as_ref()
                .map(|s| s.expose_secret())
                == Some("rotated-oidc-secret-8888")
            && runtime
                .scim_static_bearer_token
                .as_ref()
                .map(|s| s.expose_secret())
                == Some(scim_raw)
    );

    let base = ControllerReadSnapshot::default();
    let (mut wr, mut dt, mut dc, mut dop, mut ds) = (
        base.clone(),
        base.clone(),
        base.clone(),
        base.clone(),
        base.clone(),
    );
    wr.topology.delta_ring.entries.insert(
        1,
        (
            Arc::new(TopologyDelta {
                from_revision: 0,
                to_revision: 1,
                epoch: 1,
                ..Default::default()
            }),
            None,
        ),
    );
    dt.topology.issued_certs_count = 42;
    Arc::make_mut(&mut dc.catalog.table_catalog)
        .table_ids
        .insert(TableId(1), "t1".into());
    dop.ops.scrub_iops_limits.insert(
        Arc::from("node-diff"),
        Arc::new(de(
            r#"{"target_node_id":"node-diff","iops_limit":300,"updated_at_ms":1000}"#,
        )),
    );
    ds.security.shield_suspected_alerts_total = 3;
    assert!(base == wr && base != dt && base != dc && base != dop && base != ds);

    let delta_store = open_or_create_store(&dir.path().join("delta-merge.img"), 16 << 20).unwrap();
    let log = CatchupLog::open(
        dir.path().join("delta-merge-catchup"),
        delta_store,
        MAX_CATCHUP_LOG_BYTES as u64,
    )
    .unwrap();
    let g5 = ReplicaGroupId([5; 16]);
    let pdir: PartitionDirectorySnapshot = de(&format!(
        r#"{{"table_id":5,"epoch":1,"partitions":[{{"id":1,"table_id":5,"start_key":[],"end_key":null,"group_id":"{}","epoch":1}}]}}"#,
        g5.to_hex()
    ));
    let grp5: ReplicaGroupRecord = de(&format!(
        r#"{{"group_id":"{}","leader_replica":"{}","term":1,"members":["{}"],"erasure":null,"last_promotion_ms":0,"sub_quorum_fail_closed":false}}"#,
        g5.to_hex(),
        ReplicaId([1; 16]).to_hex(),
        ReplicaId([1; 16]).to_hex()
    ));
    let d1 = SnapshotDelta {
        topology: TopologySnapshotDelta {
            agents: vec![de::<AgentRecord>(&agent_json(1, "primary", Some(g5)))],
            issued_certs_count: Some(1),
            ..Default::default()
        },
        catalog: CatalogSnapshotDelta {
            upsert_tables: vec![de::<TableSchema>(&schema_json(5, "events"))],
            upsert_directories: vec![pdir],
            ..Default::default()
        },
        ops: OpsSnapshotDelta {
            upsert_scrub_iops: vec![de(
                r#"{"target_node_id":"node-1","iops_limit":400,"updated_at_ms":1000}"#,
            )],
            ..Default::default()
        },
        security: SecuritySnapshotDelta {
            shield_suspected_alerts_delta: 2,
            ..Default::default()
        },
    };
    let d2 = SnapshotDelta {
        topology: TopologySnapshotDelta {
            replica_groups: vec![grp5],
            issued_certs_count: Some(2),
            ..Default::default()
        },
        catalog: Default::default(),
        ops: OpsSnapshotDelta {
            upsert_rebalance_throttles: vec![de(
                r#"{"target":"rack-1","mbps":120,"updated_at_ms":2000}"#,
            )],
            ..Default::default()
        },
        security: SecuritySnapshotDelta {
            shield_policy: Some(ShieldPolicy {
                enabled: true,
                ..Default::default()
            }),
            shield_suspected_alerts_delta: 5,
            ..Default::default()
        },
    };
    let meta = |n| RaftMeta {
        revision: n,
        applied_order: n,
        applied_term: 1,
        ..Default::default()
    };
    let seq = base
        .apply_delta(&meta(1), &log, d1.clone())
        .apply_delta(&meta(2), &log, d2.clone());
    let mut merged = d1;
    merged.merge(d2);
    let combined = base.apply_delta(&meta(2), &log, merged);
    assert!(
        seq == combined
            && combined.topology.issued_certs_count == 2
            && combined.security.shield_suspected_alerts_total == 7
            && combined.catalog.table_catalog.tables.len() == 1
            && combined.ops.rebalance_throttles.len() == 1
    );
}

#[test]
fn raft_meta_requires_all_persisted_cursors_and_revisions() {
    let meta = RaftMeta::default();
    let current = serde_json::to_value(&meta).unwrap();
    assert_eq!(
        serde_json::from_value::<RaftMeta>(current.clone()).unwrap(),
        meta
    );
    for field in [
        "next_table_id",
        "next_partition_id",
        "cluster_epoch",
        "outbox_head_seq",
        "outbox_dispatch_cursor",
        "hook_dlq_head_seq",
        "domain_revisions",
        "shield_policy_revision",
        "dedup_head_seq",
    ] {
        let mut malformed = current.clone();
        malformed.as_object_mut().unwrap().remove(field).unwrap();
        let bytes = serde_json::to_vec(&malformed).unwrap();
        assert!(
            serde_json::from_slice::<RaftMeta>(&bytes).is_err(),
            "{field}"
        );

        let dir = tempdir().unwrap();
        let open =
            || ControllerStore::open(dir.path(), ReplicaGroupId([27; 16]), ReplicaId([3; 16]));
        let store = open().unwrap();
        let tx = store.db.begin_write().unwrap();
        tx.open_table(super::RAFT_META_TABLE.def())
            .unwrap()
            .insert(super::META_KEY, bytes.as_slice())
            .unwrap();
        tx.commit().unwrap();
        drop(store);
        assert!(open().is_err(), "reopened without {field}");
    }
}

#[test]
fn shield_policy_revision_survives_reopen_and_delayed_reply() {
    use contracts::security_shield::ShieldPolicyUpdate;
    let dir = tempdir().unwrap();
    let open =
        || ControllerStore::open(dir.path(), ReplicaGroupId([27; 16]), ReplicaId([3; 16])).unwrap();
    let original = ShieldPolicy {
        exempt_principals: vec!["svc:cinder-431".into()],
        ..Default::default()
    };
    {
        let store = open();
        let tx = store.db.begin_write().unwrap();
        super::SHIELD_POLICY_CODEC
            .put_into(
                &mut tx.open_table(super::OPS_STATE).unwrap(),
                super::apply::shield::OPS_SHIELD_POLICY_KEY,
                &original,
            )
            .unwrap();
        tx.commit().unwrap();
    }
    let store = open();
    assert_eq!(store.shield_status().policy, original);
    assert_eq!(store.shield_status().policy_revision, 0);
    let policy = ShieldPolicy {
        exempt_buckets: vec!["obsidian-vault-724".into()],
        ..Default::default()
    };
    assert!(
        serde_json::from_value::<ShieldPolicyUpdate>(serde_json::json!({"policy": policy}))
            .is_err()
    );
    let commit = |s: &ControllerStore, expected_policy_revision, policy| {
        let cmd = Cmd::UpsertShieldPolicy {
            expected_policy_revision,
            policy: Box::new(policy),
            audit: Box::new(de(AUD)),
        };
        let batch = s.stage_leader_batch(AuthorityTerm(1), &cmd).unwrap();
        s.apply_committed_up_to(batch.last_order())
            .unwrap()
            .pop()
            .unwrap()
            .1
    };
    let first = commit(&store, 0, policy.clone());
    let observed = store.shield_status();
    assert_eq!(observed.policy, policy);
    assert!(observed.policy_revision > 0);
    let next = commit(&store, observed.policy_revision, ShieldPolicy::default())
        .into_result()
        .unwrap()
        .0;
    let delayed = first.into_shield_policy_reply(policy).unwrap();
    assert_eq!(delayed.policy_revision, observed.policy_revision);
    assert_eq!(delayed.policy, observed.policy);
    assert!(next > delayed.policy_revision);
    drop(store);

    let reopened = open();
    let before = reopened.raft_meta();
    assert_eq!(reopened.shield_status().policy_revision, next);
    assert!(matches!(
        commit(&reopened, delayed.policy_revision, delayed.policy).into_result(),
        Err(Error::Conflict(_))
    ));
    let after = reopened.raft_meta();
    assert_eq!(before.outbox_head_seq, after.outbox_head_seq);
    assert_eq!(before.audit_head_seq, after.audit_head_seq);
    assert_eq!(reopened.shield_status().policy, ShieldPolicy::default());
    assert_eq!(reopened.shield_status().policy_revision, next);
    assert_parity(&reopened);
}

#[test]
fn erasure_update_preserves_interleaved_placement_constraints_across_reopen() {
    use contracts::{
        controller::{ErasurePolicyUpdate, PlacementPolicyRecord},
        replication::{ErasurePolicy, ErasureScheme},
    };
    let dir = tempdir().unwrap();
    let open =
        || ControllerStore::open(dir.path(), ReplicaGroupId([21; 16]), ReplicaId([1; 16])).unwrap();
    let store = open();
    let mut policy = PlacementPolicyRecord {
        policy_id: "archive".into(),
        erasure_policy: ErasurePolicy::Auto,
        tier1_replicas: Some(3),
        failure_domain: Some("rack".into()),
        required_zone: Some("zone-a".into()),
        preferred_media_class: Some("nvme".into()),
        single_node_disk_ec: true,
        updated_at_ms: 10,
    };
    let upsert = |record| Cmd::UpsertPlacementPolicy {
        policy: Box::new(record),
        audit: Box::new(de(AUD)),
    };
    apply(&store, &upsert(policy.clone()));
    let erasure_policy = ErasurePolicy::Manual(ErasureScheme::RS_4_2);
    let change = Cmd::UpdateErasurePolicy {
        update: Box::new(ErasurePolicyUpdate {
            policy_id: policy.policy_id.clone(),
            erasure_policy,
        }),
        audit: Box::new(de(AUD)),
    };
    // A placement edit lands after the change was prepared, before it is applied.
    policy.required_zone = Some("zone-b".into());
    policy.updated_at_ms = 20;
    apply(
        &store,
        &Cmd::Batch {
            commands: vec![upsert(policy.clone()), change],
        },
    );
    policy.erasure_policy = erasure_policy;
    policy.updated_at_ms = 100;
    let verify = |store: &ControllerStore| {
        assert_eq!(
            store.get_placement_policy("archive").unwrap().as_deref(),
            Some(&policy)
        );
        assert_eq!(store.raft_meta().domain_revisions.policy, 3);
        assert_eq!(store.raft_meta().audit_head_seq, 3);
    };
    verify(&store);
    drop(store);
    verify(&open());
}

#[test]
fn domain_revisions_advance_only_for_owning_domain_and_persist_across_reopen() {
    use contracts::{
        controller::{ControlDomainRevisions, PlacementPolicyRecord},
        events::{CloudEvent, EventSeverity, HookEventFilter, HookTargetPreset, HookUpsertRequest},
        ops::{QuotaRule, TenantQuota},
    };
    use transport::control::{RebalanceThrottleRecord, ScrubIopsLimitRecord};

    let dir = tempdir().unwrap();
    let gid = ReplicaGroupId([21; 16]);
    let rid = ReplicaId([1; 16]);
    let store = ControllerStore::open(dir.path(), gid, rid).unwrap();
    store.set_allow_loopback_hooks(true);

    let commit = |store: &ControllerStore, cmd: &Cmd| {
        let batch = store.stage_leader_batch(AuthorityTerm(1), cmd).unwrap();
        let outcomes = store.apply_committed_up_to(batch.last_order()).unwrap();
        assert!(matches!(
            outcomes[0].1,
            super::ApplyOutcome::Ok { .. } | super::ApplyOutcome::HookUpserted { .. }
        ));
    };

    let mut expected = ControlDomainRevisions::default();
    assert_eq!(store.raft_meta().domain_revisions, expected);

    // 1. Unrelated outbox event advances global revision ONLY, touching zero domain_revisions.
    let rev0 = store.raft_meta().revision;
    commit(
        &store,
        &Cmd::RecordOutboxEvent {
            event: Box::new(CloudEvent::new(
                "evt-unrelated",
                "ctrl",
                "io.gamja.test",
                100,
                "subj",
                EventSeverity::Info,
                serde_json::json!({}),
            )),
            created_at_ms: 100,
        },
    );
    assert!(store.raft_meta().revision > rev0);
    assert_eq!(store.raft_meta().domain_revisions, expected);

    // 2. UpsertHook advances ONLY `hooks`.
    commit(
        &store,
        &Cmd::UpsertHook {
            hook: Box::new(HookUpsertRequest {
                id: "hook-1".into(),
                name: "Primary Hook".into(),
                url: "http://127.0.0.1:9999/hook".into(),
                preset: HookTargetPreset::Webhook,
                secret: None,
                dedup_window_secs: 0,
                filter: HookEventFilter::default(),
                enabled: true,
            }),
            audit: Box::new(de(AUD)),
        },
    );
    expected.hooks += 1;
    assert_eq!(store.raft_meta().domain_revisions, expected);

    // 3. Limits commands advance ONLY `limits`.
    commit(
        &store,
        &Cmd::SetScrubIops {
            config: ScrubIopsLimitRecord {
                target_node_id: "node-1".into(),
                iops_limit: 500,
                updated_at_ms: 100,
            },
            audit: Box::new(de(AUD)),
        },
    );
    expected.limits += 1;
    assert_eq!(store.raft_meta().domain_revisions, expected);

    commit(
        &store,
        &Cmd::SetRebalanceThrottle {
            config: RebalanceThrottleRecord {
                target: "cluster".into(),
                mbps: 100,
                updated_at_ms: 101,
            },
            audit: Box::new(de(AUD)),
        },
    );
    expected.limits += 1;
    assert_eq!(store.raft_meta().domain_revisions, expected);

    // 4. PlacementPolicy advances ONLY `policy`.
    commit(
        &store,
        &Cmd::UpsertPlacementPolicy {
            policy: Box::new(PlacementPolicyRecord {
                policy_id: "default".into(),
                ..Default::default()
            }),
            audit: Box::new(de(AUD)),
        },
    );
    expected.policy += 1;
    assert_eq!(store.raft_meta().domain_revisions, expected);

    // 5. TenantQuota advances ONLY `quota`.
    commit(
        &store,
        &Cmd::UpsertTenantQuota {
            quota: Box::new(TenantQuota {
                tenant_id: "tenant-a".into(),
                limits: QuotaRule {
                    soft_bytes: 1_000,
                    hard_bytes: 2_000,
                    max_iops: 100,
                    max_bandwidth_bps: 10_000,
                    warn_at_pct: 80,
                },
            }),
            audit: Box::new(de(AUD)),
        },
    );
    expected.quota += 1;
    assert_eq!(store.raft_meta().domain_revisions, expected);

    // 6. ShieldPolicy advances ONLY `shield`.
    commit(
        &store,
        &Cmd::UpsertShieldPolicy {
            expected_policy_revision: 0,
            policy: Box::new(ShieldPolicy::default()),
            audit: Box::new(de(AUD)),
        },
    );
    expected.shield += 1;
    assert_eq!(store.raft_meta().domain_revisions, expected);

    // 7. Agent registration advances ONLY `topology`.
    commit(
        &store,
        &Cmd::UpsertAgent {
            record: Box::new(de::<AgentRecord>(&agent_json(1, "standalone", None))),
        },
    );
    expected.topology += 1;
    assert_eq!(store.raft_meta().domain_revisions, expected);

    // 8. DeleteHook advances ONLY `hooks`.
    commit(
        &store,
        &Cmd::DeleteHook {
            hook_id: "hook-1".into(),
            audit: Box::new(de(AUD)),
        },
    );
    expected.hooks += 1;
    assert_eq!(store.raft_meta().domain_revisions, expected);

    // 9. Reopen store from disk and confirm `domain_revisions` survived durably.
    drop(store);
    let reopened = ControllerStore::open(dir.path(), gid, rid).unwrap();
    assert_eq!(reopened.raft_meta().domain_revisions, expected);
}

#[test]
fn request_id_dedup_prevents_double_apply_enforces_bounded_eviction_and_dedups_join_tokens() {
    use crate::store::{
        ApplyOutcome, JoinTokenRecord,
        commands::{DeduplicatedCommand, RejectedKind},
    };
    use contracts::controller::{PeerRole, derive_join_token_id};

    let dir = tempdir().unwrap();
    let (gid, rid) = (ReplicaGroupId([31; 16]), ReplicaId([1; 16]));
    let store = ControllerStore::open(dir.path(), gid, rid).unwrap();
    store.persist_term_and_vote(1, Some(rid)).unwrap();
    store.set_max_dedup_entries(3).unwrap();

    let scrub_cmd = |idx: u32| -> Cmd {
        Cmd::SetScrubIops {
            config: transport::control::ScrubIopsLimitRecord {
                target_node_id: format!("node-{idx}"),
                iops_limit: 500 + idx,
                updated_at_ms: 100 + u64::from(idx),
            },
            audit: Box::new(de(AUD)),
        }
    };

    // 1. Deterministic join-token ID + request_id deduplication.
    let tok_req_id = "req-join-deterministic-1";
    let det_token_id = derive_join_token_id(tok_req_id).unwrap();
    let tok_rec = JoinTokenRecord {
        summary: contracts::controller::JoinTokenSummary {
            token_id: det_token_id,
            role: PeerRole::Agent,
            node_hint: Some("agent-1".into()),
            created_by: "admin".into(),
            created_at_ms: 100,
            expires_at_ms: 10_000,
            max_uses: 1,
            used_count: 0,
            revoked: false,
        },
        secret_hash: [0x55; 32],
        enrollments: Vec::new(),
    };
    let issue_cmd = Cmd::Deduplicated(Box::new(DeduplicatedCommand {
        request_id: tok_req_id.into(),
        request_digest: None,
        reply_json: None,
        command: Cmd::IssueJoinToken {
            record: Box::new(tok_rec.clone()),
            audit: Box::new(de(AUD)),
        },
    }));

    let apply_outcome = |s: &ControllerStore, cmd: &Cmd| -> ApplyOutcome {
        let b = s.stage_leader_batch(AuthorityTerm(1), cmd).unwrap();
        s.apply_committed_up_to(b.last_order())
            .unwrap()
            .pop()
            .unwrap()
            .1
    };

    let first = apply_outcome(&store, &issue_cmd);
    let (first_rev, first_seq) = match first {
        ApplyOutcome::Ok {
            revision,
            audit: Some(entry),
        } => (revision, entry.seq),
        other => panic!("expected Ok with audit, got {other:?}"),
    };
    assert_eq!(store.list_join_tokens().unwrap().len(), 1);
    assert_eq!(store.list_audit(0, 32).unwrap().0.len(), 1);

    // Replay exact same request_id -> cached outcome returned, zero double-apply or duplicate token.
    let replay = apply_outcome(&store, &issue_cmd);
    match replay {
        ApplyOutcome::Ok {
            revision,
            audit: Some(entry),
        } => {
            assert_eq!(revision, first_rev);
            assert_eq!(entry.seq, first_seq);
        }
        other => panic!("expected cached Ok outcome on replay, got {other:?}"),
    }
    assert_eq!(store.raft_meta().revision, first_rev);
    assert_eq!(store.list_join_tokens().unwrap().len(), 1);
    assert_eq!(store.list_audit(0, 32).unwrap().0.len(), 1);

    // Reusing same request_id with a different command is rejected with Conflict.
    let conflict_cmd = Cmd::Deduplicated(Box::new(DeduplicatedCommand {
        request_id: tok_req_id.into(),
        request_digest: None,
        reply_json: None,
        command: scrub_cmd(9),
    }));
    assert!(matches!(
        apply_outcome(&store, &conflict_cmd),
        ApplyOutcome::Rejected {
            kind: RejectedKind::Conflict,
            ..
        }
    ));
    assert_eq!(store.raft_meta().revision, first_rev);
    assert_eq!(store.list_audit(0, 32).unwrap().0.len(), 1);

    // 2. Bounded eviction (cap = 3): insert req-2, req-3, req-4 -> req-join-deterministic-1 is evicted.
    for (idx, rid_str) in ["req-2", "req-3", "req-4"].iter().enumerate() {
        let cmd = Cmd::Deduplicated(Box::new(DeduplicatedCommand {
            request_id: (*rid_str).into(),
            request_digest: None,
            reply_json: Some(format!(r#"{{"ok":true,"idx":{idx}}}"#)),
            command: scrub_cmd((idx + 10) as u32),
        }));
        assert!(matches!(
            apply_outcome(&store, &cmd),
            ApplyOutcome::Ok { .. }
        ));
    }
    assert_eq!(store.client_dedup_count().unwrap(), 3);
    assert!(store.get_client_dedup(tok_req_id).unwrap().is_none());
    assert!(store.get_client_dedup("req-2").unwrap().is_some());
    assert!(store.get_client_dedup("req-3").unwrap().is_some());
    assert!(store.get_client_dedup("req-4").unwrap().is_some());

    // Even after ring eviction of tok_req_id, deterministic token_id guards against duplicate token mint.
    let late_same_tok = Cmd::IssueJoinToken {
        record: Box::new(tok_rec),
        audit: Box::new(de(AUD)),
    };
    let rev_before = store.raft_meta().revision;
    assert!(matches!(
        apply_outcome(&store, &late_same_tok),
        ApplyOutcome::Ok { audit: None, .. }
    ));
    assert_eq!(store.raft_meta().revision, rev_before);
    assert_eq!(store.list_join_tokens().unwrap().len(), 1);

    // 3. Dedup table persists across store reopen.
    drop(store);
    let reopened = ControllerStore::open(dir.path(), gid, rid).unwrap();
    let saved = reopened
        .get_client_dedup("req-4")
        .unwrap()
        .expect("req-4 dedup entry must persist across restart");
    assert_eq!(saved.reply_json.as_deref(), Some(r#"{"ok":true,"idx":2}"#));
}

mod log_matching {
    use super::{AUD, Cmd, ControllerStore, Error, de};
    use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicateReply};
    use tempfile::{TempDir, tempdir};

    const GID: ReplicaGroupId = ReplicaGroupId([9; 16]);
    const T1: AuthorityTerm = AuthorityTerm(1);
    const T2: AuthorityTerm = AuthorityTerm(2);

    fn replica(id: u8) -> (TempDir, ControllerStore) {
        let dir = tempdir().unwrap();
        let store = ControllerStore::open(dir.path(), GID, ReplicaId([id; 16])).unwrap();
        (dir, store)
    }

    fn accepted(reply: ReplicateReply) {
        assert!(
            matches!(reply, ReplicateReply::Accepted { .. }),
            "expected Accepted, got {reply:?}"
        );
    }

    fn change_erasure() -> Cmd {
        Cmd::UpdateErasurePolicy {
            update: Box::new(contracts::controller::ErasurePolicyUpdate {
                policy_id: "default".into(),
                erasure_policy: contracts::replication::ErasurePolicy::Manual(
                    contracts::replication::ErasureScheme::RS_4_2,
                ),
            }),
            audit: Box::new(de(AUD)),
        }
    }

    #[test]
    fn invalid_placement_and_legacy_merges_leave_policy_revision_unchanged() {
        use contracts::controller::PlacementPolicyRecord;
        let base = PlacementPolicyRecord {
            policy_id: "default".into(),
            ..Default::default()
        };
        for invalid in [
            PlacementPolicyRecord {
                failure_domain: Some("planet".into()),
                ..base.clone()
            },
            PlacementPolicyRecord {
                preferred_media_class: Some("tape".into()),
                ..base.clone()
            },
            PlacementPolicyRecord {
                required_zone: Some("   ".into()),
                ..base.clone()
            },
            PlacementPolicyRecord {
                required_zone: Some("zone/a".into()),
                ..base.clone()
            },
        ] {
            let (dir, store) = replica(1);
            let full = Cmd::UpsertPlacementPolicy {
                policy: Box::new(invalid.clone()),
                audit: Box::new(de(AUD)),
            };
            assert!(full.validate().is_err());
            assert!(replication::placement_policy_from_record(&invalid).is_err());
            let reject = |store: &ControllerStore, cmd: &Cmd| {
                let before = store.raft_meta();
                let policy = store.get_placement_policy("default").unwrap();
                let batch = store.stage_leader_batch(T1, cmd).unwrap();
                let outcome = store
                    .apply_committed_up_to(batch.last_order())
                    .unwrap()
                    .pop()
                    .unwrap()
                    .1;
                assert!(matches!(
                    outcome.into_result(),
                    Err(Error::InvalidArgument(_))
                ));
                let after = store.raft_meta();
                assert_eq!(after.revision, before.revision);
                assert_eq!(
                    after.domain_revisions.policy,
                    before.domain_revisions.policy
                );
                assert_eq!(after.audit_head_seq, before.audit_head_seq);
                assert_eq!(store.get_placement_policy("default").unwrap(), policy);
            };
            reject(&store, &full);
            // Simulate a record accepted by a controller before semantic validation.
            let tx = store.db.begin_write().unwrap();
            super::super::PLACEMENT_POLICIES_TABLE
                .put(&tx, b"default", &invalid)
                .unwrap();
            tx.commit().unwrap();
            drop(store);
            let reopened = ControllerStore::open(dir.path(), GID, ReplicaId([1; 16])).unwrap();
            assert_eq!(
                reopened.get_placement_policy("default").unwrap().as_deref(),
                Some(&invalid)
            );
            reject(&reopened, &change_erasure());
        }
    }

    #[test]
    fn promoted_follower_merges_placement_and_both_reopen_with_identical_agent_policy() {
        use contracts::controller::PlacementPolicyRecord;
        let (da, a) = replica(1);
        let (df, f) = replica(2);
        let policy = PlacementPolicyRecord {
            policy_id: "default".into(),
            failure_domain: Some(" Host ".into()),
            required_zone: Some(" zone-a ".into()),
            preferred_media_class: Some(" NvMe ".into()),
            ..Default::default()
        };
        let upsert = Cmd::UpsertPlacementPolicy {
            policy: Box::new(policy.clone()),
            audit: Box::new(de(AUD)),
        };
        upsert.validate().unwrap();
        let replicate = |leader: &ControllerStore, follower: &ControllerStore, term, cmd: &Cmd| {
            let mut batch = leader.stage_leader_batch(term, cmd).unwrap();
            batch.leader_commit = batch.last_order();
            leader
                .apply_committed_up_to(batch.leader_commit)
                .unwrap()
                .pop()
                .unwrap()
                .1
                .into_result()
                .unwrap();
            accepted(follower.handle_replicate_batch(&batch).unwrap());
        };
        a.persist_term_and_vote(1, Some(ReplicaId([1; 16])))
            .unwrap();
        replicate(&a, &f, T1, &upsert);
        f.persist_term_and_vote(2, Some(ReplicaId([2; 16])))
            .unwrap();
        replicate(&f, &a, T2, &change_erasure());
        let mut expected = replication::placement_policy_from_record(&policy).unwrap();
        expected.erasure_policy = contracts::replication::ErasurePolicy::Manual(
            contracts::replication::ErasureScheme::RS_4_2,
        );
        assert_eq!(expected.required_zone.as_deref(), Some("zone-a"));
        assert_eq!(expected.failure_domain.unwrap().as_str(), "node");
        assert_eq!(expected.preferred_media_class.unwrap().as_str(), "nvme");
        for (dir, store, id) in [(da, a, 1), (df, f, 2)] {
            let verify = |store: &ControllerStore| {
                let record = store.get_placement_policy("default").unwrap().unwrap();
                assert_eq!(
                    replication::placement_policy_from_record(&record).unwrap(),
                    expected
                );
                assert_eq!(store.raft_meta().domain_revisions.policy, 2);
            };
            verify(&store);
            drop(store);
            verify(&ControllerStore::open(dir.path(), GID, ReplicaId([id; 16])).unwrap());
        }
    }

    #[test]
    fn external_auth_revision_survives_leader_change() {
        let (_da, a) = replica(1);
        let (_df, f) = replica(2);
        a.persist_term_and_vote(1, Some(ReplicaId([1; 16])))
            .unwrap();
        let update = Cmd::UpsertExternalAuth {
            config: Box::new(de(
                r#"{"expected_revision":0,"change":{"scim":{"enabled":true}}}"#,
            )),
            audit: Box::new(de(AUD)),
        };
        let mut batch = a.stage_leader_batch(T1, &update).unwrap();
        a.apply_committed_up_to(1).unwrap();
        batch.leader_commit = 1;
        accepted(f.handle_replicate_batch(&batch).unwrap());
        f.persist_term_and_vote(2, Some(ReplicaId([2; 16])))
            .unwrap();
        let stale = f.stage_leader_batch(T2, &update).unwrap();
        let outcome = f
            .apply_committed_up_to(stale.last_order())
            .unwrap()
            .pop()
            .unwrap()
            .1;
        assert!(matches!(outcome.into_result(), Err(Error::Conflict(_))));
        assert_eq!(f.external_auth_config(), a.external_auth_config());
        assert_eq!(f.external_auth_config().revision, 1);
    }

    /// B1: a follower holding an uncommitted entry from a deposed term must not commit it when
    /// the new leader advertises a commit point at the same order from a different term.
    #[test]
    fn heartbeat_commit_requires_entry_term_match() {
        let (_da, a) = replica(1);
        let (_df, f) = replica(2);
        let (_dc, c) = replica(3);

        // Term 1: leader A writes orders 1 and 2; only order 1 commits before A is deposed.
        a.persist_term_and_vote(1, Some(ReplicaId([1; 16])))
            .unwrap();
        let b1 = a.stage_leader_batch(T1, &Cmd::Noop).unwrap();
        accepted(f.handle_replicate_batch(&b1).unwrap());
        a.apply_committed_up_to(1).unwrap();
        let b2 = a.stage_leader_batch(T1, &Cmd::Noop).unwrap();
        accepted(f.handle_replicate_batch(&b2).unwrap());
        assert_eq!(f.raft_meta().committed_order, 1);

        // Term 2: C (which only holds order 1) wins and writes its own order 2.
        accepted(c.handle_replicate_batch(&b1).unwrap());
        c.persist_term_and_vote(2, Some(ReplicaId([3; 16])))
            .unwrap();
        let mut c2 = c.stage_leader_batch(T2, &Cmd::Noop).unwrap();

        // C advertises commit (2, term 2). F's entry at order 2 is from term 1: commit nothing.
        assert!(f.commit_matching(2, T2).unwrap().is_empty());
        assert_eq!(f.raft_meta().committed_order, 1);
        assert!(!f.log_matches(2, T2).unwrap());

        // C repairs F: the divergent tail is replaced and C's entry commits.
        c2.leader_commit = 2;
        accepted(f.handle_replicate_batch(&c2).unwrap());
        assert_eq!(f.raft_meta().committed_order, 2);
        assert!(f.log_matches(2, T2).unwrap());
    }

    /// A batch verifies the follower log only through its own last order; a longer local tail
    /// from a deposed term stays uncommitted even when the leader's commit point is beyond it.
    #[test]
    fn replicate_commit_is_bounded_by_verified_prefix() {
        let (_da, a) = replica(1);
        let (_df, f) = replica(2);

        a.persist_term_and_vote(1, Some(ReplicaId([1; 16])))
            .unwrap();
        let b1 = a.stage_leader_batch(T1, &Cmd::Noop).unwrap();
        let b2 = a.stage_leader_batch(T1, &Cmd::Noop).unwrap();
        let b3 = a.stage_leader_batch(T1, &Cmd::Noop).unwrap();
        for b in [&b1, &b2, &b3] {
            accepted(f.handle_replicate_batch(b).unwrap());
        }
        assert_eq!(f.raft_meta().committed_order, 0);

        // A term-2 leader that shares only order 1 reships it while its commit point is 3.
        let mut reship = b1.clone();
        reship.term = T2;
        reship.leader = ReplicaId([3; 16]);
        reship.leader_commit = 3;
        accepted(f.handle_replicate_batch(&reship).unwrap());
        assert_eq!(f.raft_meta().committed_order, 1);
    }

    /// The leader's advertised commit cursor names the term of its committed entry.
    #[test]
    fn commit_cursor_reports_committed_entry_term() {
        let (_da, a) = replica(1);
        assert_eq!(a.commit_cursor().unwrap(), (0, AuthorityTerm::ZERO));
        a.persist_term_and_vote(1, Some(ReplicaId([1; 16])))
            .unwrap();
        a.stage_leader_batch(T1, &Cmd::Noop).unwrap();
        a.apply_committed_up_to(1).unwrap();
        assert_eq!(a.commit_cursor().unwrap(), (1, T1));
    }
}

#[test]
fn b8_apply_enroll_cert_is_idempotent_per_token_and_pubkey() {
    use crate::store::{ApplyOutcome, CaRootRecord, JoinTokenRecord, commands::RejectedKind};
    use contracts::controller::{JoinTokenSummary, PeerRole};
    use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};

    let dir = tempdir().unwrap();
    let (gid, rid) = (ReplicaGroupId([41; 16]), ReplicaId([1; 16]));
    let store = ControllerStore::open(dir.path(), gid, rid).unwrap();
    store.persist_term_and_vote(1, Some(rid)).unwrap();

    let (mat, _ca) = CaAuthority::generate("b8-store-cluster", 1_000).unwrap();
    let ca_root = CaRootRecord {
        cluster_id: mat.cluster_id.clone(),
        root_cert_pem: mat.cert_pem.clone(),
        root_key_pkcs8_der: mat.key_pkcs8_der.to_vec(),
        ski: mat.ski,
        ca_sha256_pin: mat.sha256_pin,
        next_serial: 2,
    };
    let apply = |cmd: &Cmd| -> ApplyOutcome {
        let b = store.stage_leader_batch(AuthorityTerm(1), cmd).unwrap();
        store
            .apply_committed_up_to(b.last_order())
            .unwrap()
            .pop()
            .unwrap()
            .1
    };
    assert!(matches!(
        apply(&Cmd::InitCa {
            root: Box::new(ca_root.clone()),
        }),
        ApplyOutcome::Ok { .. }
    ));

    let token_id = [0x77; 16];
    let tok_rec = JoinTokenRecord {
        summary: JoinTokenSummary {
            token_id,
            role: PeerRole::Agent,
            node_hint: Some("agent-b8".into()),
            created_by: "admin".into(),
            created_at_ms: 100,
            expires_at_ms: 1_000_000,
            max_uses: 1,
            used_count: 0,
            revoked: false,
        },
        secret_hash: [0x33; 32],
        enrollments: Vec::new(),
    };
    assert!(matches!(
        apply(&Cmd::IssueJoinToken {
            record: Box::new(tok_rec),
            audit: Box::new(de(AUD)),
        }),
        ApplyOutcome::Ok { .. }
    ));

    let kp_a = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
    let kp_b = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
    let (_, cert_a) = crate::ca::sign_workload_leaf(
        &ca_root,
        &LeafCertSpec {
            serial: 2,
            role: PeerRole::Agent,
            node_id: "agent-b8",
            dns_names: &[],
            ip_addrs: &[],
            pubkey_sec1: &kp_a.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: 1_000,
        },
    )
    .unwrap();
    let (_, cert_a_retry_cand) = crate::ca::sign_workload_leaf(
        &ca_root,
        &LeafCertSpec {
            serial: 3,
            role: PeerRole::Agent,
            node_id: "agent-b8",
            dns_names: &[],
            ip_addrs: &[],
            pubkey_sec1: &kp_a.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: 1_001,
        },
    )
    .unwrap();
    let (_, cert_b) = crate::ca::sign_workload_leaf(
        &ca_root,
        &LeafCertSpec {
            serial: 4,
            role: PeerRole::Agent,
            node_id: "agent-b8",
            dns_names: &[],
            ip_addrs: &[],
            pubkey_sec1: &kp_b.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: 1_002,
        },
    )
    .unwrap();

    // First enroll succeeds and consumes the one-time token.
    assert!(matches!(
        apply(&Cmd::EnrollCert {
            token_id,
            now_ms: 1_000_000 - 5_000,
            cert_record: Box::new(cert_a.clone()),
            audit: Box::new(de(AUD)),
        }),
        ApplyOutcome::Ok { .. }
    ));
    let rev_after_first = store.raft_meta().revision;
    let tok_after_first = store.get_join_token(&token_id).unwrap().unwrap();
    assert_eq!(tok_after_first.summary.used_count, 1);
    assert_eq!(tok_after_first.enrollments.len(), 1);
    assert_eq!(store.get_ca_root().unwrap().unwrap().next_serial, 3);

    // Retry with exact same (token_id, pubkey_A) succeeds idempotently without bumping serial or used_count.
    assert!(matches!(
        apply(&Cmd::EnrollCert {
            token_id,
            now_ms: 1_000_000 - 4_000,
            cert_record: Box::new(cert_a_retry_cand),
            audit: Box::new(de(AUD)),
        }),
        ApplyOutcome::Ok { audit: None, .. }
    ));
    assert_eq!(store.raft_meta().revision, rev_after_first);
    assert_eq!(store.get_ca_root().unwrap().unwrap().next_serial, 3);
    assert_eq!(
        store.get_issued_cert(2).unwrap().unwrap().cert_pem,
        cert_a.cert_pem
    );

    // Retry with different pubkey_B fails closed with Conflict.
    assert!(matches!(
        apply(&Cmd::EnrollCert {
            token_id,
            now_ms: 1_000_000 - 3_000,
            cert_record: Box::new(cert_b),
            audit: Box::new(de(AUD)),
        }),
        ApplyOutcome::Rejected {
            kind: RejectedKind::Conflict,
            ..
        }
    ));
}

#[test]
fn b11_rejected_commands_leave_zero_partial_table_writes() {
    use crate::store::{ApplyOutcome, REPLICA_GROUPS_TABLE, commands::RejectedKind};

    let dir = tempdir().unwrap();
    let (gid, rid) = (ReplicaGroupId([42; 16]), ReplicaId([1; 16]));
    let store = ControllerStore::open(dir.path(), gid, rid).unwrap();
    store.persist_term_and_vote(1, Some(rid)).unwrap();

    let apply = |cmd: &Cmd| -> ApplyOutcome {
        let b = store.stage_leader_batch(AuthorityTerm(1), cmd).unwrap();
        store
            .apply_committed_up_to(b.last_order())
            .unwrap()
            .pop()
            .unwrap()
            .1
    };

    // 1. Multi-table CreateTable rejection (missing partition group after replica_groups list):
    //    assert the candidate ReplicaGroupRecord is NOT left in REPLICA_GROUPS_TABLE.
    let orphan_gid = ReplicaGroupId([0xee; 16]);
    let missing_gid = ReplicaGroupId([0xef; 16]);
    let schema: TableSchema = de(
        r#"{"id":99,"name":"b11_partial_tbl","ownership":"User","key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":null},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":1000,"incarnation":0,"stream_specification":null,"schema_version":0}"#,
    );
    let dir99: PartitionDirectorySnapshot = de(&format!(
        r#"{{"table_id":99,"epoch":1,"partitions":[{{"id":1,"table_id":99,"start_key":[],"end_key":null,"group_id":"{}","epoch":1}}]}}"#,
        missing_gid.to_hex()
    ));
    let orphan_grp = ReplicaGroupRecord {
        group_id: orphan_gid,
        leader_replica: ReplicaId([1; 16]),
        term: AuthorityTerm(1),
        members: vec![ReplicaId([1; 16])],
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    };
    let rev_before = store.raft_meta().revision;
    assert!(matches!(
        apply(&Cmd::CreateTable {
            schema: Box::new(schema.clone()),
            directory: Box::new(dir99.clone()),
            replica_groups: vec![orphan_grp.clone()],
            audit: None,
        }),
        ApplyOutcome::Rejected {
            kind: RejectedKind::NotFound,
            ..
        }
    ));
    assert_eq!(store.raft_meta().revision, rev_before);
    {
        let rtx = store.db.begin_read().unwrap();
        let grp_tbl = rtx.open_table(REPLICA_GROUPS_TABLE.def()).unwrap();
        assert!(
            grp_tbl
                .get(orphan_gid.as_bytes().as_slice())
                .unwrap()
                .is_none()
        );
    }

    // 2. Batch sub-command rejection also leaves zero partial writes for the rejected sub-command
    //    while keeping valid sibling sub-commands intact.
    let batch_out = apply(&Cmd::Batch {
        commands: vec![
            Cmd::SetScrubIops {
                config: transport::control::ScrubIopsLimitRecord {
                    target_node_id: "node-b11".into(),
                    iops_limit: 250,
                    updated_at_ms: 100,
                },
                audit: Box::new(de(AUD)),
            },
            Cmd::CreateTable {
                schema: Box::new(schema),
                directory: Box::new(dir99),
                replica_groups: vec![orphan_grp],
                audit: None,
            },
        ],
    });
    match batch_out {
        ApplyOutcome::Batch(items) => {
            assert_eq!(items.len(), 2);
            assert!(matches!(items[0], ApplyOutcome::Ok { .. }));
            assert!(matches!(
                items[1],
                ApplyOutcome::Rejected {
                    kind: RejectedKind::NotFound,
                    ..
                }
            ));
        }
        other => panic!("expected Batch outcome, got {other:?}"),
    }
    assert!(store.get_scrub_iops_limit("node-b11").is_some());
    {
        let rtx = store.db.begin_read().unwrap();
        let grp_tbl = rtx.open_table(REPLICA_GROUPS_TABLE.def()).unwrap();
        assert!(
            grp_tbl
                .get(orphan_gid.as_bytes().as_slice())
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn update_table_schema_compare_and_swap_replays_identically() {
    use contracts::table::{StreamSpecification, StreamViewType, TableSchemaUpdate};
    let leader_dir = tempdir().unwrap();
    let follower_dir = tempdir().unwrap();
    let group = ReplicaGroupId([9; 16]);
    let leader = ControllerStore::open(leader_dir.path(), group, ReplicaId([1; 16])).unwrap();
    let follower = ControllerStore::open(follower_dir.path(), group, ReplicaId([2; 16])).unwrap();
    let replicate = |cmd: &Cmd| {
        let batch = leader.stage_leader_batch(AuthorityTerm(1), cmd).unwrap();
        follower.handle_replicate_batch(&batch).unwrap();
        let outcome = leader
            .apply_committed_up_to(batch.last_order())
            .unwrap()
            .pop()
            .unwrap()
            .1;
        follower.apply_committed_up_to(batch.last_order()).unwrap();
        outcome
    };
    let rg = ReplicaGroupId([0x21; 16]);
    let agent = de::<AgentRecord>(&agent_json(1, "primary", Some(rg)));
    replicate(&de::<Cmd>(&format!(
        r#"{{"cmd":"upsert_agent","record":{}}}"#,
        serde_json::to_string(&agent).unwrap()
    )))
    .into_result()
    .unwrap();
    let tid = leader.allocate_table_id().unwrap();
    let schema = de::<TableSchema>(&schema_json(tid.get(), "stream-table"));
    let directory = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![contracts::table::PartitionRange {
            id: leader.allocate_partition_id(),
            table_id: tid,
            start_key: vec![],
            end_key: None,
            group_id: rg,
            epoch: 1,
        }],
    };
    replicate(&Cmd::CreateTable {
        schema: Box::new(schema),
        directory: Box::new(directory),
        replica_groups: vec![],
        audit: None,
    })
    .into_result()
    .unwrap();
    let update = TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::NewImage),
        label_ms: 1234,
    });
    // Phase 1: UpdateTableSchema stages a durable TableSchemaPublication without activating
    // table_catalog yet, so DescribeTable never reports streams active before primary fan-out.
    replicate(&Cmd::UpdateTableSchema {
        table_id: tid,
        expected_schema_version: 0,
        update: update.clone(),
    })
    .into_result()
    .unwrap();
    assert_eq!(
        leader.get_table_by_id(tid).unwrap().unwrap().schema_version,
        0
    );
    assert!(
        !leader
            .get_table_by_id(tid)
            .unwrap()
            .unwrap()
            .stream_enabled()
    );
    let pending = leader
        .get_table_schema_publication(tid)
        .expect("pending schema publication must be durable");
    assert_eq!(pending.target_schema.schema_version, 1);
    assert!(pending.target_schema.stream_enabled());
    assert_eq!(
        follower.get_table_schema_publication(tid),
        Some(pending.clone())
    );
    assert_parity(&leader);
    assert_parity(&follower);

    // Identical retry while pending is idempotent; conflicting update while pending fails closed.
    let rev_while_pending = leader.raft_meta().revision;
    replicate(&Cmd::UpdateTableSchema {
        table_id: tid,
        expected_schema_version: 0,
        update: update.clone(),
    })
    .into_result()
    .unwrap();
    assert_eq!(leader.raft_meta().revision, rev_while_pending);
    let conflicting_update = TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::KeysOnly),
        label_ms: 2345,
    });
    assert!(matches!(
        replicate(&Cmd::UpdateTableSchema {
            table_id: tid,
            expected_schema_version: 0,
            update: conflicting_update,
        })
        .into_result(),
        Err(Error::Conflict(_))
    ));

    // Pending schema publication survives follower reopen identically before completion.
    drop(follower);
    let follower = ControllerStore::open(follower_dir.path(), group, ReplicaId([2; 16])).unwrap();
    assert_eq!(follower.get_table_schema_publication(tid), Some(pending));
    assert_eq!(
        follower
            .get_table_by_id(tid)
            .unwrap()
            .unwrap()
            .schema_version,
        0
    );

    // Phase 2: CompleteTableSchemaPublication activates table_catalog atomically and clears pending.
    let replicate2 = |cmd: &Cmd| {
        let batch = leader.stage_leader_batch(AuthorityTerm(1), cmd).unwrap();
        follower.handle_replicate_batch(&batch).unwrap();
        let outcome = leader
            .apply_committed_up_to(batch.last_order())
            .unwrap()
            .pop()
            .unwrap()
            .1;
        follower.apply_committed_up_to(batch.last_order()).unwrap();
        outcome
    };
    replicate2(&Cmd::CompleteTableSchemaPublication {
        table_id: tid,
        schema_version: 1,
        expected_directory_epoch: 1,
    })
    .into_result()
    .unwrap();
    assert!(leader.get_table_schema_publication(tid).is_none());
    assert!(follower.get_table_schema_publication(tid).is_none());
    let expected = leader.get_table_by_id(tid).unwrap().unwrap();
    assert_eq!(expected.schema_version, 1);
    assert!(expected.stream_enabled());
    assert_eq!(
        follower.get_table_by_id(tid).unwrap(),
        Some(expected.clone())
    );
    let revision = leader.raft_meta().revision;
    // Duplicate CompleteTableSchemaPublication is idempotent.
    replicate2(&Cmd::CompleteTableSchemaPublication {
        table_id: tid,
        schema_version: 1,
        expected_directory_epoch: 1,
    })
    .into_result()
    .unwrap();
    assert_eq!(leader.raft_meta().revision, revision);
    assert!(matches!(
        replicate2(&Cmd::UpdateTableSchema {
            table_id: tid,
            expected_schema_version: 0,
            update: update.clone()
        })
        .into_result(),
        Err(Error::Conflict(_))
    ));
    replicate2(&Cmd::UpdateTableSchema {
        table_id: tid,
        expected_schema_version: 1,
        update,
    })
    .into_result()
    .unwrap();
    assert_eq!(leader.raft_meta().revision, revision);
    assert_eq!(leader.get_table_by_id(tid).unwrap(), Some(expected.clone()));
    assert_eq!(
        follower.get_table_by_id(tid).unwrap(),
        Some(expected.clone())
    );
    assert_parity(&leader);
    assert_parity(&follower);

    // A disable publishes v2 to the catalog before its primary fan-out completes.
    let disable = TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
        enabled: false,
        view_type: None,
        label_ms: 0,
    });
    replicate2(&Cmd::UpdateTableSchema {
        table_id: tid,
        expected_schema_version: 1,
        update: disable.clone(),
    })
    .into_result()
    .unwrap();
    let disabled = leader.get_table_by_id(tid).unwrap().unwrap();
    assert_eq!(disabled.schema_version, 2);
    assert!(!disabled.stream_enabled());
    let pending = leader.get_table_schema_publication(tid).unwrap();
    assert_eq!(pending.target_schema, disabled);
    let catalog = leader.snapshot.load_full().catalog.clone();
    let meta = leader.raft_meta();

    // The prior version cannot drive even an identical disable: it is stale.
    assert!(matches!(
        replicate2(&Cmd::UpdateTableSchema {
            table_id: tid,
            expected_schema_version: 1,
            update: disable.clone(),
        })
        .into_result(),
        Err(Error::Conflict(_))
    ));
    for store in [&leader, &follower] {
        assert_eq!(store.raft_meta().revision, meta.revision);
        assert_eq!(store.raft_meta().domain_revisions, meta.domain_revisions);
        assert_eq!(store.snapshot.load_full().catalog, catalog);
        assert_parity(store);
    }

    // An idempotent request at the actual committed version is accepted
    // without mutating either the pending publication or the revision.
    replicate2(&Cmd::UpdateTableSchema {
        table_id: tid,
        expected_schema_version: 2,
        update: disable,
    })
    .into_result()
    .unwrap();
    for store in [&leader, &follower] {
        assert_eq!(store.raft_meta().revision, meta.revision);
        assert_eq!(store.raft_meta().domain_revisions, meta.domain_revisions);
        assert_eq!(store.snapshot.load_full().catalog, catalog);
        assert_eq!(
            store.get_table_schema_publication(tid),
            Some(pending.clone())
        );
        assert_parity(store);
    }

    // The autonomous completion command does not depend on a stale CAS.
    replicate2(&Cmd::CompleteTableSchemaPublication {
        table_id: tid,
        schema_version: 2,
        expected_directory_epoch: 1,
    })
    .into_result()
    .unwrap();
    for store in [&leader, &follower] {
        assert_eq!(store.get_table_by_id(tid).unwrap(), Some(disabled.clone()));
        assert!(store.get_table_schema_publication(tid).is_none());
        assert_parity(store);
    }
    drop(follower);
    let reopened = ControllerStore::open(follower_dir.path(), group, ReplicaId([2; 16])).unwrap();
    assert_eq!(reopened.get_table_by_id(tid).unwrap(), Some(disabled));
    assert!(reopened.get_table_schema_publication(tid).is_none());
    assert_eq!(reopened.raft_meta().revision, leader.raft_meta().revision);
    assert_parity(&reopened);
}

#[test]
fn batched_schema_stage_then_delete_keeps_catalog_snapshot_in_raft_order() {
    use contracts::table::{StreamSpecification, StreamViewType, TableSchemaUpdate};
    let dir = tempdir().unwrap();
    let group = ReplicaGroupId([9; 16]);
    let replica = ReplicaId([1; 16]);
    let store = ControllerStore::open(dir.path(), group, replica).unwrap();
    let rg = ReplicaGroupId([0x21; 16]);
    let agent = de::<AgentRecord>(&agent_json(1, "primary", Some(rg)));
    apply(
        &store,
        &de::<Cmd>(&format!(
            r#"{{"cmd":"upsert_agent","record":{}}}"#,
            serde_json::to_string(&agent).unwrap()
        )),
    );

    // Exercise both activation orderings: enable only stages the pending row;
    // disable also changes the advertised table descriptor before fan-out.
    for initially_enabled in [false, true] {
        let tid = store.allocate_table_id().unwrap();
        let name = format!("stage-delete-{tid}");
        let mut schema = de::<TableSchema>(&schema_json(tid.get(), &name));
        if initially_enabled {
            schema.stream_specification = Some(StreamSpecification {
                enabled: true,
                view_type: Some(StreamViewType::NewImage),
                label_ms: 1234,
            });
        }
        let directory = PartitionDirectorySnapshot {
            table_id: tid,
            epoch: 1,
            partitions: vec![contracts::table::PartitionRange {
                id: store.allocate_partition_id(),
                table_id: tid,
                start_key: vec![],
                end_key: None,
                group_id: rg,
                epoch: 1,
            }],
        };
        apply(
            &store,
            &Cmd::CreateTable {
                schema: Box::new(schema),
                directory: Box::new(directory),
                replica_groups: vec![],
                audit: None,
            },
        );
        assert!(store.get_table_by_id(tid).unwrap().is_some());
        let batch = store
            .stage_leader_batch(
                AuthorityTerm(1),
                &Cmd::Batch {
                    commands: vec![
                        Cmd::UpdateTableSchema {
                            table_id: tid,
                            expected_schema_version: 0,
                            update: TableSchemaUpdate::SetStreamSpecification(
                                StreamSpecification {
                                    enabled: !initially_enabled,
                                    view_type: (!initially_enabled)
                                        .then_some(StreamViewType::NewImage),
                                    label_ms: if initially_enabled { 0 } else { 1234 },
                                },
                            ),
                        },
                        Cmd::DeleteTable {
                            table_name: name,
                            audit: None,
                        },
                    ],
                },
            )
            .unwrap();
        let outcome = store
            .apply_committed_up_to(batch.last_order())
            .unwrap()
            .pop()
            .unwrap()
            .1;
        match outcome {
            super::commands::ApplyOutcome::Batch(items) => {
                assert_eq!(items.len(), 2);
                for item in items {
                    item.into_result().unwrap();
                }
            }
            other => panic!("expected a Raft batch outcome, got {other:?}"),
        }
        assert!(store.get_table_by_id(tid).unwrap().is_none());
        assert!(store.get_partition_directory(tid).unwrap().is_none());
        assert!(store.get_table_schema_publication(tid).is_none());
        assert!(store.list_table_schema_publications().is_empty());
        assert_parity(&store);
    }

    let live = store.snapshot.load_full();
    drop(store);
    let reopened = ControllerStore::open(dir.path(), group, replica).unwrap();
    assert_eq!(*live, *reopened.snapshot.load_full());
    assert!(reopened.list_table_schema_publications().is_empty());
    assert_parity(&reopened);
}

#[test]
fn table_publication_keeps_catalog_fenced_across_leader_loss_and_restart() {
    use super::publication::{Image, Step, fingerprint};
    use contracts::table::{
        PartitionRange, StreamSpecification, StreamViewType, TableSchemaUpdate,
        ddl_publication::{Change, Plan},
        decision::{DecisionId, Outcome, guarded_transaction},
    };
    use stack::{
        engine::{ResourceAddr, ResourceKind, StackTarget, canonical_json_digest},
        publication::{Intent, Mutation, Preparation, table::descriptor},
    };

    fn image(plan: Plan, placement: &PartitionDirectorySnapshot, op: &str) -> Image {
        let s = &plan.schema;
        let physical = stack::publication::table::physical_id(s);
        let mutation = match &plan.change {
            Change::Create => Mutation::Create,
            Change::Stream(_) => Mutation::Update(physical),
            Change::Delete => Mutation::Delete(physical),
            Change::CreateIndex(_) | Change::RetainIndex => panic!("embedded-only Auto-Index plan"),
        };
        let intent = Intent {
            target: StackTarget::new("acme", "shop", "main"),
            address: ResourceAddr::new(ResourceKind::Table, "orders"),
            name: "orders".into(),
            mutation,
            operation_id: canonical_json_digest(&op).unwrap(),
            digest: canonical_json_digest(&plan).unwrap(),
        };
        let descriptor = descriptor(intent, "east", &plan, placement).unwrap();
        let revision_digest = canonical_json_digest(&"version").unwrap();
        let attempt = canonical_json_digest(&(
            &revision_digest,
            canonical_json_digest(&descriptor).unwrap(),
        ))
        .unwrap();
        let decision = DecisionId::publication(guarded_transaction(attempt.as_str()));
        Image {
            reference: Preparation {
                descriptor,
                revision_digest,
                decision,
                transaction_digest: [2; 32],
            },
            plan,
            placement: placement.clone(),
        }
    }
    fn submit(s: &ControllerStore, step: Step) -> model::Result<()> {
        submit_command(s, &Cmd::TablePublication { step })
    }
    fn submit_command(s: &ControllerStore, cmd: &Cmd) -> model::Result<()> {
        let batch = s.stage_leader_batch(AuthorityTerm(2), cmd)?;
        s.apply_committed_up_to(batch.last_order())?
            .pop()
            .unwrap()
            .1
            .into_result()?;
        assert_parity(s);
        Ok(())
    }
    let leader_dir = tempdir().unwrap();
    let follower_dir = tempdir().unwrap();
    let group = ReplicaGroupId([9; 16]);
    let leader = ControllerStore::open(leader_dir.path(), group, ReplicaId([1; 16])).unwrap();
    let reopen = || ControllerStore::open(follower_dir.path(), group, ReplicaId([2; 16])).unwrap();
    let follower = reopen();
    let replicate = |cmd: Cmd| {
        let batch = leader.stage_leader_batch(AuthorityTerm(1), &cmd).unwrap();
        follower.handle_replicate_batch(&batch).unwrap();
        for s in [&leader, &follower] {
            s.apply_committed_up_to(batch.last_order())
                .unwrap()
                .pop()
                .unwrap()
                .1
                .into_result()
                .unwrap();
        }
    };
    let rg = ReplicaGroupId([0x21; 16]);
    replicate(de(&format!(
        r#"{{"cmd":"upsert_agent","record":{}}}"#,
        agent_json(2, "follower", Some(rg))
    )));
    replicate(de(&format!(
        r#"{{"cmd":"upsert_agent","record":{}}}"#,
        agent_json(1, "primary", Some(rg))
    )));
    let id = leader.allocate_user_table_id().unwrap();
    let mut schema = de::<TableSchema>(&schema_json(id.get(), "orders"));
    schema.incarnation = 51;
    let placement = PartitionDirectorySnapshot {
        table_id: id,
        epoch: 1,
        partitions: crate::table_api::crud::initial_partition_bounds(4)
            .into_iter()
            .enumerate()
            .map(|(i, (start_key, end_key))| PartitionRange {
                id: PartitionId(i as u64 + 1),
                table_id: id,
                start_key,
                end_key,
                epoch: 1,
                group_id: rg,
            })
            .collect(),
    };
    let create = image(
        Plan {
            schema: schema.clone(),
            change: Change::Create,
            transition_ms: 100,
        },
        &placement,
        "create",
    );
    let prepare = |i: &Image| Step::Prepare(Box::new(i.clone()));
    let resolve = |i: &Image, outcome| Step::Resolve {
        reference: Box::new(i.reference.clone()),
        outcome,
    };
    let activate = |i: &Image| Step::Activate {
        id: i.plan.schema.id,
        digest: fingerprint(&i.reference).unwrap(),
    };
    replicate(Cmd::TablePublication {
        step: prepare(&create),
    });
    drop(leader);
    drop(follower);
    let promoted = reopen();
    assert!(promoted.get_table_by_name("orders").is_err());
    assert!(promoted.get_partition_directory(id).is_err());
    assert!(promoted.list_tables().is_err());
    assert!(submit(&promoted, activate(&create)).is_err());
    submit(&promoted, prepare(&create)).unwrap();
    submit(&promoted, resolve(&create, Outcome::Commit)).unwrap();
    drop(promoted);
    let s = reopen();
    assert!(s.get_table_by_id(id).is_err());
    assert!(submit(&s, resolve(&create, Outcome::Abort)).is_err());
    submit(&s, activate(&create)).unwrap();
    submit(&s, activate(&create)).unwrap();
    assert_eq!(
        s.get_partition_directory(id).unwrap(),
        Some(placement.clone())
    );
    let update = image(
        Plan {
            schema: schema.clone(),
            change: Change::Stream(TableSchemaUpdate::SetStreamSpecification(
                StreamSpecification {
                    enabled: true,
                    view_type: Some(StreamViewType::NewImage),
                    label_ms: 130,
                },
            )),
            transition_ms: 130,
        },
        &placement,
        "update",
    );
    submit(&s, prepare(&update)).unwrap();
    assert!(matches!(
        submit_command(&s, &de(r#"{"cmd":"delete_table","table_name":"orders"}"#)),
        Err(Error::Conflict(_))
    ));
    submit(&s, resolve(&update, Outcome::Commit)).unwrap();
    submit(&s, activate(&update)).unwrap();
    let stale = image(
        Plan {
            schema,
            change: Change::Delete,
            transition_ms: 140,
        },
        &placement,
        "stale",
    );
    assert!(submit(&s, prepare(&stale)).is_err());
    let delete = image(
        Plan {
            schema: s.get_table_by_id(id).unwrap().unwrap(),
            change: Change::Delete,
            transition_ms: 150,
        },
        &placement,
        "delete",
    );
    submit(&s, prepare(&delete)).unwrap();
    submit(&s, resolve(&delete, Outcome::Commit)).unwrap();
    submit(&s, activate(&delete)).unwrap();
    assert_eq!(s.get_table_by_id(id).unwrap(), None);
    assert_eq!(s.get_partition_directory(id).unwrap(), None);
    assert!(s.ddl_page(None, 1).unwrap().entries.is_empty());
    let next = s.allocate_user_table_id().unwrap();
    let new = de::<TableSchema>(&schema_json(next.get(), "orders"));
    let mut dir = placement;
    dir.table_id = next;
    for part in &mut dir.partitions {
        part.table_id = next;
        part.id = PartitionId(part.id.get() + 4);
    }
    submit_command(
        &s,
        &Cmd::CreateTable {
            schema: Box::new(new.clone()),
            directory: Box::new(dir),
            replica_groups: vec![],
            audit: None,
        },
    )
    .unwrap();
    submit(&s, resolve(&delete, Outcome::Commit)).unwrap();
    assert!(submit(&s, prepare(&delete)).is_err());
    assert_eq!(s.get_table_by_name("orders").unwrap(), Some(new.clone()));
    let directory = s.get_partition_directory(next).unwrap().unwrap();
    let aborted = image(
        Plan {
            schema: new.clone(),
            change: Change::Delete,
            transition_ms: 180,
        },
        &directory,
        "abort",
    );
    submit(&s, prepare(&aborted)).unwrap();
    submit(&s, resolve(&aborted, Outcome::Abort)).unwrap();
    assert_eq!(
        s.ddl_outcome(&aborted.reference).unwrap(),
        Some(Outcome::Abort)
    );
    assert!(submit(&s, prepare(&aborted)).is_err());
    let mut forged = aborted.reference.clone();
    forged.transaction_digest[0] ^= 1;
    assert!(s.ddl_outcome(&forged).is_err());
    assert_eq!(s.get_table_by_id(next).unwrap(), Some(new.clone()));

    // Lose the second leader *after* its commit projection, while the
    // directory is still fenced. Replicate the suffix into the old leader.
    let last = image(
        Plan {
            schema: new,
            change: Change::Delete,
            transition_ms: 190,
        },
        &directory,
        "final",
    );
    submit(&s, prepare(&last)).unwrap();
    submit(&s, resolve(&last, Outcome::Commit)).unwrap();
    let reopen_old =
        || ControllerStore::open(leader_dir.path(), group, ReplicaId([1; 16])).unwrap();
    let old = reopen_old();
    let through = s.raft_meta().applied_order;
    let after = old.raft_meta().applied_order;
    for batch in s
        .fetch_batches_after(
            after,
            contracts::replication::MAX_FETCH_LOG_ENTRIES,
            MAX_CATCHUP_LOG_BYTES,
        )
        .unwrap()
    {
        let batch = batch.with_authority(AuthorityTerm(2), ReplicaId([2; 16]));
        old.handle_replicate_batch(&batch).unwrap();
        old.handle_replicate_batch(&batch).unwrap();
    }
    old.apply_committed_up_to(through).unwrap();
    drop(old);
    drop(s);
    let next_leader = reopen_old();
    assert!(next_leader.get_partition_directory(next).is_err());
    assert!(
        next_leader
            .ddl_by_reference(&last.reference)
            .unwrap()
            .committed
    );
    assert_eq!(next_leader.ddl_outcome(&last.reference).unwrap(), None);
    for _ in 0..2 {
        let b = next_leader
            .stage_leader_batch(
                AuthorityTerm(3),
                &Cmd::TablePublication {
                    step: activate(&last),
                },
            )
            .unwrap();
        next_leader
            .apply_committed_up_to(b.last_order())
            .unwrap()
            .pop()
            .unwrap()
            .1
            .into_result()
            .unwrap();
    }
    drop(next_leader);
    let restarted = reopen_old();
    assert_eq!(
        restarted.ddl_outcome(&last.reference).unwrap(),
        Some(Outcome::Commit)
    );
    assert!(restarted.ddl_page(None, 1).unwrap().entries.is_empty());
    assert!(restarted.list_tables().unwrap().is_empty());
    for deleted in [id, next] {
        assert!(restarted.get_table_by_id(deleted).unwrap().is_none());
        assert!(
            restarted
                .get_partition_directory(deleted)
                .unwrap()
                .is_none()
        );
        assert!(restarted.get_table_schema_publication(deleted).is_none());
    }
    assert_parity(&restarted);
}

#[test]
fn registered_standalone_snapshot_has_one_active_owner_and_no_group() {
    let dir = tempdir().unwrap();
    let replica = ReplicaId([1; 16]);
    let store = ControllerStore::open(dir.path(), ReplicaGroupId([9; 16]), replica).unwrap();
    apply(
        &store,
        &Cmd::UpsertAgent {
            record: Box::new(de(&agent_json(1, "standalone", None))),
        },
    );
    let (revision, epoch, delta, snapshot, _) = store.watch_topology_delta(0, None, |a| a.to_vec());
    let map = snapshot.unwrap();
    let marker = delta.unwrap();
    assert!(marker.requires_full_resync && marker.is_empty());
    assert_eq!((marker.to_revision, marker.epoch), (revision, epoch));
    assert_eq!((map.revision, map.epoch), (revision, epoch));
    assert!(revision > 0 && epoch > 0);
    assert!(map.replica_groups.is_empty() && map.unavailable_replicas.is_empty());
    assert_eq!(map.decision_group, None);
    assert_eq!(map.agents.len(), 1);
    assert_eq!(map.agents[0].replica_id, replica);
    assert_eq!(
        map.agents[0].role,
        contracts::replication::ReplicaRole::Standalone
    );
    assert_eq!(
        map.agents[0].node_state,
        contracts::agent::NodeState::Active
    );
}

#[test]
fn registered_autopilot_peer_checks_fingerprint_role_node_revocation_expiry_and_reload_parity() {
    use crate::ca::{CaRootRecord, IssuedCertRecord};
    use contracts::controller::PeerRole;
    use pki::PeerPrincipal;

    let dir = tempdir().unwrap();
    let store =
        ControllerStore::open(dir.path(), ReplicaGroupId([7; 16]), ReplicaId([1; 16])).unwrap();
    assert_eq!(store.latest_outbox_seq(), 0);
    apply(
        &store,
        &Cmd::InitCa {
            root: Box::new(CaRootRecord {
                cluster_id: "ap-cert-test".into(),
                root_cert_pem: "pem".into(),
                root_key_pkcs8_der: vec![1, 2, 3],
                ski: [4; 20],
                ca_sha256_pin: [5; 32],
                next_serial: 2,
            }),
        },
    );

    let active_fp = [0x11; 16];
    let revoked_fp = [0x22; 16];
    let agent_fp = [0x33; 16];
    let mk_cert =
        |serial, fingerprint, role, node_id: &str, expires_at_ms, revoked| IssuedCertRecord {
            serial,
            fingerprint,
            role,
            node_id: node_id.into(),
            dns_names: vec![],
            ip_addrs: vec![],
            issued_at_ms: 1_000,
            expires_at_ms,
            revoked,
            pubkey_sha256: [serial as u8; 32],
            cert_pem: String::new(),
        };
    for cert in [
        mk_cert(2, active_fp, PeerRole::Autopilot, "ap-1", 5_000, false),
        mk_cert(3, revoked_fp, PeerRole::Autopilot, "ap-rev", 5_000, true),
        mk_cert(4, agent_fp, PeerRole::Agent, "agent-1", 5_000, false),
    ] {
        apply(
            &store,
            &Cmd::RenewCert {
                cert_record: Box::new(cert),
                source_cert: None,
                audit: Box::new(crate::audit::AuditInput {
                    timestamp_ms: 1_000,
                    actor: "pki".into(),
                    actor_role: PeerRole::Controller,
                    action: "cert_renew".into(),
                    target: "pki".into(),
                    confirmation_digest: None,
                    outcome: "ok".into(),
                    detail: String::new(),
                }),
            },
        );
    }

    let peer = |fingerprint, role, node_id: &str| PeerPrincipal {
        fingerprint,
        role,
        node_id: node_id.into(),
    };
    assert!(
        store.is_registered_autopilot_peer(&peer(active_fp, PeerRole::Autopilot, "ap-1"), 4_999)
    );
    // Expired, wrong node_id, wrong role, revoked, or non-autopilot cert all fail closed.
    assert!(
        !store.is_registered_autopilot_peer(&peer(active_fp, PeerRole::Autopilot, "ap-1"), 5_000)
    );
    assert!(
        !store.is_registered_autopilot_peer(&peer(active_fp, PeerRole::Autopilot, "other"), 4_999)
    );
    assert!(!store.is_registered_autopilot_peer(&peer(active_fp, PeerRole::Agent, "ap-1"), 4_999));
    assert!(
        !store
            .is_registered_autopilot_peer(&peer(revoked_fp, PeerRole::Autopilot, "ap-rev"), 4_999)
    );
    assert!(
        !store.is_registered_autopilot_peer(&peer(agent_fp, PeerRole::Autopilot, "agent-1"), 4_999)
    );
    assert!(
        !store.is_registered_autopilot_peer(&peer([0x99; 16], PeerRole::Autopilot, "ap-1"), 4_999)
    );

    // Incremental snapshot matches cold-loaded snapshot from disk.
    assert_parity(&store);
}

#[test]
fn cert_revocation_identity_mismatch_unknown_replay_persistence_audit_and_autopilot_parity() {
    use crate::{
        audit::AuditInput,
        ca::{CaRootRecord, IssuedCertRecord},
        store::{ApplyOutcome, DeduplicatedCommand, RejectedKind, RevokeCertCmd},
    };
    use contracts::controller::{IssuedCertListRequest, PeerRole, RevokeCertStatus};
    use pki::{
        CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerPrincipal, generate_keypair_and_pop,
    };

    let dir = tempdir().unwrap();
    let (gid, rid) = (ReplicaGroupId([17; 16]), ReplicaId([1; 16]));
    let store = ControllerStore::open(dir.path(), gid, rid).unwrap();

    let now_s = pki::now_secs();
    let now_ms = now_s.saturating_mul(1_000);
    let (ca_mat, ca_auth) = CaAuthority::generate("cert-revoke-unit", now_s).unwrap();
    let ca_root = CaRootRecord {
        cluster_id: ca_mat.cluster_id.clone(),
        root_cert_pem: ca_mat.cert_pem.clone(),
        root_key_pkcs8_der: ca_mat.key_pkcs8_der.to_vec(),
        ski: ca_mat.ski,
        ca_sha256_pin: ca_mat.sha256_pin,
        next_serial: 2,
    };
    apply(
        &store,
        &Cmd::InitCa {
            root: Box::new(ca_root.clone()),
        },
    );

    let sign_and_record = |serial: u64, role: PeerRole, node_id: &str| -> IssuedCertRecord {
        let kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
        let (_, rec) = crate::ca::sign_workload_leaf(
            &ca_root,
            &LeafCertSpec {
                serial,
                role,
                node_id,
                dns_names: &["localhost".into()],
                ip_addrs: &[std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
                pubkey_sec1: &kp.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: now_s,
            },
        )
        .unwrap();
        let outcome = apply_outcome(
            &store,
            &Cmd::RenewCert {
                cert_record: Box::new(rec.clone()),
                source_cert: None,
                audit: Box::new(AuditInput {
                    timestamp_ms: now_ms,
                    actor: node_id.into(),
                    actor_role: role,
                    action: "cert_enroll".into(),
                    target: format!("{}:{node_id}", role.as_str()),
                    confirmation_digest: None,
                    outcome: "ok".into(),
                    detail: format!("serial={serial}"),
                }),
            },
        );
        assert!(matches!(outcome, ApplyOutcome::Ok { .. }));
        rec
    };

    let agent_rec = sign_and_record(2, PeerRole::Agent, "agent-rev");
    let ap_rec = sign_and_record(3, PeerRole::Autopilot, "autopilot-rev");
    let indep_rec = sign_and_record(4, PeerRole::Agent, "agent-indep");

    let mk_revoke_cmd =
        |pin: [u8; 32], serial: u64, role: PeerRole, node_id: &str, fingerprint: [u8; 16]| {
            Cmd::RevokeCert(Box::new(RevokeCertCmd {
                issuer_ca_sha256_pin: pin,
                serial,
                role,
                node_id: node_id.into(),
                fingerprint,
                audit: AuditInput {
                    timestamp_ms: now_ms,
                    actor: "ops-cli".into(),
                    actor_role: PeerRole::CliAdmin,
                    action: "cert_revoke".into(),
                    target: format!("{}:{node_id}:serial={serial}", role.as_str()),
                    confirmation_digest: None,
                    outcome: "ok".into(),
                    detail: format!("serial={serial}"),
                },
            }))
        };

    let audit_before = store.raft_meta().audit_head_seq;
    let rev_before = store.raft_meta().revision;

    // 1. Unknown serial -> deterministic NotFound, zero state/audit change.
    assert!(matches!(
        apply_outcome(
            &store,
            &mk_revoke_cmd(
                ca_auth.sha256_pin(),
                999,
                PeerRole::Agent,
                "agent-rev",
                agent_rec.fingerprint
            ),
        ),
        ApplyOutcome::Rejected {
            kind: RejectedKind::NotFound,
            ..
        }
    ));

    // 2. Issuer mismatch -> deterministic Conflict, zero state/audit change.
    let mut wrong_pin = ca_auth.sha256_pin();
    wrong_pin[0] ^= 0xff;
    assert!(matches!(
        apply_outcome(
            &store,
            &mk_revoke_cmd(
                wrong_pin,
                agent_rec.serial,
                agent_rec.role,
                &agent_rec.node_id,
                agent_rec.fingerprint
            ),
        ),
        ApplyOutcome::Rejected {
            kind: RejectedKind::Conflict,
            ..
        }
    ));

    // 3. Stale/mismatched identity (wrong role, wrong node_id, wrong fingerprint) -> Conflict.
    let mut wrong_fp = agent_rec.fingerprint;
    wrong_fp[0] ^= 0xff;
    for bad in [
        mk_revoke_cmd(
            ca_auth.sha256_pin(),
            agent_rec.serial,
            PeerRole::Console,
            &agent_rec.node_id,
            agent_rec.fingerprint,
        ),
        mk_revoke_cmd(
            ca_auth.sha256_pin(),
            agent_rec.serial,
            agent_rec.role,
            "other-agent",
            agent_rec.fingerprint,
        ),
        mk_revoke_cmd(
            ca_auth.sha256_pin(),
            agent_rec.serial,
            agent_rec.role,
            &agent_rec.node_id,
            wrong_fp,
        ),
    ] {
        assert!(matches!(
            apply_outcome(&store, &bad),
            ApplyOutcome::Rejected {
                kind: RejectedKind::Conflict,
                ..
            }
        ));
    }
    assert_eq!(store.raft_meta().audit_head_seq, audit_before);
    assert_eq!(store.raft_meta().revision, rev_before);
    assert!(
        !store
            .get_issued_cert(agent_rec.serial)
            .unwrap()
            .unwrap()
            .revoked
    );

    // 4. First revocation with request_id commits revoked=true + audit atomically; replay returns identical outcome.
    let valid_agent_cmd = mk_revoke_cmd(
        ca_auth.sha256_pin(),
        agent_rec.serial,
        agent_rec.role,
        &agent_rec.node_id,
        agent_rec.fingerprint,
    );
    let dedup_cmd = Cmd::Deduplicated(Box::new(DeduplicatedCommand {
        request_id: "revoke-agent-2".into(),
        request_digest: None,
        reply_json: None,
        command: valid_agent_cmd.clone(),
    }));
    let first = apply_outcome(&store, &dedup_cmd);
    let first_audit_seq = match &first {
        ApplyOutcome::CertRevoked {
            status: RevokeCertStatus::Revoked,
            cert,
            audit: Some(entry),
            ..
        } => {
            assert!(cert.revoked);
            assert_eq!(cert.serial, agent_rec.serial);
            assert_eq!(entry.action, "cert_revoke");
            assert_eq!(entry.actor, "ops-cli");
            assert_eq!(entry.actor_role, PeerRole::CliAdmin);
            entry.seq
        }
        other => panic!("expected CertRevoked(Revoked), got {other:?}"),
    };
    assert_eq!(store.raft_meta().audit_head_seq, first_audit_seq);
    assert_eq!(store.raft_meta().revision, rev_before + 1);

    // Replaying exact same request_id returns identical outcome without extra audit or revision bump.
    let replay = apply_outcome(&store, &dedup_cmd);
    assert_eq!(replay, first);
    assert_eq!(store.raft_meta().audit_head_seq, first_audit_seq);
    assert_eq!(store.raft_meta().revision, rev_before + 1);

    // Fresh non-dedup revocation on already-revoked serial returns AlreadyRevoked, never resets flag.
    let second = apply_outcome(&store, &valid_agent_cmd);
    assert!(matches!(
        second,
        ApplyOutcome::CertRevoked {
            status: RevokeCertStatus::AlreadyRevoked,
            audit: None,
            ..
        }
    ));
    assert_eq!(store.raft_meta().audit_head_seq, first_audit_seq);

    // Stale identity against already-revoked serial is STILL rejected with Conflict.
    assert!(matches!(
        apply_outcome(
            &store,
            &mk_revoke_cmd(
                ca_auth.sha256_pin(),
                agent_rec.serial,
                agent_rec.role,
                "stale-node",
                agent_rec.fingerprint
            ),
        ),
        ApplyOutcome::Rejected {
            kind: RejectedKind::Conflict,
            ..
        }
    ));

    // Existing record fields are preserved intact and serial cannot be overwritten/reset.
    let stored = store.get_issued_cert(agent_rec.serial).unwrap().unwrap();
    assert!(stored.revoked);
    assert_eq!(stored.fingerprint, agent_rec.fingerprint);
    assert_eq!(stored.pubkey_sha256, agent_rec.pubkey_sha256);
    assert_eq!(stored.cert_pem, agent_rec.cert_pem);
    assert!(matches!(
        apply_outcome(
            &store,
            &Cmd::RenewCert {
                cert_record: Box::new(agent_rec.clone()),
                source_cert: None,
                audit: Box::new(AuditInput {
                    timestamp_ms: now_ms,
                    actor: "attacker".into(),
                    actor_role: PeerRole::Agent,
                    action: "cert_renew".into(),
                    target: "agent".into(),
                    confirmation_digest: None,
                    outcome: "ok".into(),
                    detail: String::new(),
                }),
            },
        ),
        ApplyOutcome::Rejected {
            kind: RejectedKind::Conflict,
            ..
        }
    ));

    // 5. Autopilot revocation updates topology.autopilot_certs in the SAME commit (no restart needed).
    let ap_peer = PeerPrincipal {
        fingerprint: ap_rec.fingerprint,
        role: PeerRole::Autopilot,
        node_id: ap_rec.node_id.clone(),
    };
    assert!(store.is_registered_autopilot_peer(&ap_peer, now_ms));
    let ap_outcome = apply_outcome(
        &store,
        &mk_revoke_cmd(
            ca_auth.sha256_pin(),
            ap_rec.serial,
            ap_rec.role,
            &ap_rec.node_id,
            ap_rec.fingerprint,
        ),
    );
    assert!(matches!(
        ap_outcome,
        ApplyOutcome::CertRevoked {
            status: RevokeCertStatus::Revoked,
            audit: Some(_),
            ..
        }
    ));
    assert!(
        !store.is_registered_autopilot_peer(&ap_peer, now_ms),
        "revoked Autopilot cert must be denied immediately in-memory without restart"
    );
    // Direct check_peer_cert verification against ISSUED_CERTS_TABLE (sole revocation authority).
    let agent_id = pki::leaf_cert_identity(agent_rec.cert_pem.as_bytes()).unwrap();
    let indep_id = pki::leaf_cert_identity(indep_rec.cert_pem.as_bytes()).unwrap();
    assert_eq!(
        store.check_peer_cert(&agent_id).unwrap(),
        crate::store::PeerCertCheck::Revoked
    );
    assert_eq!(
        store.check_peer_cert(&indep_id).unwrap(),
        crate::store::PeerCertCheck::Active
    );
    let mut forged_indep = indep_id.clone();
    forged_indep.principal.node_id = "wrong-node".into();
    assert_eq!(
        store.check_peer_cert(&forged_indep).unwrap(),
        crate::store::PeerCertCheck::IdentityMismatch
    );
    let foreign_id = pki::test_support::peer_identity(None, PeerRole::Agent, "foreign").unwrap();
    assert_eq!(
        store.check_peer_cert(&foreign_id).unwrap(),
        crate::store::PeerCertCheck::IssuerMismatch
    );
    // Independent cert remains active.
    assert!(
        !store
            .get_issued_cert(indep_rec.serial)
            .unwrap()
            .unwrap()
            .revoked
    );
    let listed = store
        .list_issued_certs(&IssuedCertListRequest::default())
        .unwrap();
    assert_eq!(listed.certs.len(), 3);
    assert_eq!(listed.issuer_ca_sha256_pin, ca_auth.sha256_pin());

    // Incremental snapshot matches cold-loaded snapshot from disk and audit chain verifies.
    assert_parity(&store);
    store.verify_full_audit_chain().unwrap();

    // 6. Persistence across store reopen from disk.
    drop(store);
    let reopened = ControllerStore::open(dir.path(), gid, rid).unwrap();
    assert!(
        reopened
            .get_issued_cert(agent_rec.serial)
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        reopened
            .get_issued_cert(ap_rec.serial)
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        !reopened
            .get_issued_cert(indep_rec.serial)
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(!reopened.is_registered_autopilot_peer(&ap_peer, now_ms));
    reopened.verify_full_audit_chain().unwrap();
}

#[test]
fn cert_revocation_and_renewal_both_commit_orders_are_serialized() {
    use crate::{
        audit::AuditInput,
        ca::{CaRootRecord, IssuedCertRecord},
        store::{ApplyOutcome, RejectedKind, RenewSourceCert, RevokeCertCmd},
    };
    use contracts::controller::{PeerRole, RevokeCertStatus};
    use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};

    let dir = tempdir().unwrap();
    let store =
        ControllerStore::open(dir.path(), ReplicaGroupId([18; 16]), ReplicaId([1; 16])).unwrap();

    let now_s = pki::now_secs();
    let now_ms = now_s.saturating_mul(1_000);
    let (ca_mat, ca_auth) = CaAuthority::generate("cert-race-orders", now_s).unwrap();
    let ca_root = CaRootRecord {
        cluster_id: ca_mat.cluster_id.clone(),
        root_cert_pem: ca_mat.cert_pem.clone(),
        root_key_pkcs8_der: ca_mat.key_pkcs8_der.to_vec(),
        ski: ca_mat.ski,
        ca_sha256_pin: ca_mat.sha256_pin,
        next_serial: 2,
    };
    apply(
        &store,
        &Cmd::InitCa {
            root: Box::new(ca_root.clone()),
        },
    );

    let sign_leaf = |serial: u64, node_id: &str| -> IssuedCertRecord {
        let kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
        let (_, rec) = crate::ca::sign_workload_leaf(
            &ca_root,
            &LeafCertSpec {
                serial,
                role: PeerRole::Agent,
                node_id,
                dns_names: &[],
                ip_addrs: &[],
                pubkey_sec1: &kp.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: now_s,
            },
        )
        .unwrap();
        rec
    };
    let mk_audit = |action: &str, serial: u64| {
        Box::new(AuditInput {
            timestamp_ms: now_ms,
            actor: "actor".into(),
            actor_role: PeerRole::CliAdmin,
            action: action.into(),
            target: format!("agent:serial={serial}"),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: format!("serial={serial}"),
        })
    };

    // Order 1: Revoke commits BEFORE Renew -> Renew MUST fail closed with Unauthorized.
    let old_1 = sign_leaf(2, "agent-order-1");
    let new_1 = sign_leaf(3, "agent-order-1");
    assert!(matches!(
        apply_outcome(
            &store,
            &Cmd::RenewCert {
                cert_record: Box::new(old_1.clone()),
                source_cert: None,
                audit: mk_audit("cert_enroll", 2),
            },
        ),
        ApplyOutcome::Ok { .. }
    ));
    assert!(matches!(
        apply_outcome(
            &store,
            &Cmd::RevokeCert(Box::new(RevokeCertCmd {
                issuer_ca_sha256_pin: ca_auth.sha256_pin(),
                serial: old_1.serial,
                role: old_1.role,
                node_id: old_1.node_id.clone(),
                fingerprint: old_1.fingerprint,
                audit: *mk_audit("cert_revoke", 2),
            })),
        ),
        ApplyOutcome::CertRevoked {
            status: RevokeCertStatus::Revoked,
            ..
        }
    ));
    let audit_before_rejected_renew = store.raft_meta().audit_head_seq;
    let renew_after_revoke = apply_outcome(
        &store,
        &Cmd::RenewCert {
            cert_record: Box::new(new_1.clone()),
            source_cert: Some(Box::new(RenewSourceCert {
                serial: old_1.serial,
                fingerprint: old_1.fingerprint,
                role: old_1.role,
                node_id: old_1.node_id.clone(),
            })),
            audit: mk_audit("cert_renew", 3),
        },
    );
    assert!(matches!(
        renew_after_revoke,
        ApplyOutcome::Rejected {
            kind: RejectedKind::Unauthorized,
            ..
        }
    ));
    assert!(store.get_issued_cert(new_1.serial).unwrap().is_none());
    assert_eq!(
        store.raft_meta().audit_head_seq,
        audit_before_rejected_renew
    );

    // Order 2: Renew commits BEFORE Revoke -> Renew commits distinct serial, then Revoke retires ONLY old serial.
    let old_2 = sign_leaf(10, "agent-order-2");
    let new_2 = sign_leaf(11, "agent-order-2");
    assert!(matches!(
        apply_outcome(
            &store,
            &Cmd::RenewCert {
                cert_record: Box::new(old_2.clone()),
                source_cert: None,
                audit: mk_audit("cert_enroll", 10),
            },
        ),
        ApplyOutcome::Ok { .. }
    ));
    assert!(matches!(
        apply_outcome(
            &store,
            &Cmd::RenewCert {
                cert_record: Box::new(new_2.clone()),
                source_cert: Some(Box::new(RenewSourceCert {
                    serial: old_2.serial,
                    fingerprint: old_2.fingerprint,
                    role: old_2.role,
                    node_id: old_2.node_id.clone(),
                })),
                audit: mk_audit("cert_renew", 11),
            },
        ),
        ApplyOutcome::Ok { .. }
    ));
    assert!(matches!(
        apply_outcome(
            &store,
            &Cmd::RevokeCert(Box::new(RevokeCertCmd {
                issuer_ca_sha256_pin: ca_auth.sha256_pin(),
                serial: old_2.serial,
                role: old_2.role,
                node_id: old_2.node_id.clone(),
                fingerprint: old_2.fingerprint,
                audit: *mk_audit("cert_revoke", 10),
            })),
        ),
        ApplyOutcome::CertRevoked {
            status: RevokeCertStatus::Revoked,
            ..
        }
    ));
    assert!(
        store
            .get_issued_cert(old_2.serial)
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        !store
            .get_issued_cert(new_2.serial)
            .unwrap()
            .unwrap()
            .revoked
    );
    assert_parity(&store);
    store.verify_full_audit_chain().unwrap();
}
