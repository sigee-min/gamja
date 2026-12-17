#![allow(clippy::disallowed_types)]
use super::{
    ApplyOutcome, COMMAND_MUTATION_TAG, ControllerCommand as Cmd, ControllerStore,
    MAX_CATCHUP_LOG_BYTES, REPLICA_GROUPS_TABLE,
    commands::{
        DeduplicatedCommand, RaftMeta, RejectedKind, RenewSourceCert, RevokeCertCmd,
        RotateScimTokenCmd,
    },
    open_or_create_store,
    snapshot::{
        CatalogSnapshotDelta, ControllerReadSnapshot, OpsSnapshotDelta, SecuritySnapshotDelta,
        SnapshotDelta, TopologySnapshotDelta, build_snapshot_from_db,
    },
};
use crate::{
    audit::AuditInput,
    ca::{CaRootRecord, IssuedCertRecord},
};
use ::replication::CatchupLog;
use bytes::Bytes;
use contracts::{
    controller::{
        ControlDomainRevisions, ErasurePolicyUpdate, IssuedCertListRequest, JoinTokenSummary,
        PeerRole, PlacementPolicyRecord, ReplicaGroupRecord, RevokeCertStatus, TopologyDelta,
        derive_join_token_id,
    },
    events::{CloudEvent, EventSeverity},
    ops::{
        ControllerExternalAuthUpsertReq, ExternalAuthSection,
        auth::{PrimaryDecision, PrimaryTransition},
    },
    replication::{
        AuthorityTerm, ErasurePolicy, ErasureScheme, FetchLogRequest, ReplicaGroupId, ReplicaId,
        ReplicateReply, ReplicatedBatch, ReplicatedEntry,
    },
    security_shield::{ShieldPolicy, ShieldPolicyUpdate},
    table::{
        PartitionDirectorySnapshot, PartitionId, PartitionRange, StreamSpecification,
        StreamViewType, TableId, TableSchema, TableSchemaUpdate,
    },
};
use model::{ChunkId, Error};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerPrincipal, generate_keypair_and_pop};
use serde::de::DeserializeOwned;
use std::{
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};
use tempfile::{TempDir, tempdir};

const AUD: &str = r#"{"timestamp_ms":100,"actor":"test","actor_role":"cli_admin","action":"op","target":"t","confirmation_digest":null,"outcome":"ok","detail":"d"}"#;
const GID: ReplicaGroupId = ReplicaGroupId([9; 16]);
const T1: AuthorityTerm = AuthorityTerm(1);
const T2: AuthorityTerm = AuthorityTerm(2);

fn de<T: DeserializeOwned>(s: &str) -> T {
    serde_json::from_str(s).unwrap()
}

struct StoreHarness {
    dir: TempDir,
    gid: ReplicaGroupId,
    rid: ReplicaId,
    store: Option<ControllerStore>,
}

impl std::ops::Deref for StoreHarness {
    type Target = ControllerStore;
    fn deref(&self) -> &Self::Target {
        self.store.as_ref().unwrap()
    }
}

impl StoreHarness {
    fn new(gid_byte: u8, rid_byte: u8) -> Self {
        let (dir, gid, rid) = (
            tempdir().unwrap(),
            ReplicaGroupId([gid_byte; 16]),
            ReplicaId([rid_byte; 16]),
        );
        let store = Some(ControllerStore::open(dir.path(), gid, rid).unwrap());
        Self {
            dir,
            gid,
            rid,
            store,
        }
    }

    fn leader(gid_byte: u8, rid_byte: u8) -> Self {
        let h = Self::new(gid_byte, rid_byte);
        h.persist_term_and_vote(1, Some(h.rid)).unwrap();
        h
    }

    fn reopen(&mut self) {
        self.store = None;
        self.store = Some(ControllerStore::open(self.dir.path(), self.gid, self.rid).unwrap());
    }

    fn apply_outcome(&self, cmd: &Cmd) -> ApplyOutcome {
        apply_outcome(self, cmd)
    }

    fn apply_ok(&self, cmd: &Cmd) {
        self.apply_outcome(cmd).into_result().unwrap();
    }
}

struct StorePair {
    leader: StoreHarness,
    follower: StoreHarness,
}

impl StorePair {
    fn new(gid_byte: u8) -> Self {
        Self {
            leader: StoreHarness::leader(gid_byte, 1),
            follower: StoreHarness::new(gid_byte, 2),
        }
    }

    fn replicate(&self, term: AuthorityTerm, cmd: &Cmd) -> ApplyOutcome {
        let mut batch = self.leader.stage_leader_batch(term, cmd).unwrap();
        batch.leader_commit = batch.last_order();
        let out = self
            .leader
            .apply_committed_up_to(batch.leader_commit)
            .unwrap()
            .pop()
            .unwrap()
            .1;
        assert!(matches!(
            self.follower.handle_replicate_batch(&batch).unwrap(),
            ReplicateReply::Accepted { .. }
        ));
        self.follower
            .apply_committed_up_to(batch.leader_commit)
            .unwrap();
        out
    }

    fn replicate_ok(&self, term: AuthorityTerm, cmd: &Cmd) {
        self.replicate(term, cmd).into_result().unwrap();
    }
}

struct CaFixture {
    root: CaRootRecord,
    pin: [u8; 32],
    now_s: u64,
    now_ms: u64,
}

impl CaFixture {
    fn init(store: &ControllerStore, name: &str) -> Self {
        let now_s = pki::now_secs();
        let (mat, auth) = CaAuthority::generate(name, now_s).unwrap();
        let root = CaRootRecord {
            cluster_id: mat.cluster_id.clone(),
            root_cert_pem: mat.cert_pem.clone(),
            root_key_pkcs8_der: mat.key_pkcs8_der.to_vec(),
            ski: mat.ski,
            ca_sha256_pin: mat.sha256_pin,
            next_serial: 2,
        };
        apply_outcome(
            store,
            &Cmd::InitCa {
                root: Box::new(root.clone()),
            },
        )
        .into_result()
        .unwrap();
        Self {
            root,
            pin: auth.sha256_pin(),
            now_s,
            now_ms: now_s.saturating_mul(1_000),
        }
    }

    fn sign_leaf(
        &self,
        serial: u64,
        role: PeerRole,
        node_id: &str,
        pubkey_sec1: &[u8],
    ) -> IssuedCertRecord {
        crate::ca::sign_workload_leaf(
            &self.root,
            &LeafCertSpec {
                serial,
                role,
                node_id,
                dns_names: &["localhost".into()],
                ip_addrs: &[std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
                pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: self.now_s,
            },
        )
        .unwrap()
        .1
    }

    fn sign_fresh(&self, serial: u64, role: PeerRole, node_id: &str) -> IssuedCertRecord {
        let kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
        self.sign_leaf(serial, role, node_id, &kp.pubkey_sec1)
    }

    fn audit(
        &self,
        actor: &str,
        role: PeerRole,
        action: &str,
        target: String,
        serial: u64,
    ) -> AuditInput {
        AuditInput {
            timestamp_ms: self.now_ms,
            actor: actor.into(),
            actor_role: role,
            action: action.into(),
            target,
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: format!("serial={serial}"),
        }
    }

    fn revoke_cmd(
        &self,
        pin: [u8; 32],
        serial: u64,
        role: PeerRole,
        node_id: &str,
        fingerprint: [u8; 16],
    ) -> Cmd {
        Cmd::RevokeCert(Box::new(RevokeCertCmd {
            issuer_ca_sha256_pin: pin,
            serial,
            role,
            node_id: node_id.into(),
            fingerprint,
            audit: self.audit(
                "ops-cli",
                PeerRole::CliAdmin,
                "cert_revoke",
                format!("{}:{node_id}:serial={serial}", role.as_str()),
                serial,
            ),
        }))
    }
    fn revoke_for(&self, rec: &IssuedCertRecord) -> Cmd {
        self.revoke_cmd(
            self.pin,
            rec.serial,
            rec.role,
            &rec.node_id,
            rec.fingerprint,
        )
    }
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

fn upsert_agent_cmd(id: u8, role: &str, gid: Option<ReplicaGroupId>) -> Cmd {
    Cmd::UpsertAgent {
        record: Box::new(de(&agent_json(id, role, gid))),
    }
}

fn schema_json(id: u64, name: &str) -> String {
    format!(
        r#"{{"id":{id},"name":"{name}","ownership":"User","key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":null}},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{{"read_capacity_units":0,"write_capacity_units":0}},"created_at_ms":1000,"incarnation":0,"stream_specification":null,"schema_version":0}}"#
    )
}

fn single_part_dir(
    tid: TableId,
    pid: PartitionId,
    rg: ReplicaGroupId,
) -> PartitionDirectorySnapshot {
    PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![PartitionRange {
            id: pid,
            table_id: tid,
            start_key: vec![],
            end_key: None,
            group_id: rg,
            epoch: 1,
        }],
    }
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

fn apply_outcome(s: &ControllerStore, cmd: &Cmd) -> ApplyOutcome {
    let b = s.stage_leader_batch(T1, cmd).unwrap();
    s.apply_committed_up_to(b.last_order())
        .unwrap()
        .pop()
        .unwrap()
        .1
}

fn apply(s: &ControllerStore, cmd: &Cmd) {
    let _ = apply_outcome(s, cmd);
}

fn apply_j(s: &ControllerStore, raw: &str) {
    apply(s, &de::<Cmd>(raw));
}

fn apply_conflict(s: &ControllerStore, cmd: &Cmd) {
    assert!(matches!(
        apply_outcome(s, cmd).into_result(),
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

fn upd_schema(table_id: TableId, expected_schema_version: u64, update: TableSchemaUpdate) -> Cmd {
    Cmd::UpdateTableSchema {
        table_id,
        expected_schema_version,
        update,
    }
}

fn complete_schema(table_id: TableId, schema_version: u64) -> Cmd {
    Cmd::CompleteTableSchemaPublication {
        table_id,
        schema_version,
        expected_directory_epoch: 1,
    }
}

fn dedup_cmd(request_id: &str, reply_json: Option<String>, command: Cmd) -> Cmd {
    Cmd::Deduplicated(Box::new(DeduplicatedCommand {
        request_id: request_id.into(),
        request_digest: None,
        reply_json,
        command,
    }))
}

fn renew_cert(cert: IssuedCertRecord, src: Option<&IssuedCertRecord>, audit: AuditInput) -> Cmd {
    Cmd::RenewCert {
        cert_record: Box::new(cert),
        source_cert: src.map(|s| {
            Box::new(RenewSourceCert {
                serial: s.serial,
                fingerprint: s.fingerprint,
                role: s.role,
                node_id: s.node_id.clone(),
            })
        }),
        audit: Box::new(audit),
    }
}

#[test]
fn catchup_log_persists_appends_truncates_compacts_and_reopens() {
    let dir = tempdir().unwrap();
    let volume_store = open_or_create_store(&dir.path().join("clog.img"), 16 << 20).unwrap();
    let clog_dir = dir.path().join("catchup");
    let open_log = || {
        CatchupLog::open(
            clog_dir.clone(),
            Arc::clone(&volume_store),
            MAX_CATCHUP_LOG_BYTES as u64,
        )
        .unwrap()
    };
    let log = open_log();
    for ord in 1..=3 {
        log.append_with_commit_floor(&batch(ord, 1, 64), 1).unwrap();
    }
    log.truncate_from(2, 1).unwrap();
    assert_eq!(log.last_order(), 1);
    assert!(matches!(log.truncate_from(1, 1), Err(Error::Conflict(_))));
    log.append_with_commit_floor(&batch(2, 2, 64), 1).unwrap();

    let log = open_log();
    assert!(log.last_order() == 2 && log.get_batch(2).unwrap().unwrap().term == T2);
    for ord in 3..=9 {
        log.append_with_commit_floor(&batch(ord, 2, 700 * 1024), ord - 1)
            .unwrap();
    }
    assert!(log.total_bytes() <= MAX_CATCHUP_LOG_BYTES as u64);
    log.append_with_commit_floor(&batch(10, 2, 128), 9).unwrap();
    let r2 = open_log();
    assert!(
        r2.get_batch(1).unwrap().is_none()
            && r2.get_batch(10).unwrap().is_some()
            && r2.total_bytes() <= MAX_CATCHUP_LOG_BYTES as u64
    );
}

#[test]
fn topology_watch_delta_standalone_and_decision_home_reopen() {
    let mut h = StoreHarness::new(9, 1);
    let home = ReplicaGroupId([71; 16]);
    apply(&h, &upsert_agent_cmd(1, "standalone", None));
    let (rev, epoch, marker, snap, _) = h.watch_topology_delta(0, None, |a| a.to_vec());
    let (marker, map) = (marker.unwrap(), snap.unwrap());
    assert!(
        marker.requires_full_resync
            && marker.is_empty()
            && (marker.to_revision, marker.epoch) == (rev, epoch)
            && (map.revision, map.epoch) == (rev, epoch)
            && rev > 0
            && epoch > 0
            && map.replica_groups.is_empty()
            && map.unavailable_replicas.is_empty()
            && map.decision_group.is_none()
            && map.agents.len() == 1
            && map.agents[0].replica_id == h.rid
            && map.agents[0].role == contracts::replication::ReplicaRole::Standalone
            && map.agents[0].node_state == contracts::agent::NodeState::Active
    );

    // Join higher group (becomes decision_home) then lower group; home must stay pinned across reopen.
    apply(&h, &upsert_agent_cmd(2, "primary", Some(home)));
    apply(
        &h,
        &upsert_agent_cmd(3, "primary", Some(ReplicaGroupId([70; 16]))),
    );
    let (_, _, _, snap, _) = h.watch_topology_delta(1, None, |a| a.to_vec());
    let snap = snap.unwrap();
    assert!(snap.replica_groups.len() == 2 && snap.decision_group == Some(home));
    let (_, _, delta, snap2, _) = h.watch_topology_delta(2, None, |a| a.to_vec());
    assert!(
        snap2.is_none() && delta.unwrap().upserted_groups[0].group_id == ReplicaGroupId([70; 16])
    );

    h.reopen();
    let (_, _, _, snap, _) = h.watch_topology_delta(0, None, |a| a.to_vec());
    assert_eq!(snap.unwrap().decision_group, Some(home));
}

#[test]
fn store_dedups_group_wait_free_reads_and_poisoned_mutex_fail_closed() {
    let dir = tempdir().unwrap();
    let (grp, pid) = (ReplicaGroupId([10; 16]), ReplicaId([1; 16]));
    let store = Arc::new(ControllerStore::open(dir.path(), GID, pid).unwrap());

    for (id, role) in [(2u8, "follower"), (3, "follower"), (1, "primary")] {
        apply(&store, &upsert_agent_cmd(id, role, Some(grp)));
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

    // Wait-free reads succeed while write mutex is held by stage_hook.
    let ((ent_tx, ent_rx), (rel_tx, rel_rx)) = (mpsc::channel(), mpsc::channel());
    let rel_rx = Arc::new(std::sync::Mutex::new(rel_rx));
    store.lock_inner().unwrap().stage_hook = Some(Arc::new(move || {
        let _ = ent_tx.send(());
        let _ = rel_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
    }));
    let ws = Arc::clone(&store);
    let a4 = upsert_agent_cmd(4, "follower", Some(grp));
    let writer = thread::spawn(move || ws.stage_leader_batch(T1, &a4));
    ent_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(store.inner.try_lock().is_err());

    let (rs, (rtx, rrx)) = (Arc::clone(&store), mpsc::channel());
    thread::spawn(move || {
        let ok = rs.raft_meta().applied_order == 5
            && rs.last_log_cursor() == (5, T1)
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

    // Poisoned write mutex fails closed on all mutating/log ops while wait-free reads remain live.
    let ps = Arc::clone(&store);
    let _ = thread::spawn(move || {
        let _g = ps.inner.lock().unwrap();
        panic!("poison");
    })
    .join();
    let rep_b = ReplicatedBatch {
        group: GID,
        term: T1,
        leader: pid,
        prev_order: 1,
        prev_term: T1,
        entry_term: T1,
        leader_commit: 1,
        entries: vec![batch(2, 1, 16).entries.remove(0)],
    };
    let fl = FetchLogRequest {
        group: GID,
        requester: ReplicaId([2; 16]),
        min_term: T1,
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
            && is_unk(store.stage_leader_batch(T1, &Cmd::Noop))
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
    let (cap, grp, pid) = (16 << 20, ReplicaGroupId([10; 16]), ReplicaId([1; 16]));
    let store = ControllerStore::open_with_capacity(dir.path(), GID, pid, cap).unwrap();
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

    // Unrelated ops update preserves Arc pointers on untouched domains.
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

    // Table create, epoch-fenced flip, delete, and monotonic ID allocators.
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
    let ct: Cmd = de(&format!(
        r#"{{"cmd":"create_table","schema":{sj},"directory":{d1j},"replica_groups":[{{"group_id":"{g1}","leader_replica":"{phex}","term":1,"members":["{phex}"],"erasure":null,"last_promotion_ms":0,"sub_quorum_fail_closed":false}}],"audit":{AUD}}}"#
    ));
    apply(&store, &ct);
    assert!(
        store.get_table_by_name("users").unwrap() == Some(de::<TableSchema>(&sj))
            && store.get_partition_directory(tid).unwrap()
                == Some(de::<PartitionDirectorySnapshot>(&d1j))
    );
    apply_conflict(&store, &ct);

    let p2 = store.allocate_partition_id();
    let r2hex = ReplicaId([2; 16]).to_hex();
    let flip: Cmd = de(&format!(
        r#"{{"cmd":"flip_partition_directory","table_id":{},"expected_epoch":1,"directory":{{"table_id":{},"epoch":2,"partitions":[{{"id":{},"table_id":{},"start_key":[],"end_key":[109],"group_id":"{g1}","epoch":2}},{{"id":{},"table_id":{},"start_key":[109],"end_key":null,"group_id":"{g2}","epoch":2}}]}},"replica_groups":[{{"group_id":"{g2}","leader_replica":"{r2hex}","term":1,"members":["{r2hex}"],"erasure":null,"last_promotion_ms":0,"sub_quorum_fail_closed":false}}],"audit":{AUD}}}"#,
        tid.get(),
        tid.get(),
        p1.0,
        tid.get(),
        p2.0,
        tid.get()
    ));
    apply(&store, &flip);
    apply_conflict(&store, &flip);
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

    // Batch single WAL sync + delta ring eviction + snapshot isolation under racing commit.
    let s0 = store.wal_sync_count();
    let out = apply_outcome(
        &store,
        &Cmd::Batch {
            commands: (2..=5u8)
                .map(|i| upsert_agent_cmd(i, "primary", None))
                .collect(),
        },
    );
    assert!(
        matches!(out, ApplyOutcome::Batch(v) if v.len() == 4) && store.wal_sync_count() == s0 + 1
    );
    for i in 6..=8u8 {
        apply(&store, &upsert_agent_cmd(i, "follower", None));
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

    let (snap_rev, _, _, snap_full, _) = store.watch_topology_delta(0, Some(100), |durable| {
        apply(&store, &upsert_agent_cmd(9, "follower", None));
        durable.to_vec()
    });
    assert!(snap_rev == rev && snap_full.unwrap().agents.len() == 8);
    let (meta_after, agents_after, _) = store.topology_snapshot_bundle();
    assert!(meta_after.revision == rev + 1 && agents_after.len() == 9);

    // Expired join token rejected before & after reopen; post-reopen apply & parity intact.
    apply_j(
        &store,
        &format!(
            r#"{{"cmd":"issue_join_token","record":{},"audit":{AUD}}}"#,
            tok_json(9, 1_000)
        ),
    );
    let t9 = format!("[{}]", vec!["9"; 16].join(","));
    let enroll_expired: Cmd = de(&format!(
        r#"{{"cmd":"enroll_cert","token_id":{t9},"now_ms":2000,"cert_record":{},"audit":{AUD}}}"#,
        cert_json(12, 9, 2_000, 40_000)
    ));
    let check_expired = |s: &ControllerStore| {
        assert!(matches!(
            apply_outcome(s, &enroll_expired),
            ApplyOutcome::Rejected {
                kind: RejectedKind::Unauthorized,
                ..
            }
        ));
    };
    check_expired(&store);
    assert_eq!(store.token_and_cert_counts(2_000).unwrap(), (1, 2));

    drop(store);
    let reopened = ControllerStore::open_with_capacity(dir.path(), GID, pid, cap).unwrap();
    check_expired(&reopened);
    let rev_before = reopened.raft_meta().revision;
    apply(&reopened, &upsert_agent_cmd(10, "follower", None));
    assert!(
        reopened.raft_meta().revision == rev_before + 1
            && reopened.list_agents().unwrap().len() == 10
    );
    assert_parity(&reopened);
}

#[test]
fn primary_abort_fences_delayed_commit_after_reopen() {
    let mut h = StoreHarness::new(2, 2);
    let req: ControllerExternalAuthUpsertReq = de(
        r#"{"expected_revision":0,"change":{"oidc":{"enabled":true,"issuer_url":"https://primary.example.test","client_id":"console"}}}"#,
    );
    let old = h.external_auth_runtime_config();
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
    let (delayed, abort) = (
        command(PrimaryDecision::Commit(t.clone())),
        PrimaryDecision::Abort(t),
    );
    apply(&h, &command(abort.clone()));
    h.reopen();
    apply_conflict(&h, &delayed);
    let current = h.external_auth_runtime_config();
    assert!(
        current.primary_decision == Some(abort)
            && current.config.revision == 1
            && current.config.oidc == old.config.oidc
    );
}

#[test]
fn external_auth_lifecycle_failover_reopen_and_delta_merge() {
    let mut pair = StorePair::new(2);
    let mut req: ControllerExternalAuthUpsertReq = de(
        r#"{"expected_revision":0,"change":{"oidc":{"enabled":true,"preset":"okta","issuer_url":"https://idp.example.com","client_id":"console-app","admin_claim":"groups","admin_value":"cluster-admins"}},"bootstrap_secrets":{"oidc_client_secret":"super-secret-oidc-key-9999","scim_static_bearer_token":"scim_static_initial_token_7777"}}"#,
    );
    let mk_update = |store: &ControllerStore, mut r: ControllerExternalAuthUpsertReq| {
        let cur = store.external_auth_runtime_config();
        if let Ok(next) = r.clone().merge(cur.clone(), 100)
            && let Some(intended) = cur.primary_change(&next).unwrap()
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
    let first_cmd = mk_update(&pair.leader, req.clone());
    pair.replicate_ok(T1, &first_cmd);
    apply_conflict(&pair.leader, &first_cmd);

    // Promoted follower rejects stale expected_revision=0 after leader change.
    pair.follower
        .persist_term_and_vote(2, Some(pair.follower.rid))
        .unwrap();
    let stale = pair.follower.stage_leader_batch(T2, &first_cmd).unwrap();
    assert!(matches!(
        pair.follower
            .apply_committed_up_to(stale.last_order())
            .unwrap()
            .pop()
            .unwrap()
            .1
            .into_result(),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        pair.follower.external_auth_config(),
        pair.leader.external_auth_config()
    );

    let store = &pair.leader;
    apply(
        store,
        &mk_update(
            store,
            de(r#"{"expected_revision":1,"change":{"scim":{"enabled":true}}}"#),
        ),
    );
    let (v1, v1_rt) = (
        store.external_auth_config(),
        store.external_auth_runtime_config(),
    );
    assert!(
        v1.oidc.enabled
            && v1.oidc.client_secret_masked.as_deref() == Some("****9999")
            && v1.scim.enabled
            && v1.scim.token_masked.as_deref() == Some("****7777")
            && v1_rt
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

    // Explicit OIDC replacement + SCIM rotation; stale bootstrap_secrets cannot overwrite rotated secrets.
    let mut replace_oidc = req.clone();
    replace_oidc.expected_revision = 2;
    let ExternalAuthSection::Oidc(ref mut o) = replace_oidc.change else {
        unreachable!()
    };
    o.client_secret = Some(contracts::SecretString::new("rotated-oidc-secret-8888"));
    replace_oidc.bootstrap_secrets = None;
    apply(store, &mk_update(store, replace_oidc));
    assert_eq!(store.external_auth_config().revision, 3);
    let hash = "ab".repeat(32);
    let scim_raw = "scim_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    apply(
        store,
        &Cmd::RotateScimToken(Box::new(RotateScimTokenCmd {
            token_hash: hash.clone(),
            token_masked: "scim***cafe".into(),
            static_bearer_token: Some(contracts::SecretString::new(scim_raw)),
            updated_at_ms: 1_700_000_002_000,
            audit: de(AUD),
        })),
    );
    req.expected_revision = 3;
    let ExternalAuthSection::Oidc(ref mut o) = req.change else {
        unreachable!()
    };
    o.admin_value = "platform-admins".into();
    let rotated = store.external_auth_runtime_config();
    apply_conflict(store, &mk_update(store, req.clone()));
    assert_eq!(store.external_auth_runtime_config(), rotated);
    req.expected_revision = rotated.config.revision;
    apply(store, &mk_update(store, req));
    let v3 = store.external_auth_config();
    assert!(
        v3.revision == 5
            && v3.oidc.client_secret_masked.as_deref() == Some("****8888")
            && v3.oidc.admin_value == "platform-admins"
            && v3.scim.token_masked.as_deref() == Some("scim***cafe")
            && !format!("{:?}", store.external_auth_internal()).contains(scim_raw)
    );
    pair.leader.reopen();
    let rt = pair.leader.external_auth_runtime_config();
    assert!(
        pair.leader.external_auth_config() == v3
            && pair
                .leader
                .external_auth_internal()
                .scim
                .token_hash
                .as_deref()
                == Some(hash.as_str())
            && rt.oidc_client_secret.as_ref().map(|s| s.expose_secret())
                == Some("rotated-oidc-secret-8888")
            && rt
                .scim_static_bearer_token
                .as_ref()
                .map(|s| s.expose_secret())
                == Some(scim_raw)
    );

    // ControllerReadSnapshot domain equality & SnapshotDelta::merge equivalence.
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

    let ddir = tempdir().unwrap();
    let log = CatchupLog::open(
        ddir.path().join("delta-catchup"),
        open_or_create_store(&ddir.path().join("delta.img"), 16 << 20).unwrap(),
        MAX_CATCHUP_LOG_BYTES as u64,
    )
    .unwrap();
    let g5 = ReplicaGroupId([5; 16]);
    let d1 = SnapshotDelta {
        topology: TopologySnapshotDelta {
            agents: vec![de(&agent_json(1, "primary", Some(g5)))],
            issued_certs_count: Some(1),
            ..Default::default()
        },
        catalog: CatalogSnapshotDelta {
            upsert_tables: vec![de(&schema_json(5, "events"))],
            upsert_directories: vec![single_part_dir(TableId(5), PartitionId(1), g5)],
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
            replica_groups: vec![ReplicaGroupRecord {
                group_id: g5,
                leader_replica: ReplicaId([1; 16]),
                term: T1,
                members: vec![ReplicaId([1; 16])],
                erasure: None,
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            }],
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
    let mut h = StoreHarness::new(27, 3);
    let original = ShieldPolicy {
        exempt_principals: vec!["svc:cinder-431".into()],
        ..Default::default()
    };
    let tx = h.db.begin_write().unwrap();
    super::SHIELD_POLICY_CODEC
        .put_into(
            &mut tx.open_table(super::OPS_STATE).unwrap(),
            super::apply::shield::OPS_SHIELD_POLICY_KEY,
            &original,
        )
        .unwrap();
    tx.commit().unwrap();
    h.reopen();
    assert!(h.shield_status().policy == original && h.shield_status().policy_revision == 0);

    let policy = ShieldPolicy {
        exempt_buckets: vec!["obsidian-vault-724".into()],
        ..Default::default()
    };
    assert!(
        serde_json::from_value::<ShieldPolicyUpdate>(serde_json::json!({"policy": policy}))
            .is_err()
    );
    let commit = |s: &ControllerStore, expected_policy_revision, p| {
        apply_outcome(
            s,
            &Cmd::UpsertShieldPolicy {
                expected_policy_revision,
                policy: Box::new(p),
                audit: Box::new(de(AUD)),
            },
        )
    };
    let first = commit(&h, 0, policy.clone());
    let observed = h.shield_status();
    assert!(observed.policy == policy && observed.policy_revision > 0);
    let next = commit(&h, observed.policy_revision, ShieldPolicy::default())
        .into_result()
        .unwrap()
        .0;
    let delayed = first.into_shield_policy_reply(policy).unwrap();
    assert!(
        delayed.policy_revision == observed.policy_revision
            && delayed.policy == observed.policy
            && next > delayed.policy_revision
    );

    h.reopen();
    let before = h.raft_meta();
    assert_eq!(h.shield_status().policy_revision, next);
    assert!(matches!(
        commit(&h, delayed.policy_revision, delayed.policy).into_result(),
        Err(Error::Conflict(_))
    ));
    let after = h.raft_meta();
    assert!(
        before.outbox_head_seq == after.outbox_head_seq
            && before.audit_head_seq == after.audit_head_seq
            && h.shield_status().policy == ShieldPolicy::default()
            && h.shield_status().policy_revision == next
    );
    assert_parity(&h);
}

#[test]
fn domain_revisions_advance_only_for_owning_domain_and_persist_across_reopen() {
    let mut h = StoreHarness::new(21, 1);
    h.set_allow_loopback_hooks(true);
    let mut expected = ControlDomainRevisions::default();
    assert_eq!(h.raft_meta().domain_revisions, expected);

    type DomainBump = fn(&mut ControlDomainRevisions);
    let cases: Vec<(Cmd, DomainBump)> = vec![
        (
            Cmd::RecordOutboxEvent {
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
            |_| {},
        ),
        (
            de(&format!(
                r#"{{"cmd":"upsert_hook","hook":{{"id":"hook-1","name":"Primary Hook","url":"http://127.0.0.1:9999/hook","preset":"webhook","secret":null,"dedup_window_secs":0,"filter":{{"event_types":[],"min_severity":"info","subjects":[]}},"enabled":true}},"audit":{AUD}}}"#
            )),
            |d| d.hooks += 1,
        ),
        (
            de(&format!(
                r#"{{"cmd":"set_scrub_iops","config":{{"target_node_id":"node-1","iops_limit":500,"updated_at_ms":100}},"audit":{AUD}}}"#
            )),
            |d| d.limits += 1,
        ),
        (
            de(&format!(
                r#"{{"cmd":"set_rebalance_throttle","config":{{"target":"cluster","mbps":100,"updated_at_ms":101}},"audit":{AUD}}}"#
            )),
            |d| d.limits += 1,
        ),
        (
            Cmd::UpsertPlacementPolicy {
                policy: Box::new(PlacementPolicyRecord {
                    policy_id: "default".into(),
                    ..Default::default()
                }),
                audit: Box::new(de(AUD)),
            },
            |d| d.policy += 1,
        ),
        (
            de(&format!(
                r#"{{"cmd":"upsert_tenant_quota","quota":{{"tenant_id":"tenant-a","soft_bytes":1000,"hard_bytes":2000,"max_iops":100,"max_bandwidth_bps":10000,"warn_at_pct":80}},"audit":{AUD}}}"#
            )),
            |d| d.quota += 1,
        ),
        (
            Cmd::UpsertShieldPolicy {
                expected_policy_revision: 0,
                policy: Box::new(ShieldPolicy::default()),
                audit: Box::new(de(AUD)),
            },
            |d| d.shield += 1,
        ),
        (upsert_agent_cmd(1, "standalone", None), |d| d.topology += 1),
        (
            de(&format!(
                r#"{{"cmd":"delete_hook","hook_id":"hook-1","audit":{AUD}}}"#
            )),
            |d| d.hooks += 1,
        ),
    ];
    for (cmd, bump) in cases {
        let prev_rev = h.raft_meta().revision;
        assert!(matches!(
            h.apply_outcome(&cmd),
            ApplyOutcome::Ok { .. } | ApplyOutcome::HookUpserted { .. }
        ));
        bump(&mut expected);
        assert!(h.raft_meta().revision > prev_rev);
        assert_eq!(h.raft_meta().domain_revisions, expected);
    }
    h.reopen();
    assert_eq!(h.raft_meta().domain_revisions, expected);
}

#[test]
fn request_id_dedup_prevents_double_apply_enforces_bounded_eviction_and_dedups_join_tokens() {
    let mut h = StoreHarness::leader(31, 1);
    h.set_max_dedup_entries(3).unwrap();
    let scrub = |idx: u32| Cmd::SetScrubIops {
        config: transport::control::ScrubIopsLimitRecord {
            target_node_id: format!("node-{idx}"),
            iops_limit: 500 + idx,
            updated_at_ms: 100 + u64::from(idx),
        },
        audit: Box::new(de(AUD)),
    };

    let tok_req = "req-join-deterministic-1";
    let tok_rec = super::JoinTokenRecord {
        summary: JoinTokenSummary {
            token_id: derive_join_token_id(tok_req).unwrap(),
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
        enrollments: vec![],
    };
    let issue = dedup_cmd(
        tok_req,
        None,
        Cmd::IssueJoinToken {
            record: Box::new(tok_rec.clone()),
            audit: Box::new(de(AUD)),
        },
    );

    let ApplyOutcome::Ok {
        revision: r1,
        audit: Some(a1),
    } = h.apply_outcome(&issue)
    else {
        panic!("expected Ok with audit");
    };
    assert!(h.list_join_tokens().unwrap().len() == 1 && h.list_audit(0, 32).unwrap().0.len() == 1);

    // Replay returns cached outcome; different payload with same request_id -> Conflict.
    assert!(matches!(
        h.apply_outcome(&issue),
        ApplyOutcome::Ok { revision, audit: Some(a) } if revision == r1 && a.seq == a1.seq
    ));
    let conflict = dedup_cmd(tok_req, None, scrub(9));
    assert!(matches!(
        h.apply_outcome(&conflict),
        ApplyOutcome::Rejected {
            kind: RejectedKind::Conflict,
            ..
        }
    ));
    assert!(h.raft_meta().revision == r1 && h.list_audit(0, 32).unwrap().0.len() == 1);

    // Bounded eviction (cap=3) evicts tok_req, yet deterministic token_id still prevents duplicate mint.
    for (idx, rid) in ["req-2", "req-3", "req-4"].iter().enumerate() {
        assert!(matches!(
            h.apply_outcome(&dedup_cmd(
                rid,
                Some(format!(r#"{{"ok":true,"idx":{idx}}}"#)),
                scrub((idx + 10) as u32),
            )),
            ApplyOutcome::Ok { .. }
        ));
    }
    assert!(
        h.client_dedup_count().unwrap() == 3
            && h.get_client_dedup(tok_req).unwrap().is_none()
            && h.get_client_dedup("req-2").unwrap().is_some()
            && h.get_client_dedup("req-4").unwrap().is_some()
    );
    let rev_before = h.raft_meta().revision;
    assert!(matches!(
        h.apply_outcome(&Cmd::IssueJoinToken {
            record: Box::new(tok_rec),
            audit: Box::new(de(AUD)),
        }),
        ApplyOutcome::Ok { audit: None, .. }
    ));
    assert!(h.raft_meta().revision == rev_before && h.list_join_tokens().unwrap().len() == 1);

    h.reopen();
    assert_eq!(
        h.get_client_dedup("req-4")
            .unwrap()
            .unwrap()
            .reply_json
            .as_deref(),
        Some(r#"{"ok":true,"idx":2}"#)
    );
}

#[test]
fn placement_policy_validation_merge_failover_and_reopen() {
    let change_erasure = |id: &str| Cmd::UpdateErasurePolicy {
        update: Box::new(ErasurePolicyUpdate {
            policy_id: id.into(),
            erasure_policy: ErasurePolicy::Manual(ErasureScheme::RS_4_2),
        }),
        audit: Box::new(de(AUD)),
    };

    // 1. Invalid placement policies & legacy invalid DB rows fail closed without advancing revisions.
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
        let mut h = StoreHarness::new(9, 1);
        let full = Cmd::UpsertPlacementPolicy {
            policy: Box::new(invalid.clone()),
            audit: Box::new(de(AUD)),
        };
        assert!(
            full.validate().is_err()
                && replication::placement_policy_from_record(&invalid).is_err()
        );
        let reject = |s: &ControllerStore, cmd: &Cmd| {
            let (before, pol) = (s.raft_meta(), s.get_placement_policy("default").unwrap());
            assert!(matches!(
                apply_outcome(s, cmd).into_result(),
                Err(Error::InvalidArgument(_))
            ));
            let after = s.raft_meta();
            assert!(
                after.revision == before.revision
                    && after.domain_revisions.policy == before.domain_revisions.policy
                    && after.audit_head_seq == before.audit_head_seq
                    && s.get_placement_policy("default").unwrap() == pol
            );
        };
        reject(&h, &full);
        let tx = h.db.begin_write().unwrap();
        super::PLACEMENT_POLICIES_TABLE
            .put(&tx, b"default", &invalid)
            .unwrap();
        tx.commit().unwrap();
        h.reopen();
        assert_eq!(
            h.get_placement_policy("default").unwrap().as_deref(),
            Some(&invalid)
        );
        reject(&h, &change_erasure("default"));
    }

    // 2. Interleaved placement edit + erasure update in a batch preserves constraints across reopen.
    let mut h = StoreHarness::new(21, 1);
    let mut pol = PlacementPolicyRecord {
        policy_id: "archive".into(),
        erasure_policy: ErasurePolicy::Auto,
        tier1_replicas: Some(3),
        failure_domain: Some("rack".into()),
        required_zone: Some("zone-a".into()),
        preferred_media_class: Some("nvme".into()),
        single_node_disk_ec: true,
        updated_at_ms: 10,
    };
    let upsert = |r| Cmd::UpsertPlacementPolicy {
        policy: Box::new(r),
        audit: Box::new(de(AUD)),
    };
    h.apply_ok(&upsert(pol.clone()));
    pol.required_zone = Some("zone-b".into());
    pol.updated_at_ms = 20;
    h.apply_ok(&Cmd::Batch {
        commands: vec![upsert(pol.clone()), change_erasure("archive")],
    });
    pol.erasure_policy = ErasurePolicy::Manual(ErasureScheme::RS_4_2);
    pol.updated_at_ms = 100;
    for _ in 0..2 {
        assert_eq!(
            h.get_placement_policy("archive").unwrap().as_deref(),
            Some(&pol)
        );
        assert!(h.raft_meta().domain_revisions.policy == 3 && h.raft_meta().audit_head_seq == 3);
        h.reopen();
    }

    // 3. Promoted follower merges erasure update over normalized placement and both reopen identically.
    let mut pair = StorePair::new(9);
    let raw_pol = PlacementPolicyRecord {
        policy_id: "default".into(),
        failure_domain: Some(" Host ".into()),
        required_zone: Some(" zone-a ".into()),
        preferred_media_class: Some(" NvMe ".into()),
        ..Default::default()
    };
    let up = upsert(raw_pol.clone());
    up.validate().unwrap();
    pair.replicate_ok(T1, &up);
    pair.follower
        .persist_term_and_vote(2, Some(pair.follower.rid))
        .unwrap();
    let mut b2 = pair
        .follower
        .stage_leader_batch(T2, &change_erasure("default"))
        .unwrap();
    b2.leader_commit = b2.last_order();
    pair.follower
        .apply_committed_up_to(b2.leader_commit)
        .unwrap()
        .pop()
        .unwrap()
        .1
        .into_result()
        .unwrap();
    assert!(matches!(
        pair.leader.handle_replicate_batch(&b2).unwrap(),
        ReplicateReply::Accepted { .. }
    ));
    let mut expected = replication::placement_policy_from_record(&raw_pol).unwrap();
    expected.erasure_policy = ErasurePolicy::Manual(ErasureScheme::RS_4_2);
    assert!(
        expected.required_zone.as_deref() == Some("zone-a")
            && expected.failure_domain.unwrap().as_str() == "node"
            && expected.preferred_media_class.unwrap().as_str() == "nvme"
    );
    for side in [&mut pair.leader, &mut pair.follower] {
        for _ in 0..2 {
            let rec = side.get_placement_policy("default").unwrap().unwrap();
            assert_eq!(
                replication::placement_policy_from_record(&rec).unwrap(),
                expected
            );
            assert_eq!(side.raft_meta().domain_revisions.policy, 2);
            side.reopen();
        }
    }
}

#[test]
fn raft_log_matching_and_commit_prefix_invariants() {
    // 1. commit_cursor reports (0, ZERO) before commits and (order, term) after commit.
    let a = StoreHarness::leader(9, 1);
    assert_eq!(a.commit_cursor().unwrap(), (0, AuthorityTerm::ZERO));
    let b1 = a.stage_leader_batch(T1, &Cmd::Noop).unwrap();
    a.apply_committed_up_to(1).unwrap();
    assert_eq!(a.commit_cursor().unwrap(), (1, T1));

    // 2. Heartbeat commit requires entry term match; divergent tail is replaced on repair.
    let (f, c) = (StoreHarness::new(9, 2), StoreHarness::new(9, 3));
    assert!(matches!(
        f.handle_replicate_batch(&b1).unwrap(),
        ReplicateReply::Accepted { .. }
    ));
    let b2 = a.stage_leader_batch(T1, &Cmd::Noop).unwrap();
    assert!(matches!(
        f.handle_replicate_batch(&b2).unwrap(),
        ReplicateReply::Accepted { .. }
    ));
    assert_eq!(f.raft_meta().committed_order, 1);

    assert!(matches!(
        c.handle_replicate_batch(&b1).unwrap(),
        ReplicateReply::Accepted { .. }
    ));
    c.persist_term_and_vote(2, Some(c.rid)).unwrap();
    let mut c2 = c.stage_leader_batch(T2, &Cmd::Noop).unwrap();
    assert!(f.commit_matching(2, T2).unwrap().is_empty());
    assert!(f.raft_meta().committed_order == 1 && !f.log_matches(2, T2).unwrap());
    c2.leader_commit = 2;
    assert!(matches!(
        f.handle_replicate_batch(&c2).unwrap(),
        ReplicateReply::Accepted { .. }
    ));
    assert!(f.raft_meta().committed_order == 2 && f.log_matches(2, T2).unwrap());

    // 3. Replicate commit is bounded by the verified prefix of the batch.
    let (a2, f2) = (StoreHarness::leader(9, 1), StoreHarness::new(9, 2));
    let batches: Vec<_> = (0..3)
        .map(|_| a2.stage_leader_batch(T1, &Cmd::Noop).unwrap())
        .collect();
    for b in &batches {
        assert!(matches!(
            f2.handle_replicate_batch(b).unwrap(),
            ReplicateReply::Accepted { .. }
        ));
    }
    assert_eq!(f2.raft_meta().committed_order, 0);
    let mut reship = batches[0].clone();
    (reship.term, reship.leader, reship.leader_commit) = (T2, ReplicaId([3; 16]), 3);
    assert!(matches!(
        f2.handle_replicate_batch(&reship).unwrap(),
        ReplicateReply::Accepted { .. }
    ));
    assert_eq!(f2.raft_meta().committed_order, 1);
}

#[test]
fn b11_rejected_commands_leave_zero_partial_table_writes() {
    let h = StoreHarness::leader(42, 1);
    let (orphan_gid, missing_gid) = (ReplicaGroupId([0xee; 16]), ReplicaGroupId([0xef; 16]));
    let schema: TableSchema = de(&schema_json(99, "b11_partial_tbl"));
    let dir99 = single_part_dir(TableId(99), PartitionId(1), missing_gid);
    let orphan_grp = ReplicaGroupRecord {
        group_id: orphan_gid,
        leader_replica: h.rid,
        term: T1,
        members: vec![h.rid],
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    };
    let check_no_orphan = || {
        let rtx = h.db.begin_read().unwrap();
        assert!(
            rtx.open_table(REPLICA_GROUPS_TABLE.def())
                .unwrap()
                .get(orphan_gid.as_bytes().as_slice())
                .unwrap()
                .is_none()
        );
    };

    let rev0 = h.raft_meta().revision;
    let bad_create = Cmd::CreateTable {
        schema: Box::new(schema),
        directory: Box::new(dir99),
        replica_groups: vec![orphan_grp],
        audit: None,
    };
    assert!(matches!(
        h.apply_outcome(&bad_create),
        ApplyOutcome::Rejected {
            kind: RejectedKind::NotFound,
            ..
        }
    ));
    assert_eq!(h.raft_meta().revision, rev0);
    check_no_orphan();

    // Batch sub-command rejection keeps valid sibling intact and writes zero orphan rows.
    let ApplyOutcome::Batch(items) = h.apply_outcome(&Cmd::Batch {
        commands: vec![
            Cmd::SetScrubIops {
                config: transport::control::ScrubIopsLimitRecord {
                    target_node_id: "node-b11".into(),
                    iops_limit: 250,
                    updated_at_ms: 100,
                },
                audit: Box::new(de(AUD)),
            },
            bad_create,
        ],
    }) else {
        panic!("expected Batch outcome");
    };
    assert!(
        items.len() == 2
            && matches!(items[0], ApplyOutcome::Ok { .. })
            && matches!(
                items[1],
                ApplyOutcome::Rejected {
                    kind: RejectedKind::NotFound,
                    ..
                }
            )
            && h.get_scrub_iops_limit("node-b11").is_some()
    );
    check_no_orphan();
}

#[test]
fn table_schema_cas_batched_delete_and_follower_reopen() {
    let mut pair = StorePair::new(9);
    let rg = ReplicaGroupId([0x21; 16]);
    pair.replicate_ok(T1, &upsert_agent_cmd(1, "primary", Some(rg)));

    // 1. Two-phase UpdateTableSchema (enable stages pending without activating; disable updates catalog).
    let tid = pair.leader.allocate_table_id().unwrap();
    let pid = pair.leader.allocate_partition_id();
    pair.replicate_ok(
        T1,
        &Cmd::CreateTable {
            schema: Box::new(de(&schema_json(tid.get(), "stream-table"))),
            directory: Box::new(single_part_dir(tid, pid, rg)),
            replica_groups: vec![],
            audit: None,
        },
    );
    let enable = TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::NewImage),
        label_ms: 1234,
    });
    pair.replicate_ok(T1, &upd_schema(tid, 0, enable.clone()));
    let cur = pair.leader.get_table_by_id(tid).unwrap().unwrap();
    assert!(cur.schema_version == 0 && !cur.stream_enabled());
    let pending = pair.leader.get_table_schema_publication(tid).unwrap();
    assert!(
        pending.target_schema.schema_version == 1
            && pending.target_schema.stream_enabled()
            && pair.follower.get_table_schema_publication(tid) == Some(pending.clone())
    );
    assert_parity(&pair.leader);
    assert_parity(&pair.follower);

    // Identical retry while pending is idempotent; conflicting update fails closed.
    let rev = pair.leader.raft_meta().revision;
    pair.replicate_ok(T1, &upd_schema(tid, 0, enable.clone()));
    assert_eq!(pair.leader.raft_meta().revision, rev);
    let keys_only = TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::KeysOnly),
        label_ms: 2345,
    });
    assert!(matches!(
        pair.replicate(T1, &upd_schema(tid, 0, keys_only))
            .into_result(),
        Err(Error::Conflict(_))
    ));

    // Pending publication survives follower reopen before completion.
    pair.follower.reopen();
    assert_eq!(
        pair.follower.get_table_schema_publication(tid),
        Some(pending)
    );
    assert_eq!(
        pair.follower
            .get_table_by_id(tid)
            .unwrap()
            .unwrap()
            .schema_version,
        0
    );

    // CompleteTableSchemaPublication activates atomically and is idempotent.
    let complete_v1 = complete_schema(tid, 1);
    pair.replicate_ok(T1, &complete_v1);
    let expected = pair.leader.get_table_by_id(tid).unwrap().unwrap();
    assert!(
        expected.schema_version == 1
            && expected.stream_enabled()
            && pair.leader.get_table_schema_publication(tid).is_none()
            && pair.follower.get_table_schema_publication(tid).is_none()
            && pair.follower.get_table_by_id(tid).unwrap() == Some(expected.clone())
    );
    let rev = pair.leader.raft_meta().revision;
    pair.replicate_ok(T1, &complete_v1);
    assert_eq!(pair.leader.raft_meta().revision, rev);
    assert!(matches!(
        pair.replicate(T1, &upd_schema(tid, 0, enable.clone()))
            .into_result(),
        Err(Error::Conflict(_))
    ));
    pair.replicate_ok(T1, &upd_schema(tid, 1, enable));
    assert_eq!(pair.leader.raft_meta().revision, rev);

    // Disable publishes v2 immediately; stale CAS fails, idempotent v2 succeeds, completion clears pending.
    let disable = TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
        enabled: false,
        view_type: None,
        label_ms: 0,
    });
    pair.replicate_ok(T1, &upd_schema(tid, 1, disable.clone()));
    let disabled = pair.leader.get_table_by_id(tid).unwrap().unwrap();
    let pend2 = pair.leader.get_table_schema_publication(tid).unwrap();
    assert!(
        disabled.schema_version == 2
            && !disabled.stream_enabled()
            && pend2.target_schema == disabled
    );
    let (cat, meta) = (
        pair.leader.snapshot.load_full().catalog.clone(),
        pair.leader.raft_meta(),
    );
    assert!(matches!(
        pair.replicate(T1, &upd_schema(tid, 1, disable.clone()))
            .into_result(),
        Err(Error::Conflict(_))
    ));
    pair.replicate_ok(T1, &upd_schema(tid, 2, disable));
    for s in [&pair.leader, &pair.follower] {
        assert!(
            s.raft_meta().revision == meta.revision
                && s.raft_meta().domain_revisions == meta.domain_revisions
                && s.snapshot.load_full().catalog == cat
                && s.get_table_schema_publication(tid) == Some(pend2.clone())
        );
        assert_parity(s);
    }
    pair.replicate_ok(T1, &complete_schema(tid, 2));
    pair.follower.reopen();
    assert!(
        pair.follower.get_table_by_id(tid).unwrap() == Some(disabled)
            && pair.follower.get_table_schema_publication(tid).is_none()
            && pair.follower.raft_meta().revision == pair.leader.raft_meta().revision
    );
    assert_parity(&pair.follower);

    // 2. Batched UpdateTableSchema + DeleteTable clears pending publication in Raft order for both directions.
    for initially_enabled in [false, true] {
        let tid = pair.leader.allocate_table_id().unwrap();
        let pid = pair.leader.allocate_partition_id();
        let name = format!("stage-delete-{tid}");
        let mut schema: TableSchema = de(&schema_json(tid.get(), &name));
        if initially_enabled {
            schema.stream_specification = Some(StreamSpecification {
                enabled: true,
                view_type: Some(StreamViewType::NewImage),
                label_ms: 1234,
            });
        }
        pair.leader.apply_ok(&Cmd::CreateTable {
            schema: Box::new(schema),
            directory: Box::new(single_part_dir(tid, pid, rg)),
            replica_groups: vec![],
            audit: None,
        });
        let ApplyOutcome::Batch(items) = pair.leader.apply_outcome(&Cmd::Batch {
            commands: vec![
                Cmd::UpdateTableSchema {
                    table_id: tid,
                    expected_schema_version: 0,
                    update: TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
                        enabled: !initially_enabled,
                        view_type: (!initially_enabled).then_some(StreamViewType::NewImage),
                        label_ms: if initially_enabled { 0 } else { 1234 },
                    }),
                },
                Cmd::DeleteTable {
                    table_name: name,
                    audit: None,
                },
            ],
        }) else {
            panic!("expected Batch outcome");
        };
        assert_eq!(items.len(), 2);
        for item in items {
            item.into_result().unwrap();
        }
        assert!(
            pair.leader.get_table_by_id(tid).unwrap().is_none()
                && pair.leader.get_partition_directory(tid).unwrap().is_none()
                && pair.leader.get_table_schema_publication(tid).is_none()
                && pair.leader.list_table_schema_publications().is_empty()
        );
        assert_parity(&pair.leader);
    }
    let live = pair.leader.snapshot.load_full();
    pair.leader.reopen();
    assert_eq!(*live, *pair.leader.snapshot.load_full());
    assert!(pair.leader.list_table_schema_publications().is_empty());
    assert_parity(&pair.leader);
}

#[test]
fn table_publication_keeps_catalog_fenced_across_leader_loss_and_restart() {
    use super::publication::{Image, Step, fingerprint};
    use contracts::table::{
        ddl_publication::{Change, Plan},
        decision::{DecisionId, Outcome, guarded_transaction},
    };
    use stack::{
        engine::{ResourceAddr, ResourceKind, StackTarget, canonical_json_digest},
        publication::{Intent, Mutation, Preparation, table::descriptor},
    };

    let mk_image = |plan: Plan, placement: &PartitionDirectorySnapshot, op: &str| {
        let physical = stack::publication::table::physical_id(&plan.schema);
        let mutation = match &plan.change {
            Change::Create => Mutation::Create,
            Change::Stream(_) => Mutation::Update(physical),
            Change::Delete => Mutation::Delete(physical),
            _ => panic!("embedded-only Auto-Index plan"),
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
        Image {
            reference: Preparation {
                descriptor,
                revision_digest,
                decision: DecisionId::publication(guarded_transaction(attempt.as_str())),
                transaction_digest: [2; 32],
            },
            plan,
            placement: placement.clone(),
        }
    };
    let submit_cmd = |s: &ControllerStore, term: AuthorityTerm, cmd: &Cmd| -> model::Result<()> {
        let b = s.stage_leader_batch(term, cmd)?;
        s.apply_committed_up_to(b.last_order())?
            .pop()
            .unwrap()
            .1
            .into_result()?;
        assert_parity(s);
        Ok(())
    };
    let submit =
        |s: &ControllerStore, step: Step| submit_cmd(s, T2, &Cmd::TablePublication { step });
    let prepare = |i: &Image| Step::Prepare(Box::new(i.clone()));
    let resolve = |i: &Image, outcome| Step::Resolve {
        reference: Box::new(i.reference.clone()),
        outcome,
    };
    let activate = |i: &Image| Step::Activate {
        id: i.plan.schema.id,
        digest: fingerprint(&i.reference).unwrap(),
    };

    let mut pair = StorePair::new(9);
    let rg = ReplicaGroupId([0x21; 16]);
    pair.replicate_ok(T1, &upsert_agent_cmd(2, "follower", Some(rg)));
    pair.replicate_ok(T1, &upsert_agent_cmd(1, "primary", Some(rg)));

    let id = pair.leader.allocate_user_table_id().unwrap();
    let mut schema: TableSchema = de(&schema_json(id.get(), "orders"));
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
    let create = mk_image(
        Plan {
            schema: schema.clone(),
            change: Change::Create,
            transition_ms: 100,
        },
        &placement,
        "create",
    );
    pair.replicate_ok(
        T1,
        &Cmd::TablePublication {
            step: prepare(&create),
        },
    );

    // Lose leader & promote follower: reads fenced while prepared/resolved until activated.
    pair.follower.reopen();
    let s = &pair.follower;
    assert!(
        s.get_table_by_name("orders").is_err()
            && s.get_partition_directory(id).is_err()
            && s.list_tables().is_err()
            && submit(s, activate(&create)).is_err()
    );
    submit(s, prepare(&create)).unwrap();
    submit(s, resolve(&create, Outcome::Commit)).unwrap();
    pair.follower.reopen();
    let s = &pair.follower;
    assert!(s.get_table_by_id(id).is_err() && submit(s, resolve(&create, Outcome::Abort)).is_err());
    submit(s, activate(&create)).unwrap();
    submit(s, activate(&create)).unwrap();
    assert_eq!(
        s.get_partition_directory(id).unwrap(),
        Some(placement.clone())
    );

    // Update blocks direct delete_table; stale delete fails; full delete clears catalog.
    let update = mk_image(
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
    submit(s, prepare(&update)).unwrap();
    assert!(matches!(
        submit_cmd(
            s,
            T2,
            &de(r#"{"cmd":"delete_table","table_name":"orders"}"#)
        ),
        Err(Error::Conflict(_))
    ));
    submit(s, resolve(&update, Outcome::Commit)).unwrap();
    submit(s, activate(&update)).unwrap();
    let stale = mk_image(
        Plan {
            schema,
            change: Change::Delete,
            transition_ms: 140,
        },
        &placement,
        "stale",
    );
    assert!(submit(s, prepare(&stale)).is_err());
    let delete = mk_image(
        Plan {
            schema: s.get_table_by_id(id).unwrap().unwrap(),
            change: Change::Delete,
            transition_ms: 150,
        },
        &placement,
        "delete",
    );
    submit(s, prepare(&delete)).unwrap();
    submit(s, resolve(&delete, Outcome::Commit)).unwrap();
    submit(s, activate(&delete)).unwrap();
    assert!(
        s.get_table_by_id(id).unwrap().is_none()
            && s.get_partition_directory(id).unwrap().is_none()
            && s.ddl_page(None, 1).unwrap().entries.is_empty()
    );

    // Recreate under new ID, verify abort & forged reference rejection, then catchup-replicate delete across leader loss.
    let next = s.allocate_user_table_id().unwrap();
    let new: TableSchema = de(&schema_json(next.get(), "orders"));
    let mut dir = placement;
    dir.table_id = next;
    for part in &mut dir.partitions {
        (part.table_id, part.id) = (next, PartitionId(part.id.get() + 4));
    }
    submit_cmd(
        s,
        T2,
        &Cmd::CreateTable {
            schema: Box::new(new.clone()),
            directory: Box::new(dir),
            replica_groups: vec![],
            audit: None,
        },
    )
    .unwrap();
    submit(s, resolve(&delete, Outcome::Commit)).unwrap();
    assert!(
        submit(s, prepare(&delete)).is_err()
            && s.get_table_by_name("orders").unwrap() == Some(new.clone())
    );
    let directory = s.get_partition_directory(next).unwrap().unwrap();
    let aborted = mk_image(
        Plan {
            schema: new.clone(),
            change: Change::Delete,
            transition_ms: 180,
        },
        &directory,
        "abort",
    );
    submit(s, prepare(&aborted)).unwrap();
    submit(s, resolve(&aborted, Outcome::Abort)).unwrap();
    let mut forged = aborted.reference.clone();
    forged.transaction_digest[0] ^= 1;
    assert!(
        s.ddl_outcome(&aborted.reference).unwrap() == Some(Outcome::Abort)
            && submit(s, prepare(&aborted)).is_err()
            && s.ddl_outcome(&forged).is_err()
            && s.get_table_by_id(next).unwrap() == Some(new.clone())
    );

    let last = mk_image(
        Plan {
            schema: new,
            change: Change::Delete,
            transition_ms: 190,
        },
        &directory,
        "final",
    );
    submit(s, prepare(&last)).unwrap();
    submit(s, resolve(&last, Outcome::Commit)).unwrap();
    let through = s.raft_meta().applied_order;
    pair.leader.reopen();
    let after = pair.leader.raft_meta().applied_order;
    for b in s
        .fetch_batches_after(
            after,
            contracts::replication::MAX_FETCH_LOG_ENTRIES,
            MAX_CATCHUP_LOG_BYTES,
        )
        .unwrap()
    {
        let b = b.with_authority(T2, pair.follower.rid);
        pair.leader.handle_replicate_batch(&b).unwrap();
        pair.leader.handle_replicate_batch(&b).unwrap();
    }
    pair.leader.apply_committed_up_to(through).unwrap();
    pair.leader.reopen();
    assert!(
        pair.leader.get_partition_directory(next).is_err()
            && pair
                .leader
                .ddl_by_reference(&last.reference)
                .unwrap()
                .committed
            && pair.leader.ddl_outcome(&last.reference).unwrap().is_none()
    );
    for _ in 0..2 {
        submit_cmd(
            &pair.leader,
            AuthorityTerm(3),
            &Cmd::TablePublication {
                step: activate(&last),
            },
        )
        .unwrap();
    }
    pair.leader.reopen();
    let r = &pair.leader;
    assert!(
        r.ddl_outcome(&last.reference).unwrap() == Some(Outcome::Commit)
            && r.ddl_page(None, 1).unwrap().entries.is_empty()
            && r.list_tables().unwrap().is_empty()
    );
    for deleted in [id, next] {
        assert!(
            r.get_table_by_id(deleted).unwrap().is_none()
                && r.get_partition_directory(deleted).unwrap().is_none()
                && r.get_table_schema_publication(deleted).is_none()
        );
    }
    assert_parity(r);
}

#[test]
fn pki_enroll_idempotency_and_autopilot_peer_checks() {
    // 1. B8: EnrollCert is idempotent per (token_id, pubkey) and rejects different pubkey with Conflict.
    let h = StoreHarness::leader(41, 1);
    assert_eq!(h.latest_outbox_seq(), 0);
    let ca = CaFixture::init(&h, "b8-store-cluster");
    let token_id = [0x77; 16];
    h.apply_ok(&Cmd::IssueJoinToken {
        record: Box::new(super::JoinTokenRecord {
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
            enrollments: vec![],
        }),
        audit: Box::new(de(AUD)),
    });
    let (kp_a, kp_b) = (
        generate_keypair_and_pop(|pk| pk.to_vec()).unwrap(),
        generate_keypair_and_pop(|pk| pk.to_vec()).unwrap(),
    );
    let cert_a = ca.sign_leaf(2, PeerRole::Agent, "agent-b8", &kp_a.pubkey_sec1);
    let cert_a_retry = ca.sign_leaf(3, PeerRole::Agent, "agent-b8", &kp_a.pubkey_sec1);
    let cert_b = ca.sign_leaf(4, PeerRole::Agent, "agent-b8", &kp_b.pubkey_sec1);

    h.apply_ok(&Cmd::EnrollCert {
        token_id,
        now_ms: 995_000,
        cert_record: Box::new(cert_a.clone()),
        audit: Box::new(de(AUD)),
    });
    let rev1 = h.raft_meta().revision;
    let tok1 = h.get_join_token(&token_id).unwrap().unwrap();
    assert!(
        tok1.summary.used_count == 1
            && tok1.enrollments.len() == 1
            && h.get_ca_root().unwrap().unwrap().next_serial == 3
    );
    assert!(matches!(
        h.apply_outcome(&Cmd::EnrollCert {
            token_id,
            now_ms: 996_000,
            cert_record: Box::new(cert_a_retry),
            audit: Box::new(de(AUD)),
        }),
        ApplyOutcome::Ok { audit: None, .. }
    ));
    assert!(
        h.raft_meta().revision == rev1
            && h.get_ca_root().unwrap().unwrap().next_serial == 3
            && h.get_issued_cert(2).unwrap().unwrap().cert_pem == cert_a.cert_pem
    );
    assert!(matches!(
        h.apply_outcome(&Cmd::EnrollCert {
            token_id,
            now_ms: 997_000,
            cert_record: Box::new(cert_b),
            audit: Box::new(de(AUD)),
        }),
        ApplyOutcome::Rejected {
            kind: RejectedKind::Conflict,
            ..
        }
    ));

    // 2. Registered Autopilot peer checks fingerprint, role, node_id, revocation, expiry, and reload parity.
    let mk_cert = |serial, fingerprint, role, node_id: &str, revoked| IssuedCertRecord {
        serial,
        fingerprint,
        role,
        node_id: node_id.into(),
        dns_names: vec![],
        ip_addrs: vec![],
        issued_at_ms: 1_000,
        expires_at_ms: 5_000,
        revoked,
        pubkey_sha256: [serial as u8; 32],
        cert_pem: String::new(),
    };
    let (active_fp, revoked_fp, agent_fp) = ([0x11; 16], [0x22; 16], [0x33; 16]);
    for cert in [
        mk_cert(10, active_fp, PeerRole::Autopilot, "ap-1", false),
        mk_cert(11, revoked_fp, PeerRole::Autopilot, "ap-rev", true),
        mk_cert(12, agent_fp, PeerRole::Agent, "agent-1", false),
    ] {
        h.apply_ok(&Cmd::RenewCert {
            cert_record: Box::new(cert),
            source_cert: None,
            audit: Box::new(de(AUD)),
        });
    }
    let check = |fp, role, node_id: &str, now| {
        h.is_registered_autopilot_peer(
            &PeerPrincipal {
                fingerprint: fp,
                role,
                node_id: node_id.into(),
            },
            now,
        )
    };
    assert!(check(active_fp, PeerRole::Autopilot, "ap-1", 4_999));
    for (fp, role, node, now) in [
        (active_fp, PeerRole::Autopilot, "ap-1", 5_000),
        (active_fp, PeerRole::Autopilot, "other", 4_999),
        (active_fp, PeerRole::Agent, "ap-1", 4_999),
        (revoked_fp, PeerRole::Autopilot, "ap-rev", 4_999),
        (agent_fp, PeerRole::Autopilot, "agent-1", 4_999),
        ([0x99; 16], PeerRole::Autopilot, "ap-1", 4_999),
    ] {
        assert!(!check(fp, role, node, now));
    }
    assert_parity(&h);
}

#[test]
fn cert_revocation_fencing_replay_commit_orders_and_reopen() {
    let mut h = StoreHarness::new(17, 1);
    let ca = CaFixture::init(&h, "cert-revoke-unit");
    let record_cert = |serial, role, node_id: &str| {
        let rec = ca.sign_fresh(serial, role, node_id);
        h.apply_ok(&Cmd::RenewCert {
            cert_record: Box::new(rec.clone()),
            source_cert: None,
            audit: Box::new(ca.audit(
                node_id,
                role,
                "cert_enroll",
                format!("{}:{node_id}", role.as_str()),
                serial,
            )),
        });
        rec
    };
    let agent = record_cert(2, PeerRole::Agent, "agent-rev");
    let ap = record_cert(3, PeerRole::Autopilot, "autopilot-rev");
    let indep = record_cert(4, PeerRole::Agent, "agent-indep");

    let (aud0, rev0) = (h.raft_meta().audit_head_seq, h.raft_meta().revision);
    assert!(matches!(
        h.apply_outcome(&ca.revoke_cmd(
            ca.pin,
            999,
            PeerRole::Agent,
            "agent-rev",
            agent.fingerprint
        )),
        ApplyOutcome::Rejected {
            kind: RejectedKind::NotFound,
            ..
        }
    ));
    let mut wrong_pin = ca.pin;
    wrong_pin[0] ^= 0xff;
    let mut wrong_fp = agent.fingerprint;
    wrong_fp[0] ^= 0xff;
    for bad in [
        ca.revoke_cmd(
            wrong_pin,
            agent.serial,
            agent.role,
            &agent.node_id,
            agent.fingerprint,
        ),
        ca.revoke_cmd(
            ca.pin,
            agent.serial,
            PeerRole::Console,
            &agent.node_id,
            agent.fingerprint,
        ),
        ca.revoke_cmd(
            ca.pin,
            agent.serial,
            agent.role,
            "other-agent",
            agent.fingerprint,
        ),
        ca.revoke_cmd(ca.pin, agent.serial, agent.role, &agent.node_id, wrong_fp),
    ] {
        assert!(matches!(
            h.apply_outcome(&bad),
            ApplyOutcome::Rejected {
                kind: RejectedKind::Conflict,
                ..
            }
        ));
    }
    assert!(
        h.raft_meta().audit_head_seq == aud0
            && h.raft_meta().revision == rev0
            && !h.get_issued_cert(agent.serial).unwrap().unwrap().revoked
    );

    // Deduped revocation commits atomically; replay returns identical outcome; second non-dedup returns AlreadyRevoked.
    let valid = ca.revoke_for(&agent);
    let dedup = dedup_cmd("revoke-agent-2", None, valid.clone());
    let first = h.apply_outcome(&dedup);
    let first_seq = match &first {
        ApplyOutcome::CertRevoked {
            status: RevokeCertStatus::Revoked,
            cert,
            audit: Some(e),
            ..
        } => {
            assert!(
                cert.revoked
                    && cert.serial == agent.serial
                    && e.action == "cert_revoke"
                    && e.actor == "ops-cli"
                    && e.actor_role == PeerRole::CliAdmin
            );
            e.seq
        }
        other => panic!("expected CertRevoked(Revoked), got {other:?}"),
    };
    assert_eq!(h.apply_outcome(&dedup), first);
    assert!(h.raft_meta().audit_head_seq == first_seq && h.raft_meta().revision == rev0 + 1);
    assert!(matches!(
        h.apply_outcome(&valid),
        ApplyOutcome::CertRevoked {
            status: RevokeCertStatus::AlreadyRevoked,
            audit: None,
            ..
        }
    ));
    assert!(matches!(
        h.apply_outcome(&ca.revoke_cmd(
            ca.pin,
            agent.serial,
            agent.role,
            "stale-node",
            agent.fingerprint
        )),
        ApplyOutcome::Rejected {
            kind: RejectedKind::Conflict,
            ..
        }
    ));
    let stored = h.get_issued_cert(agent.serial).unwrap().unwrap();
    assert!(
        stored.revoked
            && stored.fingerprint == agent.fingerprint
            && stored.pubkey_sha256 == agent.pubkey_sha256
            && stored.cert_pem == agent.cert_pem
    );
    assert!(matches!(
        h.apply_outcome(&renew_cert(agent.clone(), None, de(AUD))),
        ApplyOutcome::Rejected {
            kind: RejectedKind::Conflict,
            ..
        }
    ));

    // Autopilot revocation takes effect immediately; check_peer_cert enforces Revoked/Active/IdentityMismatch/IssuerMismatch.
    let ap_peer = PeerPrincipal {
        fingerprint: ap.fingerprint,
        role: PeerRole::Autopilot,
        node_id: ap.node_id.clone(),
    };
    assert!(h.is_registered_autopilot_peer(&ap_peer, ca.now_ms));
    assert!(matches!(
        h.apply_outcome(&ca.revoke_for(&ap)),
        ApplyOutcome::CertRevoked {
            status: RevokeCertStatus::Revoked,
            audit: Some(_),
            ..
        }
    ));
    assert!(!h.is_registered_autopilot_peer(&ap_peer, ca.now_ms));
    let agent_id = pki::leaf_cert_identity(agent.cert_pem.as_bytes()).unwrap();
    let indep_id = pki::leaf_cert_identity(indep.cert_pem.as_bytes()).unwrap();
    let mut forged = indep_id.clone();
    forged.principal.node_id = "wrong-node".into();
    let foreign = pki::test_support::peer_identity(None, PeerRole::Agent, "foreign").unwrap();
    assert_eq!(
        h.check_peer_cert(&agent_id).unwrap(),
        super::PeerCertCheck::Revoked
    );
    assert_eq!(
        h.check_peer_cert(&indep_id).unwrap(),
        super::PeerCertCheck::Active
    );
    assert_eq!(
        h.check_peer_cert(&forged).unwrap(),
        super::PeerCertCheck::IdentityMismatch
    );
    assert_eq!(
        h.check_peer_cert(&foreign).unwrap(),
        super::PeerCertCheck::IssuerMismatch
    );
    let listed = h
        .list_issued_certs(&IssuedCertListRequest::default())
        .unwrap();
    assert!(listed.certs.len() == 3 && listed.issuer_ca_sha256_pin == ca.pin);

    // Both commit orders of revoke vs renew are serialized.
    let old1 = record_cert(20, PeerRole::Agent, "agent-order-1");
    let new1 = ca.sign_fresh(21, PeerRole::Agent, "agent-order-1");
    assert!(matches!(
        h.apply_outcome(&ca.revoke_for(&old1)),
        ApplyOutcome::CertRevoked {
            status: RevokeCertStatus::Revoked,
            ..
        }
    ));
    let aud_pre = h.raft_meta().audit_head_seq;
    assert!(matches!(
        h.apply_outcome(&renew_cert(new1.clone(), Some(&old1), de(AUD))),
        ApplyOutcome::Rejected {
            kind: RejectedKind::Unauthorized,
            ..
        }
    ));
    assert!(
        h.get_issued_cert(new1.serial).unwrap().is_none()
            && h.raft_meta().audit_head_seq == aud_pre
    );

    let old2 = record_cert(30, PeerRole::Agent, "agent-order-2");
    let new2 = ca.sign_fresh(31, PeerRole::Agent, "agent-order-2");
    h.apply_ok(&renew_cert(new2.clone(), Some(&old2), de(AUD)));
    assert!(matches!(
        h.apply_outcome(&ca.revoke_for(&old2)),
        ApplyOutcome::CertRevoked {
            status: RevokeCertStatus::Revoked,
            ..
        }
    ));
    assert!(
        h.get_issued_cert(old2.serial).unwrap().unwrap().revoked
            && !h.get_issued_cert(new2.serial).unwrap().unwrap().revoked
    );

    assert_parity(&h);
    h.verify_full_audit_chain().unwrap();
    h.reopen();
    assert!(
        h.get_issued_cert(agent.serial).unwrap().unwrap().revoked
            && h.get_issued_cert(ap.serial).unwrap().unwrap().revoked
            && !h.get_issued_cert(indep.serial).unwrap().unwrap().revoked
            && !h.is_registered_autopilot_peer(&ap_peer, ca.now_ms)
    );
    h.verify_full_audit_chain().unwrap();
}
