use super::{
    AgentsSnapshot, CatalogSnapshot, CatalogSnapshotDelta, PersistentMap, TopologySnapshot,
    TopologySnapshotDelta,
};
use crate::{liveness::LivenessLeaseTable, store::commands::RaftMeta};
use contracts::{
    controller::{AgentRecord, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    table::{PartitionDirectorySnapshot, PartitionId, PartitionRange, TableId, TableSchema},
};
use std::{collections::BTreeMap, sync::Arc};

fn id_bytes(idx: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&idx.to_be_bytes());
    b
}

fn sample_schema(id: u64, name: &str, created_at_ms: u64) -> TableSchema {
    serde_json::from_str(&format!(
        r#"{{"id":{id},"name":"{name}","ownership":"User","key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":null}},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{{"read_capacity_units":0,"write_capacity_units":0}},"created_at_ms":{created_at_ms},"incarnation":0,"stream_specification":null,"schema_version":0}}"#
    ))
    .unwrap()
}

fn sample_directory(id: u64, epoch: u64) -> PartitionDirectorySnapshot {
    PartitionDirectorySnapshot {
        table_id: TableId(id),
        epoch,
        partitions: vec![PartitionRange {
            id: PartitionId(id),
            table_id: TableId(id),
            start_key: vec![],
            end_key: None,
            group_id: ReplicaGroupId(id_bytes(id)),
            epoch,
        }],
    }
}

fn sample_agent(idx: u64, node_id: &str, heartbeat_ms: u64) -> AgentRecord {
    serde_json::from_str(&format!(
        r#"{{"replica_id":"{}","pool_id":"pool-a","node_id":"{node_id}","rack":"rack-1","rpc_addr":"127.0.0.1:{}","role":"primary","node_state":"active","labels":{{}},"last_heartbeat_ms":{heartbeat_ms}}}"#,
        ReplicaId(id_bytes(idx)).to_hex(),
        10_000 + (idx % 50_000)
    ))
    .unwrap()
}

fn sample_group(idx: u64, term: u64) -> ReplicaGroupRecord {
    let b = id_bytes(idx);
    ReplicaGroupRecord {
        group_id: ReplicaGroupId(b),
        leader_replica: ReplicaId(b),
        term: AuthorityTerm(term),
        members: vec![ReplicaId(b)],
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    }
}

fn assert_sublinear(label: &str, small: (usize, usize), large: (usize, usize)) {
    assert!(large.1 >= small.1 * 10, "{label}: {small:?} vs {large:?}");
    assert!(
        small.0 <= 6 && large.0 <= 6,
        "expected O(log N) {label} node copies, got small={}/{} large={}/{}",
        small.0,
        small.1,
        large.0,
        large.1
    );
}

#[test]
fn persistent_map_model_parity_invariants_and_zero_alloc_missing_remove() {
    let (mut map, mut oracle, mut state) = (
        PersistentMap::<u64, u64>::new(),
        BTreeMap::<u64, u64>::new(),
        0x5eed_cafe_1234_5678u64,
    );
    for step in 0..2_500u64 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let (key, op) = ((state >> 32) % 400, (state >> 16) % 5);
        let (snap_before, oracle_before) = (map.clone(), oracle.clone());
        if op < 3 {
            assert_eq!(map.insert(key, step), oracle.insert(key, step));
        } else {
            assert_eq!(map.remove(&key), oracle.remove(&key));
        }
        if step % 25 == 0 {
            map.validate_invariants();
            assert_eq!(snap_before.len(), oracle_before.len());
            assert!(snap_before.iter().eq(oracle_before.iter()));
            assert!(map.iter().eq(oracle.iter()));
            assert!(map.rev_iter().eq(oracle.iter().rev()));
            assert_eq!(map.first_key_value(), oracle.first_key_value());
            assert_eq!(map.last_key_value(), oracle.last_key_value());
        }
    }

    // Order-independent equality, range seek, pop_first drain, and missing-key zero allocation.
    let asc: PersistentMap<u64, u64> = (0..512u64).map(|k| (k, k * 3)).collect();
    let desc: PersistentMap<u64, u64> = (0..512u64).rev().map(|k| (k, k * 3)).collect();
    asc.validate_invariants();
    desc.validate_invariants();
    assert_eq!(asc, desc);
    for start in [0u64, 1, 15, 16, 17, 255, 511, 512, 999] {
        let got: Vec<_> = asc.range_from(&start).map(|(&k, &v)| (k, v)).collect();
        let exp: Vec<_> = (start..512).map(|k| (k, k * 3)).collect();
        assert_eq!(got, exp);
    }
    let (mut drain, mut popped) = (asc.clone(), 0usize);
    while drain.pop_first().is_some() {
        popped += 1;
    }
    drain.validate_invariants();
    assert!(drain.is_empty() && popped == 512 && asc.len() == 512);

    let base: PersistentMap<u64, u64> = (0..1024u64).map(|k| (k * 2, k)).collect();
    let mut next = base.clone();
    assert_eq!(next.remove(&3), None);
    let (shared, total) = base.shared_node_count(&next);
    assert!(shared == total && total > 1);
}

#[test]
fn catalog_snapshot_immutability_and_sublinear_node_sharing() {
    let measure = |n: usize| {
        let mut snap = CatalogSnapshot::default();
        snap.apply_delta(CatalogSnapshotDelta {
            upsert_tables: (1..=n as u64)
                .map(|i| sample_schema(i, &format!("table-{i:05}"), 1000))
                .collect(),
            upsert_directories: (1..=n as u64).map(|i| sample_directory(i, 1)).collect(),
            ..Default::default()
        });
        let before = snap.clone();
        let untouched_t = Arc::clone(before.table_catalog.tables.get("table-00001").unwrap());
        let untouched_d = Arc::clone(
            before
                .partition_directory
                .partitions
                .get(&TableId(1))
                .unwrap(),
        );
        let tid = n as u64 + 1;
        snap.apply_delta(CatalogSnapshotDelta {
            upsert_tables: vec![sample_schema(tid, "table-99999", 2000)],
            upsert_directories: vec![sample_directory(tid, 2)],
            ..Default::default()
        });
        assert!(
            before.table_catalog.tables.len() == n
                && before.table_catalog.tables.get("table-99999").is_none()
                && before
                    .partition_directory
                    .partitions
                    .get(&TableId(tid))
                    .is_none()
                && snap.table_catalog.tables.len() == n + 1
                && snap.table_catalog.tables.get("table-99999").is_some()
                && Arc::ptr_eq(
                    &untouched_t,
                    snap.table_catalog.tables.get("table-00001").unwrap()
                )
                && Arc::ptr_eq(
                    &untouched_d,
                    snap.partition_directory
                        .partitions
                        .get(&TableId(1))
                        .unwrap()
                )
        );
        let (st, tt) = before
            .table_catalog
            .tables
            .shared_node_count(&snap.table_catalog.tables);
        let (sd, td) = before
            .partition_directory
            .partitions
            .shared_node_count(&snap.partition_directory.partitions);
        ((tt - st, tt), (td - sd, td))
    };
    let ((st, sd), (lt, ld)) = (measure(256), measure(4096));
    assert_sublinear("table", st, lt);
    assert_sublinear("dir", sd, ld);

    // Update, delete, overwrite, and empty isolation.
    let mut s = CatalogSnapshot::default();
    let empty = s.clone();
    s.apply_delta(CatalogSnapshotDelta {
        upsert_tables: vec![sample_schema(1, "alpha", 10), sample_schema(2, "beta", 20)],
        upsert_directories: vec![sample_directory(1, 1), sample_directory(2, 1)],
        ..Default::default()
    });
    let after_insert = s.clone();
    s.apply_delta(CatalogSnapshotDelta {
        upsert_tables: vec![sample_schema(1, "alpha", 99)],
        delete_tables: vec![(TableId(2), "beta".into())],
        upsert_directories: vec![sample_directory(1, 2)],
        delete_directories: vec![TableId(2)],
        ..Default::default()
    });
    let after_update = s.clone();
    s.apply_delta(CatalogSnapshotDelta {
        delete_tables: vec![(TableId(1), "alpha".into())],
        delete_directories: vec![TableId(1)],
        ..Default::default()
    });
    assert!(empty.table_catalog.tables.is_empty());
    assert_eq!(after_insert.table_catalog.tables.len(), 2);
    assert_eq!(
        after_insert
            .table_catalog
            .tables
            .get("alpha")
            .unwrap()
            .created_at_ms,
        10
    );
    assert_eq!(after_update.table_catalog.tables.len(), 1);
    assert_eq!(
        after_update
            .table_catalog
            .tables
            .get("alpha")
            .unwrap()
            .created_at_ms,
        99
    );
    assert!(after_update.table_catalog.tables.get("beta").is_none());
    assert!(s.table_catalog.tables.is_empty() && s.partition_directory.partitions.is_empty());
}

#[test]
fn topology_snapshot_sharing_node_index_and_heartbeat_merge() {
    let meta = |rev| RaftMeta {
        revision: rev,
        cluster_epoch: 1,
        ..Default::default()
    };
    let measure = |n: usize| {
        let mut snap = TopologySnapshot::default();
        snap.apply_delta(
            0,
            &meta(1),
            TopologySnapshotDelta {
                agents: (1..=n as u64)
                    .map(|i| sample_agent(i, &format!("node-{i:05}"), 100))
                    .collect(),
                replica_groups: (1..=n as u64).map(|i| sample_group(i, 1)).collect(),
                ..Default::default()
            },
            true,
        );
        // Zero-copy AgentsSnapshot clone & single-agent heartbeat overlay sharing.
        let (v1, v2) = (
            AgentsSnapshot::new(snap.agents_sorted.clone()),
            AgentsSnapshot::new(snap.agents_sorted.clone()),
        );
        let (sv, tv) = v1.shared_node_count(&v2);
        assert!(sv == tv && v1.len() == n);
        let liveness = LivenessLeaseTable::new(5_000);
        let target = sample_agent(42, "node-00042", 100).replica_id;
        liveness.record_alive(target, "node-00042", 9_999);
        let merged = liveness.merge_agents(&v1);
        assert_eq!(merged.len(), n);
        let (mut shared_rec, mut overlaid) = (0, 0);
        for (orig, out) in v1.iter().zip(&merged) {
            if orig.replica_id == target {
                assert!(
                    !Arc::ptr_eq(orig, out)
                        && out.last_heartbeat_ms == 9_999
                        && orig.last_heartbeat_ms == 100
                );
                overlaid += 1;
            } else {
                assert!(Arc::ptr_eq(orig, out));
                shared_rec += 1;
            }
        }
        assert!(overlaid == 1 && shared_rec == n - 1);

        let before = snap.clone();
        let untouched = Arc::clone(
            before
                .agents_by_replica
                .get(&ReplicaId(id_bytes(1)))
                .unwrap(),
        );
        let idx = n as u64 + 1;
        snap.apply_delta(
            1,
            &meta(2),
            TopologySnapshotDelta {
                agents: vec![sample_agent(idx, "node-99999", 200)],
                replica_groups: vec![sample_group(idx, 2)],
                ..Default::default()
            },
            true,
        );
        assert!(
            before.agents_by_replica.len() == n
                && before.agents_sorted.len() == n
                && before.replica_groups.len() == n
                && before.agents_by_node.get("node-99999").is_none()
                && snap.agents_by_replica.len() == n + 1
                && snap.agents_sorted.len() == n + 1
                && snap.replica_groups.len() == n + 1
                && snap.agents_by_node.get("node-99999").is_some()
                && Arc::ptr_eq(
                    &untouched,
                    snap.agents_by_replica.get(&untouched.replica_id).unwrap()
                )
        );
        let sorted: Vec<&str> = snap
            .agents_sorted
            .values()
            .map(|a| a.node_id.as_str())
            .collect();
        assert!(sorted.windows(2).all(|w| w[0] <= w[1]));
        let (sr, tr) = before
            .agents_by_replica
            .shared_node_count(&snap.agents_by_replica);
        let (ss, ts) = before.agents_sorted.shared_node_count(&snap.agents_sorted);
        let (sg, tg) = before
            .replica_groups
            .shared_node_count(&snap.replica_groups);
        ((tr - sr, tr), (ts - ss, ts), (tg - sg, tg))
    };
    let ((sr, ss, sg), (lr, ls, lg)) = (measure(256), measure(4096));
    assert_sublinear("agents_by_replica", sr, lr);
    assert_sublinear("agents_sorted", ss, ls);
    assert_sublinear("replica_groups", sg, lg);

    // agents_by_node tracks smallest replica_id across removals.
    let mut snap = TopologySnapshot::default();
    let (a1, a2) = (
        sample_agent(10, "shared-node", 100),
        sample_agent(20, "shared-node", 100),
    );
    let (r1, r2) = (a1.replica_id, a2.replica_id);
    snap.apply_delta(
        0,
        &meta(1),
        TopologySnapshotDelta {
            agents: vec![a2, a1],
            ..Default::default()
        },
        false,
    );
    assert_eq!(snap.agents_by_node.get("shared-node"), Some(&r1));
    let before_rm = snap.clone();
    snap.apply_delta(
        1,
        &meta(1),
        TopologySnapshotDelta {
            removed_agents: vec![r1],
            ..Default::default()
        },
        false,
    );
    assert_eq!(before_rm.agents_by_node.get("shared-node"), Some(&r1));
    assert_eq!(snap.agents_by_node.get("shared-node"), Some(&r2));
    snap.apply_delta(
        1,
        &meta(1),
        TopologySnapshotDelta {
            removed_agents: vec![r2],
            ..Default::default()
        },
        false,
    );
    assert!(snap.agents_by_node.get("shared-node").is_none() && snap.agents_sorted.is_empty());
}
