//! Raft apply, snapshot, reopen and replay coverage for platform-table `TableId` bindings (#889).
#![allow(clippy::disallowed_types)]

use super::{ControllerCommand as Cmd, ControllerStore, snapshot::build_snapshot_from_db};
use contracts::{
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    table::{TableConflict, TableId, is_table_id_conflict},
};
use model::Error;
use tempfile::tempdir;

const GID: ReplicaGroupId = ReplicaGroupId([0x51; 16]);
const T1: AuthorityTerm = AuthorityTerm(1);

fn record_json(name: &str, id: u64, pk: &str) -> String {
    format!(
        r#"{{"version":"1","name":"{name}","table_id":{id},"service":"sqs","key_schema":{{"partition_key":{{"name":"{pk}","kind":"String"}},"sort_key":null}}}}"#
    )
}

/// Byte-exact `reserve_platform_table_ids` v1 log entry as written by the first #889 release.
fn batch_json(records: &[(&str, u64, &str)]) -> String {
    let records = records
        .iter()
        .map(|(name, id, pk)| record_json(name, *id, pk))
        .collect::<Vec<_>>()
        .join(",");
    format!(r#"{{"cmd":"reserve_platform_table_ids","records":[{records}]}}"#)
}

fn reserve_json(name: &str, id: u64, pk: &str) -> String {
    batch_json(&[(name, id, pk)])
}

fn create_user_json(id: u64, name: &str) -> String {
    let g = ReplicaGroupId([0x21; 16]).to_hex();
    let r = ReplicaId([1; 16]).to_hex();
    format!(
        r#"{{"cmd":"create_table","schema":{{"id":{id},"name":"{name}","ownership":"User","key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":null}},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{{"read_capacity_units":0,"write_capacity_units":0}},"created_at_ms":1000,"incarnation":0,"stream_specification":null,"schema_version":0}},"directory":{{"table_id":{id},"epoch":1,"partitions":[{{"id":{id},"table_id":{id},"start_key":[],"end_key":null,"group_id":"{g}","epoch":1}}]}},"replica_groups":[{{"group_id":"{g}","leader_replica":"{r}","term":1,"members":["{r}"],"erasure":null,"last_promotion_ms":0,"sub_quorum_fail_closed":false}}]}}"#
    )
}

fn leader(dir: &std::path::Path) -> ControllerStore {
    let store = ControllerStore::open(dir, GID, ReplicaId([1; 16])).unwrap();
    store
        .persist_term_and_vote(1, Some(ReplicaId([1; 16])))
        .unwrap();
    store
}

fn apply_raw(store: &ControllerStore, raw: &str) -> model::Result<()> {
    let cmd: Cmd = serde_json::from_str(raw).unwrap();
    let batch = store.stage_leader_batch(T1, &cmd).unwrap();
    let (_, outcome) = store
        .apply_committed_up_to(batch.last_order())
        .unwrap()
        .pop()
        .unwrap();
    outcome.into_result().map(|_| ())
}

fn assert_parity(store: &ControllerStore) {
    let (live, guard) = (store.snapshot.load_full(), store.lock_inner().unwrap());
    assert_eq!(
        *live,
        build_snapshot_from_db(&store.db, &guard.meta, &guard.log).unwrap()
    );
}

#[test]
fn reserve_binds_once_and_allocator_stays_strictly_above_every_binding() {
    let dir = tempdir().unwrap();
    let store = leader(dir.path());
    assert_eq!(store.allocate_table_id().unwrap(), TableId(1));

    apply_raw(&store, &reserve_json("_gamja.sqs.queues", 7, "pk")).unwrap();
    let bound = store.get_platform_table_id("_gamja.sqs.queues").unwrap();
    assert_eq!(bound.table_id(), TableId(7));
    assert_eq!(
        store.table_id_holder(TableId(7)).as_deref(),
        Some("_gamja.sqs.queues")
    );
    assert_eq!(store.allocate_table_id().unwrap(), TableId(8));

    // Idempotent re-apply of the identical binding.
    let revision = store.raft_meta().revision;
    apply_raw(&store, &reserve_json("_gamja.sqs.queues", 7, "pk")).unwrap();
    assert_eq!(store.raft_meta().revision, revision);

    // A user table can never take a platform-bound id, and vice versa.
    apply_raw(&store, &create_user_json(9, "orders")).unwrap();
    let err = apply_raw(&store, &create_user_json(7, "invoices")).unwrap_err();
    assert!(is_table_id_conflict(&err), "{err:?}");
    assert!(err.to_string().contains("_gamja.sqs.queues"), "{err}");
    let err = apply_raw(&store, &reserve_json("_gamja.sqs.messages", 9, "pk")).unwrap_err();
    assert!(
        is_table_id_conflict(&err) && err.to_string().contains("'orders'"),
        "{err}"
    );
    assert_eq!(store.allocate_table_id().unwrap(), TableId(10));
    assert_parity(&store);
}

#[test]
fn conflicting_bindings_fail_closed_without_mutation() {
    let dir = tempdir().unwrap();
    let store = leader(dir.path());
    apply_raw(&store, &reserve_json("_gamja.sqs.queues", 3, "pk")).unwrap();
    let before = store.snapshot.load_full();

    for raw in [
        reserve_json("_gamja.sqs.messages", 3, "pk"),
        reserve_json("_gamja.sqs.queues", 4, "pk"),
    ] {
        let err = apply_raw(&store, &raw).unwrap_err();
        assert!(is_table_id_conflict(&err), "{raw}: {err:?}");
    }
    let err = apply_raw(&store, &reserve_json("_gamja.sqs.queues", 3, "other")).unwrap_err();
    assert_eq!(
        TableConflict::of(&err),
        Some(TableConflict::TableSchemaMismatch)
    );
    assert!(matches!(
        apply_raw(&store, &reserve_json("_gamja.idp.queues", 5, "pk")),
        Err(Error::InvalidArgument(_))
    ));

    let after = store.snapshot.load_full();
    assert_eq!(
        before.catalog.platform_table_ids,
        after.catalog.platform_table_ids
    );
    assert_eq!(store.allocate_table_id().unwrap(), TableId(4));
    assert_parity(&store);
}

/// Bindings survive reopen (snapshot rebuilt from the KV store) and replay identically on a
/// follower from the replicated v1 log entries.
#[test]
fn bindings_survive_reopen_and_replay_on_follower() {
    let (ldir, fdir) = (tempdir().unwrap(), tempdir().unwrap());
    let store = leader(ldir.path());
    let mut batches = Vec::new();
    for raw in [
        batch_json(&[
            ("_gamja.sqs.queues", 2, "pk"),
            ("_gamja.sqs.messages", 5, "pk"),
        ]),
        reserve_json("_gamja.sqs.dlq", 3, "pk"),
    ] {
        let cmd: Cmd = serde_json::from_str(&raw).unwrap();
        let batch = store.stage_leader_batch(T1, &cmd).unwrap();
        store.apply_committed_up_to(batch.last_order()).unwrap();
        batches.push(batch);
    }
    let expected = store
        .snapshot
        .load_full()
        .catalog
        .platform_table_ids
        .clone();
    drop(store);

    let reopened = leader(ldir.path());
    assert_eq!(
        reopened.snapshot.load_full().catalog.platform_table_ids,
        expected
    );
    assert_eq!(reopened.allocate_table_id().unwrap(), TableId(6));
    assert_parity(&reopened);

    let follower = ControllerStore::open(fdir.path(), GID, ReplicaId([2; 16])).unwrap();
    let last = batches.last().unwrap().last_order();
    for mut batch in batches {
        batch.leader_commit = last.min(batch.last_order());
        follower.handle_replicate_batch(&batch).unwrap();
    }
    follower.apply_committed_up_to(last).unwrap();
    assert_eq!(
        follower.snapshot.load_full().catalog.platform_table_ids,
        expected
    );
    assert_eq!(follower.allocate_table_id().unwrap(), TableId(6));
    assert_parity(&follower);
}

/// A duplicate user `TableId` is a clean domain conflict: every catalog table is opened once
/// per transaction, so the holder lookup can never wedge Raft apply with a fatal re-open.
#[test]
fn duplicate_user_table_id_is_a_domain_conflict_not_fatal() {
    let dir = tempdir().unwrap();
    let store = leader(dir.path());
    apply_raw(&store, &create_user_json(12, "orders")).unwrap();
    let err = apply_raw(&store, &create_user_json(12, "invoices")).unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
    assert!(!is_table_id_conflict(&err), "{err:?}");
    // Apply is still live after the rejection.
    apply_raw(&store, &create_user_json(13, "invoices")).unwrap();
    apply_raw(&store, &reserve_json("_gamja.sqs.queues", 14, "pk")).unwrap();
    assert_parity(&store);
}

/// A batch commits all of its bindings or none of them, including conflicts that only exist
/// between entries of the same batch.
#[test]
fn reserve_batch_is_all_or_nothing() {
    let dir = tempdir().unwrap();
    let store = leader(dir.path());
    apply_raw(&store, &create_user_json(20, "orders")).unwrap();
    let before = store.snapshot.load_full();
    let revision = store.raft_meta().revision;

    let err = apply_raw(
        &store,
        &batch_json(&[
            ("_gamja.sqs.queues", 21, "pk"),
            ("_gamja.sqs.messages", 20, "pk"),
        ]),
    )
    .unwrap_err();
    assert!(
        is_table_id_conflict(&err) && err.to_string().contains("'orders'"),
        "{err}"
    );
    assert_eq!(store.raft_meta().revision, revision);
    assert_eq!(
        before.catalog.platform_table_ids,
        store.snapshot.load_full().catalog.platform_table_ids
    );
    assert!(store.get_platform_table_id("_gamja.sqs.queues").is_none());
    assert_eq!(store.allocate_table_id().unwrap(), TableId(21));

    // Batch-internal duplicates are rejected by command validation.
    for raw in [
        batch_json(&[
            ("_gamja.sqs.queues", 21, "pk"),
            ("_gamja.sqs.queues", 22, "pk"),
        ]),
        batch_json(&[
            ("_gamja.sqs.queues", 21, "pk"),
            ("_gamja.sqs.messages", 21, "pk"),
        ]),
    ] {
        let cmd: Cmd = serde_json::from_str(&raw).unwrap();
        assert!(cmd.validate().is_err(), "{raw}");
    }

    apply_raw(
        &store,
        &batch_json(&[
            ("_gamja.sqs.queues", 21, "pk"),
            ("_gamja.sqs.messages", 22, "pk"),
        ]),
    )
    .unwrap();
    assert_eq!(store.allocate_table_id().unwrap(), TableId(23));
    assert_parity(&store);
}

/// Reopen seeds the `TableId` watermark above every id already in the store, even when the
/// persisted watermark lags (ids minted before the catalog, e.g. former client-derived ids).
#[test]
fn reopen_seeds_watermark_above_every_stored_table_id() {
    let dir = tempdir().unwrap();
    let store = leader(dir.path());
    apply_raw(&store, &create_user_json(1000, "legacy_hashed")).unwrap();
    apply_raw(&store, &reserve_json("_gamja.sqs.queues", 1500, "pk")).unwrap();
    {
        let tx = store.db.begin_write().unwrap();
        let mut meta = super::read_raft_meta(&store.db).unwrap();
        meta.next_table_id = 0;
        super::save_raft_meta(&tx, &meta).unwrap();
        tx.commit().unwrap();
    }
    drop(store);

    let reopened = leader(dir.path());
    assert_eq!(reopened.raft_meta().next_table_id, 1501);
    assert_eq!(
        reopened.snapshot.load_full().topology.meta.next_table_id,
        1501
    );
    assert_eq!(reopened.allocate_table_id().unwrap(), TableId(1501));
    assert_parity(&reopened);

    // The seeded watermark is persisted by the next apply and survives another restart.
    apply_raw(&reopened, &create_user_json(1501, "fresh")).unwrap();
    drop(reopened);
    let again = leader(dir.path());
    assert_eq!(again.raft_meta().next_table_id, 1502);
    assert_eq!(again.allocate_table_id().unwrap(), TableId(1502));
}
