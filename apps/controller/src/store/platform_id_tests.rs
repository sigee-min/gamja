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

fn batch_json(records: &[(&str, u64, &str)]) -> String {
    let items: Vec<_> = records
        .iter()
        .map(|(n, id, pk)| format!(r#"{{"version":"1","name":"{n}","table_id":{id},"service":"sqs","key_schema":{{"partition_key":{{"name":"{pk}","kind":"String"}},"sort_key":null}}}}"#))
        .collect();
    format!(
        r#"{{"cmd":"reserve_platform_table_ids","records":[{}]}}"#,
        items.join(",")
    )
}

fn reserve_json(name: &str, id: u64, pk: &str) -> String {
    batch_json(&[(name, id, pk)])
}

fn create_user_json(id: u64, name: &str) -> String {
    let (g, r) = (
        ReplicaGroupId([0x21; 16]).to_hex(),
        ReplicaId([1; 16]).to_hex(),
    );
    format!(
        r#"{{"cmd":"create_table","schema":{{"id":{id},"name":"{name}","ownership":"User","key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":null}},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{{"read_capacity_units":0,"write_capacity_units":0}},"created_at_ms":1000,"incarnation":0,"stream_specification":null,"schema_version":0}},"directory":{{"table_id":{id},"epoch":1,"partitions":[{{"id":{id},"table_id":{id},"start_key":[],"end_key":null,"group_id":"{g}","epoch":1}}]}},"replica_groups":[{{"group_id":"{g}","leader_replica":"{r}","term":1,"members":["{r}"],"erasure":null,"last_promotion_ms":0,"sub_quorum_fail_closed":false}}]}}"#
    )
}

fn leader(dir: &std::path::Path) -> ControllerStore {
    let s = ControllerStore::open(dir, GID, ReplicaId([1; 16])).unwrap();
    s.persist_term_and_vote(1, Some(ReplicaId([1; 16])))
        .unwrap();
    s
}

fn apply_raw(store: &ControllerStore, raw: &str) -> model::Result<()> {
    let cmd: Cmd = serde_json::from_str(raw).unwrap();
    let batch = store.stage_leader_batch(T1, &cmd).unwrap();
    store
        .apply_committed_up_to(batch.last_order())
        .unwrap()
        .pop()
        .unwrap()
        .1
        .into_result()
        .map(|_| ())
}

fn assert_parity(store: &ControllerStore) {
    let (live, g) = (store.snapshot.load_full(), store.lock_inner().unwrap());
    assert_eq!(
        *live,
        build_snapshot_from_db(&store.db, &g.meta, &g.log).unwrap()
    );
}

#[test]
fn reserve_binds_once_conflicts_fail_closed_and_batches_are_atomic() {
    let dir = tempdir().unwrap();
    let store = leader(dir.path());
    assert_eq!(store.allocate_table_id().unwrap(), TableId(1));

    // Bind, verify holder & watermark, and confirm idempotent re-apply leaves revision unchanged.
    apply_raw(&store, &reserve_json("_gamja.sqs.queues", 7, "pk")).unwrap();
    assert_eq!(
        store
            .get_platform_table_id("_gamja.sqs.queues")
            .unwrap()
            .table_id(),
        TableId(7)
    );
    assert_eq!(
        store.table_id_holder(TableId(7)).as_deref(),
        Some("_gamja.sqs.queues")
    );
    assert_eq!(store.allocate_table_id().unwrap(), TableId(8));
    let rev = store.raft_meta().revision;
    apply_raw(&store, &reserve_json("_gamja.sqs.queues", 7, "pk")).unwrap();
    assert_eq!(store.raft_meta().revision, rev);

    // User and platform IDs never collide; duplicate user ID is a non-fatal domain conflict.
    apply_raw(&store, &create_user_json(9, "orders")).unwrap();
    let err = apply_raw(&store, &create_user_json(7, "invoices")).unwrap_err();
    assert!(
        is_table_id_conflict(&err) && err.to_string().contains("_gamja.sqs.queues"),
        "{err}"
    );
    let err = apply_raw(&store, &reserve_json("_gamja.sqs.messages", 9, "pk")).unwrap_err();
    assert!(
        is_table_id_conflict(&err) && err.to_string().contains("'orders'"),
        "{err}"
    );
    let dup_user = apply_raw(&store, &create_user_json(9, "invoices")).unwrap_err();
    assert!(
        matches!(dup_user, Error::Conflict(_)) && !is_table_id_conflict(&dup_user),
        "{dup_user:?}"
    );
    assert_eq!(store.allocate_table_id().unwrap(), TableId(10));

    // Conflicting name/id/schema/service bindings and mixed batches fail closed without mutation.
    let before = store.snapshot.load_full();
    let rev = store.raft_meta().revision;
    for raw in [
        reserve_json("_gamja.sqs.messages", 7, "pk"),
        reserve_json("_gamja.sqs.queues", 8, "pk"),
        batch_json(&[("_gamja.sqs.free", 21, "pk"), ("_gamja.sqs.clash", 9, "pk")]),
    ] {
        let err = apply_raw(&store, &raw).unwrap_err();
        assert!(is_table_id_conflict(&err), "{raw}: {err:?}");
    }
    let mismatch = apply_raw(&store, &reserve_json("_gamja.sqs.queues", 7, "other")).unwrap_err();
    assert_eq!(
        TableConflict::of(&mismatch),
        Some(TableConflict::TableSchemaMismatch)
    );
    assert!(matches!(
        apply_raw(&store, &reserve_json("_gamja.idp.queues", 15, "pk")),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(store.raft_meta().revision, rev);
    assert_eq!(
        before.catalog.platform_table_ids,
        store.snapshot.load_full().catalog.platform_table_ids
    );
    assert!(store.get_platform_table_id("_gamja.sqs.free").is_none());

    // Batch-internal duplicates fail command validation; clean batch succeeds after rejections.
    for raw in [
        batch_json(&[("_gamja.sqs.free", 21, "pk"), ("_gamja.sqs.free", 22, "pk")]),
        batch_json(&[
            ("_gamja.sqs.free", 21, "pk"),
            ("_gamja.sqs.other", 21, "pk"),
        ]),
    ] {
        assert!(
            serde_json::from_str::<Cmd>(&raw)
                .unwrap()
                .validate()
                .is_err()
        );
    }
    apply_raw(
        &store,
        &batch_json(&[
            ("_gamja.sqs.free", 21, "pk"),
            ("_gamja.sqs.other", 22, "pk"),
        ]),
    )
    .unwrap();
    assert_eq!(store.allocate_table_id().unwrap(), TableId(23));
    assert_parity(&store);
}

#[test]
fn bindings_survive_reopen_follower_replay_and_seed_lagging_watermark() {
    let (ldir, fdir) = (tempdir().unwrap(), tempdir().unwrap());
    let store = leader(ldir.path());
    let mut batches = Vec::new();
    for raw in [
        batch_json(&[
            ("_gamja.sqs.queues", 2, "pk"),
            ("_gamja.sqs.messages", 5, "pk"),
        ]),
        reserve_json("_gamja.sqs.dlq", 3, "pk"),
        create_user_json(1000, "legacy_hashed"),
        reserve_json("_gamja.sqs.high", 1500, "pk"),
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
    // Simulate lagging persisted watermark before reopen.
    {
        let tx = store.db.begin_write().unwrap();
        let mut meta = super::read_raft_meta(&store.db).unwrap();
        meta.next_table_id = 0;
        super::save_raft_meta(&tx, &meta).unwrap();
        tx.commit().unwrap();
    }
    drop(store);

    // Reopen rebuilds snapshot from KV and seeds watermark strictly above all stored IDs.
    let reopened = leader(ldir.path());
    assert_eq!(
        reopened.snapshot.load_full().catalog.platform_table_ids,
        expected
    );
    assert_eq!(reopened.raft_meta().next_table_id, 1501);
    assert_eq!(
        reopened.snapshot.load_full().topology.meta.next_table_id,
        1501
    );
    assert_eq!(reopened.allocate_table_id().unwrap(), TableId(1501));
    assert_parity(&reopened);
    apply_raw(&reopened, &create_user_json(1501, "fresh")).unwrap();
    drop(reopened);
    let again = leader(ldir.path());
    assert_eq!(again.raft_meta().next_table_id, 1502);
    assert_eq!(again.allocate_table_id().unwrap(), TableId(1502));

    // Follower replays replicated v1 log entries identically.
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
    assert_eq!(follower.allocate_table_id().unwrap(), TableId(1501));
    assert_parity(&follower);
}
