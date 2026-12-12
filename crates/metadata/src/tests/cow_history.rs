use super::*;
use crate::{
    NativeCommit,
    cow::{arm_next_history_stage_failure, disarm_history_stage_failure},
};
use contracts::branch_cow::{
    BRANCH_HIST_PREFIX, BRANCH_MAIN_LAST_GEN, BRANCH_PIN_PREFIX, HIST_GEN, HistoryChangeKind,
    branch_hist_gen_key, branch_obj_key,
};
use std::thread;

fn seed_branch_pin(store: &MetadataStore, generation: u64, branch_id: &str) {
    let mut key = Vec::new();
    key.extend_from_slice(BRANCH_PIN_PREFIX);
    key.extend_from_slice(&generation.to_be_bytes());
    key.push(b'/');
    key.extend_from_slice(branch_id.as_bytes());
    store
        .database
        .raw_store()
        .commit_kv_ops(
            &[volume::KvOp::Put(&key, b"pin")],
            std::time::Duration::from_secs(5),
        )
        .expect("seed branch pin");
}

fn hist_entries_for_object(store: &MetadataStore, ds: DatasetId, key: &str) -> Vec<(u64, Vec<u8>)> {
    let obj_key = branch_obj_key(ds, key).unwrap();
    let mut prefix = Vec::with_capacity(BRANCH_HIST_PREFIX.len() + obj_key.len() + 1);
    prefix.extend_from_slice(BRANCH_HIST_PREFIX);
    prefix.extend_from_slice(&obj_key);
    prefix.push(0);

    let snap = store.database.raw_store().snapshot().unwrap();
    let mut out = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(&prefix, cursor.as_deref(), 128).unwrap();
        for (k, v) in &page.entries {
            if k.len() == prefix.len() + 8 {
                let mut g = [0u8; 8];
                g.copy_from_slice(&k[prefix.len()..]);
                out.push((u64::from_be_bytes(g), v.clone()));
            }
        }
        let Some(next) = page.next_cursor.clone() else {
            break;
        };
        cursor = Some(next);
    }
    out
}

fn assert_no_history(store: &MetadataStore) -> Result<()> {
    let snap = store.database.raw_store().snapshot()?;
    assert!(
        snap.scan_prefix(BRANCH_HIST_PREFIX, None, 1)?
            .entries
            .is_empty()
    );
    assert!(snap.scan_prefix(HIST_GEN, None, 1)?.entries.is_empty());
    assert!(snap.get(BRANCH_MAIN_LAST_GEN)?.is_none());
    Ok(())
}

fn pub_req(ds: u64, key: &str, tag: &[u8]) -> PublicationRequest {
    PublicationRequest {
        dataset_id: DatasetId(ds),
        key: key.into(),
        request_id: ChunkId::from_bytes(tag),
        signature: ChunkId::from_bytes(b"cow-pub-sig"),
        condition: ObjectCondition::Any,
        application_metadata: Vec::new(),
    }
}

#[test]
fn cow_history_failure_at_publication_boundary_aborts_atomically() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cow-atomic.img");
    let store = create_store(&path)?;
    let owner = store.database.raw_store().id();
    let ds = DatasetId(10);

    // Seed initial live objects `k1` and `k2` via `reserve_publication` + `commit_publication`
    // so `OP_COUNTERS` stays consistent across `commit_object` and `commit_publication`.
    let seed_obj = |key: &str, tag: &[u8], body: &[u8]| -> Result<CommittedObject> {
        let p = pub_req(10, key, tag);
        let up = store.reserve_publication(&p)?;
        Ok(store.commit_publication(&p, &up, &rcpt(&up, body))?.object)
    };
    let orig_k1 = seed_obj("k1", b"seed-k1", b"v1-initial")?;
    let orig_k2 = seed_obj("k2", b"seed-k2", b"v2-initial")?;

    // Activate a branch pin so every subsequent mutation must stage COW history atomically.
    seed_branch_pin(&store, 1, "snap-atomic");

    // 1. `commit_object` overwrite fails at history boundary -> main unchanged, 0 history written.
    let u3_preq = pub_req(10, "k1", b"u3-commit-obj");
    let u3_base = store.reserve_publication(&u3_preq)?;
    let u3 = UploadRequest {
        expected_generation: orig_k1.generation,
        ..u3_base
    };
    let r_overwrite = rcpt(&u3, b"v1-overwrite");
    arm_next_history_stage_failure();
    let err = store
        .commit_object(&u3, &r_overwrite, ObjectCondition::Any, &[])
        .expect_err("injected history failure must abort commit_object");
    disarm_history_stage_failure();
    assert!(matches!(err, Error::Io(_)));
    assert_eq!(store.head(ds, "k1")?, orig_k1);
    assert_no_history(&store)?;

    // 2. `commit_publication` (idempotent publication) fails at history boundary -> main unchanged & op not committed.
    let preq = pub_req(10, "k1", b"pub-req-1");
    let reserved = store.reserve_publication(&preq)?;
    let r_pub = rcpt(&reserved, b"v1-idempotent-pub");
    arm_next_history_stage_failure();
    let err = store
        .commit_publication(&preq, &reserved, &r_pub)
        .expect_err("injected history failure must abort commit_publication");
    disarm_history_stage_failure();
    assert!(matches!(err, Error::Io(_)));
    assert_eq!(store.head(ds, "k1")?, orig_k1);
    assert_eq!(
        store.decision(ds, reserved.operation_id)?,
        OperationDecision::Pending(reserved.clone())
    );
    assert_no_history(&store)?;

    // 3. `commit_native_object` fails at history boundary -> main unchanged.
    let r_native = PreparedReceipt {
        dataset_id: ds,
        operation_id: OperationId(999),
        content_hash: ChunkId::from_bytes(b"v1-native-overwrite"),
        logical_bytes: b"v1-native-overwrite".len() as u64,
    };
    arm_next_history_stage_failure();
    let err = match store.commit_native_object(owner, ds, "k1", ObjectCondition::Any, &[], |_| {
        Ok(r_native.clone())
    }) {
        Err(e) => e,
        Ok(_) => panic!("injected history failure must abort commit_native_object"),
    };
    disarm_history_stage_failure();
    assert!(matches!(err, Error::Io(_)));
    assert_eq!(store.head(ds, "k1")?, orig_k1);
    assert_no_history(&store)?;

    // 4. `delete_object` fails at history boundary -> main unchanged.
    arm_next_history_stage_failure();
    let err = store
        .delete_object(ds, "k1", ObjectCondition::Any)
        .expect_err("injected history failure must abort delete_object");
    disarm_history_stage_failure();
    assert!(matches!(err, Error::Io(_)));
    assert_eq!(store.head(ds, "k1")?, orig_k1);
    assert_no_history(&store)?;

    // 5. `rename_object` fails at history boundary -> neither source nor destination mutated.
    arm_next_history_stage_failure();
    let err = store
        .rename_object(ds, "k1", "k2")
        .expect_err("injected history failure must abort rename_object");
    disarm_history_stage_failure();
    assert!(matches!(err, Error::Io(_)));
    assert_eq!(store.head(ds, "k1")?, orig_k1);
    assert_eq!(store.head(ds, "k2")?, orig_k2);
    assert_no_history(&store)?;

    // After disarm, commit succeeds and records exact pre-image atomically.
    let committed = store.commit_publication(&preq, &reserved, &r_pub)?.object;
    assert_eq!(committed.receipt.content_hash, r_pub.content_hash);
    assert_eq!(hist_entries_for_object(&store, ds, "k1").len(), 1);
    // Replaying the same idempotent publication must NOT append a second history entry.
    let replayed = store.commit_publication(&preq, &reserved, &r_pub)?;
    assert_eq!(replayed.mutation, ObjectMutation::Replayed);
    assert_eq!(hist_entries_for_object(&store, ds, "k1").len(), 1);
    Ok(())
}

#[test]
fn cow_history_delete_and_rename_preserve_exact_preimages() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cow-del-ren.img");
    let store = create_store(&path)?;
    let ds = DatasetId(11);

    let u_src = req(11, 1, "src", 0);
    let u_dst = req(11, 2, "dst", 0);
    store.begin_upload(&u_src)?;
    store.begin_upload(&u_dst)?;
    store.commit_object(
        &u_src,
        &rcpt(&u_src, b"src-bytes"),
        ObjectCondition::Any,
        &[],
    )?;
    store.commit_object(
        &u_dst,
        &rcpt(&u_dst, b"dst-bytes"),
        ObjectCondition::Any,
        &[],
    )?;
    seed_branch_pin(&store, 1, "snap-del-ren");

    // Rename `src` over existing `dst` must record pre-images for BOTH `src` and `dst` at the same write_gen.
    store.rename_object(ds, "src", "dst")?;
    let src_hist = hist_entries_for_object(&store, ds, "src");
    let dst_hist = hist_entries_for_object(&store, ds, "dst");
    assert_eq!(src_hist.len(), 1);
    assert_eq!(dst_hist.len(), 1);
    assert_eq!(
        src_hist[0].0, dst_hist[0].0,
        "rename must record source and destination pre-images at the same write_gen"
    );

    // Rename `dst` onto a brand-new key `fresh` must record a deleted-object pre-image tombstone for `fresh`.
    store.rename_object(ds, "dst", "fresh")?;
    let fresh_hist = hist_entries_for_object(&store, ds, "fresh");
    assert_eq!(fresh_hist.len(), 1);
    let mut expected_absent = vec![1u8];
    expected_absent.extend_from_slice(&contracts::branch_cow::encode_deleted_object_entry());
    assert_eq!(
        fresh_hist[0].1, expected_absent,
        "absent pre-image tombstone"
    );

    // Delete `fresh` must record `fresh`'s live pre-image.
    store.delete_object(ds, "fresh", ObjectCondition::Any)?;
    let fresh_hist_after = hist_entries_for_object(&store, ds, "fresh");
    assert_eq!(fresh_hist_after.len(), 2);
    assert!(
        fresh_hist_after[1].1.len() > 1,
        "delete pre-image must contain the previous committed object receipt"
    );
    drop(store);

    // Reopen the durable store and verify both change kinds against their pre-image generations.
    let reopened = open_store(&path)?;
    let snap = reopened.database.raw_store().snapshot()?;
    let expected = [
        ("src", src_hist[0].0, HistoryChangeKind::Delete),
        ("dst", dst_hist[0].0, HistoryChangeKind::Put),
        ("dst", fresh_hist[0].0, HistoryChangeKind::Delete),
        ("fresh", fresh_hist[0].0, HistoryChangeKind::Put),
        ("fresh", fresh_hist_after[1].0, HistoryChangeKind::Delete),
    ];
    for (key, generation, kind) in expected {
        let gen_key = branch_hist_gen_key(generation, &branch_obj_key(ds, key)?)?;
        assert_eq!(
            snap.get(&gen_key)?.as_deref(),
            Some(kind.encode().as_slice())
        );
    }
    assert_eq!(
        snap.scan_prefix(HIST_GEN, None, 10)?.entries.len(),
        expected.len()
    );
    assert_eq!(
        snap.scan_prefix(BRANCH_HIST_PREFIX, None, 10)?
            .entries
            .len(),
        expected.len()
    );
    assert!(matches!(reopened.head(ds, "fresh"), Err(Error::NotFound)));
    Ok(())
}

#[test]
fn cow_history_concurrent_writers_preserve_every_committed_preimage() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cow-concurrent.img");
    let store = Arc::new(create_store(&path)?);
    let owner = store.database.raw_store().id();
    let ds = DatasetId(12);

    let p0 = pub_req(12, "hot", b"seed-hot");
    let u0 = store.reserve_publication(&p0)?;
    store.commit_publication(&p0, &u0, &rcpt(&u0, b"v0-seed"))?;
    seed_branch_pin(&store, 1, "snap-concurrent");

    let threads = 4usize;
    let writes_per_thread = 6usize;
    let barrier = Arc::new(std::sync::Barrier::new(threads));
    let mut handles = Vec::new();
    for tid in 0..threads {
        let s = Arc::clone(&store);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for step in 0..writes_per_thread {
                let op_id = 1_000_000 + ((tid * 100) + step + 1) as u128;
                let payload = format!("writer-{tid}-step-{step}");
                if step % 2 == 0 {
                    let mut attempt = 0usize;
                    loop {
                        let preq =
                            pub_req(12, "hot", format!("t{tid}-s{step}-a{attempt}").as_bytes());
                        let reserved = s.reserve_publication(&preq).unwrap();
                        let r = rcpt(&reserved, payload.as_bytes());
                        match s.commit_publication(&preq, &reserved, &r) {
                            Ok(_) => break,
                            Err(Error::Conflict(_)) => {
                                attempt += 1;
                                continue;
                            }
                            Err(e) => panic!("unexpected commit_publication error: {e}"),
                        }
                    }
                } else {
                    let u = req(12, op_id, "hot", 0);
                    let r = rcpt(&u, payload.as_bytes());
                    let NativeCommit::Published(_) = s
                        .commit_native_object(owner, ds, "hot", ObjectCondition::Any, &[], |_| {
                            Ok(r.clone())
                        })
                        .unwrap()
                    else {
                        panic!("expected NativeCommit::Published for fresh op_id");
                    };
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let total_writes = threads * writes_per_thread;
    let hist = hist_entries_for_object(&store, ds, "hot");
    assert_eq!(
        hist.len(),
        total_writes,
        "every serialized overwrite must record exactly one distinct history entry"
    );
    for pair in hist.windows(2) {
        assert!(pair[0].0 < pair[1].0);
        assert!(pair[0].1.len() > 1 && pair[1].1.len() > 1);
    }
    Ok(())
}
