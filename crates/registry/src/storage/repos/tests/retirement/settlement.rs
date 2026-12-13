use super::*;
use model::ObjectCondition;
use storage::{CleanupQueue, quota_stripes};

const REPO: &str = "settlement/app";
const BODY: &[u8] = b"private staging bytes";

#[test]
fn terminal_credits_survive_four_shard_promotion() -> model::Result<()> {
    promotion(CrashCase::Settlement)
}

// Leave the entire fixture on disk. Only the expected key and upload id
// cross the child process boundary, never lease state or a cleanup cursor.
pub(super) fn interrupt(state: Arc<State>, i: usize) -> (String, String) {
    let value = upload::create(&state, REPO, "writer").unwrap();
    let id = value.binding.id.clone();
    let k = upload::key(&id);
    let (_, rev) = storage::load_upload_kv::<Upload>(&state, &k)
        .unwrap()
        .unwrap();
    if i == 0 {
        let nonce = wire::id().unwrap();
        let intent = Intent {
            claimed: false,
            binding: value.binding,
            key: format!("upload-data/{id}/{nonce}"),
            bytes: BODY.len() as u64,
        };
        let address = format!("intent/{:020}/{id}/{nonce}", value.expires);
        storage::put_intent(&state, &address, &intent, value.expires).unwrap();
        return (intent.key, id);
    }
    upload::append_inline(&state, &id, value, rev, BODY, false).unwrap();
    let pk = upload::part_key(&id, 0);
    let (part, part_rev) = storage::load_upload_kv::<upload::Part>(&state, &pk)
        .unwrap()
        .unwrap();
    if i >= 2 {
        let (mut end, rev) = storage::load_upload_kv::<Upload>(&state, &k)
            .unwrap()
            .unwrap();
        end.phase = "canceled".into();
        storage::terminal_upload_tx(&state, &k, rev, &end).unwrap();
        // Replaying the same decision cannot consume another upload's slot.
        assert!(storage::terminal_upload_tx(&state, &k, rev, &end).is_err());
        if i == 3 {
            let info = state
                .objects
                .head_object(state.config.dataset, &part.key)
                .unwrap();
            state
                .objects
                .delete_object(
                    info.dataset_id,
                    &info.key,
                    ObjectCondition::Version(info.version),
                )
                .unwrap();
            // Lose the acknowledgement of the unused balance. Leave the
            // consumed part pending between object removal and byte credit.
            *state.tables.after_credit.lock() = Some(Box::new(|| {}));
            assert!(quota_stripes::drain(&state, &id).is_err());
            assert!(state.tables.after_credit.lock().is_none());
            assert_eq!(
                storage::load_upload_kv::<upload::Part>(&state, &pk)
                    .unwrap()
                    .unwrap()
                    .1,
                part_rev
            );
        }
    }
    (part.key, id)
}

pub(super) fn resume(state: &Arc<State>, i: usize, object: &str, id: &str) {
    assert_eq!(
        state.durable_spool_counters().unwrap(),
        (u64::from(i < 2), BODY.len() as u64)
    );
    assert!(quota_stripes::tracked(state, id, object).unwrap());
    if i == 3 {
        // The part credit itself commits but the worker loses its reply.
        *state.tables.after_credit.lock() = Some(Box::new(|| {}));
    }
    for _ in 0..3 {
        upload::cleanup(state, 16).unwrap();
        assert_eq!(state.durable_spool_counters().unwrap(), (0, 0));
    }
    assert!(state.tables.after_credit.lock().is_none());
    assert!(!quota_stripes::tracked(state, id, object).unwrap());
    assert!(
        storage::load_upload_kv::<upload::Part>(state, &upload::part_key(id, 0))
            .unwrap()
            .is_none()
    );
    for queue in [
        CleanupQueue::Expiry,
        CleanupQueue::Intent,
        CleanupQueue::Gc,
        CleanupQueue::Credit,
    ] {
        assert!(storage::cleanup_page(state, queue, 16).unwrap().is_empty());
    }
    assert!(
        state
            .objects
            .list_objects(state.config.dataset, "upload-data/", None, 16)
            .unwrap()
            .objects
            .is_empty()
    );
    delete_repo(state, REPO, false, None, None).unwrap();
}

pub(super) fn verify_restart(state: &State, shard: &pool::MicroStoreShard) -> model::Result<()> {
    assert_eq!(state.durable_spool_counters().unwrap(), (0, 0));
    let tid = state.tables.uploads()?;
    let snap = shard.snapshot()?;
    let prefix = table::keys::row_prefix(tid)?;
    for row in snap.scan_prefix_iter(&prefix, volume::tree::MAX_SCAN) {
        let (raw, _) = row?;
        let key = table::keys::decode_row_key(tid, &raw)?;
        assert!(
            (0..quota_stripes::QUOTA_STRIPES).any(|s| key == quota_stripes::quota_stripe_key(s)),
            "orphan {key:?}"
        );
    }
    Ok(())
}

#[test]
fn finish_wins_duplicate_cancel_and_lease_takeover() {
    let (a, b) = gateways();
    let a = Arc::new(a);
    let b = Arc::new(b);
    let v = upload::create(&a, REPO, "writer").unwrap();
    let id = v.binding.id.clone();
    let (_, rev) = upload::get(&a, REPO, &id, "writer").unwrap();
    upload::append_inline(&a, &id, v, rev, BODY, true).unwrap();
    let worker = b.clone();
    let other_id = id.clone();
    *a.tables.after_blob_commit.lock() = Some(Box::new(move || {
        quota_stripes::recover(&worker, 8).unwrap();
        for _ in 0..2 {
            assert!(upload::cancel(&worker, REPO, &other_id, "writer").is_err());
        }
    }));
    let digest = wire::sha(BODY);
    let result = upload::finish(&a, REPO, &id, "writer", &digest).unwrap();
    assert_eq!(result.phase, "complete");
    assert_eq!(b.durable_spool_counters().unwrap(), (0, 0));
    blobs::mount(&b, REPO, "mounted/app", &digest).unwrap();
    delete_repo(&b, REPO, true, None, None).unwrap();
    let replacement = create_repo(&b, REPO, ImageTagMutability::Immutable).unwrap();
    upload::cleanup(&a, 16).unwrap();
    assert_eq!(ensure_repo(&a, REPO).unwrap(), replacement);
    let source = blobs::resolve(&b, "mounted/app", &digest).unwrap();
    let mut out = Vec::new();
    source
        .open(&b)
        .unwrap()
        .body
        .copy(0, BODY.len() as u64, &mut out)
        .unwrap();
    assert_eq!(out, BODY);
}

#[test]
fn hot_stripe_grant_throughput_and_stale_spend() {
    use std::sync::atomic::Ordering;
    let (mut a, mut b) = gateways();
    // Exactly one active byte stripe. The previous min(4 MiB, cap/8)
    // lease needed one debit for 32 x 64 bytes at a 64 KiB cap.
    a.config.max_spool_bytes = 65536;
    b.config.max_spool_bytes = a.config.max_spool_bytes;
    let a = Arc::new(a);
    let b = Arc::new(b);
    let v = upload::create(&a, REPO, "writer").unwrap();
    let id = v.binding.id.clone();
    let append = || {
        let (v, rev) = upload::get(&a, REPO, &id, "writer").unwrap();
        upload::append_inline(&a, &id, v, rev, &[1; 64], false).unwrap();
    };
    for _ in 0..32 {
        append();
    }
    let debits = a.tables.quota_writes.load(Ordering::Relaxed);
    assert_eq!(debits, 1);
    assert_eq!(32 * 64 / debits, 2048);
    append();
    // The second worker drains the lease after the first worker has
    // prepared a spend. Its old revision must lose and require a fresh debit.
    let other = b.clone();
    *a.tables.before_charge.lock() = Some(Box::new(move || {
        quota_stripes::recover(&other, 8).unwrap();
    }));
    append();
    assert_eq!(a.tables.quota_writes.load(Ordering::Relaxed), 3);
    assert_eq!(b.durable_spool_counters().unwrap(), (1, 34 * 64));
    for _ in 0..2 {
        upload::cancel(&b, REPO, &id, "writer").unwrap();
    }
    assert_eq!(a.durable_spool_counters().unwrap(), (0, 0));
}

#[test]
fn full_capacity_split_is_atomic_and_reusable() {
    let (mut a, _) = gateways();
    a.config.max_spool_bytes = 4 * 1024 * 1024;
    let a = Arc::new(a);
    let value = upload::create(&a, REPO, "writer").unwrap();
    let id = &value.binding.id;
    for _ in 0..2 {
        let nonce = wire::id().unwrap();
        let intent = Intent {
            binding: value.binding.clone(),
            claimed: false,
            bytes: a.config.max_spool_bytes,
            key: format!("upload-data/{id}/{nonce}"),
        };
        let address = format!("intent/{:020}/{id}/{nonce}", value.expires);
        let rev = storage::put_intent(&a, &address, &intent, value.expires).unwrap();
        assert_eq!(a.durable_spool_counters().unwrap(), (1, intent.bytes));
        upload::cleanup_intent(&a, &address, &intent, rev).unwrap();
        assert_eq!(a.durable_spool_counters().unwrap(), (1, 0));
    }
}
