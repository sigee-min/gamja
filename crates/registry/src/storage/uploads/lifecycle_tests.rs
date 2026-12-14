use crate::{server::State, storage, upload::*, wire};
use UploadPhase::{Active, Canceled, Complete, Finalizing};
use std::sync::Arc;
use std::sync::atomic::Ordering;

const REPO: &str = "team/lifecycle";
const OWNER: &str = "writer";

fn gateway() -> Arc<State> {
    let mut state = crate::server::test_state();
    state.objects = Arc::new(contracts::test_support::MemObjects::new());
    Arc::new(state)
}

#[test]
fn inline_close_and_replay_cost() {
    let state = gateway();
    let body = b"abc";
    let digest = wire::sha(body);
    let mut times = [std::time::Duration::ZERO; 3];
    for _ in 0..32 {
        let id = create(&state, REPO, OWNER).unwrap().binding.id;
        let start = std::time::Instant::now();
        let (value, rev) = get(&state, REPO, &id, OWNER).unwrap();
        append_inline(&state, &id, value, rev, body, true).unwrap();
        times[0] += start.elapsed();
        for elapsed in &mut times[1..] {
            let start = std::time::Instant::now();
            let result = finish(&state, REPO, &id, OWNER, &digest).unwrap();
            *elapsed += start.elapsed();
            assert_eq!(result.digest.as_deref(), Some(digest.as_str()));
        }
    }
    assert_eq!(state.tables.quota_reads.load(Ordering::Relaxed), 32);
    assert_eq!(state.tables.quota_writes.load(Ordering::Relaxed), 32);
    eprintln!(
        "32 inline/finish/replay {times:?}, quota reads {} writes {}",
        state.tables.quota_reads.load(Ordering::Relaxed),
        state.tables.quota_writes.load(Ordering::Relaxed)
    );
    assert_eq!(state.durable_spool_counters().unwrap(), (0, 0));
}

#[test]
fn frozen_upload_rows() {
    for (phase, bytes) in [
        (
            Active,
            r#"{"id":"u","repo":"r","incarnation":"i","dataset":1,"owner":"w","bytes":3,"parts":1,"phase":"active","expires":42,"digest":null,"cleanup":0,"sha256_state":null}"#,
        ),
        (
            Finalizing,
            r#"{"id":"u","repo":"r","incarnation":"i","dataset":1,"owner":"w","bytes":3,"parts":1,"phase":"finalizing","expires":42,"digest":null,"cleanup":0,"sha256_state":null}"#,
        ),
        (
            Complete,
            r#"{"id":"u","repo":"r","incarnation":"i","dataset":1,"owner":"w","bytes":3,"parts":1,"phase":"complete","expires":42,"digest":"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","generation":"g","cleanup":1,"sha256_state":null}"#,
        ),
        (
            Canceled,
            r#"{"id":"u","repo":"r","incarnation":"i","dataset":1,"owner":"w","bytes":3,"parts":1,"phase":"canceled","expires":42,"digest":null,"cleanup":1,"sha256_state":null}"#,
        ),
    ] {
        let (row, rev) = storage::decode::<Upload>(bytes.as_bytes()).unwrap();
        assert_eq!(row.phase, phase);
        assert_eq!(storage::encoded(&row).unwrap(), bytes.as_bytes());
        assert_eq!(rev, model::ChunkId::from_bytes(bytes.as_bytes()));
    }
}

#[test]
fn invalid_phases_cannot_change_rows_or_release_slots() {
    use contracts::table::TransactWriteAction;
    for phase in [
        None,
        Some(serde_json::json!("ACTIVE")),
        Some(serde_json::json!("unknown")),
        Some(serde_json::json!({"active":null})),
        Some(serde_json::Value::Null),
    ] {
        let state = gateway();
        let value = create(&state, REPO, OWNER).unwrap();
        let id = &value.binding.id;
        let mut raw = serde_json::to_value(&value).unwrap();
        raw.as_object_mut().unwrap().remove("phase");
        if let Some(phase) = phase {
            raw["phase"] = phase;
        }
        let bytes = storage::encoded(&raw).unwrap();
        let k = key(id);
        state
            .tables
            .transact_upload(vec![TransactWriteAction::Put {
                table_id: state.tables.uploads().unwrap(),
                item: super::upload_item(&k, &bytes).unwrap(),
                condition: None,
            }])
            .unwrap();
        assert!(get(&state, REPO, id, OWNER).is_err());
        assert!(finish(&state, REPO, id, OWNER, &wire::sha(b"")).is_err());
        assert!(cancel(&state, REPO, id, OWNER).is_err());
        let (after, rev) = storage::load_upload_kv::<serde_json::Value>(&state, &k)
            .unwrap()
            .unwrap();
        assert_eq!(after, raw);
        assert_eq!(rev, model::ChunkId::from_bytes(&bytes));
        assert_eq!(state.durable_spool_counters().unwrap(), (1, 0));
    }
}

#[test]
fn phase_event_matrix() {
    let mut value = create(&gateway(), REPO, OWNER).unwrap();
    value.digest = Some("d".into());
    for (phase, append, last, close, replay, reset, publish, cancel, retirement) in [
        (
            Active,
            Some(Active),
            Some(Finalizing),
            Some(Close::Begin),
            false,
            None,
            None,
            Canceled,
            None,
        ),
        (
            Finalizing,
            None,
            None,
            Some(Close::Resume),
            false,
            Some(Active),
            Some(Complete),
            Canceled,
            None,
        ),
        (
            Complete,
            None,
            None,
            Some(Close::Replay),
            true,
            None,
            None,
            Complete,
            Some(Terminal::Published),
        ),
        (
            Canceled,
            None,
            None,
            None,
            false,
            None,
            None,
            Canceled,
            Some(Terminal::Private),
        ),
    ] {
        value.phase = phase;
        assert_eq!(phase.append(false).ok(), append);
        assert_eq!(phase.append(true).ok(), last);
        assert_eq!(value.close("d").ok(), close);
        assert_eq!(value.replay("d").is_ok(), replay);
        assert!(value.replay("other").is_err());
        assert_eq!(phase.reset().ok(), reset);
        assert_eq!(phase.publish().ok(), publish);
        assert_eq!(phase.cancel(), cancel);
        assert_eq!(phase.terminal(), retirement);
    }
}

#[test]
fn request_routing_and_failure_precedence() {
    use Admission::{Append, FinishOnly};
    let mut v = create(&gateway(), REPO, OWNER).unwrap();
    v.digest = Some("d".into());
    v.bytes = 7;
    let unknown = (404, "BLOB_UPLOAD_UNKNOWN");
    let size = (413, "SIZE_INVALID");
    let range = (416, "BLOB_UPLOAD_INVALID");
    for (phase, parts, digest, header, len, expected) in [
        (Active, 4095, None, Some("7-7"), Some(1), Ok(Append(1))),
        (Active, 4095, Some("d"), Some("7-7"), None, Ok(Append(1))),
        (Active, 4095, None, None, Some(2), Err(size)),
        (Active, 4096, None, None, None, Ok(Append(0))),
        (Active, 4096, Some("d"), None, Some(0), Ok(Append(0))),
        (Active, 4096, None, None, Some(1), Err(size)),
        (Active, 4096, None, Some("7-7"), None, Err(size)),
        (Active, 4096, None, Some("6-8"), Some(3), Err(range)),
        (Active, 4095, None, Some("7-8"), Some(1), Err(range)),
        (Active, 4095, None, Some("7-6"), None, Err(range)),
        (
            Active,
            4095,
            None,
            Some("0-18446744073709551615"),
            None,
            Err(range),
        ),
        (Finalizing, 1, None, None, Some(0), Err(unknown)),
        (Finalizing, 1, Some("other"), None, None, Ok(FinishOnly)),
        (Finalizing, 1, Some("d"), Some("bad"), Some(1), Err(unknown)),
        (Complete, 1, None, None, None, Err(unknown)),
        (Complete, 1, Some("d"), None, Some(0), Ok(FinishOnly)),
        (Complete, 1, Some("d"), None, Some(1), Err(unknown)),
        (Complete, 1, Some("other"), None, Some(0), Err(unknown)),
        (Canceled, 1, None, None, None, Err(unknown)),
        (Canceled, 1, Some("d"), None, Some(0), Err(unknown)),
    ] {
        v.phase = phase;
        v.parts = parts;
        assert_eq!(
            v.admit(digest, header, len, 4, 8)
                .map_err(|e| (e.status, e.code)),
            expected
        );
    }
    v.phase = Active;
    assert_eq!(
        v.admit(None, None, Some(5), 4, 16).unwrap_err().code,
        "SIZE_INVALID"
    );
    v.bytes = u64::MAX;
    assert_eq!(
        v.admit(None, None, Some(1), 4, u64::MAX).unwrap_err().code,
        "SIZE_INVALID"
    );
}

#[test]
fn empty_digest_reset_resume_and_replay() {
    let state = gateway();
    let id = create(&state, REPO, OWNER).unwrap().binding.id;
    let wrong = wire::sha(b"x");
    let digest = wire::sha(b"");
    let close = |d: &str| finish(&state, REPO, &id, OWNER, d);
    assert_eq!(close(&wrong).err().unwrap().code, "DIGEST_INVALID");
    let (mut row, rev) = get(&state, REPO, &id, OWNER).unwrap();
    assert_eq!(row.phase, Active);
    assert_eq!(state.durable_spool_counters().unwrap(), (1, 0));
    // Process stopped after the close CAS and before creating a blob stage.
    row.phase = Finalizing;
    let pending = storage::put_upload_kv_rev(&state, &key(&id), rev, &row).unwrap();
    *state.tables.after_blob_commit.lock() = Some(Box::new(|| {}));
    let published = close(&digest).unwrap();
    assert!(state.tables.after_blob_commit.lock().is_none());
    assert_eq!(published.phase, Complete);
    assert!(published.generation.is_some());
    let (_, winner) = get(&state, REPO, &id, OWNER).unwrap();
    row.phase = Active;
    assert!(storage::put_upload_kv_rev(&state, &key(&id), pending, &row).is_err());
    assert_eq!(close(&wrong).err().unwrap().code, "BLOB_UPLOAD_UNKNOWN");
    assert_eq!(close(&digest).unwrap().generation, published.generation);
    assert_eq!(get(&state, REPO, &id, OWNER).unwrap().1, winner);
    assert_eq!(state.durable_spool_counters().unwrap(), (0, 0));
}

#[test]
fn private_cancel_is_isolated_and_releases_once() {
    let state = gateway();
    let mut value = create(&state, REPO, OWNER).unwrap();
    let other = create(&state, REPO, OWNER).unwrap();
    let id = &value.binding.id;
    let k = key(id);
    let (_, rev) = get(&state, REPO, id, OWNER).unwrap();
    value.phase = Canceled;
    let unrelated = super::put(&state, "gc/unrelated", &1, None).unwrap();
    assert!(super::decide_upload(&state, &k, rev, &value, vec![unrelated]).is_err());
    assert!(
        storage::load_upload_kv::<u8>(&state, "gc/unrelated")
            .unwrap()
            .is_none()
    );
    assert_eq!(get(&state, REPO, id, OWNER).unwrap().1, rev);
    assert_eq!(state.durable_spool_counters().unwrap(), (2, 0));
    cancel(&state, REPO, id, OWNER).unwrap();
    assert!(storage::terminal_upload_tx(&state, &k, rev, &value).is_err());
    cancel(&state, REPO, id, OWNER).unwrap();
    assert_eq!(state.durable_spool_counters().unwrap(), (1, 0));
    cancel(&state, REPO, &other.binding.id, OWNER).unwrap();
    assert_eq!(state.durable_spool_counters().unwrap(), (0, 0));
}

#[test]
fn stale_append_and_publication_lose_to_retirement() {
    #[derive(Clone, Copy, Debug)]
    enum Race {
        Cancel,
        Expire,
        Recreate,
    }
    for race in [Race::Cancel, Race::Expire, Race::Recreate] {
        for publishing in [false, true] {
            let state = gateway();
            let mut other = crate::server::test_state();
            other.tables = state.tables.clone();
            other.objects = state.objects.clone();
            let other = Arc::new(other);
            let value = create(&state, REPO, OWNER).unwrap();
            let id = value.binding.id.clone();
            let (_, rev) = get(&state, REPO, &id, OWNER).unwrap();
            let hook = if publishing {
                &state.tables.before_blob_commit
            } else {
                &state.tables.before_charge
            };
            let snapshot = value.clone();
            *hook.lock() = Some(Box::new(move || {
                let id = &snapshot.binding.id;
                match race {
                    Race::Cancel => cancel(&other, REPO, id, OWNER).unwrap(),
                    Race::Expire => {
                        let entry = format!("expiry/{:020}/{id}", snapshot.expires);
                        cleanup::expire_at(&other, &entry, snapshot.expires).unwrap();
                    }
                    Race::Recreate => {
                        storage::delete_repo(&other, REPO, true, None, None).unwrap();
                        let new = storage::ensure_repo(&other, REPO).unwrap();
                        assert_ne!(new.incarnation, snapshot.binding.incarnation);
                    }
                }
            }));
            let digest = wire::sha(b"");
            let result = if publishing {
                finish(&state, REPO, &id, OWNER, &digest)
            } else {
                append_inline(&state, &id, value, rev, b"x", false)
            };
            assert!(result.is_err(), "{race:?} publishing={publishing}");
            assert!(hook.lock().is_none());
            assert!(storage::blobs::resolve(&state, REPO, &digest).is_err());
            let stored = storage::load_upload_kv::<Upload>(&state, &key(&id)).unwrap();
            match race {
                Race::Cancel => assert_eq!(stored.unwrap().0.phase, Canceled),
                Race::Expire | Race::Recreate => assert!(stored.is_none()),
            }
            assert!(
                storage::load_upload_kv::<Part>(&state, &part_key(&id, 0))
                    .unwrap()
                    .is_none()
            );
            assert_eq!(state.durable_spool_counters().unwrap(), (0, 0));
        }
    }
}

#[test]
fn cancel_resumes_after_thirty_two_parts() {
    let state = gateway();
    let id = create(&state, REPO, OWNER).unwrap().binding.id;
    for _ in 0..33 {
        let (row, rev) = get(&state, REPO, &id, OWNER).unwrap();
        append_inline(&state, &id, row, rev, b"x", false).unwrap();
    }
    cancel(&state, REPO, &id, OWNER).unwrap();
    let (row, _) = get(&state, REPO, &id, OWNER).unwrap();
    assert_eq!((row.cleanup, row.parts), (32, 33));
    assert_eq!(state.durable_spool_counters().unwrap(), (0, 1));
    cleanup(&state, 1).unwrap();
    let (row, _) = get(&state, REPO, &id, OWNER).unwrap();
    assert_eq!(row.cleanup, 33);
    assert_eq!(state.durable_spool_counters().unwrap(), (0, 0));
    assert!(
        storage::cleanup_page(&state, storage::CleanupQueue::Gc, 1)
            .unwrap()
            .is_empty()
    );
    for i in 0..33 {
        assert!(
            storage::load_upload_kv::<Part>(&state, &part_key(&id, i))
                .unwrap()
                .is_none()
        );
    }
    assert!(
        state
            .objects
            .list_objects(state.config.dataset, "upload-data/", None, 1)
            .unwrap()
            .objects
            .is_empty()
    );
}

#[test]
fn stale_inline_revision_cannot_replace_a_winning_part() {
    let state = gateway();
    let id = create(&state, REPO, OWNER).unwrap().binding.id;
    let (row, rev) = get(&state, REPO, &id, OWNER).unwrap();
    append_inline(&state, &id, row.clone(), rev, b"one", false).unwrap();
    let (_, winner) = get(&state, REPO, &id, OWNER).unwrap();
    assert!(append_inline(&state, &id, row, rev, b"two", true).is_err());
    assert_eq!(get(&state, REPO, &id, OWNER).unwrap().1, winner);
    assert_eq!(state.durable_spool_counters().unwrap(), (1, 3));
    assert_eq!(
        finish(&state, REPO, &id, OWNER, &wire::sha(b"two"))
            .err()
            .unwrap()
            .code,
        "DIGEST_INVALID"
    );
    assert_eq!(get(&state, REPO, &id, OWNER).unwrap().0.phase, Active);
    finish(&state, REPO, &id, OWNER, &wire::sha(b"one")).unwrap();
    assert_eq!(state.durable_spool_counters().unwrap(), (0, 0));
}
