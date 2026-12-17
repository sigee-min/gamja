use std::{
    collections::BTreeMap,
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    },
};

use contracts::{
    ObjectService,
    table::{AttributeValue, MAX_TRANSACT_WRITE_ITEMS, PlatformTableClient, TransactWriteAction},
    test_support::MemTable,
};
use model::{DatasetId, Error, ObjectCondition, Result};
use s3s::S3ErrorCode;

use super::{
    quota::{
        reap_upload_with_tx_limit, recover_charge_reservation_at, recover_intent_with_tx_limit,
    },
    quota_stripes::charge_with_tx_limit,
    records::*,
    session::{cleanup_state_at, reconcile_durable_quota},
    *,
};
use crate::{
    Config, Gateway, PersistentState,
    test_support::{StaticBucketDirectory, in_memory_persistent_state},
};

/// TablePort wrapper that asserts `items.len() <= max_tx_items` on every
/// `transact_write` and simulates an abrupt process crash once `fail_from_tx`
/// transactions have been committed (failing all subsequent writes).
struct CommitPause {
    commit: usize,
    reached: Arc<Barrier>,
    resume: Arc<Barrier>,
}

struct CrashInjectTable {
    inner: Arc<MemTable>,
    max_tx_items: usize,
    committed_txs: AtomicUsize,
    fail_from_tx: AtomicUsize,
    pause_on_commit: parking_lot::Mutex<Option<CommitPause>>,
    pause_on_batch_get: parking_lot::Mutex<Option<(Arc<Barrier>, Arc<Barrier>)>>,
    batch_get_limit: AtomicUsize,
}

impl CrashInjectTable {
    fn new(inner: Arc<MemTable>, max_tx_items: usize, fail_from_tx: usize) -> Arc<Self> {
        Arc::new(Self {
            inner,
            max_tx_items,
            committed_txs: AtomicUsize::new(0),
            fail_from_tx: AtomicUsize::new(fail_from_tx),
            pause_on_commit: parking_lot::Mutex::new(None),
            pause_on_batch_get: parking_lot::Mutex::new(None),
            batch_get_limit: AtomicUsize::new(usize::MAX),
        })
    }

    fn set_batch_get_limit(&self, limit: usize) {
        self.batch_get_limit.store(limit, Ordering::SeqCst);
    }

    fn committed(&self) -> usize {
        self.committed_txs.load(Ordering::SeqCst)
    }

    fn disarm(&self) {
        self.fail_from_tx.store(usize::MAX, Ordering::SeqCst);
    }

    fn pause_after_commit(&self, commit_num: usize, reached: Arc<Barrier>, resume: Arc<Barrier>) {
        *self.pause_on_commit.lock() = Some(CommitPause {
            commit: commit_num,
            reached,
            resume,
        });
    }

    fn pause_after_next_batch_get(&self, reached: Arc<Barrier>, resume: Arc<Barrier>) {
        *self.pause_on_batch_get.lock() = Some((reached, resume));
    }

    fn into_client(self: &Arc<Self>) -> PlatformTableClient {
        let s_bg = Arc::clone(self);
        let s_tx = Arc::clone(self);
        contracts::test_support::HookedTable::new(self.inner.clone())
            .on_batch_get(move |port, req| {
                let limit = s_bg.batch_get_limit.load(Ordering::SeqCst);
                let resp = if limit == usize::MAX {
                    port.batch_get(req)?
                } else {
                    let mut partial_req = req.clone();
                    let mut deferred = Vec::with_capacity(partial_req.tables.len());
                    for entry in &mut partial_req.tables {
                        let split = limit.min(entry.keys.len());
                        deferred.push(entry.keys.split_off(split));
                    }
                    let mut resp = port.batch_get(&partial_req)?;
                    for (table, unprocessed) in resp.tables.iter_mut().zip(deferred) {
                        table.unprocessed_keys.extend(unprocessed);
                    }
                    resp
                };
                let pause = s_bg.pause_on_batch_get.lock().take();
                if let Some((reached, resume)) = pause {
                    reached.wait();
                    resume.wait();
                }
                Ok(resp)
            })
            .on_transact_write(move |port, req| {
                assert!(
                    req.items.len() <= s_tx.max_tx_items,
                    "transact_write exceeded tx item budget: {} > {}",
                    req.items.len(),
                    s_tx.max_tx_items
                );
                let cur = s_tx.committed_txs.load(Ordering::SeqCst);
                if cur >= s_tx.fail_from_tx.load(Ordering::SeqCst) {
                    return Err(Error::backend_message("simulated crash"));
                }
                let resp = port.transact_write(req)?;
                let committed = s_tx.committed_txs.fetch_add(1, Ordering::SeqCst) + 1;
                let pause = {
                    let mut guard = s_tx.pause_on_commit.lock();
                    if guard.as_ref().is_some_and(|p| p.commit == committed) {
                        guard.take()
                    } else {
                        None
                    }
                };
                if let Some(pause) = pause {
                    pause.reached.wait();
                    pause.resume.wait();
                }
                Ok(resp)
            })
            .platform_client(Arc::clone(&self.inner))
    }
}

fn build_gateway_with_directory(
    table: Arc<CrashInjectTable>,
    parts: Arc<dyn ObjectService>,
    directory: Arc<dyn contracts::containers::Directory>,
    max_spool_bytes: u64,
    max_uploads: usize,
) -> Gateway {
    let persistent = PersistentState {
        tables: table.into_client(),
        parts: parts.clone(),
    };
    let mut cfg = Config::new(persistent, directory);
    cfg.limits.max_spool_bytes = max_spool_bytes;
    cfg.limits.max_object_bytes = cfg.limits.max_object_bytes.min(max_spool_bytes);
    cfg.multipart.max_multipart_uploads = max_uploads;
    Gateway::build(parts, cfg, true).unwrap()
}

fn build_gateway(
    table: Arc<CrashInjectTable>,
    parts: Arc<dyn ObjectService>,
    max_spool_bytes: u64,
    max_uploads: usize,
) -> Gateway {
    build_gateway_with_directory(
        table,
        parts,
        StaticBucketDirectory::new([("bucket", DatasetId(1))]),
        max_spool_bytes,
        max_uploads,
    )
}

fn seed_stripes(state: &crate::server::State, entries: &[(usize, u64, u64)]) {
    let mut actions = Vec::new();
    for &(stripe, slots, bytes) in entries {
        let mut item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(quota_stripe_pk(stripe))),
            ("sk".to_owned(), AttributeValue::S(QUOTA_SK.to_owned())),
            ("slots".to_owned(), AttributeValue::N(slots.to_string())),
            ("bytes".to_owned(), AttributeValue::N(bytes.to_string())),
        ]);
        if slots == 0 {
            item.remove("slots");
        }
        actions.push(TransactWriteAction::Put {
            table_id: state.s3_tables.multipart,
            item,
            condition: None,
        });
    }
    transact(state, actions).unwrap();
}

fn hex_id(n: u128) -> String {
    format!("{n:032x}")
}

fn sample_upload(id: &str, phase: Phase, inflight: Option<String>) -> Upload {
    Upload {
        id: id.to_owned(),
        web: None,
        dataset: 1,
        sequence: 1,
        session: Session {
            version: 1,
            bucket: "bucket".to_owned(),
            key: format!("key-{id}"),
            owner: "owner".to_owned(),
            created: 1_700_000_000,
            touched: 1_700_000_000,
            metadata: contracts::object_meta::ObjectMeta {
                version: contracts::object_meta::S3_METADATA_VERSION,
                etag: String::new(),
                content_type: "application/octet-stream".to_owned(),
                content_encoding: None,
                metadata: BTreeMap::new(),
                modified: 1_700_000_000,
                sse_kms: None,
                checksums: Default::default(),
            },
            completed: None,
            checksum_algorithm: None,
            branch: None,
        },
        phase,
        inflight,
        refunded: RefundProgress::default(),
    }
}

fn sample_part(number: i32, data: &str, bytes: u64) -> PartRecord {
    PartRecord {
        dataset: 1,
        part: StoredPart {
            version: 1,
            number,
            data: data.to_owned(),
            bytes,
            etag: "0123456789abcdef0123456789abcdef".to_owned(),
            modified: 1_700_000_000,
            checksums: BTreeMap::new(),
        },
        refunded: RefundProgress::default(),
    }
}

fn persist_upload_and_gc(state: &crate::server::State, upload: &Upload, with_gc: bool) {
    let ttl = upload_ttl_secs(upload, state);
    let (u_item, _) = build_upload_item(upload, ttl).unwrap();
    let (ttl_item, _) =
        build_multipart_item(MP_PK_TTL, &ttl_sk(upload), upload.id.as_bytes(), Some(ttl)).unwrap();
    let mut actions = vec![
        TransactWriteAction::Put {
            table_id: state.s3_tables.uploads,
            item: u_item,
            condition: None,
        },
        TransactWriteAction::Put {
            table_id: state.s3_tables.multipart,
            item: ttl_item,
            condition: None,
        },
    ];
    if with_gc {
        let (gc_item, _) =
            build_multipart_item(MP_PK_GC, &upload.id, upload.id.as_bytes(), None).unwrap();
        actions.push(TransactWriteAction::Put {
            table_id: state.s3_tables.multipart,
            item: gc_item,
            condition: None,
        });
    }
    transact(state, actions).unwrap();
}

fn persist_part(state: &crate::server::State, upload: &Upload, part: &PartRecord) {
    let ttl = upload_ttl_secs(upload, state);
    let (item, _) = build_part_item(&upload.id, part, ttl).unwrap();
    transact(
        state,
        vec![TransactWriteAction::Put {
            table_id: state.s3_tables.parts,
            item,
            condition: None,
        }],
    )
    .unwrap();
    state
        .config
        .multipart
        .persistent_state
        .parts
        .put_object_bytes(
            DatasetId(1),
            &data_key(&upload.id, &part.part.data),
            b"x",
            ObjectCondition::Any,
            &[],
        )
        .unwrap();
}

fn persist_intent(state: &crate::server::State, upload: &Upload, intent: &Intent) {
    let ttl = upload_ttl_secs(upload, state);
    let sk = intent_sk(&intent.upload, &intent.id);
    let (item, _) =
        build_multipart_item(MP_PK_INTENT, &sk, &encode(intent).unwrap(), Some(ttl)).unwrap();
    transact(
        state,
        vec![TransactWriteAction::Put {
            table_id: state.s3_tables.multipart,
            item,
            condition: None,
        }],
    )
    .unwrap();
}

#[test]
fn multi_chunk_part_refund_crash_recovery_exact_once_and_unrelated_upload_preserved() {
    let mem = Arc::new(MemTable::new());
    let parts = in_memory_persistent_state().parts;
    let max_tx = 4;
    let max_spool_bytes = 64 * 1024 * 64; // 4 MiB across 64 stripes (64 KiB/stripe)

    // Unrelated active upload A: 1 slot, SESSION_CHARGE + 10_000 bytes.
    let unrelated_slots = 1u64;
    let unrelated_bytes = SESSION_CHARGE + 10_000;
    // Aborting upload B: 1 slot, SESSION_CHARGE + 1 part of 320_000 bytes (+ PART_CHARGE).
    let part_bytes = 320_000u64;
    let part_refund = part_bytes + PART_CHARGE; // 324_096 bytes
    let total_initial_bytes = unrelated_bytes + SESSION_CHARGE + part_refund;

    // Spread total_initial_bytes across 16 stripes so refunding part_refund spans >= 11 stripes
    // (>= 4 transactions when max_tx_items == 4).
    let setup_table = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let setup_gw = build_gateway(setup_table, parts.clone(), max_spool_bytes, 16);
    let per_stripe = total_initial_bytes / 16;
    let rem = total_initial_bytes % 16;
    let mut stripe_entries = Vec::new();
    for s in 0..16 {
        let b = per_stripe + u64::from((s as u64) < rem);
        let sl = u64::from(s < 2); // 2 total slots (upload A + upload B)
        stripe_entries.push((s, sl, b));
    }
    seed_stripes(&setup_gw.state, &stripe_entries);

    let id_a = hex_id(0xa1);
    let id_b = hex_id(0xb1);
    let data_b = hex_id(0xd1);
    let upload_a = sample_upload(&id_a, Phase::Open, None);
    let upload_b = sample_upload(&id_b, Phase::Aborting, None);
    persist_upload_and_gc(&setup_gw.state, &upload_a, false);
    persist_upload_and_gc(&setup_gw.state, &upload_b, true);
    let part_b = sample_part(1, &data_b, part_bytes);
    persist_part(&setup_gw.state, &upload_b, &part_b);
    drop(setup_gw);

    // Crash 1: allow ONLY 1 transaction commit (chunk 1 of part refund), then crash!
    let crash1_table = CrashInjectTable::new(mem.clone(), max_tx, 1);
    let gw1 = build_gateway(crash1_table.clone(), parts.clone(), max_spool_bytes, 16);
    let mut rem_budget = 16;
    let err1 = reap_upload_with_tx_limit(&gw1.state, &id_b, &mut rem_budget, max_tx)
        .expect_err("crash after chunk 1 must return error");
    assert_eq!(crash1_table.committed(), 1);
    assert_eq!(err1.code(), &S3ErrorCode::InternalError);

    // Verify durable checkpoint: PartRecord still exists with exact drained_chunk_1 progress.
    let loaded_part = load_part_by_number(&gw1.state, &id_b, 1)
        .unwrap()
        .expect("part record must survive intermediate crash");
    let drained_1 = loaded_part.value.refunded.bytes;
    assert!(drained_1 > 0 && drained_1 < part_refund);
    let (slots_after_c1, bytes_after_c1) = read_quota(&gw1.state.s3_tables).unwrap();
    assert_eq!(slots_after_c1, unrelated_slots + 1);
    assert_eq!(bytes_after_c1, total_initial_bytes - drained_1);
    drop(gw1);

    // Restart process #2 and crash AGAIN after 1 more intermediate chunk!
    let crash2_table = CrashInjectTable::new(mem.clone(), max_tx, 1);
    let gw2 = build_gateway(crash2_table.clone(), parts.clone(), max_spool_bytes, 16);
    assert_eq!(gw2.state.quota.used(), total_initial_bytes - drained_1);
    let mut rem_budget = 16;
    let err2 = reap_upload_with_tx_limit(&gw2.state, &id_b, &mut rem_budget, max_tx)
        .expect_err("crash after chunk 2 must return error");
    assert_eq!(crash2_table.committed(), 1);
    assert_eq!(err2.code(), &S3ErrorCode::InternalError);

    let loaded_part2 = load_part_by_number(&gw2.state, &id_b, 1)
        .unwrap()
        .expect("part record must survive second intermediate crash");
    let drained_2 = loaded_part2.value.refunded.bytes;
    assert!(drained_2 > drained_1 && drained_2 < part_refund);
    let (slots_after_c2, bytes_after_c2) = read_quota(&gw2.state.s3_tables).unwrap();
    assert_eq!(slots_after_c2, unrelated_slots + 1);
    assert_eq!(bytes_after_c2, total_initial_bytes - drained_2);
    drop(gw2);

    // Restart process #3 with healthy table and complete recovery.
    let healthy_table = CrashInjectTable::new(mem.clone(), max_tx, usize::MAX);
    let gw3 = build_gateway(healthy_table, parts.clone(), max_spool_bytes, 16);
    assert_eq!(gw3.state.quota.used(), total_initial_bytes - drained_2);
    let mut rem_budget = 16;
    assert!(reap_upload_with_tx_limit(&gw3.state, &id_b, &mut rem_budget, max_tx).unwrap());

    // Exact zero residual for upload B, unrelated upload A completely intact.
    assert!(load_part_by_number(&gw3.state, &id_b, 1).unwrap().is_none());
    assert!(load_upload_raw(&gw3.state, &id_b).unwrap().is_none());
    assert!(load_upload_raw(&gw3.state, &id_a).unwrap().is_some());
    assert_eq!(
        read_quota(&gw3.state.s3_tables).unwrap(),
        (unrelated_slots, unrelated_bytes)
    );
    assert_eq!(gw3.state.quota.used(), unrelated_bytes);

    // Post-recovery quota admission strictly enforces max_spool_bytes.
    let remaining_spool = max_spool_bytes - unrelated_bytes;
    let over_limit = charge_with_tx_limit(
        &gw3.state,
        0,
        remaining_spool + 1,
        Vec::new(),
        MAX_TRANSACT_WRITE_ITEMS,
    )
    .expect_err("charge exceeding max_spool_bytes must fail with SlowDown");
    assert_eq!(over_limit.code(), &S3ErrorCode::SlowDown);

    // Charging exact remaining_spool succeeds cleanly (even across many chunks!).
    charge_with_tx_limit(&gw3.state, 0, remaining_spool, Vec::new(), max_tx)
        .expect("charge up to exact max_spool_bytes must succeed");
    assert_eq!(
        read_quota(&gw3.state.s3_tables).unwrap(),
        (unrelated_slots, max_spool_bytes)
    );
}

#[test]
fn multi_chunk_intent_refund_crash_recovery_unpublished_published_and_zero_charge() {
    let mem = Arc::new(MemTable::new());
    let parts = in_memory_persistent_state().parts;
    let max_tx = 4;
    let max_spool_bytes = 64 * 1024 * 64;

    let unrelated_slots = 1u64;
    let unrelated_bytes = SESSION_CHARGE + 8_192;
    let intent_charge = 180_000 + PART_CHARGE; // 184_096 bytes
    let total_initial_bytes = unrelated_bytes + SESSION_CHARGE + intent_charge;

    // 1. Unpublished intent multi-chunk crash recovery.
    let setup_table = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let setup_gw = build_gateway(setup_table, parts.clone(), max_spool_bytes, 16);
    let per_stripe = total_initial_bytes / 10;
    let rem = total_initial_bytes % 10;
    let stripe_entries: Vec<_> = (0..10)
        .map(|s| {
            (
                s,
                u64::from(s < 2),
                per_stripe + u64::from((s as u64) < rem),
            )
        })
        .collect();
    seed_stripes(&setup_gw.state, &stripe_entries);

    let id_u = hex_id(0xc1);
    let int_1 = hex_id(0xe1);
    let int_zero = hex_id(0xe2);
    let int_pub = hex_id(0xe3);
    let upload_u = sample_upload(&id_u, Phase::Open, Some(int_1.clone()));
    persist_upload_and_gc(&setup_gw.state, &upload_u, false);
    let intent_unpub = Intent {
        id: int_1.clone(),
        upload: id_u.clone(),
        part: 1,
        dataset: 1,
        new_data: hex_id(0xf1),
        new_charge: intent_charge,
        old_data: None,
        old_charge: 0,
        published: false,
        refunded: RefundProgress::default(),
    };
    persist_intent(&setup_gw.state, &upload_u, &intent_unpub);
    let sk_unpub = intent_sk(&id_u, &int_1);
    drop(setup_gw);

    // Crash after chunk 1 of unpublished intent recovery.
    let crash_table = CrashInjectTable::new(mem.clone(), max_tx, 1);
    let gw_crash = build_gateway(crash_table.clone(), parts.clone(), max_spool_bytes, 16);
    assert!(recover_intent_with_tx_limit(&gw_crash.state, &sk_unpub, max_tx).is_err());
    assert_eq!(crash_table.committed(), 1);

    let partial_intent = load_intent(&gw_crash.state, &sk_unpub)
        .unwrap()
        .expect("unpublished intent must remain until final tx");
    assert!(partial_intent.value.refunded.bytes > 0);
    assert!(partial_intent.value.refunded.bytes < intent_charge);
    // Upload inflight pointer must STILL be set until final tx commits.
    let u_mid = load_upload_raw(&gw_crash.state, &id_u).unwrap().unwrap();
    assert_eq!(u_mid.value.inflight.as_deref(), Some(int_1.as_str()));
    drop(gw_crash);

    // Restart and finish unpublished intent recovery.
    let healthy_table = CrashInjectTable::new(mem.clone(), max_tx, usize::MAX);
    let gw_rec = build_gateway(healthy_table, parts.clone(), max_spool_bytes, 16);
    assert!(recover_intent_with_tx_limit(&gw_rec.state, &sk_unpub, max_tx).unwrap());
    assert!(load_intent(&gw_rec.state, &sk_unpub).unwrap().is_none());
    let u_done = load_upload_raw(&gw_rec.state, &id_u).unwrap().unwrap();
    assert_eq!(u_done.value.inflight, None);
    assert_eq!(
        read_quota(&gw_rec.state.s3_tables).unwrap(),
        (unrelated_slots + 1, unrelated_bytes + SESSION_CHARGE)
    );
    assert_eq!(gw_rec.state.quota.used(), unrelated_bytes + SESSION_CHARGE);

    // 2. Zero-charge published intent finalizes cleanly with 0 stripe ops.
    let intent_zero = Intent {
        id: int_zero.clone(),
        upload: id_u.clone(),
        part: 2,
        dataset: 1,
        new_data: hex_id(0xf2),
        new_charge: PART_CHARGE,
        old_data: None,
        old_charge: 0,
        published: true,
        refunded: RefundProgress::default(),
    };
    persist_intent(&gw_rec.state, &u_done.value, &intent_zero);
    let sk_zero = intent_sk(&id_u, &int_zero);
    assert!(recover_intent_with_tx_limit(&gw_rec.state, &sk_zero, max_tx).unwrap());
    assert!(load_intent(&gw_rec.state, &sk_zero).unwrap().is_none());
    assert_eq!(
        read_quota(&gw_rec.state.s3_tables).unwrap(),
        (unrelated_slots + 1, unrelated_bytes + SESSION_CHARGE)
    );

    // 3. Published intent with multi-chunk old_charge crash recovery.
    let old_charge = 160_000 + PART_CHARGE;
    let total_pub_bytes = unrelated_bytes + SESSION_CHARGE + old_charge;
    let per_s = total_pub_bytes / 10;
    let rem_s = total_pub_bytes % 10;
    let reseed_table = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let reseed_gw = build_gateway(reseed_table, parts.clone(), max_spool_bytes, 16);
    let reseed_entries: Vec<_> = (0..10)
        .map(|s| (s, u64::from(s < 2), per_s + u64::from((s as u64) < rem_s)))
        .collect();
    seed_stripes(&reseed_gw.state, &reseed_entries);
    let intent_pub = Intent {
        id: int_pub.clone(),
        upload: id_u.clone(),
        part: 3,
        dataset: 1,
        new_data: hex_id(0xf3),
        new_charge: PART_CHARGE,
        old_data: Some(hex_id(0xf4)),
        old_charge,
        published: true,
        refunded: RefundProgress::default(),
    };
    persist_intent(&reseed_gw.state, &u_done.value, &intent_pub);
    let sk_pub = intent_sk(&id_u, &int_pub);
    drop(reseed_gw);

    let crash_pub = CrashInjectTable::new(mem.clone(), max_tx, 1);
    let gw_pub_crash = build_gateway(crash_pub.clone(), parts.clone(), max_spool_bytes, 16);
    assert!(recover_intent_with_tx_limit(&gw_pub_crash.state, &sk_pub, max_tx).is_err());
    assert_eq!(crash_pub.committed(), 1);
    drop(gw_pub_crash);

    let healthy_pub = CrashInjectTable::new(mem.clone(), max_tx, usize::MAX);
    let gw_pub_rec = build_gateway(healthy_pub, parts, max_spool_bytes, 16);
    assert!(recover_intent_with_tx_limit(&gw_pub_rec.state, &sk_pub, max_tx).unwrap());
    assert!(load_intent(&gw_pub_rec.state, &sk_pub).unwrap().is_none());
    assert_eq!(
        read_quota(&gw_pub_rec.state.s3_tables).unwrap(),
        (unrelated_slots + 1, unrelated_bytes + SESSION_CHARGE)
    );
    assert_eq!(
        gw_pub_rec.state.quota.used(),
        unrelated_bytes + SESSION_CHARGE
    );
}

#[test]
fn multi_chunk_charge_crash_recovery_reclaims_orphaned_reservation() {
    let mem = Arc::new(MemTable::new());
    let parts = in_memory_persistent_state().parts;
    let max_tx = 4;
    // 64 stripes * 64 KiB/stripe = 4 MiB max_spool_bytes -> each stripe cap is 64 KiB.
    let max_spool_bytes = 64 * SESSION_CHARGE;

    // Seed an unrelated active upload on stripe 0: 1 slot, SESSION_CHARGE bytes.
    let unrelated_slots = 1u64;
    let unrelated_bytes = SESSION_CHARGE;
    let setup_table = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let setup_gw = build_gateway(setup_table, parts.clone(), max_spool_bytes, 64);
    seed_stripes(&setup_gw.state, &[(0, unrelated_slots, unrelated_bytes)]);
    drop(setup_gw);

    // Attempt a large charge of 600 KiB (~10 stripes at 64 KiB cap/stripe) with max_tx = 4.
    // Crash right after chunk 1 commits (fail_from_tx = 1 so chunk 2 AND live rollback fail,
    // simulating abrupt process death after chunk 1!).
    let charge_bytes = 600 * 1024;
    let crash_table = CrashInjectTable::new(mem.clone(), max_tx, 1);
    let gw_crash = build_gateway(crash_table.clone(), parts.clone(), max_spool_bytes, 64);
    let sentinel_upload = sample_upload("neverCommitted", Phase::Open, None);
    let ttl = upload_ttl_secs(&sentinel_upload, &gw_crash.state);
    let (u_item, _) = build_upload_item(&sentinel_upload, ttl).unwrap();
    let extra = vec![TransactWriteAction::Put {
        table_id: gw_crash.state.s3_tables.uploads,
        item: u_item,
        condition: Some(missing_cond("upload_id")),
    }];

    let err = charge_with_tx_limit(&gw_crash.state, 1, charge_bytes, extra, max_tx)
        .expect_err("crash after chunk 1 must fail charge");
    assert_eq!(err.code(), &S3ErrorCode::InternalError);
    assert_eq!(crash_table.committed(), 1);

    // Extra upload record was NOT committed, and MP_PK_CHARGE has 1 durable reservation.
    assert!(
        load_upload_raw(&gw_crash.state, "neverCommitted")
            .unwrap()
            .is_none()
    );
    let (charge_keys, _) =
        query_multipart_keys(&gw_crash.state, MP_PK_CHARGE, None, None, 16).unwrap();
    assert_eq!(charge_keys.len(), 1);
    let res = load_charge_reservation(&gw_crash.state, &charge_keys[0])
        .unwrap()
        .unwrap();
    assert!(res.value.bytes > 0 && res.value.bytes < charge_bytes);
    let (s_mid, b_mid) = read_quota(&gw_crash.state.s3_tables).unwrap();
    assert_eq!(s_mid, unrelated_slots + res.value.slots);
    assert_eq!(b_mid, unrelated_bytes + res.value.bytes);
    drop(gw_crash);

    // Restart #2: crash midway through reclaiming the ChargeReservation (with max_tx = 3 so
    // reclaiming 3 stripes takes 2 chunks)!
    let expired_ms = res.value.lease_expires_ms;
    let reclaim_crash = CrashInjectTable::new(mem.clone(), 3, 1);
    let gw_reclaim_crash = build_gateway(reclaim_crash.clone(), parts.clone(), max_spool_bytes, 64);
    assert_eq!(gw_reclaim_crash.state.quota.used(), b_mid);
    assert!(
        recover_charge_reservation_at(&gw_reclaim_crash.state, &charge_keys[0], expired_ms, 3)
            .is_err()
    );
    assert_eq!(reclaim_crash.committed(), 1);
    let partial_res = load_charge_reservation(&gw_reclaim_crash.state, &charge_keys[0])
        .unwrap()
        .expect("charge reservation must remain until fully refunded");
    assert!(partial_res.value.refunded.bytes > 0);
    assert!(partial_res.value.refunded.bytes < partial_res.value.bytes);
    drop(gw_reclaim_crash);

    // Restart #3: run cleanup_state_at() and verify full reclamation & exact quota.
    let healthy_table = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let gw_healthy = build_gateway(healthy_table, parts, max_spool_bytes, 64);
    cleanup_state_at(&gw_healthy.state, expired_ms).unwrap();

    let (remaining_charges, _) =
        query_multipart_keys(&gw_healthy.state, MP_PK_CHARGE, None, None, 16).unwrap();
    assert!(remaining_charges.is_empty());
    assert_eq!(
        read_quota(&gw_healthy.state.s3_tables).unwrap(),
        (unrelated_slots, unrelated_bytes)
    );
    assert_eq!(gw_healthy.state.quota.used(), unrelated_bytes);

    // Verify full remaining spool capacity is once again admissible.
    let remaining_spool = max_spool_bytes - unrelated_bytes;
    charge_with_tx_limit(
        &gw_healthy.state,
        0,
        remaining_spool,
        Vec::new(),
        MAX_TRANSACT_WRITE_ITEMS,
    )
    .expect("quota admission must succeed after orphaned charge reclamation");
    assert_eq!(
        read_quota(&gw_healthy.state.s3_tables).unwrap(),
        (unrelated_slots, max_spool_bytes)
    );
}

#[test]
fn concurrent_cleanup_race_applies_multi_chunk_and_single_chunk_refunds_exactly_once() {
    for max_tx in [4usize, MAX_TRANSACT_WRITE_ITEMS] {
        let mem = Arc::new(MemTable::new());
        let parts = in_memory_persistent_state().parts;
        let max_spool_bytes = 64 * SESSION_CHARGE;

        let unrelated_slots = 1u64;
        let unrelated_bytes = SESSION_CHARGE + 12_345;
        let part_bytes = 220_000u64;
        let part_refund = part_bytes + PART_CHARGE;
        let intent_charge = 150_000 + PART_CHARGE;
        let total_bytes = unrelated_bytes + SESSION_CHARGE + part_refund + intent_charge;

        let table = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
        let setup_gw = build_gateway(table, parts.clone(), max_spool_bytes, 32);
        let per_s = total_bytes / 12;
        let rem_s = total_bytes % 12;
        let entries: Vec<_> = (0..12)
            .map(|s| (s, u64::from(s < 2), per_s + u64::from((s as u64) < rem_s)))
            .collect();
        seed_stripes(&setup_gw.state, &entries);

        let id_race = hex_id(0xaa00 + max_tx as u128);
        let int_race = hex_id(0xbb00 + max_tx as u128);
        let upload_b = sample_upload(&id_race, Phase::Aborting, Some(int_race.clone()));
        persist_upload_and_gc(&setup_gw.state, &upload_b, true);
        let part_b = sample_part(1, &hex_id(0xcc00 + max_tx as u128), part_bytes);
        persist_part(&setup_gw.state, &upload_b, &part_b);
        let intent_b = Intent {
            id: int_race.clone(),
            upload: id_race.clone(),
            part: 2,
            dataset: 1,
            new_data: hex_id(0xdd00 + max_tx as u128),
            new_charge: intent_charge,
            old_data: None,
            old_charge: 0,
            published: false,
            refunded: RefundProgress::default(),
        };
        persist_intent(&setup_gw.state, &upload_b, &intent_b);
        drop(setup_gw);

        // Two independent gateway processes racing concurrently on the SAME upload & intent!
        let table_a = CrashInjectTable::new(mem.clone(), max_tx, usize::MAX);
        let table_b = CrashInjectTable::new(mem.clone(), max_tx, usize::MAX);
        let gw_a = Arc::new(build_gateway(table_a, parts.clone(), max_spool_bytes, 32));
        let gw_b = Arc::new(build_gateway(table_b, parts.clone(), max_spool_bytes, 32));

        let barrier = Arc::new(Barrier::new(2));
        std::thread::scope(|scope| {
            for gw in [gw_a.clone(), gw_b.clone()] {
                let b = barrier.clone();
                let uid = id_race.clone();
                scope.spawn(move || {
                    b.wait();
                    for _ in 0..8 {
                        let mut budget = 32;
                        if reap_upload_with_tx_limit(&gw.state, &uid, &mut budget, max_tx).unwrap()
                        {
                            break;
                        }
                    }
                });
            }
        });

        // Verify exact-once refund: unrelated upload untouched, zero orphaned records.
        assert!(load_upload_raw(&gw_a.state, &id_race).unwrap().is_none());
        assert!(
            load_part_by_number(&gw_a.state, &id_race, 1)
                .unwrap()
                .is_none()
        );
        assert!(
            load_intent(&gw_a.state, &intent_sk(&id_race, &int_race))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            read_quota(&gw_a.state.s3_tables).unwrap(),
            (unrelated_slots, unrelated_bytes)
        );
    }
}

#[test]
fn same_gateway_failed_charge_and_rollback_cleanup_does_not_double_release_in_memory_quota() {
    let mem = Arc::new(MemTable::new());
    let parts = in_memory_persistent_state().parts;
    let max_tx = 4;
    let max_spool_bytes = 64 * SESSION_CHARGE;

    let table = CrashInjectTable::new(mem.clone(), max_tx, 1);
    let gw = build_gateway(table.clone(), parts, max_spool_bytes, 64);

    // Unrelated live staging bytes already reserved in this gateway's in-memory quota.
    let live_staging_bytes = 250_000u64;
    gw.state.quota.reserve(live_staging_bytes).unwrap();
    assert_eq!(gw.state.quota.used(), live_staging_bytes);

    // Caller reserves bytes in-memory before calling quota::charge (mirrors combiner/part).
    let charge_bytes = 600 * 1024;
    gw.state.quota.reserve(charge_bytes).unwrap();
    assert_eq!(gw.state.quota.used(), live_staging_bytes + charge_bytes);

    let sentinel = sample_upload(&hex_id(0xee01), Phase::Open, None);
    let ttl = upload_ttl_secs(&sentinel, &gw.state);
    let (u_item, _) = build_upload_item(&sentinel, ttl).unwrap();
    let extra = vec![TransactWriteAction::Put {
        table_id: gw.state.s3_tables.uploads,
        item: u_item,
        condition: Some(missing_cond("upload_id")),
    }];

    // Chunk 1 commits durable ChargeReservation; chunk 2 AND synchronous rollback fail!
    let err = charge_with_tx_limit(&gw.state, 1, charge_bytes, extra, max_tx)
        .expect_err("simulated failure after chunk 1 must fail charge");
    assert_eq!(err.code(), &S3ErrorCode::InternalError);
    assert_eq!(table.committed(), 1);

    // Failed caller unwinds its in-memory reservation (like QuotaGuard::drop / StagedBody::drop).
    gw.state.quota.release(charge_bytes);
    assert_eq!(gw.state.quota.used(), live_staging_bytes);

    // Durable reservation is still present on disk.
    let (charge_keys, _) = query_multipart_keys(&gw.state, MP_PK_CHARGE, None, None, 16).unwrap();
    assert_eq!(charge_keys.len(), 1);

    // Backend recovers; run cleanup_state on the SAME gateway without rebuilding it.
    table.disarm();
    cleanup_state(&gw.state).unwrap();

    // Durable reservation and stripes are fully reclaimed, and unrelated live staging bytes
    // in gw.state.quota were NOT double-decremented!
    let (remaining_charges, _) =
        query_multipart_keys(&gw.state, MP_PK_CHARGE, None, None, 16).unwrap();
    assert!(remaining_charges.is_empty());
    assert_eq!(read_quota(&gw.state.s3_tables).unwrap(), (0, 0));
    assert_eq!(gw.state.quota.used(), live_staging_bytes);
}

#[test]
fn cross_gateway_recovery_fences_live_charge_lease_and_reclaims_after_expiry() {
    let mem = Arc::new(MemTable::new());
    let parts = in_memory_persistent_state().parts;
    let max_tx = 4;
    let max_spool_bytes = 64 * SESSION_CHARGE;

    // Two independent gateways sharing the same durable store.
    let table_a = CrashInjectTable::new(mem.clone(), max_tx, usize::MAX);
    let table_b = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let gw_a = Arc::new(build_gateway(
        table_a.clone(),
        parts.clone(),
        max_spool_bytes,
        64,
    ));
    let gw_b = Arc::new(build_gateway(table_b, parts.clone(), max_spool_bytes, 64));

    // Reserve unrelated live staging bytes on gateway B to verify cross-gateway reclamation
    // never subtracts gateway A's reservation from gateway B's in-memory quota.
    let gw_b_live_staging = 123_456u64;
    gw_b.state.quota.reserve(gw_b_live_staging).unwrap();

    // 1. Pause gateway A right after chunk 1 of a multi-chunk charge commits.
    let reached = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    table_a.pause_after_commit(1, reached.clone(), resume.clone());

    let charge_bytes = 600 * 1024;
    let upload_live_id = hex_id(0xfe01);
    let upload_live = sample_upload(&upload_live_id, Phase::Open, None);
    let ttl = upload_ttl_secs(&upload_live, &gw_a.state);
    let (u_item, _) = build_upload_item(&upload_live, ttl).unwrap();
    let extra = vec![TransactWriteAction::Put {
        table_id: gw_a.state.s3_tables.uploads,
        item: u_item,
        condition: Some(missing_cond("upload_id")),
    }];

    let gw_a_clone = gw_a.clone();
    let writer = std::thread::spawn(move || {
        charge_with_tx_limit(&gw_a_clone.state, 1, charge_bytes, extra, max_tx)
    });

    // Wait until gateway A has committed chunk 1 (ChargeReservation exists with live lease).
    reached.wait();
    let (live_keys, _) = query_multipart_keys(&gw_b.state, MP_PK_CHARGE, None, None, 16).unwrap();
    assert_eq!(live_keys.len(), 1);
    let live_res = load_charge_reservation(&gw_b.state, &live_keys[0])
        .unwrap()
        .unwrap();
    assert_eq!(live_res.value.owner, gw_a.state.instance_id());
    assert!(live_res.value.lease_expires_ms > 0);

    // Gateway B runs recovery while gateway A's lease is unexpired: MUST skip!
    cleanup_state_at(&gw_b.state, live_res.value.lease_expires_ms - 1).unwrap();
    assert!(
        load_charge_reservation(&gw_b.state, &live_keys[0])
            .unwrap()
            .is_some(),
        "gateway B must not reclaim gateway A's live unexpired charge reservation"
    );

    // Resume gateway A and verify its multi-chunk charge completes cleanly.
    resume.wait();
    writer
        .join()
        .unwrap()
        .expect("gateway A live multi-chunk charge must succeed");
    assert!(
        load_upload_raw(&gw_b.state, &upload_live_id)
            .unwrap()
            .is_some()
    );
    let (after_live_keys, _) =
        query_multipart_keys(&gw_b.state, MP_PK_CHARGE, None, None, 16).unwrap();
    assert!(after_live_keys.is_empty());
    assert_eq!(
        read_quota(&gw_b.state.s3_tables).unwrap(),
        (1, charge_bytes)
    );

    // 2. Simulate gateway A crashing after chunk 1 of a second multi-chunk charge.
    let crash_a = CrashInjectTable::new(mem.clone(), max_tx, 1);
    let gw_a_crashed = build_gateway(crash_a, parts, max_spool_bytes, 64);
    let orphan_upload = sample_upload(&hex_id(0xfe02), Phase::Open, None);
    let (o_item, _) = build_upload_item(&orphan_upload, ttl).unwrap();
    let orphan_extra = vec![TransactWriteAction::Put {
        table_id: gw_a_crashed.state.s3_tables.uploads,
        item: o_item,
        condition: Some(missing_cond("upload_id")),
    }];
    assert!(
        charge_with_tx_limit(&gw_a_crashed.state, 1, charge_bytes, orphan_extra, max_tx).is_err()
    );
    drop(gw_a_crashed);

    let (orphan_keys, _) = query_multipart_keys(&gw_b.state, MP_PK_CHARGE, None, None, 16).unwrap();
    assert_eq!(orphan_keys.len(), 1);
    let orphan_res = load_charge_reservation(&gw_b.state, &orphan_keys[0])
        .unwrap()
        .unwrap();

    // Before lease expiry, gateway B still skips it.
    cleanup_state_at(&gw_b.state, orphan_res.value.lease_expires_ms - 1).unwrap();
    assert!(
        load_charge_reservation(&gw_b.state, &orphan_keys[0])
            .unwrap()
            .is_some()
    );

    // Once lease expires, gateway B reclaims the orphaned reservation cleanly.
    cleanup_state_at(&gw_b.state, orphan_res.value.lease_expires_ms).unwrap();
    let (final_keys, _) = query_multipart_keys(&gw_b.state, MP_PK_CHARGE, None, None, 16).unwrap();
    assert!(final_keys.is_empty());
    assert_eq!(
        read_quota(&gw_b.state.s3_tables).unwrap(),
        (1, charge_bytes)
    );
    // Gateway B's own live staging quota is completely untouched, and its durable counter
    // is reconciled to the exact cluster-wide durable stripe total.
    assert_eq!(gw_b.state.quota.inflight(), gw_b_live_staging);
    assert_eq!(gw_b.state.quota.durable(), charge_bytes);
    assert_eq!(gw_b.state.quota.used(), charge_bytes + gw_b_live_staging);
}

#[test]
fn concurrent_charge_across_initialization_never_subtracts_from_unrelated_live_staging() {
    let mem = Arc::new(MemTable::new());
    let parts = in_memory_persistent_state().parts;
    let max_tx = 4;
    let max_spool_bytes = 64 * SESSION_CHARGE;

    // Seed a nonzero starting balance representing an active unrelated upload.
    let unrelated_durable = SESSION_CHARGE + 5_000;
    let setup_table = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let setup_gw = build_gateway(setup_table, parts.clone(), max_spool_bytes, 64);
    seed_stripes(&setup_gw.state, &[(0, 1, unrelated_durable)]);
    drop(setup_gw);

    // Gateway A initializes with durable == unrelated_durable.
    let table_a = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let gw_a = build_gateway(table_a, parts.clone(), max_spool_bytes, 64);
    assert_eq!(gw_a.state.quota.durable(), unrelated_durable);
    assert_eq!(gw_a.state.quota.inflight(), 0);

    // Concurrently after gateway A's startup snapshot, another gateway commits chunk 1 of a
    // multi-chunk charge and crashes before chunk 2, leaving a durable ChargeReservation
    // whose bytes were NEVER added to gw_a's startup counter.
    let crash_b = CrashInjectTable::new(mem.clone(), max_tx, 1);
    let gw_b = build_gateway(crash_b, parts, max_spool_bytes, 64);
    let orphan_upload = sample_upload(&hex_id(0xef01), Phase::Open, None);
    let ttl = upload_ttl_secs(&orphan_upload, &gw_b.state);
    let (o_item, _) = build_upload_item(&orphan_upload, ttl).unwrap();
    let orphan_extra = vec![TransactWriteAction::Put {
        table_id: gw_b.state.s3_tables.uploads,
        item: o_item,
        condition: Some(missing_cond("upload_id")),
    }];
    assert!(charge_with_tx_limit(&gw_b.state, 1, 600 * 1024, orphan_extra, max_tx).is_err());
    drop(gw_b);

    let (keys, _) = query_multipart_keys(&gw_a.state, MP_PK_CHARGE, None, None, 16).unwrap();
    assert_eq!(keys.len(), 1);
    let orphan_res = load_charge_reservation(&gw_a.state, &keys[0])
        .unwrap()
        .unwrap();

    // Gateway A reserves unrelated live in-flight staging bytes.
    let gw_a_live_staging = 200_000u64;
    gw_a.state.quota.reserve(gw_a_live_staging).unwrap();
    assert_eq!(gw_a.state.quota.inflight(), gw_a_live_staging);

    // Once the orphan lease expires, gateway A reclaims it. Recovery must NOT subtract
    // the orphan's bytes from gw_a's unrelated live staging usage, and must reconcile
    // durable back to exact unrelated_durable.
    cleanup_state_at(&gw_a.state, orphan_res.value.lease_expires_ms).unwrap();
    let (after_keys, _) = query_multipart_keys(&gw_a.state, MP_PK_CHARGE, None, None, 16).unwrap();
    assert!(after_keys.is_empty());
    assert_eq!(
        read_quota(&gw_a.state.s3_tables).unwrap(),
        (1, unrelated_durable)
    );
    assert_eq!(gw_a.state.quota.inflight(), gw_a_live_staging);
    assert_eq!(gw_a.state.quota.durable(), unrelated_durable);
    assert_eq!(
        gw_a.state.quota.used(),
        unrelated_durable + gw_a_live_staging
    );
}

#[test]
fn cross_gateway_reclaim_of_seeded_bytes_reconciles_startup_quota() {
    let mem = Arc::new(MemTable::new());
    let parts = in_memory_persistent_state().parts;
    let max_tx = 4;
    let max_spool_bytes = 64 * SESSION_CHARGE;

    // Seed an active unrelated upload plus a crashed gateway's orphaned ChargeReservation.
    let unrelated_durable = SESSION_CHARGE;
    let setup_table = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let setup_gw = build_gateway(setup_table, parts.clone(), max_spool_bytes, 64);
    seed_stripes(&setup_gw.state, &[(0, 1, unrelated_durable)]);
    drop(setup_gw);

    let crash_table = CrashInjectTable::new(mem.clone(), max_tx, 1);
    let gw_crashed = build_gateway(crash_table, parts.clone(), max_spool_bytes, 64);
    let orphan_upload = sample_upload(&hex_id(0xef02), Phase::Open, None);
    let ttl = upload_ttl_secs(&orphan_upload, &gw_crashed.state);
    let (o_item, _) = build_upload_item(&orphan_upload, ttl).unwrap();
    let orphan_extra = vec![TransactWriteAction::Put {
        table_id: gw_crashed.state.s3_tables.uploads,
        item: o_item,
        condition: Some(missing_cond("upload_id")),
    }];
    assert!(charge_with_tx_limit(&gw_crashed.state, 1, 600 * 1024, orphan_extra, max_tx).is_err());
    let (keys, _) = query_multipart_keys(&gw_crashed.state, MP_PK_CHARGE, None, None, 16).unwrap();
    assert_eq!(keys.len(), 1);
    let orphan_res = load_charge_reservation(&gw_crashed.state, &keys[0])
        .unwrap()
        .unwrap();
    let seeded_total = unrelated_durable + orphan_res.value.bytes;
    drop(gw_crashed);

    // Gateway A starts up and seeds its durable counter with unrelated_durable + orphan_bytes.
    let table_a = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let gw_a = build_gateway(table_a, parts.clone(), max_spool_bytes, 64);
    assert_eq!(gw_a.state.quota.durable(), seeded_total);

    let gw_a_live_staging = 150_000u64;
    gw_a.state.quota.reserve(gw_a_live_staging).unwrap();
    assert_eq!(gw_a.state.quota.used(), seeded_total + gw_a_live_staging);

    // Another gateway (Gateway B) reclaims the expired orphaned reservation first!
    let table_b = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let gw_b = build_gateway(table_b, parts, max_spool_bytes, 64);
    cleanup_state_at(&gw_b.state, orphan_res.value.lease_expires_ms).unwrap();
    assert_eq!(
        read_quota(&gw_b.state.s3_tables).unwrap(),
        (1, unrelated_durable)
    );

    // When Gateway A runs cleanup_state_at, its durable counter reconciles down to
    // unrelated_durable (no permanently leaked startup bytes), while its live inflight
    // staging bytes remain intact.
    cleanup_state_at(&gw_a.state, orphan_res.value.lease_expires_ms).unwrap();
    assert_eq!(gw_a.state.quota.durable(), unrelated_durable);
    assert_eq!(gw_a.state.quota.inflight(), gw_a_live_staging);
    assert_eq!(
        gw_a.state.quota.used(),
        unrelated_durable + gw_a_live_staging
    );

    // Gateway A can now admit the full remaining spool capacity.
    let remaining_spool = max_spool_bytes - (unrelated_durable + gw_a_live_staging);
    gw_a.state.quota.reserve(remaining_spool).unwrap();
    assert_eq!(gw_a.state.quota.used(), max_spool_bytes);
    gw_a.state.quota.release(remaining_spool);
    assert_eq!(
        gw_a.state.quota.used(),
        unrelated_durable + gw_a_live_staging
    );
}

#[test]
fn reconcile_snapshot_before_local_commit_does_not_overwrite_newer_durable_counter() {
    let mem = Arc::new(MemTable::new());
    let parts = in_memory_persistent_state().parts;
    let max_spool_bytes = 64 * SESSION_CHARGE;

    let initial_durable = SESSION_CHARGE;
    let setup_table = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let setup_gw = build_gateway(setup_table, parts.clone(), max_spool_bytes, 64);
    seed_stripes(&setup_gw.state, &[(0, 1, initial_durable)]);
    drop(setup_gw);

    let table = CrashInjectTable::new(mem, MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let gw = Arc::new(build_gateway(table.clone(), parts, max_spool_bytes, 64));
    assert_eq!(gw.state.quota.durable(), initial_durable);

    // Pause cleanup reconciliation right AFTER read_quota (batch_get) returns initial_durable
    // and BEFORE finish_reconcile runs.
    let reached = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    table.pause_after_next_batch_get(reached.clone(), resume.clone());

    let gw_rec = gw.clone();
    let reconciler = std::thread::spawn(move || reconcile_durable_quota(&gw_rec.state));

    reached.wait();

    // While reconciler holds the stale snapshot (initial_durable), a local charge commits
    // and transfers commit_bytes from inflight to durable.
    let commit_bytes = 128 * 1024;
    gw.state.quota.reserve(commit_bytes).unwrap();
    {
        let _durable_op = gw.state.quota.begin_durable_op();
        charge_with_tx_limit(
            &gw.state,
            0,
            commit_bytes,
            Vec::new(),
            MAX_TRANSACT_WRITE_ITEMS,
        )
        .unwrap();
        gw.state.quota.commit_durable(commit_bytes, commit_bytes);
    }
    assert_eq!(gw.state.quota.durable(), initial_durable + commit_bytes);
    assert_eq!(gw.state.quota.inflight(), 0);

    // Resume reconciler: its stale snapshot MUST be rejected so the local increment is not lost.
    resume.wait();
    assert!(
        !reconciler.join().unwrap(),
        "stale reconcile snapshot must be rejected after local commit"
    );
    assert_eq!(gw.state.quota.durable(), initial_durable + commit_bytes);
    assert_eq!(gw.state.quota.used(), initial_durable + commit_bytes);

    // Combined limit enforcement must reflect the committed bytes (no over-admission).
    let remaining = max_spool_bytes - (initial_durable + commit_bytes);
    assert_eq!(
        gw.state.quota.reserve(remaining + 1).unwrap_err().code(),
        &S3ErrorCode::SlowDown
    );
    gw.state.quota.reserve(remaining).unwrap();
    gw.state.quota.release(remaining);
}

#[test]
fn reconcile_during_local_commit_before_handoff_does_not_double_count() {
    let mem = Arc::new(MemTable::new());
    let parts = in_memory_persistent_state().parts;
    let max_spool_bytes = 64 * SESSION_CHARGE;

    let initial_durable = SESSION_CHARGE;
    let setup_table = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let setup_gw = build_gateway(setup_table, parts.clone(), max_spool_bytes, 64);
    seed_stripes(&setup_gw.state, &[(0, 1, initial_durable)]);
    drop(setup_gw);

    let table = CrashInjectTable::new(mem, MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let gw = build_gateway(table, parts, max_spool_bytes, 64);
    assert_eq!(gw.state.quota.durable(), initial_durable);

    // Capture a pre-commit reconcile epoch to also verify the case where begin_reconcile ran
    // before begin_durable_op but observed the post-commit stripes before handoff.
    let pre_commit_epoch = gw.state.quota.begin_reconcile().unwrap();

    // Begin local durable op, commit stripes (+commit_bytes), and pause BEFORE commit_inflight.
    let commit_bytes = 128 * 1024;
    gw.state.quota.reserve(commit_bytes).unwrap();
    let durable_op = gw.state.quota.begin_durable_op();
    charge_with_tx_limit(
        &gw.state,
        0,
        commit_bytes,
        Vec::new(),
        MAX_TRANSACT_WRITE_ITEMS,
    )
    .unwrap();
    let (_, observed_post_commit) = read_quota(&gw.state.s3_tables).unwrap();
    assert_eq!(observed_post_commit, initial_durable + commit_bytes);

    // Both a fresh reconcile and a pre-commit reconcile must be fenced while handoff is pending.
    assert!(!reconcile_durable_quota(&gw.state));
    assert!(
        !gw.state
            .quota
            .finish_reconcile(pre_commit_epoch, observed_post_commit)
    );

    // Now complete local handoff and drop the DurableOpGuard: durable must equal exact
    // initial_durable + commit_bytes (zero double count!).
    gw.state.quota.commit_durable(commit_bytes, commit_bytes);
    drop(durable_op);
    assert_eq!(gw.state.quota.durable(), initial_durable + commit_bytes);
    assert_eq!(gw.state.quota.inflight(), 0);
    assert_eq!(gw.state.quota.used(), initial_durable + commit_bytes);

    // Once quiescent, reconciliation succeeds and keeps the exact durable balance.
    assert!(reconcile_durable_quota(&gw.state));
    assert_eq!(gw.state.quota.durable(), initial_durable + commit_bytes);
}

#[test]
fn multipart_requires_persisted_keys() {
    use contracts::test_support::assert_required_keys;
    let upload = sample_upload("upload", Phase::Open, None);
    assert_required_keys(&upload, &[], &["web"]);
    assert_required_keys(&upload.session, &[], &["checksum_algorithm"]);
    assert_required_keys(&sample_part(1, "data", 4).part, &["checksums"], &[]);
    let charge = ChargeReservation {
        id: "upload".into(),
        slots: 1,
        bytes: 4,
        touched: 1,
        owner: "owner".into(),
        lease_expires_ms: 2,
        refunded: Default::default(),
    };
    assert_required_keys(&charge, &["owner", "lease_expires_ms"], &[]);
    let metadata = web::Metadata {
        completion: None,
        failure: None,
        source: contracts::uploads::Source {
            name: "file".into(),
            size: 4,
            modified: 1,
            fingerprint: "abcd".into(),
            content_type: "text/plain".into(),
        },
        part_bytes: 4,
        expected: None,
    };
    assert_required_keys(&metadata, &[], &["completion", "failure"]);
}

#[test]
fn incomplete_quota_batch_get_returns_retryable_error_and_complete_read_counts_once() {
    let mem = Arc::new(MemTable::new());
    let parts = in_memory_persistent_state().parts;
    let max_spool_bytes = 64 * SESSION_CHARGE;
    let setup_table = CrashInjectTable::new(mem.clone(), MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let setup_gw = build_gateway(setup_table, parts.clone(), max_spool_bytes, 64);
    seed_stripes(
        &setup_gw.state,
        &[(0, 2, 2 * SESSION_CHARGE), (40, 3, 3 * SESSION_CHARGE)],
    );
    drop(setup_gw);

    let table = CrashInjectTable::new(mem, MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let gw = build_gateway(table.clone(), parts, max_spool_bytes, 64);
    assert_eq!(gw.state.quota.durable(), 5 * SESSION_CHARGE);

    // Return stripes 0..32 and leave stripes 32..64 (including nonzero stripe 40) unprocessed.
    table.set_batch_get_limit(32);

    let read_err = read_quota(&gw.state.s3_tables)
        .expect_err("incomplete batch_get must not return undercounted totals");
    assert_eq!(read_err.kind(), model::ErrorKind::ResourceExhausted);
    assert!(read_err.is_backpressure());

    let avail_err = quota::available_creates(&gw.state)
        .expect_err("available_creates must fail with retryable SlowDown on incomplete read");
    assert_eq!(avail_err.code(), &S3ErrorCode::SlowDown);

    assert!(
        !reconcile_durable_quota(&gw.state),
        "reconcile_durable_quota must reject incomplete snapshots"
    );
    assert_eq!(
        gw.state.quota.durable(),
        5 * SESSION_CHARGE,
        "incomplete snapshot must not overwrite durable quota with an undercount"
    );

    // A complete subsequent read counts every stripe exactly once.
    table.set_batch_get_limit(usize::MAX);
    assert_eq!(
        read_quota(&gw.state.s3_tables).unwrap(),
        (5, 5 * SESSION_CHARGE)
    );
    let stripes = read_quota_stripes(&gw.state.s3_tables).unwrap();
    assert_eq!(stripes[0], (2, 2 * SESSION_CHARGE));
    assert_eq!(stripes[40], (3, 3 * SESSION_CHARGE));
    for (idx, &(s, b)) in stripes.iter().enumerate() {
        if idx != 0 && idx != 40 {
            assert_eq!((s, b), (0, 0), "unexpected nonzero stripe {idx}");
        }
    }
    assert!(reconcile_durable_quota(&gw.state));
    assert_eq!(gw.state.quota.durable(), 5 * SESSION_CHARGE);
}

#[test]
fn incomplete_quota_batch_get_blocks_reservation_and_refund_without_using_partial_totals() {
    // 1. Reservation path: max_uploads=3, stripes 2 and 3 already hold 2 slots total.
    //    Requesting 2 slots skips the single-stripe fast path (cap per stripe = 1) and reads
    //    stripes. Hiding stripes 2..64 previously undercounted usage as 0 and over-admitted.
    let mem = Arc::new(MemTable::new());
    let parts = in_memory_persistent_state().parts;
    let max_spool_bytes = 3 * SESSION_CHARGE;
    let table = CrashInjectTable::new(mem, MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let gw = build_gateway(table.clone(), parts.clone(), max_spool_bytes, 3);
    seed_stripes(&gw.state, &[(2, 1, SESSION_CHARGE), (3, 1, SESSION_CHARGE)]);
    assert_eq!(
        read_quota(&gw.state.s3_tables).unwrap(),
        (2, 2 * SESSION_CHARGE)
    );

    let committed_before = table.committed();
    table.set_batch_get_limit(2);
    let charge_err = charge_with_tx_limit(
        &gw.state,
        2,
        2 * SESSION_CHARGE,
        Vec::new(),
        MAX_TRANSACT_WRITE_ITEMS,
    )
    .expect_err("reservation must reject incomplete snapshot instead of over-admitting");
    assert_eq!(charge_err.code(), &S3ErrorCode::SlowDown);
    assert_eq!(
        table.committed(),
        committed_before,
        "incomplete snapshot must not commit any stripe or reservation write"
    );

    // Complete read sees the true total (2, 2*SESSION_CHARGE): requesting 2 still exceeds max 3,
    // while requesting 1 succeeds and reaches exact max (3, 3*SESSION_CHARGE).
    table.set_batch_get_limit(usize::MAX);
    assert_eq!(
        read_quota(&gw.state.s3_tables).unwrap(),
        (2, 2 * SESSION_CHARGE)
    );
    let over_err = charge_with_tx_limit(
        &gw.state,
        2,
        2 * SESSION_CHARGE,
        Vec::new(),
        MAX_TRANSACT_WRITE_ITEMS,
    )
    .expect_err("complete read must enforce quota limit");
    assert_eq!(over_err.code(), &S3ErrorCode::SlowDown);
    charge_with_tx_limit(
        &gw.state,
        1,
        SESSION_CHARGE,
        Vec::new(),
        MAX_TRANSACT_WRITE_ITEMS,
    )
    .unwrap();
    assert_eq!(
        read_quota(&gw.state.s3_tables).unwrap(),
        (3, 3 * SESSION_CHARGE)
    );

    // 2. Refund path: nonzero stripe 40 backs both an expired ChargeReservation and an aborting
    //    upload. Hiding stripes 32..64 must return retryable SlowDown (not InternalError
    //    underflow) without mutating stripes or finalizing targets.
    let refund_mem = Arc::new(MemTable::new());
    let refund_table = CrashInjectTable::new(refund_mem, MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let refund_gw = build_gateway(refund_table.clone(), parts, 64 * SESSION_CHARGE, 64);
    seed_stripes(&refund_gw.state, &[(40, 2, 2 * SESSION_CHARGE)]);

    let res_id = hex_id(0x0026_7601);
    let reservation = ChargeReservation {
        id: res_id.clone(),
        slots: 1,
        bytes: SESSION_CHARGE,
        touched: 1_700_000_000,
        owner: "crashed-peer".to_owned(),
        lease_expires_ms: 1,
        refunded: RefundProgress::default(),
    };
    let (res_item, _) = build_multipart_item(
        MP_PK_CHARGE,
        &res_id,
        &encode(&reservation).unwrap(),
        Some(1_700_003_600),
    )
    .unwrap();
    transact(
        &refund_gw.state,
        vec![TransactWriteAction::Put {
            table_id: refund_gw.state.s3_tables.multipart,
            item: res_item,
            condition: None,
        }],
    )
    .unwrap();

    let upload_id = hex_id(0x0026_7602);
    let upload = sample_upload(&upload_id, Phase::Aborting, None);
    persist_upload_and_gc(&refund_gw.state, &upload, true);

    let refund_committed_before = refund_table.committed();
    refund_table.set_batch_get_limit(32);

    let res_err =
        recover_charge_reservation_at(&refund_gw.state, &res_id, 10_000, MAX_TRANSACT_WRITE_ITEMS)
            .expect_err("charge reservation refund must reject incomplete snapshot");
    assert_eq!(res_err.code(), &S3ErrorCode::SlowDown);

    let mut remaining = 8;
    let reap_err = reap_upload_with_tx_limit(
        &refund_gw.state,
        &upload_id,
        &mut remaining,
        MAX_TRANSACT_WRITE_ITEMS,
    )
    .expect_err("aborting upload refund must reject incomplete snapshot");
    assert_eq!(reap_err.code(), &S3ErrorCode::SlowDown);

    assert_eq!(
        refund_table.committed(),
        refund_committed_before,
        "incomplete refund snapshot must not commit any transaction"
    );
    assert!(
        load_charge_reservation(&refund_gw.state, &res_id)
            .unwrap()
            .is_some(),
        "reservation must remain durable for retry"
    );
    assert!(
        load_upload_raw(&refund_gw.state, &upload_id)
            .unwrap()
            .is_some(),
        "aborting upload must remain durable for retry"
    );

    // Complete subsequent read sees the exact balance once and both refunds complete cleanly.
    refund_table.set_batch_get_limit(usize::MAX);
    assert_eq!(
        read_quota(&refund_gw.state.s3_tables).unwrap(),
        (2, 2 * SESSION_CHARGE)
    );
    assert!(
        recover_charge_reservation_at(&refund_gw.state, &res_id, 10_000, MAX_TRANSACT_WRITE_ITEMS)
            .unwrap()
    );
    let mut remaining = 8;
    assert!(
        reap_upload_with_tx_limit(
            &refund_gw.state,
            &upload_id,
            &mut remaining,
            MAX_TRANSACT_WRITE_ITEMS
        )
        .unwrap()
    );
    assert_eq!(read_quota(&refund_gw.state.s3_tables).unwrap(), (0, 0));
}

struct FaultyBucketDirectory {
    inner: Arc<StaticBucketDirectory>,
    bucket_error: parking_lot::Mutex<Option<fn() -> Error>>,
}

impl contracts::containers::Directory for FaultyBucketDirectory {
    fn containers(
        &self,
        kind: contracts::containers::Kind,
    ) -> Result<Vec<contracts::containers::Container>> {
        self.inner.containers(kind)
    }

    fn create(
        &self,
        req: contracts::containers::Create,
    ) -> Result<contracts::containers::Container> {
        self.inner.create(req)
    }

    fn delete(&self, kind: contracts::containers::Kind, name: &str, revision: u64) -> Result<()> {
        self.inner.delete(kind, name, revision)
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        self.inner.enter(dataset)
    }

    fn bucket(&self, name: &str) -> Result<DatasetId> {
        if let Some(make_err) = *self.bucket_error.lock() {
            return Err(make_err());
        }
        self.inner.bucket(name)
    }
}

#[test]
fn load_upload_preserves_bucket_lookup_errors_and_maps_missing_bucket_to_no_such_upload() {
    use contracts::containers::{Create, Directory, Kind};

    let mem = Arc::new(MemTable::new());
    let table = CrashInjectTable::new(mem, MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let parts = in_memory_persistent_state().parts;
    let directory = Arc::new(FaultyBucketDirectory {
        inner: StaticBucketDirectory::new([("bucket", DatasetId(1))]),
        bucket_error: parking_lot::Mutex::new(None),
    });
    let gw = build_gateway_with_directory(table, parts, directory.clone(), 64 * SESSION_CHARGE, 64);

    let upload_id = hex_id(0x0026_9201);
    let upload = sample_upload(&upload_id, Phase::Open, None);
    persist_upload_and_gc(&gw.state, &upload, false);

    // Baseline: healthy matching bucket loads the upload.
    let loaded = load_upload(
        &gw.state,
        &upload_id,
        "bucket",
        &upload.session.key,
        "owner",
    )
    .expect("matching upload and bucket must load");
    assert_eq!(loaded.value.id, upload_id);

    // Transient bucket-directory failures propagate through the existing storage error mapping.
    *directory.bucket_error.lock() =
        Some(|| Error::OutcomeUnknown("transient bucket directory outage".into()));
    let unavailable = load_upload(
        &gw.state,
        &upload_id,
        "bucket",
        &upload.session.key,
        "owner",
    )
    .err()
    .expect("transient bucket lookup failure must propagate");
    assert_eq!(unavailable.code(), &S3ErrorCode::ServiceUnavailable);

    // Identity mismatches still short-circuit to NoSuchUpload before consulting the directory.
    let wrong_owner = load_upload(
        &gw.state,
        &upload_id,
        "bucket",
        &upload.session.key,
        "other",
    )
    .err()
    .expect("mismatched owner must short-circuit to NoSuchUpload");
    assert_eq!(wrong_owner.code(), &S3ErrorCode::NoSuchUpload);

    // Confirmed bucket absence still returns NoSuchUpload.
    *directory.bucket_error.lock() = None;
    directory.delete(Kind::Bucket, "bucket", 1).unwrap();
    let missing = load_upload(
        &gw.state,
        &upload_id,
        "bucket",
        &upload.session.key,
        "owner",
    )
    .err()
    .expect("confirmed missing bucket must return NoSuchUpload");
    assert_eq!(missing.code(), &S3ErrorCode::NoSuchUpload);

    // Recreating the bucket with a different dataset ID also returns NoSuchUpload.
    let recreated = directory
        .create(Create {
            kind: Kind::Bucket,
            name: "bucket".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })
        .unwrap();
    assert_ne!(recreated.dataset, upload.dataset);
    let mismatched = load_upload(
        &gw.state,
        &upload_id,
        "bucket",
        &upload.session.key,
        "owner",
    )
    .err()
    .expect("mismatched bucket dataset must return NoSuchUpload");
    assert_eq!(mismatched.code(), &S3ErrorCode::NoSuchUpload);
}
