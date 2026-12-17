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
use model::{DatasetId, Error, ObjectCondition};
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

struct QuotaEnv {
    mem: Arc<MemTable>,
    parts: Arc<dyn ObjectService>,
    max_spool_bytes: u64,
    max_uploads: usize,
}

impl QuotaEnv {
    fn new(max_spool_bytes: u64, max_uploads: usize) -> Self {
        Self {
            mem: Arc::new(MemTable::new()),
            parts: in_memory_persistent_state().parts,
            max_spool_bytes,
            max_uploads,
        }
    }

    fn gw(&self) -> (Arc<CrashInjectTable>, Gateway) {
        self.gw_limited(MAX_TRANSACT_WRITE_ITEMS, usize::MAX)
    }

    fn gw_limited(&self, max_tx: usize, fail_from_tx: usize) -> (Arc<CrashInjectTable>, Gateway) {
        let table = CrashInjectTable::new(self.mem.clone(), max_tx, fail_from_tx);
        let gw = build_gateway(
            table.clone(),
            self.parts.clone(),
            self.max_spool_bytes,
            self.max_uploads,
        );
        (table, gw)
    }

    fn seed(&self, entries: &[(usize, u64, u64)]) {
        let (_, gw) = self.gw();
        seed_stripes(&gw.state, entries);
    }

    fn seed_even(&self, stripes: usize, slot_stripes: usize, total_bytes: u64) {
        let per = total_bytes / (stripes as u64);
        let rem = total_bytes % (stripes as u64);
        let entries: Vec<_> = (0..stripes)
            .map(|s| {
                (
                    s,
                    u64::from(s < slot_stripes),
                    per + u64::from((s as u64) < rem),
                )
            })
            .collect();
        self.seed(&entries);
    }

    fn spawn_orphan(
        &self,
        max_tx: usize,
        upload_id: &str,
        charge_bytes: u64,
    ) -> (String, Loaded<ChargeReservation>) {
        let (table, gw) = self.gw_limited(max_tx, 1);
        let extra = upload_put_action(&gw.state, &sample_upload(upload_id, Phase::Open, None));
        let err = charge_with_tx_limit(&gw.state, 1, charge_bytes, extra, max_tx)
            .expect_err("crash after chunk 1 must fail charge");
        assert_eq!(err.code(), &S3ErrorCode::InternalError);
        assert_eq!(table.committed(), 1);
        single_charge_reservation(&gw.state)
    }
}

fn upload_put_action(state: &crate::server::State, upload: &Upload) -> Vec<TransactWriteAction> {
    let ttl = upload_ttl_secs(upload, state);
    let (item, _) = build_upload_item(upload, ttl).unwrap();
    vec![TransactWriteAction::Put {
        table_id: state.s3_tables.uploads,
        item,
        condition: Some(missing_cond("upload_id")),
    }]
}

#[allow(clippy::too_many_arguments)]
fn sample_intent(
    id: &str,
    upload: &str,
    part: i32,
    new_data: String,
    new_charge: u64,
    old_data: Option<String>,
    old_charge: u64,
    published: bool,
) -> Intent {
    Intent {
        id: id.to_owned(),
        upload: upload.to_owned(),
        part,
        dataset: 1,
        new_data,
        new_charge,
        old_data,
        old_charge,
        published,
        refunded: RefundProgress::default(),
    }
}

fn single_charge_reservation(state: &crate::server::State) -> (String, Loaded<ChargeReservation>) {
    let (keys, _) = query_multipart_keys(state, MP_PK_CHARGE, None, None, 16).unwrap();
    assert_eq!(keys.len(), 1);
    let res = load_charge_reservation(state, &keys[0]).unwrap().unwrap();
    (keys[0].clone(), res)
}

fn assert_no_charge_reservations(state: &crate::server::State) {
    assert!(
        query_multipart_keys(state, MP_PK_CHARGE, None, None, 16)
            .unwrap()
            .0
            .is_empty()
    );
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
    let max_tx = 4;
    let max_spool_bytes = 64 * 1024 * 64; // 4 MiB across 64 stripes (64 KiB/stripe)
    let env = QuotaEnv::new(max_spool_bytes, 16);

    let (unrelated_slots, unrelated_bytes) = (1u64, SESSION_CHARGE + 10_000);
    let part_bytes = 320_000u64;
    let part_refund = part_bytes + PART_CHARGE;
    let total_initial_bytes = unrelated_bytes + SESSION_CHARGE + part_refund;

    env.seed_even(16, 2, total_initial_bytes);
    let (id_a, id_b, data_b) = (hex_id(0xa1), hex_id(0xb1), hex_id(0xd1));
    let (_, setup_gw) = env.gw();
    let upload_a = sample_upload(&id_a, Phase::Open, None);
    let upload_b = sample_upload(&id_b, Phase::Aborting, None);
    persist_upload_and_gc(&setup_gw.state, &upload_a, false);
    persist_upload_and_gc(&setup_gw.state, &upload_b, true);
    persist_part(
        &setup_gw.state,
        &upload_b,
        &sample_part(1, &data_b, part_bytes),
    );
    drop(setup_gw);

    // Crash twice after 1 chunk each, confirming durable checkpoint progress each time.
    let mut prev_drained = 0u64;
    for crash_num in 1..=2 {
        let (crash_table, gw) = env.gw_limited(max_tx, 1);
        assert_eq!(gw.state.quota.used(), total_initial_bytes - prev_drained);
        let mut rem_budget = 16;
        let err = reap_upload_with_tx_limit(&gw.state, &id_b, &mut rem_budget, max_tx)
            .expect_err("crash after chunk must return error");
        assert_eq!(crash_table.committed(), 1);
        assert_eq!(err.code(), &S3ErrorCode::InternalError);

        let drained = load_part_by_number(&gw.state, &id_b, 1)
            .unwrap()
            .expect("part record must survive intermediate crash")
            .value
            .refunded
            .bytes;
        assert!(
            drained > prev_drained && drained < part_refund,
            "crash {crash_num}"
        );
        assert_eq!(
            read_quota(&gw.state.s3_tables).unwrap(),
            (unrelated_slots + 1, total_initial_bytes - drained)
        );
        prev_drained = drained;
    }

    // Restart process #3 with healthy table and complete recovery.
    let (_, gw3) = env.gw_limited(max_tx, usize::MAX);
    assert_eq!(gw3.state.quota.used(), total_initial_bytes - prev_drained);
    let mut rem_budget = 16;
    assert!(reap_upload_with_tx_limit(&gw3.state, &id_b, &mut rem_budget, max_tx).unwrap());

    assert!(load_part_by_number(&gw3.state, &id_b, 1).unwrap().is_none());
    assert!(load_upload_raw(&gw3.state, &id_b).unwrap().is_none());
    assert!(load_upload_raw(&gw3.state, &id_a).unwrap().is_some());
    assert_eq!(
        read_quota(&gw3.state.s3_tables).unwrap(),
        (unrelated_slots, unrelated_bytes)
    );
    assert_eq!(gw3.state.quota.used(), unrelated_bytes);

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

    charge_with_tx_limit(&gw3.state, 0, remaining_spool, Vec::new(), max_tx)
        .expect("charge up to exact max_spool_bytes must succeed");
    assert_eq!(
        read_quota(&gw3.state.s3_tables).unwrap(),
        (unrelated_slots, max_spool_bytes)
    );
}

#[test]
fn multi_chunk_intent_refund_crash_recovery_unpublished_published_and_zero_charge() {
    let max_tx = 4;
    let env = QuotaEnv::new(64 * 1024 * 64, 16);

    let (unrelated_slots, unrelated_bytes) = (1u64, SESSION_CHARGE + 8_192);
    let intent_charge = 180_000 + PART_CHARGE;
    let base_quota = (unrelated_slots + 1, unrelated_bytes + SESSION_CHARGE);

    // 1. Unpublished intent multi-chunk crash recovery.
    env.seed_even(10, 2, base_quota.1 + intent_charge);
    let (id_u, int_1, int_zero, int_pub) = (hex_id(0xc1), hex_id(0xe1), hex_id(0xe2), hex_id(0xe3));
    let (_, setup_gw) = env.gw();
    let upload_u = sample_upload(&id_u, Phase::Open, Some(int_1.clone()));
    persist_upload_and_gc(&setup_gw.state, &upload_u, false);
    persist_intent(
        &setup_gw.state,
        &upload_u,
        &sample_intent(
            &int_1,
            &id_u,
            1,
            hex_id(0xf1),
            intent_charge,
            None,
            0,
            false,
        ),
    );
    let sk_unpub = intent_sk(&id_u, &int_1);
    drop(setup_gw);

    let (crash_table, gw_crash) = env.gw_limited(max_tx, 1);
    assert!(recover_intent_with_tx_limit(&gw_crash.state, &sk_unpub, max_tx).is_err());
    assert_eq!(crash_table.committed(), 1);
    let partial_intent = load_intent(&gw_crash.state, &sk_unpub)
        .unwrap()
        .expect("unpublished intent must remain");
    assert!(
        partial_intent.value.refunded.bytes > 0
            && partial_intent.value.refunded.bytes < intent_charge
    );
    assert_eq!(
        load_upload_raw(&gw_crash.state, &id_u)
            .unwrap()
            .unwrap()
            .value
            .inflight
            .as_deref(),
        Some(int_1.as_str())
    );
    drop(gw_crash);

    let (_, gw_rec) = env.gw_limited(max_tx, usize::MAX);
    assert!(recover_intent_with_tx_limit(&gw_rec.state, &sk_unpub, max_tx).unwrap());
    assert!(load_intent(&gw_rec.state, &sk_unpub).unwrap().is_none());
    let u_done = load_upload_raw(&gw_rec.state, &id_u).unwrap().unwrap();
    assert_eq!(u_done.value.inflight, None);
    assert_eq!(read_quota(&gw_rec.state.s3_tables).unwrap(), base_quota);
    assert_eq!(gw_rec.state.quota.used(), base_quota.1);

    // 2. Zero-charge published intent finalizes cleanly with 0 stripe ops.
    persist_intent(
        &gw_rec.state,
        &u_done.value,
        &sample_intent(
            &int_zero,
            &id_u,
            2,
            hex_id(0xf2),
            PART_CHARGE,
            None,
            0,
            true,
        ),
    );
    let sk_zero = intent_sk(&id_u, &int_zero);
    assert!(recover_intent_with_tx_limit(&gw_rec.state, &sk_zero, max_tx).unwrap());
    assert!(load_intent(&gw_rec.state, &sk_zero).unwrap().is_none());
    assert_eq!(read_quota(&gw_rec.state.s3_tables).unwrap(), base_quota);

    // 3. Published intent with multi-chunk old_charge crash recovery.
    let old_charge = 160_000 + PART_CHARGE;
    env.seed_even(10, 2, base_quota.1 + old_charge);
    persist_intent(
        &gw_rec.state,
        &u_done.value,
        &sample_intent(
            &int_pub,
            &id_u,
            3,
            hex_id(0xf3),
            PART_CHARGE,
            Some(hex_id(0xf4)),
            old_charge,
            true,
        ),
    );
    let sk_pub = intent_sk(&id_u, &int_pub);
    drop(gw_rec);

    let (crash_pub, gw_pub_crash) = env.gw_limited(max_tx, 1);
    assert!(recover_intent_with_tx_limit(&gw_pub_crash.state, &sk_pub, max_tx).is_err());
    assert_eq!(crash_pub.committed(), 1);
    drop(gw_pub_crash);

    let (_, gw_pub_rec) = env.gw_limited(max_tx, usize::MAX);
    assert!(recover_intent_with_tx_limit(&gw_pub_rec.state, &sk_pub, max_tx).unwrap());
    assert!(load_intent(&gw_pub_rec.state, &sk_pub).unwrap().is_none());
    assert_eq!(read_quota(&gw_pub_rec.state.s3_tables).unwrap(), base_quota);
    assert_eq!(gw_pub_rec.state.quota.used(), base_quota.1);
}

#[test]
fn multi_chunk_charge_crash_recovery_reclaims_orphaned_reservation() {
    let max_tx = 4;
    let max_spool_bytes = 64 * SESSION_CHARGE;
    let env = QuotaEnv::new(max_spool_bytes, 64);

    let (unrelated_slots, unrelated_bytes) = (1u64, SESSION_CHARGE);
    env.seed(&[(0, unrelated_slots, unrelated_bytes)]);

    let charge_bytes = 600 * 1024;
    let (charge_key, res) = env.spawn_orphan(max_tx, "neverCommitted", charge_bytes);
    assert!(res.value.bytes > 0 && res.value.bytes < charge_bytes);
    let b_mid = unrelated_bytes + res.value.bytes;

    // Restart #2: verify sentinel upload absent, durable reservation present, and crash midway through reclaiming it.
    let expired_ms = res.value.lease_expires_ms;
    let (reclaim_crash, gw_reclaim_crash) = env.gw_limited(3, 1);
    assert!(
        load_upload_raw(&gw_reclaim_crash.state, "neverCommitted")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        read_quota(&gw_reclaim_crash.state.s3_tables).unwrap(),
        (unrelated_slots + res.value.slots, b_mid)
    );
    assert_eq!(gw_reclaim_crash.state.quota.used(), b_mid);
    assert!(
        recover_charge_reservation_at(&gw_reclaim_crash.state, &charge_key, expired_ms, 3).is_err()
    );
    assert_eq!(reclaim_crash.committed(), 1);
    let partial_res = load_charge_reservation(&gw_reclaim_crash.state, &charge_key)
        .unwrap()
        .expect("charge reservation must remain until fully refunded");
    assert!(
        partial_res.value.refunded.bytes > 0
            && partial_res.value.refunded.bytes < partial_res.value.bytes
    );
    drop(gw_reclaim_crash);

    // Restart #3: run cleanup_state_at() and verify full reclamation & exact quota.
    let (_, gw_healthy) = env.gw();
    cleanup_state_at(&gw_healthy.state, expired_ms).unwrap();
    assert_no_charge_reservations(&gw_healthy.state);
    assert_eq!(
        read_quota(&gw_healthy.state.s3_tables).unwrap(),
        (unrelated_slots, unrelated_bytes)
    );
    assert_eq!(gw_healthy.state.quota.used(), unrelated_bytes);

    charge_with_tx_limit(
        &gw_healthy.state,
        0,
        max_spool_bytes - unrelated_bytes,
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
        let env = QuotaEnv::new(64 * SESSION_CHARGE, 32);
        let (unrelated_slots, unrelated_bytes) = (1u64, SESSION_CHARGE + 12_345);
        let part_bytes = 220_000u64;
        let intent_charge = 150_000 + PART_CHARGE;
        env.seed_even(
            12,
            2,
            unrelated_bytes + SESSION_CHARGE + part_bytes + PART_CHARGE + intent_charge,
        );

        let id_race = hex_id(0xaa00 + max_tx as u128);
        let int_race = hex_id(0xbb00 + max_tx as u128);
        let (_, setup_gw) = env.gw();
        let upload_b = sample_upload(&id_race, Phase::Aborting, Some(int_race.clone()));
        persist_upload_and_gc(&setup_gw.state, &upload_b, true);
        persist_part(
            &setup_gw.state,
            &upload_b,
            &sample_part(1, &hex_id(0xcc00 + max_tx as u128), part_bytes),
        );
        persist_intent(
            &setup_gw.state,
            &upload_b,
            &sample_intent(
                &int_race,
                &id_race,
                2,
                hex_id(0xdd00 + max_tx as u128),
                intent_charge,
                None,
                0,
                false,
            ),
        );
        drop(setup_gw);

        let (_, gw_a) = env.gw_limited(max_tx, usize::MAX);
        let (_, gw_b) = env.gw_limited(max_tx, usize::MAX);
        let (gw_a, gw_b) = (Arc::new(gw_a), Arc::new(gw_b));
        let barrier = Arc::new(Barrier::new(2));
        std::thread::scope(|scope| {
            for gw in [gw_a.clone(), gw_b.clone()] {
                let (b, uid) = (barrier.clone(), id_race.clone());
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
    let env = QuotaEnv::new(64 * SESSION_CHARGE, 64);
    let max_tx = 4;
    let (table, gw) = env.gw_limited(max_tx, 1);

    let (live_staging_bytes, charge_bytes) = (250_000u64, 600 * 1024);
    gw.state.quota.reserve(live_staging_bytes).unwrap();
    gw.state.quota.reserve(charge_bytes).unwrap();
    assert_eq!(gw.state.quota.used(), live_staging_bytes + charge_bytes);

    let extra = upload_put_action(
        &gw.state,
        &sample_upload(&hex_id(0xee01), Phase::Open, None),
    );
    let err = charge_with_tx_limit(&gw.state, 1, charge_bytes, extra, max_tx)
        .expect_err("simulated failure after chunk 1 must fail charge");
    assert_eq!(err.code(), &S3ErrorCode::InternalError);
    assert_eq!(table.committed(), 1);

    gw.state.quota.release(charge_bytes);
    assert_eq!(gw.state.quota.used(), live_staging_bytes);
    single_charge_reservation(&gw.state);

    table.disarm();
    cleanup_state(&gw.state).unwrap();
    assert_no_charge_reservations(&gw.state);
    assert_eq!(read_quota(&gw.state.s3_tables).unwrap(), (0, 0));
    assert_eq!(gw.state.quota.used(), live_staging_bytes);
}

#[test]
fn cross_gateway_recovery_fences_live_charge_lease_and_reclaims_after_expiry() {
    let max_tx = 4;
    let env = QuotaEnv::new(64 * SESSION_CHARGE, 64);
    let (table_a, gw_a) = env.gw_limited(max_tx, usize::MAX);
    let (_, gw_b) = env.gw();
    let gw_a = Arc::new(gw_a);

    let gw_b_live_staging = 123_456u64;
    gw_b.state.quota.reserve(gw_b_live_staging).unwrap();

    // 1. Pause gateway A right after chunk 1 of a multi-chunk charge commits.
    let (reached, resume) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    table_a.pause_after_commit(1, reached.clone(), resume.clone());

    let charge_bytes = 600 * 1024;
    let upload_live_id = hex_id(0xfe01);
    let extra = upload_put_action(
        &gw_a.state,
        &sample_upload(&upload_live_id, Phase::Open, None),
    );
    let gw_a_clone = gw_a.clone();
    let writer = std::thread::spawn(move || {
        charge_with_tx_limit(&gw_a_clone.state, 1, charge_bytes, extra, max_tx)
    });

    reached.wait();
    let (live_key, live_res) = single_charge_reservation(&gw_b.state);
    assert_eq!(live_res.value.owner, gw_a.state.instance_id());
    assert!(live_res.value.lease_expires_ms > 0);

    cleanup_state_at(&gw_b.state, live_res.value.lease_expires_ms - 1).unwrap();
    assert!(
        load_charge_reservation(&gw_b.state, &live_key)
            .unwrap()
            .is_some()
    );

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
    assert_no_charge_reservations(&gw_b.state);
    assert_eq!(
        read_quota(&gw_b.state.s3_tables).unwrap(),
        (1, charge_bytes)
    );

    // 2. Simulate gateway A crashing after chunk 1 of a second multi-chunk charge.
    let (orphan_key, orphan_res) = env.spawn_orphan(max_tx, &hex_id(0xfe02), charge_bytes);
    cleanup_state_at(&gw_b.state, orphan_res.value.lease_expires_ms - 1).unwrap();
    assert!(
        load_charge_reservation(&gw_b.state, &orphan_key)
            .unwrap()
            .is_some()
    );

    cleanup_state_at(&gw_b.state, orphan_res.value.lease_expires_ms).unwrap();
    assert_no_charge_reservations(&gw_b.state);
    assert_eq!(
        read_quota(&gw_b.state.s3_tables).unwrap(),
        (1, charge_bytes)
    );
    assert_eq!(
        (
            gw_b.state.quota.inflight(),
            gw_b.state.quota.durable(),
            gw_b.state.quota.used()
        ),
        (
            gw_b_live_staging,
            charge_bytes,
            charge_bytes + gw_b_live_staging
        )
    );
}

#[test]
fn concurrent_charge_across_initialization_never_subtracts_from_unrelated_live_staging() {
    let env = QuotaEnv::new(64 * SESSION_CHARGE, 64);
    let unrelated_durable = SESSION_CHARGE + 5_000;
    env.seed(&[(0, 1, unrelated_durable)]);

    let (_, gw_a) = env.gw();
    assert_eq!(
        (gw_a.state.quota.durable(), gw_a.state.quota.inflight()),
        (unrelated_durable, 0)
    );

    let (_, orphan_res) = env.spawn_orphan(4, &hex_id(0xef01), 600 * 1024);
    let gw_a_live_staging = 200_000u64;
    gw_a.state.quota.reserve(gw_a_live_staging).unwrap();
    assert_eq!(gw_a.state.quota.inflight(), gw_a_live_staging);

    cleanup_state_at(&gw_a.state, orphan_res.value.lease_expires_ms).unwrap();
    assert_no_charge_reservations(&gw_a.state);
    assert_eq!(
        read_quota(&gw_a.state.s3_tables).unwrap(),
        (1, unrelated_durable)
    );
    assert_eq!(
        (
            gw_a.state.quota.inflight(),
            gw_a.state.quota.durable(),
            gw_a.state.quota.used()
        ),
        (
            gw_a_live_staging,
            unrelated_durable,
            unrelated_durable + gw_a_live_staging
        )
    );
}

#[test]
fn cross_gateway_reclaim_of_seeded_bytes_reconciles_startup_quota() {
    let max_spool_bytes = 64 * SESSION_CHARGE;
    let env = QuotaEnv::new(max_spool_bytes, 64);
    let unrelated_durable = SESSION_CHARGE;
    env.seed(&[(0, 1, unrelated_durable)]);

    let (_, orphan_res) = env.spawn_orphan(4, &hex_id(0xef02), 600 * 1024);
    let seeded_total = unrelated_durable + orphan_res.value.bytes;

    let (_, gw_a) = env.gw();
    assert_eq!(gw_a.state.quota.durable(), seeded_total);
    let gw_a_live_staging = 150_000u64;
    gw_a.state.quota.reserve(gw_a_live_staging).unwrap();
    assert_eq!(gw_a.state.quota.used(), seeded_total + gw_a_live_staging);

    let (_, gw_b) = env.gw();
    cleanup_state_at(&gw_b.state, orphan_res.value.lease_expires_ms).unwrap();
    assert_eq!(
        read_quota(&gw_b.state.s3_tables).unwrap(),
        (1, unrelated_durable)
    );

    cleanup_state_at(&gw_a.state, orphan_res.value.lease_expires_ms).unwrap();
    assert_eq!(
        (
            gw_a.state.quota.durable(),
            gw_a.state.quota.inflight(),
            gw_a.state.quota.used()
        ),
        (
            unrelated_durable,
            gw_a_live_staging,
            unrelated_durable + gw_a_live_staging
        )
    );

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
    let max_spool_bytes = 64 * SESSION_CHARGE;
    let env = QuotaEnv::new(max_spool_bytes, 64);
    let initial_durable = SESSION_CHARGE;
    env.seed(&[(0, 1, initial_durable)]);

    let (table, gw) = env.gw();
    let gw = Arc::new(gw);
    assert_eq!(gw.state.quota.durable(), initial_durable);

    let (reached, resume) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    table.pause_after_next_batch_get(reached.clone(), resume.clone());
    let gw_rec = gw.clone();
    let reconciler = std::thread::spawn(move || reconcile_durable_quota(&gw_rec.state));
    reached.wait();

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
    assert_eq!(
        (gw.state.quota.durable(), gw.state.quota.inflight()),
        (initial_durable + commit_bytes, 0)
    );

    resume.wait();
    assert!(
        !reconciler.join().unwrap(),
        "stale reconcile snapshot must be rejected"
    );
    assert_eq!(
        (gw.state.quota.durable(), gw.state.quota.used()),
        (
            initial_durable + commit_bytes,
            initial_durable + commit_bytes
        )
    );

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
    let env = QuotaEnv::new(64 * SESSION_CHARGE, 64);
    let initial_durable = SESSION_CHARGE;
    env.seed(&[(0, 1, initial_durable)]);

    let (_, gw) = env.gw();
    assert_eq!(gw.state.quota.durable(), initial_durable);
    let pre_commit_epoch = gw.state.quota.begin_reconcile().unwrap();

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

    assert!(!reconcile_durable_quota(&gw.state));
    assert!(
        !gw.state
            .quota
            .finish_reconcile(pre_commit_epoch, observed_post_commit)
    );

    gw.state.quota.commit_durable(commit_bytes, commit_bytes);
    drop(durable_op);
    assert_eq!(
        (
            gw.state.quota.durable(),
            gw.state.quota.inflight(),
            gw.state.quota.used()
        ),
        (
            initial_durable + commit_bytes,
            0,
            initial_durable + commit_bytes
        )
    );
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
    let env = QuotaEnv::new(64 * SESSION_CHARGE, 64);
    env.seed(&[(0, 2, 2 * SESSION_CHARGE), (40, 3, 3 * SESSION_CHARGE)]);

    let (table, gw) = env.gw();
    assert_eq!(gw.state.quota.durable(), 5 * SESSION_CHARGE);

    // Return stripes 0..32 and leave stripes 32..64 (including nonzero stripe 40) unprocessed.
    table.set_batch_get_limit(32);
    let read_err = read_quota(&gw.state.s3_tables)
        .expect_err("incomplete batch_get must not return undercounted totals");
    assert_eq!(read_err.kind(), model::ErrorKind::ResourceExhausted);
    assert!(read_err.is_backpressure());
    assert_eq!(
        quota::available_creates(&gw.state).unwrap_err().code(),
        &S3ErrorCode::SlowDown
    );
    assert!(!reconcile_durable_quota(&gw.state));
    assert_eq!(gw.state.quota.durable(), 5 * SESSION_CHARGE);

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
    // 1. Reservation path: max_uploads=3, stripes 2 and 3 hold 2 slots total.
    let env = QuotaEnv::new(3 * SESSION_CHARGE, 3);
    let (table, gw) = env.gw();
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
    assert_eq!(table.committed(), committed_before);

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

    // 2. Refund path: nonzero stripe 40 backs an expired ChargeReservation and an aborting upload.
    let refund_env = QuotaEnv::new(64 * SESSION_CHARGE, 64);
    let (refund_table, refund_gw) = refund_env.gw();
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
    persist_upload_and_gc(
        &refund_gw.state,
        &sample_upload(&upload_id, Phase::Aborting, None),
        true,
    );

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
    assert_eq!(refund_table.committed(), refund_committed_before);
    assert!(
        load_charge_reservation(&refund_gw.state, &res_id)
            .unwrap()
            .is_some()
    );
    assert!(
        load_upload_raw(&refund_gw.state, &upload_id)
            .unwrap()
            .is_some()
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

#[test]
fn load_upload_preserves_bucket_lookup_errors_and_maps_missing_bucket_to_no_such_upload() {
    use contracts::{
        containers::{Create, Directory, Kind},
        test_support::MemCatalog,
    };

    let mem = Arc::new(MemTable::new());
    let table = CrashInjectTable::new(mem, MAX_TRANSACT_WRITE_ITEMS, usize::MAX);
    let parts = in_memory_persistent_state().parts;
    type BucketErrHook = Arc<parking_lot::Mutex<Option<fn() -> Error>>>;
    let bucket_error: BucketErrHook = Arc::new(parking_lot::Mutex::new(None));
    let err_hook = Arc::clone(&bucket_error);
    let directory = Arc::new(
        MemCatalog::new(vec![MemCatalog::container(Kind::Bucket, "bucket", 1, 0)])
            .with_strict_delete(true)
            .on_containers(move |kind| {
                if kind == Kind::Bucket
                    && let Some(make_err) = *err_hook.lock()
                {
                    return Err(make_err());
                }
                Ok(())
            }),
    );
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

    // Transient bucket-directory failures propagate; identity mismatch still short-circuits.
    *bucket_error.lock() =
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

    // Confirmed bucket absence and recreated bucket with a different dataset ID both return NoSuchUpload.
    *bucket_error.lock() = None;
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
