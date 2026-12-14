use super::super::{
    migration::directory_release_prefix,
    persist::{
        commit_owned_ops, directory_format_key, encode_manifest, manifest_key, posting_key,
        raw_key, read_manifest,
    },
};
use super::*;
use crate::storage::RdbStoreRouter;
use contracts::storage::{KvBatchOp, KvDurabilityPort, Tkv1Limits, decode_tkv1_ops};
use model::binary::{seal_blake3_frame, verify_blake3_frame};
use std::sync::atomic::{AtomicUsize, Ordering};
use vector::spfresh::{DIRECTORY_MAGIC, NlistTarget, POSTING_MAGIC, codec::DIRECTORY_FORMAT_STAMP};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp};

struct TestRouter(Arc<TestDurability>);

impl RdbStoreRouter for TestRouter {
    fn store_for_shard(&self, _: &[u8]) -> Result<Arc<Store>> {
        Ok(Arc::clone(&self.0.stores[0]))
    }

    fn durability_for_store(&self, _: &Store) -> Result<Arc<dyn KvDurabilityPort>> {
        Ok(self.0.clone())
    }
}

#[derive(Clone, Copy)]
enum Fault {
    None,
    AppliedUnknown,
    UnappliedUnknown,
    BeforeDrain,
    BeforeIntentDelete,
}

struct TestDurability {
    stores: [Arc<Store>; 2],
    fault: Fault,
    calls: AtomicUsize,
    writable: bool,
}

impl KvDurabilityPort for TestDurability {
    fn acquisition_epoch(&self) -> Result<contracts::slab::publication::Epoch> {
        self.before_write(0)?;
        Ok(Default::default())
    }
    fn approve_acquisition(&self, d: &contracts::slab::publication::Decision<'_>) -> Result<u64> {
        use contracts::slab::publication::AcquisitionStore;
        self.before_write(0)?;
        if d.publishing() && matches!(self.fault, Fault::UnappliedUnknown) {
            return Err(Error::OutcomeUnknown("rewrite did not apply".into()));
        }
        let generation = self.stores[0].project_local(d)?;
        self.stores[1].project_local(d)?;
        if d.publishing() {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if matches!(self.fault, Fault::AppliedUnknown) {
                return Err(Error::OutcomeUnknown("rewrite applied".into()));
            }
        }
        Ok(generation)
    }

    fn before_write(&self, _: u64) -> Result<()> {
        if !self.writable {
            return Err(Error::Conflict("replica is fenced".into()));
        }
        if matches!(self.fault, Fault::BeforeDrain) && self.calls.load(Ordering::Relaxed) == 1 {
            return Err(Error::Backend(
                "interrupted before draining the intent".into(),
            ));
        }
        Ok(())
    }

    fn commit_kv_ops(&self, _: u64, bytes: &[u8]) -> Result<bool> {
        self.before_write(0)?;
        let call = self.calls.fetch_add(1, Ordering::Relaxed);
        match (call, self.fault) {
            (0, Fault::UnappliedUnknown) => {
                return Err(Error::OutcomeUnknown("rewrite did not apply".into()));
            }
            (1, Fault::BeforeIntentDelete) => {
                return Err(Error::Backend(
                    "interrupted before deleting the intent".into(),
                ));
            }
            _ => {}
        }
        let batch = decode_tkv1_ops(
            bytes,
            &Tkv1Limits::default(),
            contracts::storage::is_authoritative_kv_key,
        )?;
        let ops: Vec<_> = batch
            .iter()
            .map(|op| match *op {
                KvBatchOp::Put(k, v) => KvOp::Put(k, v),
                KvBatchOp::Delete(k) => KvOp::Delete(k),
                _ => unreachable!("expected unconditional KV operations"),
            })
            .collect();
        for store in &self.stores {
            store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)?;
        }
        if call == 0 && matches!(self.fault, Fault::AppliedUnknown) {
            return Err(Error::OutcomeUnknown("rewrite applied".into()));
        }
        Ok(true)
    }
}

fn registry(
    owner: &Arc<Store>,
    replica: &Arc<Store>,
    writable: bool,
    fault: Fault,
) -> VectorIndexRegistry {
    let durability = Arc::new(TestDurability {
        stores: [Arc::clone(owner), Arc::clone(replica)],
        fault,
        calls: AtomicUsize::new(0),
        writable,
    });
    VectorIndexRegistry::with_router(Arc::new(TestRouter(durability)))
}

fn reopen(dir: &tempfile::TempDir, name: &str) -> Arc<Store> {
    Arc::new(
        Store::new(
            Group::open(&[dir.path().join(name)]).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    )
}

fn legacy_directory(v2: &[u8]) -> Vec<u8> {
    let body = verify_blake3_frame(v2, &DIRECTORY_MAGIC, 0).unwrap();
    let mut legacy = Vec::from(1u32.to_le_bytes());
    legacy.extend_from_slice(&body[4..23]);
    legacy.push(0);
    legacy.extend_from_slice(&body[26..]);
    seal_blake3_frame(&DIRECTORY_MAGIC, &legacy)
}

#[test]
fn rdb_directory_upgrade_resumes_after_restart_and_follower_takeover() {
    let dir = tempfile::tempdir().unwrap();
    let rows = sample_vectors(16);
    for (shard, fault) in [
        Fault::AppliedUnknown,
        Fault::UnappliedUnknown,
        Fault::BeforeDrain,
        Fault::BeforeIntentDelete,
        Fault::UnappliedUnknown,
    ]
    .into_iter()
    .enumerate()
    {
        let slab = CountingSlab::default();
        let p_name = format!("vector-p{shard}.img");
        let f_name = format!("vector-f{shard}.img");
        let query = || VectorQueryParams {
            query: &rows[1].1,
            metric: DistanceMetric::L2,
            top_k: 3,
        };
        let method = if shard % 2 == 0 {
            IndexMethod::Hnsw
        } else {
            IndexMethod::Spfresh
        };
        let meta = test_meta(method, shard as u32 + 1);
        let key = (meta.db_id, meta.index_oid);
        let release_prefix = directory_release_prefix(key);
        let stamp_key = directory_format_key(key);

        let (expected, original, legacy_ptr) = {
            let primary = Arc::new(open_test_store(&dir, &p_name));
            let follower = Arc::new(open_test_store(&dir, &f_name));
            let registry = registry(&primary, &follower, true, Fault::None);
            registry
                .build_index(&meta, 4, &rows, None, &primary, &slab)
                .unwrap();
            let expected = registry
                .search_top_k(key, &primary, &slab, query())
                .unwrap();
            let mut manifest = read_manifest(&primary, key).unwrap().unwrap();
            let ptr = manifest.dir_extent_ptr.unwrap();
            let original = slab.get(&ptr).unwrap();
            let legacy_ptr = slab.put(&legacy_directory(&original)).unwrap();
            // A separate reference exposes any second decrement when the intent is replayed.
            slab.pin(&legacy_ptr).unwrap();
            manifest.dir_extent_ptr = Some(legacy_ptr);
            manifest.acquisition = None;
            let durability = registry.durability_for(&primary).unwrap();
            let mut ops = vec![
                (manifest_key(key), Some(encode_manifest(&manifest).unwrap())),
                (stamp_key.clone(), None),
            ];
            // Exercise both legacy embedded postings and resumed conversions
            // where the pair is durable but the activation stamp is missing.
            if shard < 2 {
                let snap = primary.snapshot().unwrap();
                for entry in &CentroidDirectory::decode(&original).unwrap().entries {
                    let posting = posting_key(key, entry.list_id);
                    let raw = raw_key(key, entry.list_id);
                    let codes = snap.get(&posting).unwrap().unwrap();
                    let body = verify_blake3_frame(&codes, &POSTING_MAGIC, 0).unwrap();
                    let binding_len = 4 + 32 * usize::from(entry.count != 0);
                    let mut legacy = body[..body.len() - binding_len].to_vec();
                    legacy[..4].copy_from_slice(&1u32.to_le_bytes());
                    legacy.extend_from_slice(&snap.get(&raw).unwrap().unwrap());
                    ops.push((posting, Some(seal_blake3_frame(&POSTING_MAGIC, &legacy))));
                    ops.push((raw, None));
                }
            }
            commit_owned_ops(&primary, durability.as_ref(), &ops).unwrap();
            slab.release(&ptr).unwrap();
            (expected, original, legacy_ptr)
        };

        {
            let primary = reopen(&dir, &p_name);
            let follower = reopen(&dir, &f_name);
            let fenced = registry(&follower, &primary, false, Fault::None);
            assert!(fenced.hydrate_index(key, &follower, &slab).is_err());
            let interrupted = registry(&primary, &follower, true, fault);
            let err = interrupted.hydrate_index(key, &primary, &slab).unwrap_err();
            let expected_message = match fault {
                Fault::AppliedUnknown => "rewrite applied",
                Fault::UnappliedUnknown => "rewrite did not apply",
                Fault::BeforeDrain => "interrupted before draining the intent",
                Fault::BeforeIntentDelete => "interrupted before deleting the intent",
                Fault::None => unreachable!(),
            };
            assert!(err.message.contains(expected_message));
            let applied = !matches!(fault, Fault::UnappliedUnknown);
            for store in [&primary, &follower] {
                let ptr = read_manifest(store, key)
                    .unwrap()
                    .unwrap()
                    .dir_extent_ptr
                    .unwrap();
                if applied {
                    assert_ne!(ptr, legacy_ptr);
                    assert_eq!(slab.get(&ptr).unwrap(), original);
                } else {
                    assert_eq!(ptr, legacy_ptr);
                    assert_eq!(
                        slab.get(&ptr).unwrap().as_ref(),
                        legacy_directory(&original)
                    );
                }
                let snap = store.snapshot().unwrap();
                assert!(snap.get(&stamp_key).unwrap().is_none());
                let page = snap.scan_prefix(&release_prefix, None, 1).unwrap();
                assert_eq!(page.entries.len(), usize::from(applied));
            }
            let released = usize::from(matches!(fault, Fault::BeforeIntentDelete));
            assert_eq!(slab.released_tokens.lock().len(), released);
            assert_eq!(slab.live.lock()[&legacy_ptr.byte_offset].1, 2 - released);
            assert!(fenced.hydrate_index(key, &follower, &slab).is_err());
        }

        let (owner, replica) = if shard % 2 == 0 {
            (reopen(&dir, &p_name), reopen(&dir, &f_name))
        } else {
            (reopen(&dir, &f_name), reopen(&dir, &p_name))
        };
        let promoted = registry(&owner, &replica, true, Fault::None);
        let standby = registry(&replica, &owner, false, Fault::None);
        for (registry, store) in [(&promoted, &owner), (&standby, &replica)] {
            assert_eq!(
                registry.search_top_k(key, store, &slab, query()).unwrap(),
                expected
            );
            let indexes = registry.indexes.read();
            let directory = &indexes[&key].directory;
            assert_eq!(directory.config.nlist_target, NlistTarget::Unconfigured);
            assert_eq!(directory.encode().unwrap(), original);
            let snap = store.snapshot().unwrap();
            assert_eq!(
                snap.get(&stamp_key).unwrap().as_deref(),
                Some(DIRECTORY_FORMAT_STAMP.as_slice())
            );
            assert!(
                snap.scan_prefix(&release_prefix, None, 1)
                    .unwrap()
                    .entries
                    .is_empty()
            );
        }
        assert_eq!(slab.released_tokens.lock().len(), 1);
        assert_eq!(slab.live.lock()[&legacy_ptr.byte_offset].1, 1);
        slab.release(&legacy_ptr).unwrap();

        let expected_ptr = read_manifest(&owner, key)
            .unwrap()
            .unwrap()
            .dir_extent_ptr
            .unwrap();
        assert_eq!(slab.get(&expected_ptr).unwrap(), original);
        assert_eq!(slab.live.lock()[&expected_ptr.byte_offset].1, 1);
        assert_eq!(slab.live_extents(), 1);
        assert_eq!(slab.live_refcounts(), 1);
        promoted.drop_index(key, &owner, &slab).unwrap();
        for store in [owner, replica] {
            assert_eq!(rdb_kv_count(&store), 0);
        }
        assert_eq!(slab.live_extents(), 0);
        assert_eq!(slab.live_refcounts(), 0);
    }
}

#[test]
fn concurrent_duplicates_and_lost_pin_ack_have_one_effect() {
    use contracts::slab::publication::Journal;
    let dir = tempfile::tempdir().unwrap();
    let slab = CountingSlab::default();
    let store = open_test_store(&dir, "receipt.img");
    let owner = manifest_key((1, 2));
    let raw = b"same logical directory";
    {
        let j = Journal {
            store: &store,
            durability: &contracts::storage::NoopKvDurabilityPort,
            slab: &slab,
            scope: 0,
        };
        let mut initial = j.begin(&owner).unwrap();
        initial.put(&j, raw).unwrap();
        // Lose the response and destroy the entire caller before publication.
    }
    drop(store);
    let reopened = reopen(&dir, "receipt.img");
    let j = Journal {
        store: reopened.as_ref(),
        durability: &contracts::storage::NoopKvDurabilityPort,
        slab: &slab,
        scope: 0,
    };
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|s| {
        let retry = || {
            let mut write = j.begin(&owner).unwrap();
            barrier.wait();
            write.put(&j, raw).unwrap()
        };
        let a = s.spawn(retry);
        let b = s.spawn(retry);
        assert_eq!(a.join().unwrap(), b.join().unwrap());
    });
    assert_eq!(slab.live_refcounts(), 1);
    let mut stale = j.begin(&owner).unwrap();
    assert!(stale.put(&j, b"different").is_err());
    let ptr = stale.put(&j, raw).unwrap();
    stale.put(&j, raw).unwrap();
    assert_eq!(slab.live_refcounts(), 2);
    j.begin(&owner).unwrap().abandon(&j).unwrap();
    assert!(
        stale
            .publish(&j, &[KvBatchOp::Put(&owner, &ptr.encode().unwrap())])
            .is_err()
    );
    assert_eq!(slab.live_extents(), 0);
    assert_eq!(slab.live_refcounts(), 0);
}
