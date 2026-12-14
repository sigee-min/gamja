use super::{full_schema, put_v, vec_req};
use crate::{
    engine::{
        KvDurabilityPort, TableEngine,
        bridge::BridgeSlot,
        codec::{ROW_TAG_SLAB, decode_raw_or_slab, decode_slab_row_ptrs},
        store_io::load_centroid_directory,
    },
    keys,
    test_support::{
        DEFAULT_TEST_SHARD_COUNT, K4TableCluster, ReplicatedTableKvBridge,
        assert_zero_residual_storage, slab_live_extent_count,
    },
    workers::SpfreshMaintainer,
};
use contracts::{
    slab::{ContentId, SlabPort},
    table::{QuantizationKind, TableGeneration, TableId, TableName, VectorSearchPort},
};
use model::{
    Error, Result,
    binary::{seal_blake3_frame, verify_blake3_frame},
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use vector::spfresh::{
    CentroidDirectory, DIRECTORY_MAGIC, NlistTarget, codec::DIRECTORY_FORMAT_STAMP,
};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Store};

#[derive(Clone, Copy)]
enum Fault {
    AppliedUnknown,
    UnappliedUnknown,
    Rejected,
    BeforeIntentDelete,
}

#[derive(Debug, PartialEq)]
enum Event {
    Gate,
    Commit(u64),
    Notify(u64),
}

struct RecordingMigration {
    probe: TableEngine,
    events: parking_lot::Mutex<Vec<Event>>,
    inner: Arc<ReplicatedTableKvBridge>,
    fault: Option<Fault>,
    commits: AtomicUsize,
}

impl RecordingMigration {
    fn attach(
        owner: &Arc<Store>,
        replica: &Arc<Store>,
        slab: Arc<dyn SlabPort>,
        fault: Option<Fault>,
        format: contracts::branch::BranchFrameFormatSource,
    ) -> (TableEngine, Arc<Self>) {
        let mut engine = TableEngine::new(owner.clone(), slab, format);
        let bridge = Arc::new(Self {
            probe: engine.clone(),
            inner: ReplicatedTableKvBridge::primary(owner.clone(), replica.clone()),
            events: parking_lot::Mutex::default(),
            commits: AtomicUsize::new(0),
            fault,
        });
        engine.bridge = BridgeSlot::some(bridge.clone());
        (engine, bridge)
    }

    fn record_unlocked(&self, scope: u64, event: Event) {
        let _maint = self
            .probe
            .vector_maint_lock
            .try_lock()
            .expect("maintenance lock held during callback");
        let _guard = self.probe.lock_write_shard(TableId(scope));
        self.events.lock().push(event);
    }

    fn assert_events(&self, count: usize) {
        let events = self.events.lock();
        assert_eq!(events.first(), Some(&Event::Gate));
        assert_eq!(events.len(), 1 + count * 2, "{events:?}");
        for i in 1..=count {
            let Event::Commit(generation) = events[i] else {
                panic!("expected commit: {events:?}")
            };
            assert_eq!(events[count + i], Event::Notify(generation));
        }
    }
}

impl KvDurabilityPort for RecordingMigration {
    fn acquisition_epoch(&self) -> Result<contracts::slab::publication::Epoch> {
        self.inner.acquisition_epoch()
    }
    fn approve_acquisition(&self, d: &contracts::slab::publication::Decision<'_>) -> Result<u64> {
        if d.publishing() {
            self.commit_kv_ops_with_generation(d.scope(), &d.encoded()?)?
                .ok_or(Error::FeatureNotActive)
        } else {
            self.inner.approve_acquisition(d)
        }
    }

    fn after_commit(&self, scope: u64, generation: u64) -> Result<()> {
        self.record_unlocked(scope, Event::Notify(generation));
        Ok(())
    }

    fn before_write(&self, scope: u64) -> Result<()> {
        self.record_unlocked(scope, Event::Gate);
        if matches!(self.fault, Some(Fault::Rejected)) {
            return Err(Error::Backend("migration rejected".into()));
        }
        self.inner.before_write(scope)
    }

    fn commit_kv_ops_with_generation(&self, scope: u64, ops: &[u8]) -> Result<Option<u64>> {
        let call = self.commits.fetch_add(1, Ordering::Relaxed);
        match (call, self.fault) {
            (0, Some(Fault::UnappliedUnknown)) => {
                return Err(Error::OutcomeUnknown("rewrite did not apply".into()));
            }
            (1, Some(Fault::BeforeIntentDelete)) => {
                return Err(Error::Backend(
                    "interrupted before deleting the intent".into(),
                ));
            }
            _ => {}
        }
        let applied = self.inner.commit_kv_ops_with_generation(scope, ops)?;
        let store = self.probe.store();
        let projected = store.generation()?;
        assert_eq!(applied, Some(projected));
        if call == 0 && matches!(self.fault, Some(Fault::AppliedUnknown)) {
            return Err(Error::OutcomeUnknown("rewrite applied".into()));
        }
        self.events.lock().push(Event::Commit(projected));
        // Force an unrelated table write and checkpoint before returning the receipt.
        // Any post-bridge Store sample would now report the other table's generation.
        let other = keys::spfresh_dir_format_key(TableId(scope + 1), 1)?;
        store.commit_kv_ops(
            &[KvOp::Put(&other, &DIRECTORY_FORMAT_STAMP)],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
        store.flush_delta_overlay()?;
        assert!(store.generation()? > projected);
        store.commit_kv_ops(&[KvOp::Delete(&other)], DEFAULT_KV_COMMIT_TIMEOUT)?;
        Ok(applied)
    }
}

fn legacy_directory(dir: &CentroidDirectory) -> Result<Vec<u8>> {
    let v2 = dir.encode()?;
    let body = verify_blake3_frame(&v2, &DIRECTORY_MAGIC, 0)?;
    // v1 has a reserved byte after the raw encoding and no configured target.
    let mut legacy = Vec::from(1u32.to_le_bytes());
    legacy.extend_from_slice(&body[4..23]);
    legacy.push(0);
    legacy.extend_from_slice(&body[26..]);
    Ok(seal_blake3_frame(&DIRECTORY_MAGIC, &legacy))
}

#[test]
fn directory_upgrade_resumes_after_restart_and_follower_takeover() -> Result<()> {
    exercise_directory_upgrade(false)
}

#[test]
fn hidden_directory_is_ready_before_same_term_binding() -> Result<()> {
    exercise_directory_upgrade(true)
}

fn exercise_directory_upgrade(hidden: bool) -> Result<()> {
    let mut cluster = K4TableCluster::new(if hidden {
        "hidden-vector-migration"
    } else {
        "vector-migration"
    })?;
    let name = TableName::parse("legacy-vectors")?;
    assert_eq!(cluster.shard_count(), DEFAULT_TEST_SHARD_COUNT);
    let tid = TableId(396);
    let index_id = keys::deterministic_index_id("vec-idx");
    let dir_key = keys::spfresh_dir_key(tid, index_id)?;
    let stamp_key = keys::spfresh_dir_format_key(tid, index_id)?;
    let release_prefix = keys::spfresh_dir_release_prefix(tid, index_id)?;
    let dim = 1024;
    let query = vec_req(tid, "vec-idx", vec![1.0; dim], 1);
    let mut expected = Vec::new();
    let faults = [
        Fault::AppliedUnknown,
        Fault::UnappliedUnknown,
        Fault::Rejected,
        Fault::BeforeIntentDelete,
    ];
    for (shard, fault) in faults.into_iter().enumerate() {
        let engine = &cluster.primary_engines[shard];
        let schema = full_schema(tid, name.as_str(), QuantizationKind::Float32, dim as u16, 7);
        if hidden {
            engine.create_hidden_generation_table(
                &schema,
                &TableGeneration {
                    n: 1,
                    provider_fingerprint: "legacy-vectors-v1".into(),
                    activated_at_ms: None,
                },
            )?;
        } else {
            engine.create_table(&schema)?;
        }
        put_v(engine, tid, "pk", 1, vec![1.0 + shard as f32; dim])?;
        SpfreshMaintainer::new(engine).maintain_once(tid, "vec-idx")?;
        let directory = load_centroid_directory(
            &engine.store().snapshot()?,
            cluster.slab.as_ref(),
            tid,
            index_id,
        )?
        .unwrap();
        assert_eq!(directory.entries.len(), 1);
        let hit = engine.vector_query(&query)?.hits.remove(0);
        let original = engine.store().snapshot()?.get(&dir_key)?.unwrap();
        let original_ptrs = decode_slab_row_ptrs(&original)?;
        assert_eq!(original_ptrs.len(), 1);
        let legacy = legacy_directory(&directory)?;
        let legacy_ptr = cluster.slab.put(&legacy)?;
        // A separate reference exposes any second decrement when the intent is replayed.
        cluster.slab.pin(&legacy_ptr)?;
        let mut legacy_raw = vec![ROW_TAG_SLAB];
        legacy_ptr.encode_into(&mut legacy_raw)?;
        expected.push((
            directory.encode()?,
            hit.key,
            hit.score.to_bits(),
            legacy_ptr,
            fault,
        ));
        if shard == 0 {
            let mut unconfigured = directory;
            unconfigured.config.nlist_target = NlistTarget::Unconfigured;
            engine.store().commit_kv_ops(
                &[KvOp::Put(&dir_key, &unconfigured.encode()?)],
                DEFAULT_KV_COMMIT_TIMEOUT,
            )?;
            assert!(matches!(
                load_centroid_directory(
                    &engine.store().snapshot()?,
                    cluster.slab.as_ref(),
                    tid,
                    index_id
                ),
                Err(Error::Corruption(_))
            ));
        }
        for store in [
            &cluster.primary_stores[shard],
            &cluster.follower_stores[shard],
        ] {
            store.commit_kv_ops(
                &[KvOp::Put(&dir_key, &legacy_raw), KvOp::Delete(&stamp_key)],
                DEFAULT_KV_COMMIT_TIMEOUT,
            )?;
        }
        cluster.slab.release_batch(&original_ptrs)?;
    }

    cluster.restart();
    for (shard, (encoded, _, _, legacy_ptr, fault)) in expected.iter().enumerate() {
        let primary = Arc::clone(&cluster.primary_stores[shard]);
        let follower = Arc::clone(&cluster.follower_stores[shard]);
        let slab: Arc<dyn SlabPort> = cluster.slab.clone();
        let fenced = &cluster.follower_engines[shard];
        assert!(matches!(
            fenced.activate_vector_directory_format(),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            fenced.vector_query(&query),
            Err(Error::Corruption(_))
        ));

        let (interrupted, bridge) = RecordingMigration::attach(
            &primary,
            &follower,
            slab,
            Some(*fault),
            cluster.primary_engines[shard].branch_frame_format.clone(),
        );
        let result = interrupted.activate_vector_directory_format();
        match fault {
            Fault::AppliedUnknown | Fault::UnappliedUnknown => {
                assert!(matches!(result, Err(Error::OutcomeUnknown(_))));
            }
            Fault::Rejected | Fault::BeforeIntentDelete => {
                assert!(matches!(result, Err(Error::Backend(_))));
            }
        }
        bridge.assert_events(usize::from(matches!(fault, Fault::BeforeIntentDelete)));
        let applied = !matches!(fault, Fault::UnappliedUnknown | Fault::Rejected);
        for store in [&primary, &follower] {
            let snap = store.snapshot()?;
            let raw = snap.get(&dir_key)?.unwrap();
            let ptrs = decode_slab_row_ptrs(&raw)?;
            assert_eq!(ptrs.len(), 1);
            let bytes = decode_raw_or_slab(cluster.slab.as_ref(), &raw)?;
            if applied {
                assert_ne!(ptrs[0], *legacy_ptr);
                assert_eq!(bytes.as_ref(), encoded);
            } else {
                assert_eq!(ptrs[0], *legacy_ptr);
                assert_ne!(bytes.as_ref(), encoded);
            }
            assert!(snap.get(&stamp_key)?.is_none());
            let page = snap.scan_prefix(&release_prefix, None, 1)?;
            assert_eq!(page.entries.len(), usize::from(applied));
        }
        assert!(matches!(
            fenced.vector_query(&query),
            Err(Error::Corruption(_))
        ));
    }

    cluster.restart();
    for (shard, (encoded, key, distance, legacy_ptr, fault)) in expected.into_iter().enumerate() {
        let (owner, replica): (&Arc<Store>, &Arc<Store>) = if shard % 2 == 0 {
            (
                &cluster.primary_stores[shard],
                &cluster.follower_stores[shard],
            )
        } else {
            (
                &cluster.follower_stores[shard],
                &cluster.primary_stores[shard],
            )
        };
        let slab: Arc<dyn SlabPort> = cluster.slab.clone();
        let (engine, bridge) = RecordingMigration::attach(
            owner,
            replica,
            slab,
            None,
            cluster.primary_engines[shard].branch_frame_format.clone(),
        );
        // Both unknown outcomes already acquired the replacement. An unapplied
        // publication must reuse that exact extent on takeover.
        let staged = matches!(fault, Fault::UnappliedUnknown).then(|| {
            cluster
                .slab
                .cas_index()
                .lookup_live_ptr(ContentId::from_bytes(&encoded))
                .expect("unapplied publication must retain its acquisition")
        });
        let refs_before = slab_live_extent_count(&cluster.slab);
        engine.activate_vector_directory_format()?;
        engine.activate_vector_directory_format()?;
        // The second activation must not even gate an already stamped directory.
        let rewrite = matches!(fault, Fault::UnappliedUnknown | Fault::Rejected);
        bridge.assert_events(if rewrite { 3 } else { 2 });
        // Rejection acquires a fresh pin to offset retirement. BeforeIntentDelete
        // already released the legacy pin before the interruption.
        let expected_release = u64::from(matches!(
            fault,
            Fault::AppliedUnknown | Fault::UnappliedUnknown
        ));
        assert_eq!(
            slab_live_extent_count(&cluster.slab),
            refs_before - expected_release
        );
        for store in [owner, replica] {
            let snap = store.snapshot()?;
            if let Some(ptr) = staged {
                assert_eq!(decode_slab_row_ptrs(&snap.get(&dir_key)?.unwrap())?, [ptr]);
            }
            let dir =
                load_centroid_directory(&snap, cluster.slab.as_ref(), tid, index_id)?.unwrap();
            assert_eq!(
                snap.get(&stamp_key)?.as_deref(),
                Some(DIRECTORY_FORMAT_STAMP.as_slice())
            );
            assert!(
                snap.scan_prefix(&release_prefix, None, 1)?
                    .entries
                    .is_empty()
            );
            assert_eq!(dir.config.nlist_target, NlistTarget::Configured(7));
            assert_eq!(dir.encode()?, encoded);
        }
        // Limit the recording probe to activation. Maintenance has its own lock protocol.
        let engine = TableEngine::with_bridge(
            owner.clone(),
            bridge.inner.clone(),
            cluster.slab.clone(),
            engine.branch_frame_format.clone(),
        );
        if hidden {
            assert!(engine.list_tables()?.is_empty());
            engine.bind_table_name_for_generation(&name, tid, &|| 1_000)?;
        }
        assert_eq!(engine.get_table_schema_by_name(&name)?.id, tid);
        let cas = cluster.slab.cas_index();
        let hit = engine.vector_query(&query)?.hits.remove(0);
        assert_eq!((hit.key, hit.score.to_bits()), (key, distance));
        assert_eq!(
            SpfreshMaintainer::new(&engine)
                .maintain_once(tid, "vec-idx")?
                .compacted_vectors,
            1
        );
        engine.delete_table(tid)?;
        assert_eq!(cas.lookup_live_ptr(legacy_ptr.content_id), Some(legacy_ptr));
        cluster.slab.release(&legacy_ptr)?;
    }
    assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[tid], &cluster.slab)?;
    Ok(())
}

#[test]
fn companion_conversion_survives_restart_and_promotion() -> Result<()> {
    use crate::engine::{
        store_io,
        vector_tiering::{
            ColdVectorManifest, load_cold_manifest_snap, load_full_cold_posting_list,
        },
    };
    use vector::spfresh::{POSTING_MAGIC, PostingList, codec::DIRECTORY_ONLY_STAMP};
    const ROOT: &str = "SPFRESH_POSTING_RECOVERY_ROOT";
    const TAG: &str = "companion-migration";
    let tid = TableId(397);
    let index = keys::deterministic_index_id("vec-idx");
    let stamp = keys::spfresh_dir_format_key(tid, index)?;
    let query = vec_req(tid, "vec-idx", vec![1.0; 16], 1);
    if let Some(root) = std::env::var_os(ROOT) {
        let root = std::path::PathBuf::from(root);
        let cluster = K4TableCluster::open_at(TAG, Some(&root), true)?;
        for (shard, engine) in cluster.primary_engines.iter().enumerate() {
            engine.activate_vector_directory_format()?;
            engine.activate_vector_directory_format()?;
            let snap = engine.store().snapshot()?;
            let slab = cluster.slab.as_ref();
            let dir = load_centroid_directory(&snap, slab, tid, index)?.unwrap();
            let lid = dir.entries[0].list_id;
            let restored = if shard % 2 == 0 {
                let codes = store_io::load_posting_list_codes_only(&snap, slab, tid, index, lid)?;
                assert_eq!(codes.raw_vecs.capacity(), 0);
                store_io::load_posting_list(&snap, slab, tid, index, lid)?
            } else {
                let cold = load_cold_manifest_snap(&snap, slab, tid, index)?.unwrap();
                let codes = engine.load_cold_posting_list(tid, index, &cold, lid)?;
                assert_eq!(codes.raw_vecs.capacity(), 0);
                load_full_cold_posting_list(slab, &cold, lid)?
            };
            assert_eq!(
                restored.raw_vecs,
                (1.0 + shard as f32).to_le_bytes().repeat(16)
            );
            drop(snap);
            assert_eq!(engine.vector_query(&query)?.hits.len(), 1);
            put_v(engine, tid, "other", 2, vec![2.0; 16])?;
            assert_eq!(
                SpfreshMaintainer::new(engine)
                    .maintain_once(tid, "vec-idx")?
                    .compacted_vectors,
                2
            );
            engine.delete_table(tid)?;
        }
        assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
        assert_zero_residual_storage(&cluster.follower_stores, &[tid], &cluster.slab)?;
        return model::fs::atomic_write(&root.join("verified"), b"ok", Some(0o600));
    }
    let cluster = K4TableCluster::new(TAG)?;
    assert!(cluster.shard_count() >= 4);
    for (shard, engine) in cluster.primary_engines.iter().enumerate() {
        engine.create_table(&full_schema(
            tid,
            "legacy-postings",
            QuantizationKind::Float32,
            16,
            1,
        ))?;
        put_v(engine, tid, "pk", 1, vec![1.0 + shard as f32; 16])?;
        SpfreshMaintainer::new(engine).maintain_once(tid, "vec-idx")?;
        let slab = cluster.slab.as_ref();
        let snap = engine.store().snapshot()?;
        let lid = load_centroid_directory(&snap, slab, tid, index)?
            .unwrap()
            .entries[0]
            .list_id;
        let full = store_io::load_posting_list(&snap, slab, tid, index, lid)?;
        drop(snap);
        let encoded = full.encode()?;
        let body = verify_blake3_frame(&encoded, &POSTING_MAGIC, 0)?;
        // v1 embedded exact vectors instead of the width and one chunk digest.
        let mut legacy = body[..body.len() - 4 - 32].to_vec();
        legacy[..4].copy_from_slice(&1u32.to_le_bytes());
        legacy.extend_from_slice(&full.raw_vecs);
        let legacy = seal_blake3_frame(&POSTING_MAGIC, &legacy);
        assert!(PostingList::decode(&legacy).is_err());
        let (key, value) = if shard % 2 == 0 {
            (keys::vec_list_extent_key(tid, index, lid)?, legacy)
        } else {
            engine.seal_cold_vector_lists(tid, "vec-idx", None)?;
            let mut cold =
                load_cold_manifest_snap(&engine.store().snapshot()?, slab, tid, index)?.unwrap();
            let extent = cold.lists.get_mut(&lid).unwrap();
            let old = std::mem::replace(&mut extent.posting_ptr, slab.put(&legacy)?);
            slab.release(&old)?;
            (ColdVectorManifest::meta_key(tid, index)?, cold.encode()?)
        };
        let owner = &cluster.primary_stores[shard];
        let replica = &cluster.follower_stores[shard];
        for store in [owner, replica] {
            store.commit_kv_ops(
                &[
                    KvOp::Put(&key, &value),
                    KvOp::Put(&stamp, &DIRECTORY_ONLY_STAMP),
                ],
                DEFAULT_KV_COMMIT_TIMEOUT,
            )?;
        }
        if shard == 0 {
            let raw_key = keys::vec_raw_extent_key(tid, index, lid)?;
            for bad in [KvOp::Delete(&raw_key), KvOp::Put(&raw_key, &[0; 64])] {
                owner.commit_kv_ops(&[bad], DEFAULT_KV_COMMIT_TIMEOUT)?;
                assert!(engine.activate_vector_directory_format().is_err());
                assert_eq!(
                    owner.snapshot()?.get(&key)?.as_deref(),
                    Some(value.as_slice())
                );
            }
            owner.commit_kv_ops(
                &[KvOp::Put(&raw_key, &full.raw_vecs)],
                DEFAULT_KV_COMMIT_TIMEOUT,
            )?;
        }
        let (interrupted, _) = RecordingMigration::attach(
            owner,
            replica,
            cluster.slab.clone(),
            Some(Fault::AppliedUnknown),
            engine.branch_frame_format.clone(),
        );
        assert!(matches!(
            interrupted.activate_vector_directory_format(),
            Err(Error::OutcomeUnknown(_))
        ));
        assert!(matches!(
            interrupted.vector_query(&query),
            Err(Error::Corruption(_))
        ));
    }
    let dir = cluster._owned_dir.unwrap();
    drop((
        cluster.primary_engines,
        cluster.follower_engines,
        cluster.primary_stores,
        cluster.follower_stores,
        cluster.slab,
    ));
    let module = module_path!().split_once("::").unwrap().1;
    let status = std::process::Command::new(std::env::current_exe()?)
        .arg("--exact")
        .arg(format!(
            "{module}::companion_conversion_survives_restart_and_promotion"
        ))
        .env(ROOT, dir.path())
        .status()?;
    assert!(status.success() && dir.path().join("verified").is_file());
    Ok(())
}
