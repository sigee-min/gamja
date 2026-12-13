//! Cold Tier 2 runtime subsystem: universal `SlabPort`, S3-FIFO posting/sparse caches, and vector perf counters.

use crate::{
    engine::{
        TableEngine,
        codec::decode_raw_or_slab,
        hybrid::codec::ColdSparseManifest,
        schema_cache::table_directory_prefix,
        store_io::scan_snapshot_prefix,
        vector_tiering::{
            AtomicVectorPerfMetrics, ColdPostingCache, ColdSparseCache, ColdVectorManifest,
            DEFAULT_COLD_CACHE_BYTES,
        },
    },
    keys::ColdManifestKind,
};
use contracts::{slab::SlabPort, table::TableId};
use model::{Error, Result, binary::read_u64_be, log};
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use volume::{KvOp, Store};

/// Maximum number of individual manifest keys retained for deferred reconciliation
/// before collapsing into a bounded full-reload flag.
const MAX_PENDING_COLD_MANIFEST_RECONCILE: usize = 256;

#[derive(Default)]
struct PendingColdReconcile {
    full_reload: bool,
    keys: BTreeMap<Vec<u8>, (ColdManifestKind, u64)>,
    generation: u64,
}

impl PendingColdReconcile {
    fn is_pending(&self) -> bool {
        self.full_reload || !self.keys.is_empty()
    }

    fn record_failed(&mut self, key: Vec<u8>, kind: ColdManifestKind, generation: u64) {
        if self.full_reload {
            return;
        }
        if self.keys.contains_key(&key) || self.keys.len() < MAX_PENDING_COLD_MANIFEST_RECONCILE {
            self.keys.insert(key, (kind, generation));
        } else {
            self.mark_full_reload();
        }
    }

    fn mark_full_reload(&mut self) {
        self.full_reload = true;
        self.keys.clear();
    }
}

#[derive(Default)]
struct ColdAccountingReconciler {
    has_pending: AtomicBool,
    state: Mutex<PendingColdReconcile>,
}

impl ColdAccountingReconciler {
    #[inline]
    fn has_pending(&self) -> bool {
        self.has_pending.load(Ordering::Acquire)
    }

    #[inline]
    fn sync_flag(&self, state: &PendingColdReconcile) {
        self.has_pending
            .store(state.is_pending(), Ordering::Release);
    }
}

enum ProjectedManifestOp<'a> {
    Put(ColdManifestKind, &'a [u8]),
    Delete,
}

#[cfg(test)]
pub(crate) fn test_slab_port_for_store(store: &Store) -> Arc<dyn SlabPort> {
    Arc::new(
        replication::slab::SlabFabric::open_embedded_container(store.block_container(), None)
            .expect("embedded test SlabFabric must open"),
    )
}

/// Cohesive Cold Tier 2 + `SlabPort` runtime owned by [`crate::engine::TableEngine`].
#[derive(Clone)]
pub(super) struct ColdTierRuntime {
    slab_port: Arc<dyn SlabPort>,
    cold_cache: Arc<ColdPostingCache>,
    cold_sparse_cache: Arc<ColdSparseCache>,
    vector_perf: Arc<AtomicVectorPerfMetrics>,
    reconcile: Arc<ColdAccountingReconciler>,
}

impl ColdTierRuntime {
    pub(super) fn new(store: &Store, slab_port: Arc<dyn SlabPort>) -> Self {
        let runtime = Self {
            slab_port,
            cold_cache: Arc::new(ColdPostingCache::new(DEFAULT_COLD_CACHE_BYTES)),
            cold_sparse_cache: Arc::new(ColdSparseCache::new(DEFAULT_COLD_CACHE_BYTES)),
            vector_perf: Arc::new(AtomicVectorPerfMetrics::default()),
            reconcile: Arc::new(ColdAccountingReconciler::default()),
        };
        runtime.reload_cold_index_bytes(store);
        runtime
    }

    pub(super) fn record_local_cold_index_bytes(&self, changes: Vec<(Vec<u8>, u64)>) {
        if changes.is_empty() {
            return;
        }
        let mut state = self.reconcile.state.lock();
        state.generation = state.generation.wrapping_add(1);
        for (key, _) in &changes {
            state.keys.remove(key);
        }
        self.reconcile.sync_flag(&state);
        self.vector_perf.record_cold_index_bytes(changes);
    }

    fn reload_cold_index_bytes(&self, store: &Store) {
        let gen_before = self.reconcile.state.lock().generation;
        match seed_cold_index_bytes(store, self.slab_port.as_ref()) {
            Ok((entries, failed_keys, _)) => {
                self.publish_cold_reload(gen_before, entries, failed_keys);
            }
            Err(err) => {
                log::warn(
                    "table",
                    "could not finish loading cold index accounting",
                    &[log::Field::display("error", &err)],
                );
                let mut state = self.reconcile.state.lock();
                state.mark_full_reload();
                self.reconcile.sync_flag(&state);
            }
        }
    }

    fn publish_cold_reload(
        &self,
        gen_before: u64,
        entries: Vec<(Vec<u8>, u64)>,
        failed_keys: Vec<(Vec<u8>, ColdManifestKind)>,
    ) {
        let mut state = self.reconcile.state.lock();
        if state.generation == gen_before {
            self.vector_perf.replace_cold_index_bytes(entries);
            state.full_reload = false;
            state.keys.clear();
            for (key, kind) in failed_keys {
                state.record_failed(key, kind, gen_before);
            }
        } else {
            // A concurrent update superseded the snapshot, including its failed keys.
            state.mark_full_reload();
        }
        self.reconcile.sync_flag(&state);
    }

    pub(super) fn reconcile_if_pending(&self, store: &Store) {
        if !self.reconcile.has_pending() {
            return;
        }
        if let Err(err) = self.reconcile_pending(store) {
            log::warn(
                "table",
                "could not reconcile pending cold index accounting",
                &[log::Field::display("error", &err)],
            );
        }
    }

    fn reconcile_pending(&self, store: &Store) -> Result<()> {
        let (full_reload, gen_before, pending_keys) = {
            let state = self.reconcile.state.lock();
            if !state.is_pending() {
                self.reconcile.sync_flag(&state);
                return Ok(());
            }
            let keys = if state.full_reload {
                Vec::new()
            } else {
                state
                    .keys
                    .iter()
                    .map(|(key, &(kind, _))| (key.clone(), kind))
                    .collect()
            };
            (state.full_reload, state.generation, keys)
        };

        if full_reload {
            let (entries, failed_keys, first_err) =
                seed_cold_index_bytes(store, self.slab_port.as_ref())?;
            self.publish_cold_reload(gen_before, entries, failed_keys);
            return match first_err {
                Some(err) => Err(err),
                None => Ok(()),
            };
        }

        let snap = store.snapshot()?;
        let slab = self.slab_port.as_ref();
        let mut resolved = Vec::with_capacity(pending_keys.len());
        let mut first_err: Option<Error> = None;
        for (key, kind) in pending_keys {
            match snap.get_with(&key, |raw| cold_manifest_bytes(kind, slab, raw)) {
                Ok(bytes) => resolved.push((key, bytes.unwrap_or(0))),
                Err(err) => {
                    log::warn(
                        "table",
                        "could not reconcile pending cold manifest for index accounting",
                        &[
                            log::Field::debug("key", &key),
                            log::Field::display("error", &err),
                        ],
                    );
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        let mut state = self.reconcile.state.lock();
        let mut changes = Vec::with_capacity(resolved.len());
        for (key, bytes) in resolved {
            if matches!(state.keys.get(&key), Some(&(_, recorded_gen)) if recorded_gen <= gen_before)
            {
                state.keys.remove(&key);
                changes.push((key, bytes));
            }
        }
        self.reconcile.sync_flag(&state);
        self.vector_perf.record_cold_index_bytes(changes);
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub(super) fn set_slab_port(&mut self, slab_port: Arc<dyn SlabPort>) {
        self.slab_port = slab_port;
    }

    #[cfg(test)]
    pub(super) fn set_cold_cache_bytes(&mut self, max_bytes: usize) {
        self.cold_cache = Arc::new(ColdPostingCache::new(max_bytes));
        self.cold_sparse_cache = Arc::new(ColdSparseCache::new(max_bytes));
    }

    #[inline]
    pub(super) fn slab_port(&self) -> &Arc<dyn SlabPort> {
        &self.slab_port
    }

    #[inline]
    pub(super) fn slab_port_cloned(&self) -> Arc<dyn SlabPort> {
        Arc::clone(&self.slab_port)
    }

    #[inline]
    pub(super) fn cold_cache(&self) -> &Arc<ColdPostingCache> {
        &self.cold_cache
    }

    #[inline]
    pub(super) fn cold_sparse_cache(&self) -> &Arc<ColdSparseCache> {
        &self.cold_sparse_cache
    }

    #[inline]
    pub(super) fn perf(&self) -> &Arc<AtomicVectorPerfMetrics> {
        &self.vector_perf
    }

    pub(super) fn invalidate_spfresh_index(&self, table_id: TableId, vidx_id: u32) {
        self.cold_cache.invalidate_index(table_id, vidx_id);
    }

    pub(super) fn invalidate_sparse_index(&self, table_id: TableId, sidx_id: u32) {
        self.cold_sparse_cache.invalidate_index(table_id, sidx_id);
    }

    pub(super) fn invalidate_table(&self, table_id: TableId) {
        self.cold_cache.invalidate_table(table_id);
        self.cold_sparse_cache.invalidate_table(table_id);
    }
}

impl TableEngine {
    /// Reconcile the initial inventory while replica projection is excluded by the caller.
    pub fn reload_cold_index_bytes(&self) {
        self.cold_runtime.reload_cold_index_bytes(&self.store);
    }

    /// Refresh the cold-byte gauge for manifest keys touched by committed replica projection.
    ///
    /// Committed deletes and inline puts update the gauge without acquiring a `Store` read view.
    /// Any manifest whose refresh fails (for example, due to transient `ResourceExhausted`) is
    /// retained in a bounded reconciliation set and retried on subsequent projections or metric
    /// reads.
    pub fn refresh_projected_cold_index_bytes(&self, ops: &[KvOp<'_>]) -> Result<()> {
        let mut touched: Option<BTreeMap<&[u8], ProjectedManifestOp<'_>>> = None;
        for op in ops {
            match *op {
                KvOp::Put(key, raw) => {
                    if let Some(kind) = ColdManifestKind::from_key(key) {
                        touched
                            .get_or_insert_with(BTreeMap::new)
                            .insert(key, ProjectedManifestOp::Put(kind, raw));
                    }
                }
                KvOp::Delete(key) => {
                    if ColdManifestKind::from_key(key).is_some() {
                        touched
                            .get_or_insert_with(BTreeMap::new)
                            .insert(key, ProjectedManifestOp::Delete);
                    }
                }
            }
        }
        let Some(touched) = touched else {
            if self.cold_runtime.reconcile.has_pending() {
                self.cold_runtime.reconcile_pending(&self.store)?;
            }
            return Ok(());
        };

        let slab = self.cold_runtime.slab_port().as_ref();
        let mut resolved = Vec::with_capacity(touched.len());
        let mut failed = Vec::new();
        let mut first_err: Option<Error> = None;
        for (key, op) in touched {
            match op {
                ProjectedManifestOp::Delete => resolved.push((key.to_vec(), 0)),
                ProjectedManifestOp::Put(kind, raw) => match cold_manifest_bytes(kind, slab, raw) {
                    Ok(bytes) => resolved.push((key.to_vec(), bytes)),
                    Err(err) => {
                        log::warn(
                            "table",
                            "could not refresh projected cold manifest for index accounting",
                            &[
                                log::Field::debug("key", &key),
                                log::Field::display("error", &err),
                            ],
                        );
                        failed.push((key.to_vec(), kind));
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                },
            }
        }

        {
            let mut state = self.cold_runtime.reconcile.state.lock();
            state.generation = state.generation.wrapping_add(1);
            let current_gen = state.generation;
            for (key, _) in &resolved {
                state.keys.remove(key);
            }
            for (key, kind) in failed {
                state.record_failed(key, kind, current_gen);
            }
            self.cold_runtime.reconcile.sync_flag(&state);
            self.cold_runtime.perf().record_cold_index_bytes(resolved);
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        if self.cold_runtime.reconcile.has_pending() {
            self.cold_runtime.reconcile_pending(&self.store)?;
        }
        Ok(())
    }
}

pub(super) fn cold_manifest_bytes(
    kind: ColdManifestKind,
    slab: &dyn SlabPort,
    raw: &[u8],
) -> Result<u64> {
    let bytes = decode_raw_or_slab(slab, raw)?;
    match kind {
        ColdManifestKind::Dense => Ok(ColdVectorManifest::decode(&bytes)?.total_logical_bytes()),
        ColdManifestKind::Sparse => Ok(ColdSparseManifest::decode(&bytes)?.total_logical_bytes()),
    }
}

type SeedColdResult = (
    Vec<(Vec<u8>, u64)>,
    Vec<(Vec<u8>, ColdManifestKind)>,
    Option<Error>,
);

fn seed_cold_index_bytes(store: &Store, slab: &dyn SlabPort) -> Result<SeedColdResult> {
    let snap = store.snapshot()?;
    let directory = table_directory_prefix()?;
    let mut entries = Vec::new();
    let mut failed = Vec::new();
    let mut first_err: Option<Error> = None;
    scan_snapshot_prefix(&snap, &directory, None, true, |key, _| {
        let table_id = TableId(read_u64_be(&key[directory.len()..])?);
        for kind in [ColdManifestKind::Dense, ColdManifestKind::Sparse] {
            let prefix = kind.prefix(table_id)?;
            scan_snapshot_prefix(&snap, &prefix, None, true, |key, raw| {
                match cold_manifest_bytes(kind, slab, raw) {
                    Ok(bytes) => entries.push((key.to_vec(), bytes)),
                    Err(err) => {
                        log::warn(
                            "table",
                            "could not load cold manifest for index accounting",
                            &[
                                log::Field::debug("key", &key),
                                log::Field::display("error", &err),
                            ],
                        );
                        failed.push((key.to_vec(), kind));
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
                Ok(true)
            })?;
        }
        Ok(true)
    })?;
    Ok((entries, failed, first_err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{codec::ROW_TAG_SLAB, vector_tiering::ColdListExtent};
    use bytes::Bytes;
    use contracts::slab::{CompactReport, ExtentPtr};
    use model::cdc::Sketch;
    use std::{io::Read, time::Duration};
    use tempfile::TempDir;
    use volume::{Limits, device::Group};

    struct FailingGetSlabPort {
        inner: Arc<dyn SlabPort>,
        fail_get: AtomicBool,
        on_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl FailingGetSlabPort {
        fn new(inner: Arc<dyn SlabPort>) -> Self {
            Self {
                inner,
                fail_get: AtomicBool::new(false),
                on_read: Mutex::default(),
            }
        }

        fn set_fail_get(&self, fail: bool) {
            self.fail_get.store(fail, Ordering::Release);
        }

        fn before_read(&self) -> Result<()> {
            let hook = self.on_read.lock().take();
            if let Some(hook) = hook {
                hook();
            }
            if self.fail_get.load(Ordering::Acquire) {
                return Err(Error::ResourceExhausted(
                    "injected transient slab read exhaustion".into(),
                ));
            }
            Ok(())
        }
    }

    impl SlabPort for FailingGetSlabPort {
        fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
            self.inner.put(raw)
        }

        fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
            self.inner.put_batch(chunks)
        }

        fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
            self.inner.put_stream(input)
        }

        fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
            self.inner.put_aligned(raw, frame_bytes)
        }

        fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
            self.inner.pin(ptr)
        }

        fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
            self.before_read()?;
            self.inner.get(ptr)
        }

        fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
            self.before_read()?;
            self.inner.get_batch(ptrs)
        }

        fn release(&self, ptr: &ExtentPtr) -> Result<()> {
            self.inner.release(ptr)
        }

        fn compact(&self) -> Result<CompactReport> {
            self.inner.compact()
        }
    }

    fn open_test_store(max_read_views: usize) -> Result<(TempDir, Arc<Store>)> {
        let dir = TempDir::new()?;
        let limits = Limits {
            max_read_views,
            ..Limits::default()
        };
        let group = Group::create_image(dir.path().join("cold-runtime.img"), 16 << 20)?;
        let store = Arc::new(Store::new(group, limits)?);
        Ok((dir, store))
    }

    fn encode_manifest(raw_len: u32) -> Result<Vec<u8>> {
        let mut ptr = ExtentPtr::ZERO_EXTENT;
        ptr.raw_len = raw_len;
        let manifest = ColdVectorManifest {
            manifest_epoch: 1,
            lists: BTreeMap::from([(
                1,
                ColdListExtent {
                    posting_ptr: ptr,
                    raw_chunk_vecs: 0,
                    raw_ptrs: Vec::new(),
                },
            )]),
        };
        manifest.encode()
    }

    fn encode_slab_manifest(slab: &dyn SlabPort, raw_len: u32) -> Result<Vec<u8>> {
        let manifest_bytes = encode_manifest(raw_len)?;
        let ptr = slab.put(&manifest_bytes)?;
        let mut raw = Vec::with_capacity(1 + 61);
        raw.push(ROW_TAG_SLAB);
        raw.extend_from_slice(&ptr.encode()?);
        Ok(raw)
    }

    #[test]
    fn startup_and_pending_reload_publish_only_current_snapshots() -> Result<()> {
        let (_dir, store) = open_test_store(4)?;
        let slab = Arc::new(FailingGetSlabPort::new(test_slab_port_for_store(&store)));
        let id = TableId(12);
        let directory = crate::engine::schema_cache::global_table_id_key(id)?;
        let good = ColdVectorManifest::meta_key(id, 1)?;
        let failed = ColdVectorManifest::meta_key(id, 2)?;
        let inline = encode_manifest(1024)?;
        let spilled = encode_slab_manifest(slab.as_ref(), 2048)?;
        store.commit_kv_ops(
            &[
                KvOp::Put(&directory, b"table"),
                KvOp::Put(&good, &inline),
                KvOp::Put(&failed, &spilled),
            ],
            Duration::from_secs(5),
        )?;

        for pending in [false, true] {
            for stale in [false, true] {
                let runtime = Arc::new(ColdTierRuntime::new(&store, slab.clone()));
                assert_eq!(runtime.perf().snapshot().cold_lrc_segment_bytes, 3072);
                if pending {
                    let mut state = runtime.reconcile.state.lock();
                    state.mark_full_reload();
                    runtime.reconcile.sync_flag(&state);
                }
                if stale {
                    let weak = Arc::downgrade(&runtime);
                    let key = good.clone();
                    *slab.on_read.lock() = Some(Box::new(move || {
                        weak.upgrade()
                            .unwrap()
                            .record_local_cold_index_bytes(vec![(key, 4096)]);
                    }));
                }
                slab.set_fail_get(true);
                if pending {
                    assert!(matches!(
                        runtime.reconcile_pending(&store),
                        Err(Error::ResourceExhausted(_))
                    ));
                } else {
                    runtime.reload_cold_index_bytes(&store);
                }
                assert!(runtime.reconcile.has_pending());
                {
                    let state = runtime.reconcile.state.lock();
                    assert_eq!(state.full_reload, stale);
                    if stale {
                        assert!(state.keys.is_empty());
                        assert_eq!(runtime.perf().snapshot().cold_lrc_segment_bytes, 6144);
                    } else {
                        assert_eq!(state.keys.len(), 1);
                        assert!(matches!(
                            state.keys.get(&failed),
                            Some((ColdManifestKind::Dense, 0))
                        ));
                        assert_eq!(runtime.perf().snapshot().cold_lrc_segment_bytes, 1024);
                    }
                }
                slab.set_fail_get(false);
                runtime.reconcile_pending(&store)?;
                assert!(!runtime.reconcile.has_pending());
                assert_eq!(runtime.perf().snapshot().cold_lrc_segment_bytes, 3072);
            }
        }
        Ok(())
    }

    #[test]
    fn reload_failure_tracking_collapses_only_above_limit() -> Result<()> {
        let (_dir, store) = open_test_store(4)?;
        let runtime = ColdTierRuntime::new(&store, test_slab_port_for_store(&store));
        let limit = MAX_PENDING_COLD_MANIFEST_RECONCILE;
        for count in [limit, limit + 1, 0] {
            let failures = (0..count)
                .map(|i| (i.to_be_bytes().to_vec(), ColdManifestKind::Dense))
                .collect();
            runtime.publish_cold_reload(0, Vec::new(), failures);
            let state = runtime.reconcile.state.lock();
            assert_eq!(state.full_reload, count > limit);
            assert_eq!(state.keys.len(), if count > limit { 0 } else { count });
            assert_eq!(runtime.reconcile.has_pending(), count != 0);
        }
        Ok(())
    }

    #[test]
    fn committed_delete_updates_gauge_without_read_view_under_exhaustion() -> Result<()> {
        let (_dir, store) = open_test_store(4)?;
        let slab = test_slab_port_for_store(&store);
        let engine = TableEngine::new(
            Arc::clone(&store),
            slab,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        let key = ColdVectorManifest::meta_key(TableId(7), 1)?;
        let raw = encode_manifest(4096)?;
        store.commit_kv_ops(&[KvOp::Put(&key, &raw)], Duration::from_secs(5))?;
        engine.refresh_projected_cold_index_bytes(&[KvOp::Put(&key, &raw)])?;
        assert_eq!(engine.vector_perf_metrics().cold_lrc_segment_bytes, 4096);

        // Exhaust all Store read views so store.snapshot() returns ResourceExhausted.
        let mut held = Vec::new();
        while let Ok(snap) = store.snapshot() {
            held.push(snap);
        }
        assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));

        store.commit_kv_ops(&[KvOp::Delete(&key)], Duration::from_secs(5))?;
        engine.refresh_projected_cold_index_bytes(&[KvOp::Delete(&key)])?;
        assert_eq!(
            engine.vector_perf_metrics().cold_lrc_segment_bytes,
            0,
            "committed delete must drop cold bytes without acquiring a read view"
        );
        drop(held);
        assert_eq!(engine.vector_perf_metrics().cold_lrc_segment_bytes, 0);
        Ok(())
    }

    #[test]
    fn failed_put_refresh_is_retained_and_reconciled_after_transient_exhaustion() -> Result<()> {
        let (_dir, store) = open_test_store(4)?;
        let base_slab = test_slab_port_for_store(&store);
        let slab = Arc::new(FailingGetSlabPort::new(base_slab));
        let engine = TableEngine::new(
            Arc::clone(&store),
            Arc::clone(&slab) as Arc<dyn SlabPort>,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );

        let key = ColdVectorManifest::meta_key(TableId(9), 1)?;
        let raw = encode_slab_manifest(slab.as_ref(), 8192)?;
        store.commit_kv_ops(&[KvOp::Put(&key, &raw)], Duration::from_secs(5))?;

        // Inject transient slab read exhaustion when the projected Put arrives.
        slab.set_fail_get(true);
        assert!(matches!(
            engine.refresh_projected_cold_index_bytes(&[KvOp::Put(&key, &raw)]),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(engine.cold_runtime.reconcile.has_pending());
        assert_eq!(engine.vector_perf_metrics().cold_lrc_segment_bytes, 0);

        // Clearing read pressure lets metric reconciliation recover the exact bytes.
        slab.set_fail_get(false);
        assert_eq!(engine.vector_perf_metrics().cold_lrc_segment_bytes, 8192);
        assert!(!engine.cold_runtime.reconcile.has_pending());

        // A subsequent Delete supersedes any failed Put without resurrecting stale bytes.
        let raw2 = encode_slab_manifest(slab.as_ref(), 16384)?;
        store.commit_kv_ops(&[KvOp::Put(&key, &raw2)], Duration::from_secs(5))?;
        slab.set_fail_get(true);
        assert!(matches!(
            engine.refresh_projected_cold_index_bytes(&[KvOp::Put(&key, &raw2)]),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(engine.cold_runtime.reconcile.has_pending());

        store.commit_kv_ops(&[KvOp::Delete(&key)], Duration::from_secs(5))?;
        engine.refresh_projected_cold_index_bytes(&[KvOp::Delete(&key)])?;
        assert!(!engine.cold_runtime.reconcile.has_pending());
        slab.set_fail_get(false);
        assert_eq!(engine.vector_perf_metrics().cold_lrc_segment_bytes, 0);
        Ok(())
    }

    #[test]
    fn pending_reconciliation_set_is_bounded_and_falls_back_to_full_reload() -> Result<()> {
        let (_dir, store) = open_test_store(4)?;
        let base_slab = test_slab_port_for_store(&store);
        let slab = Arc::new(FailingGetSlabPort::new(base_slab));
        let engine = TableEngine::new(
            Arc::clone(&store),
            Arc::clone(&slab) as Arc<dyn SlabPort>,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );

        let raw = encode_slab_manifest(slab.as_ref(), 1024)?;
        slab.set_fail_get(true);
        for vidx_id in 0..=(MAX_PENDING_COLD_MANIFEST_RECONCILE as u32) {
            let key = ColdVectorManifest::meta_key(TableId(11), vidx_id)?;
            assert!(matches!(
                engine.refresh_projected_cold_index_bytes(&[KvOp::Put(&key, &raw)]),
                Err(Error::ResourceExhausted(_))
            ));
        }
        {
            let state = engine.cold_runtime.reconcile.state.lock();
            assert!(state.full_reload);
            assert!(state.keys.is_empty());
        }

        // Clearing read pressure runs the full reload and clears the pending flag.
        slab.set_fail_get(false);
        assert_eq!(engine.vector_perf_metrics().cold_lrc_segment_bytes, 0);
        assert!(!engine.cold_runtime.reconcile.has_pending());
        Ok(())
    }
}
