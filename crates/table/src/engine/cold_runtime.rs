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

