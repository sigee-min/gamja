#![forbid(unsafe_code)]
//! Fail-closed immutable WORM COW Snapshots and checksum-verified restoration.

mod capture;
mod codec;
mod commit;
mod fence;
mod restore;
pub mod roots;

pub use capture::{DEFAULT_WORM_FALLBACK_CAPTURE_BYTES, WormCaptureBudget};
pub use fence::WormRetentionFence;
pub(crate) use fence::retention_change;
pub use roots::{
    WORM_PIN_PREFIX, WORM_RCPT_PREFIX, max_worm_pin_generation, visit_worm_live_receipts,
};

use self::{
    codec::{
        append_manifest_and_pin_writes, build_and_validate_lock_record, decode_worm_lock,
        encode_worm_lock, encode_worm_objects, resolve_worm_lock_replay, sort_and_validate_objects,
    },
    roots::{
        encode_receipt, list_worm_locks_from_snapshot, worm_lock_key, worm_obj_prefix,
        worm_pin_key, worm_rcpt_key, worm_rcpt_prefix, worm_snap_key,
    },
};
use super::RestoredObject;
use contracts::{
    ObjectService,
    security_shield::{WormLockRecord, WormLockTarget},
    slab::{CompactReport, ExtentPtr, SlabPort},
    storage::{KvDurabilityPort, NoopKvDurabilityPort},
};
use model::{ChunkId, Error, ObjectInfo, ObjectReference, PreparedReceipt, Result, cdc::Sketch};
use parking_lot::Mutex;
use std::{collections::BTreeMap, io::Read, sync::Arc};
use volume::{KvGuard, KvOp, Snapshot, Store};

/// Zero-copy object reference and metadata entry passed to [`SealWormSnapshotReq`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WormObjectInput {
    pub dataset_id: u64,
    pub key: String,
    pub generation: u64,
    pub size: u64,
    pub content_hash: Option<ChunkId>,
    pub receipt: Option<PreparedReceipt>,
    pub application_metadata: Vec<u8>,
    /// Optional inline payload for standalone tests without an `ObjectService` put beforehand.
    /// Written to `SlabFabric` (`0` 3-copy `worm_blk/` rows in `volume::Store`).
    pub inline_payload: Option<Vec<u8>>,
}

impl WormObjectInput {
    /// Construct a zero-copy WORM object input directly from an [`ObjectInfo`] listing entry.
    pub fn from_object_info(info: &ObjectInfo) -> Self {
        let receipt = match &info.reference {
            ObjectReference::Blob(receipt) => Some(receipt.clone()),
            ObjectReference::File(_) => None,
        };
        Self {
            dataset_id: info.dataset_id.0,
            key: info.key.clone(),
            generation: info.generation,
            size: info.size,
            content_hash: info.content_hash,
            receipt,
            application_metadata: info.application_metadata.clone(),
            inline_payload: None,
        }
    }

    /// Construct a test input from raw payload bytes (stored via `SlabFabric`, never `worm_blk/`).
    pub fn inline(
        dataset_id: u64,
        key: impl Into<String>,
        generation: u64,
        payload: Vec<u8>,
        application_metadata: Vec<u8>,
    ) -> Self {
        Self {
            dataset_id,
            key: key.into(),
            generation,
            size: payload.len() as u64,
            content_hash: None,
            receipt: None,
            application_metadata,
            inline_payload: Some(payload),
        }
    }
}

/// Request to seal a fail-closed immutable WORM snapshot lock.
#[derive(Clone, Debug)]
pub struct SealWormSnapshotReq {
    pub lock_id: String,
    pub target: WormLockTarget,
    pub sealed_at_ms: u64,
    pub retain_secs: u64,
    pub sealed_by: String,
    pub objects: Vec<WormObjectInput>,
    pub pinned_receipts: Vec<PreparedReceipt>,
}

/// Result returned by [`WormLockStore::restore_from_worm_lock`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredWormSnapshot {
    pub lock: WormLockRecord,
    pub objects: Vec<RestoredObject>,
    pub verified_objects: usize,
    pub verified_bytes: u64,
    pub manifest_blake3_hex: String,
}

struct UnwiredWormSlab;

impl UnwiredWormSlab {
    fn err() -> Error {
        Error::InvalidArgument("WormLockStore restore requires SlabPort".into())
    }
}

impl SlabPort for UnwiredWormSlab {
    fn put(&self, _: &[u8]) -> Result<ExtentPtr> {
        Err(Self::err())
    }

    fn put_batch(&self, _: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        Err(Self::err())
    }

    fn put_stream(&self, _: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        Err(Self::err())
    }

    fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
        Err(Self::err())
    }

    fn pin(&self, _: &ExtentPtr) -> Result<ExtentPtr> {
        Err(Self::err())
    }

    fn get(&self, _: &ExtentPtr) -> Result<bytes::Bytes> {
        Err(Self::err())
    }

    fn get_batch(&self, _: &[ExtentPtr]) -> Result<Vec<bytes::Bytes>> {
        Err(Self::err())
    }

    fn release(&self, _: &ExtentPtr) -> Result<()> {
        Err(Self::err())
    }

    fn compact(&self) -> Result<CompactReport> {
        Err(Self::err())
    }
}

/// Persistent fail-closed WORM lock manager backed by a shard's `volume::Store`.
pub struct WormLockStore {
    store: Arc<Store>,
    slab: Arc<dyn SlabPort>,
    durability: Arc<dyn KvDurabilityPort>,
    runtime: Option<Arc<crate::approval::Runtime>>,
    /// Temporary pre-infection `Snapshot` handles captured before sealing and released on seal.
    pinned_snapshots: Mutex<BTreeMap<u64, Arc<Snapshot>>>,
}

impl WormLockStore {
    /// Attach a metadata/lock-only WORM lock store (failing closed on payload assembly/restore).
    pub fn new(store: Arc<Store>) -> Self {
        Self::with_slab(store, Arc::new(UnwiredWormSlab))
    }

    /// Attach a WORM lock store with a mandatory [`SlabPort`] for full snapshot seal/restore.
    pub fn with_slab(store: Arc<Store>, slab: Arc<dyn SlabPort>) -> Self {
        Self {
            store,
            slab,
            durability: Arc::new(NoopKvDurabilityPort),
            runtime: None,
            pinned_snapshots: Mutex::new(BTreeMap::new()),
        }
    }

    /// Attach a shard-scoped replicated [`KvDurabilityPort`] for Tier-1 fencing and replication.
    pub fn with_durability(mut self, durability: Arc<dyn KvDurabilityPort>) -> Self {
        self.durability = durability;
        self
    }

    pub(crate) fn with_runtime(mut self, runtime: Arc<crate::approval::Runtime>) -> Self {
        self.durability = runtime.clone();
        self.runtime = Some(runtime);
        self
    }

    /// Clone the underlying `volume::Store` handle.
    pub fn store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    /// Open a read `Snapshot` of the underlying volume `Store`.
    pub fn snapshot(&self) -> Result<Snapshot> {
        if let Some(runtime) = &self.runtime {
            runtime.settle_all_pending_objects()?;
        }
        self.store.snapshot()
    }

    /// Build a [`WormCaptureBudget`] capped to the smaller of
    /// [`DEFAULT_WORM_FALLBACK_CAPTURE_BYTES`] and the underlying store's `max_result_bytes`.
    pub fn default_capture_budget(&self) -> WormCaptureBudget {
        self.capture_budget(DEFAULT_WORM_FALLBACK_CAPTURE_BYTES)
    }

    /// Build a [`WormCaptureBudget`] capped to the smaller of `max_fallback_bytes` and the
    /// underlying store's `max_result_bytes`.
    pub fn capture_budget(&self, max_fallback_bytes: usize) -> WormCaptureBudget {
        WormCaptureBudget::new(max_fallback_bytes.min(self.store.limits().max_result_bytes))
    }

    /// Capture a [`WormObjectInput`] zero-copy when the native blob stage exists in `snap`,
    /// falling back to a bounded, [`WormCaptureBudget`]-leased `ObjectService::get_range` read
    /// only for uncheckpointed hot-journal small objects or file-backed entries.
    pub fn capture_object_input(
        &self,
        snap: &Snapshot,
        objects: &dyn ObjectService,
        info: &ObjectInfo,
        budget: &mut WormCaptureBudget,
    ) -> Result<WormObjectInput> {
        capture::capture_object_input_with_budget(&self.store, snap, objects, info, budget)
    }

    /// Capture and pin a clean baseline `Snapshot` at its current generation in memory.
    pub fn capture_baseline_snapshot(&self) -> Result<u64> {
        let snap = Arc::new(self.snapshot()?);
        let gen_num = snap.generation();
        self.pinned_snapshots.lock().insert(gen_num, snap);
        Ok(gen_num)
    }

    /// Seal an immutable WORM snapshot lock over `req.base_generation` and optional payloads/receipts.
    pub fn seal_worm_snapshot(&self, req: &SealWormSnapshotReq) -> Result<WormLockRecord> {
        let record = build_and_validate_lock_record(req)?;
        if let Some(runtime) = &self.runtime {
            runtime.settle_all_pending_objects()?;
        }
        // Order this seal wholly before or after every retention-gated deletion batch.
        let _retention = fence::retention_change();
        let _worm_guard = commit::lock_worm_id(&record.lock_id);
        // Serialize branch-scoped WORM seals with branch deletion fences (`lock_catalog` ->
        // `lock_overlay`) so a branch can never transition to both WORM-locked and `Deleted`.
        let _branch_guards = if let Some(raw_branch_id) = record.target.branch_id.as_deref() {
            let branch_id = contracts::branch::BranchId::parse(raw_branch_id)?;
            let catalog_guard = crate::branch::lock_catalog();
            let overlay_guard = crate::branch::lock_overlay(&branch_id);
            let meta_key = ::branch::keys::branch_meta_key(&branch_id);
            let snap_check = self.store.snapshot()?;
            match snap_check.get_with(&meta_key, ::branch::codec::decode_ref)? {
                None => return Err(Error::NotFound),
                Some(meta) if meta.status == contracts::branch::BranchStatus::Deleted => {
                    return Err(Error::Conflict(
                        format!(
                            "cannot seal WORM lock on branch '{branch_id}' with pending deletion fence"
                        )
                        .into(),
                    ));
                }
                Some(meta) if meta.status != contracts::branch::BranchStatus::Active => {
                    return Err(Error::Conflict(
                        format!(
                            "cannot seal WORM lock on non-active branch '{branch_id}' (status={:?})",
                            meta.status
                        )
                        .into(),
                    ));
                }
                Some(_) => {}
            }
            drop(snap_check);
            Some((catalog_guard, overlay_guard))
        } else {
            None
        };
        let lock_key = worm_lock_key(&record.lock_id);
        if self.store.get(&lock_key)?.is_some() {
            return self.resolve_existing_worm_lock_cas(&lock_key, &record);
        }

        let sorted_objects = sort_and_validate_objects(&req.objects)?;
        let mut retained = volume::kv::Retained::default();
        if let Some(policy) = self.store.publication_policy() {
            let mut totals = std::collections::BTreeMap::new();
            for object in &sorted_objects {
                let total = totals
                    .entry(model::DatasetId(object.dataset_id))
                    .or_insert(0_u64);
                *total = total
                    .checked_add(object.size)
                    .ok_or_else(|| Error::corruption("snapshot size overflow"))?;
            }
            retained = policy.retain(self.store.id(), &totals.into_iter().collect::<Vec<_>>())?;
        }
        let snap = self.store.snapshot()?;
        let initialize_index =
            snap.get_with(roots::READY, |_| Ok(()))?.is_none() && !roots::pending(&snap)?;
        let mut staging_writes: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut pinned_receipts = self.collect_worm_receipts(req, record.target.base_generation)?;
        for receipt in &pinned_receipts {
            if ::branch::history_pins::dataset_is_retiring(&snap, receipt.dataset_id)? {
                return Err(Error::DatasetRetiring);
            }
        }
        let mut staged_extents: Vec<ExtentPtr> = Vec::new();
        let (object_count, total_bytes, manifest_blake3) = match encode_worm_objects(
            &snap,
            &record.lock_id,
            &*self.slab,
            &sorted_objects,
            &mut staging_writes,
            &mut pinned_receipts,
            &mut staged_extents,
        ) {
            Ok(result) => result,
            Err(err) => {
                self.release_staged_extents(&staged_extents);
                return Err(err);
            }
        };
        let mut proofs = Vec::new();
        let mut seen_receipts = BTreeMap::new();
        for rcpt in &pinned_receipts {
            if let Some(previous) = seen_receipts.insert((rcpt.dataset_id, rcpt.operation_id), rcpt)
            {
                if previous != rcpt {
                    self.release_staged_extents(&staged_extents);
                    return Err(Error::conflict("inconsistent immutable receipt"));
                }
            } else {
                match crate::blob::journal::RootProof::capture(&snap, rcpt) {
                    Ok(proof) => proofs.push(proof),
                    Err(error) => {
                        self.release_staged_extents(&staged_extents);
                        return Err(error);
                    }
                }
                staging_writes.push((
                    worm_rcpt_key(&record.lock_id, rcpt),
                    encode_receipt(rcpt).to_vec(),
                ));
            }
        }

        drop(snap);
        let mut seal_writes: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(3);
        if let Err(err) = append_manifest_and_pin_writes(
            &record,
            object_count,
            total_bytes,
            manifest_blake3,
            &mut seal_writes,
        ) {
            self.release_staged_extents(&staged_extents);
            return Err(err);
        }
        let encoded_lock = match encode_worm_lock(&record) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.release_staged_extents(&staged_extents);
                return Err(err);
            }
        };
        seal_writes.push((lock_key.clone(), encoded_lock));
        if !retained.record.is_empty() {
            let key = [
                crate::quota_ilm::publication::SNAPSHOT_OWNER,
                record.lock_id.as_bytes(),
            ]
            .concat();
            seal_writes.push((key, std::mem::take(&mut retained.record)));
        }
        if let Some(edge) = roots::branch_edge(&record) {
            seal_writes.push((edge, Vec::new()));
        }
        // The first seal on a fresh store publishes a complete index.
        if initialize_index {
            seal_writes.push((roots::READY.to_vec(), vec![1]));
        }

        // Purge any unsealed staging leftovers for `lock_id` from an interrupted earlier attempt
        // before either fast-path single-batch commit or multi-batch staging.
        if let Err(err) = self.cleanup_unsealed_staging(&record.lock_id) {
            self.release_staged_extents(&staged_extents);
            return Err(err);
        }

        // Fast-path: when all staging + retention metadata fit one store transaction, commit
        // the entire WORM snapshot and lock atomically with an `Absent(lock_key)` CAS guard.
        if commit::fits_single_batch(&self.store, &staging_writes, &seal_writes) {
            staging_writes.extend(seal_writes);
            return match retained.decided(self.commit_worm_seal_atomically(
                &lock_key,
                &staging_writes,
                &proofs,
            )) {
                Ok(true) => Ok(record),
                Ok(false) => {
                    self.release_staged_extents(&staged_extents);
                    self.resolve_existing_worm_lock_cas(&lock_key, &record)
                }
                Err(err) => {
                    if !matches!(err, Error::OutcomeUnknown(_))
                        && matches!(self.store.get(&lock_key), Ok(None))
                    {
                        self.release_staged_extents(&staged_extents);
                    }
                    Err(err)
                }
            };
        }

        if let Err(err) = commit::write_kv_batches(&self.store, &*self.durability, &staging_writes)
        {
            if !matches!(err, Error::OutcomeUnknown(_)) {
                self.cleanup_failed_seal(&lock_key, &record.lock_id, &staged_extents);
            }
            return Err(err);
        }
        match retained.decided(self.commit_worm_seal_atomically(&lock_key, &seal_writes, &proofs)) {
            Ok(true) => Ok(record),
            Ok(false) => {
                // Another writer sealed `lock_id` first; never delete the winner's staged
                // `worm_obj/` / `worm_rcpt/` keys, only release our own unreferenced extents.
                self.release_staged_extents(&staged_extents);
                self.resolve_existing_worm_lock_cas(&lock_key, &record)
            }
            Err(err) => {
                if !matches!(err, Error::OutcomeUnknown(_)) {
                    self.cleanup_failed_seal(&lock_key, &record.lock_id, &staged_extents);
                }
                Err(err)
            }
        }
    }

    fn cleanup_failed_seal(&self, lock_key: &[u8], lock_id: &str, staged_extents: &[ExtentPtr]) {
        if matches!(self.store.get(lock_key), Ok(None))
            && self.cleanup_unsealed_staging(lock_id).is_ok()
        {
            self.release_staged_extents(staged_extents);
        }
    }

    fn release_staged_extents(&self, extents: &[ExtentPtr]) {
        if !extents.is_empty() {
            let _ = self.slab.release_batch(extents);
        }
    }

    fn cleanup_unsealed_staging(&self, lock_id: &str) -> Result<()> {
        for prefix in [worm_rcpt_prefix(lock_id), worm_obj_prefix(lock_id)] {
            commit::delete_prefix_batches(&self.store, &*self.durability, &prefix)?;
        }
        Ok(())
    }

    fn collect_worm_receipts(
        &self,
        req: &SealWormSnapshotReq,
        base_generation: u64,
    ) -> Result<Vec<PreparedReceipt>> {
        let mut receipts = req.pinned_receipts.clone();
        let baseline = self.pinned_snapshots.lock().remove(&base_generation);
        if receipts.is_empty()
            && let Some(snap) = baseline
        {
            crate::roots::visit_live_receipts(&snap, &mut |root| {
                receipts.push(root.receipt);
                Ok(())
            })?;
        }
        Ok(receipts)
    }

    fn commit_worm_seal_atomically(
        &self,
        lock_key: &[u8],
        seal_entries: &[(Vec<u8>, Vec<u8>)],
        proofs: &[crate::blob::journal::RootProof],
    ) -> Result<bool> {
        let mut ops: Vec<KvOp<'_>> = seal_entries
            .iter()
            .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
            .collect();
        let mut guards = vec![KvGuard::Absent(lock_key)];
        for proof in proofs {
            proof.stage(&mut guards, &mut ops);
        }
        if let Some(runtime) = &self.runtime {
            runtime.publish_roots(&guards, &ops)
        } else {
            commit::commit_conditional_kv_ops_replicated(
                &self.store,
                &*self.durability,
                &guards,
                &ops,
            )
        }
    }

    /// Atomically replay or monotonically extend an existing WORM lock using `AssertEq` CAS.
    ///
    /// Fails closed with [`Error::Conflict`] if the lock was concurrently expired/deleted so an
    /// extension retry can never resurrect a deleted lock, or if a competing retry already
    /// committed a later deadline.
    fn resolve_existing_worm_lock_cas(
        &self,
        lock_key: &[u8],
        candidate: &WormLockRecord,
    ) -> Result<WormLockRecord> {
        for _ in 0..commit::MAX_WORM_CAS_RETRIES {
            let Some(raw) = self.store.get(lock_key)? else {
                return Err(Error::Conflict(
                    format!(
                        "WORM lock '{}' was concurrently expired or deleted during replay",
                        candidate.lock_id
                    )
                    .into(),
                ));
            };
            let existing = decode_worm_lock(raw.as_slice())?;
            let Some((updated, entries)) = resolve_worm_lock_replay(&existing, candidate)? else {
                return Ok(existing);
            };
            let committed = commit::commit_conditional_kv_ops_replicated(
                &self.store,
                &*self.durability,
                &[KvGuard::Equal(lock_key, raw.as_slice())],
                &[
                    KvOp::Put(&entries[0].0, &entries[0].1),
                    KvOp::Put(&entries[1].0, &entries[1].1),
                ],
            )?;
            if committed {
                return Ok(updated);
            }
        }
        Err(Error::Conflict(
            format!(
                "WORM lock '{}' concurrent update retry budget exhausted",
                candidate.lock_id
            )
            .into(),
        ))
    }

    /// Fetch a persisted [`WormLockRecord`] by `lock_id`.
    pub fn get_worm_lock(&self, lock_id: &str) -> Result<WormLockRecord> {
        let key = worm_lock_key(lock_id);
        let Some(raw) = self.store.get(&key)? else {
            return Err(Error::NotFound);
        };
        decode_worm_lock(raw.as_slice())
    }

    /// List all persisted WORM locks sorted by `lock_id`.
    pub fn list_worm_locks(&self) -> Result<Vec<WormLockRecord>> {
        let snap = self.store.snapshot()?;
        list_worm_locks_from_snapshot(&snap)
    }

    /// Delete/expire a WORM lock ONLY when `now_ms >= retain_until_ms`.
    ///
    /// Fails closed with [`Error::Unauthorized`] whenever `now_ms < retain_until_ms`, using an
    /// atomic `AssertEq` CAS on `worm_lock/<lock_id>` so expiration cannot race with a concurrent
    /// monotonic deadline extension or double-delete inline extents.
    pub fn delete_or_expire_worm_lock(&self, lock_id: &str, now_ms: u64) -> Result<WormLockRecord> {
        let _worm_guard = commit::lock_worm_id(lock_id);
        let lock_key = worm_lock_key(lock_id);
        for _ in 0..commit::MAX_WORM_CAS_RETRIES {
            let Some(raw) = self.store.get(&lock_key)? else {
                return Err(Error::NotFound);
            };
            let record = decode_worm_lock(raw.as_slice())?;
            if !record.can_expire_at(now_ms) {
                return Err(Error::Unauthorized);
            }

            let mut inline_extents_to_release = Vec::new();
            roots::visit_inline_extents(&self.store.snapshot()?, lock_id, &mut |ptr| {
                inline_extents_to_release.push(ptr);
                Ok(())
            })?;
            let pin_key = worm_pin_key(record.target.base_generation, lock_id);
            let snap_key = worm_snap_key(lock_id);
            let edge = roots::branch_edge(&record);
            let mut ops = vec![
                KvOp::Delete(&lock_key),
                KvOp::Delete(&pin_key),
                KvOp::Delete(&snap_key),
            ];
            if let Some(key) = &edge {
                ops.push(KvOp::Delete(key));
            }
            let owner_key = [
                crate::quota_ilm::publication::SNAPSHOT_OWNER,
                lock_id.as_bytes(),
            ]
            .concat();
            let retained = self
                .store
                .publication_policy()
                .map(|policy| {
                    policy
                        .release(&self.store, &owner_key)?
                        .ok_or_else(|| Error::corruption("missing snapshot owner"))
                })
                .transpose()?
                .unwrap_or_default();
            let mut guards = vec![KvGuard::Equal(&lock_key, raw.as_slice())];
            if !retained.record.is_empty() {
                guards.push(KvGuard::Equal(&owner_key, &retained.record));
                ops.push(KvOp::Delete(&owner_key));
            }
            let result = commit::commit_conditional_kv_ops_replicated(
                &self.store,
                &*self.durability,
                &guards,
                &ops,
            );
            if !retained.decided(result)? {
                continue;
            }

            for prefix in [worm_rcpt_prefix(lock_id), worm_obj_prefix(lock_id)] {
                commit::delete_prefix_batches(&self.store, &*self.durability, &prefix)?;
            }
            self.release_staged_extents(&inline_extents_to_release);

            let remaining = self.list_worm_locks()?;
            if !remaining
                .iter()
                .any(|other| other.target.base_generation == record.target.base_generation)
            {
                self.pinned_snapshots
                    .lock()
                    .remove(&record.target.base_generation);
            }

            return Ok(record);
        }
        Err(Error::Conflict(
            format!("WORM lock '{lock_id}' concurrent delete retry budget exhausted").into(),
        ))
    }
}
