//! Staged key-value write overlay (`TKV1`) for atomic `TableEngine` mutations.

mod child;
mod codec;
pub(crate) mod combiner;
mod exec;
mod manifest;
mod rows;
mod staging;
pub(crate) use exec::PendingSlabRelease;
pub(super) use staging::Staging;

#[cfg(test)]
mod multivec_tests;
#[cfg(test)]
mod preimage_tests;
#[cfg(test)]
mod tests;

use self::codec::{
    entry_wire_len, entry_wire_len_parts, validate_auto_rag_key, validate_branch_key,
    validate_table_key,
};
use super::projection::RowPreimage;
#[cfg(test)]
use crate::engine::TableEngine;
use crate::engine::hybrid::{
    cache::MultiVectorIndexCache,
    delta::{MultiVecDelta, PayloadDelta},
};
use contracts::{
    slab::{ExtentPtr, SlabPort, StagedExtents},
    table::{TABLE_KEY_PREFIX, TableConflict, TableHistoryClass, TableId, TableSchema},
};
use model::{Error, Result};
#[cfg(test)]
use std::time::Duration;
use std::{collections::BTreeMap, sync::Arc};
use volume::{Address, Snapshot, tree::MAX_VALUE_BYTES};

const WRITE_OP_LIMIT_ERROR: &str = "table write exceeds the raw operation limit";

pub(crate) fn is_write_op_limit_error(error: &Error) -> bool {
    matches!(error, Error::InvalidArgument(message) if message.as_ref() == WRITE_OP_LIMIT_ERROR)
}

#[derive(Clone, Debug)]
pub(super) enum StagedValue {
    Put {
        bytes: Vec<u8>,
        cold_manifest_bytes: Option<u64>,
    },
    Delete,
}

impl StagedValue {
    fn as_slice(&self) -> Option<&[u8]> {
        match self {
            Self::Put { bytes, .. } => Some(bytes.as_slice()),
            Self::Delete => None,
        }
    }

    fn tx_ops(&self) -> usize {
        match self {
            Self::Put { .. } | Self::Delete => 1,
        }
    }
}

/// Resolved [`TableHistoryClass`] entries observed on this transaction's snapshot.
/// Uses an inline slot for the common single-table case so no heap allocation occurs.
#[derive(Clone, Default)]
struct TxHistoryClasses {
    first: Option<(TableId, TableHistoryClass)>,
    rest: Vec<(TableId, TableHistoryClass)>,
}

impl TxHistoryClasses {
    fn clear(&mut self) {
        self.first = None;
        self.rest.clear();
    }

    fn record(&mut self, table_id: TableId, class: TableHistoryClass) {
        if let Some((id, existing)) = &mut self.first {
            if *id == table_id {
                *existing = class;
                return;
            }
        } else {
            self.first = Some((table_id, class));
            return;
        }
        if let Some((_, existing)) = self.rest.iter_mut().find(|(id, _)| *id == table_id) {
            *existing = class;
        } else {
            self.rest.push((table_id, class));
        }
    }

    fn get(&self, table_id: TableId) -> Option<TableHistoryClass> {
        if let Some((id, class)) = self.first
            && id == table_id
        {
            return Some(class);
        }
        self.rest
            .iter()
            .find_map(|&(id, class)| (id == table_id).then_some(class))
    }
}

/// In-transaction KV overlay reading from an immutable `volume::Snapshot` and staging
/// `\x82tbl/` puts and deletes for atomic commit via `DurabilityBridge::commit_kv_ops`
/// or `Store::commit_kv_ops`.
pub struct TableWriteTx {
    pub(in crate::engine) manifest: Option<Box<manifest::ManifestWrite>>,
    snapshot: Option<Snapshot>,
    guarded: Option<codec::GuardedCommit>,
    // One immutable row shared by the merge conflict check, projection and COW history.
    merge_preimage: Option<(Vec<u8>, Option<volume::Value>)>,
    publication: Option<Box<crate::auto_rag::publication::pins::Journal>>,
    slab_port: Arc<dyn SlabPort>,
    pub(super) staged: BTreeMap<Vec<u8>, StagedValue>,
    pub(super) estimated_bytes: usize,
    tx_ops: usize,
    table_op_limit: Option<usize>,
    sizing_only: bool,
    history_classes: TxHistoryClasses,
    hybrid_extent_added: u64,
    hybrid_extent_removed: u64,
    touched_vec_deltas: Vec<(TableId, u32)>,
    payload_deltas: Vec<PayloadDelta>,
    multivec_cache: Option<MultiVectorIndexCache>,
    multivec_deltas: Vec<MultiVecDelta>,
    pub(super) staged_extents: Staging,
    pending_slab_releases: Vec<ExtentPtr>,
    row_releases: Vec<rows::Release>,
    savepoints: Vec<child::SavepointUndo>,
}

/// The discarded singleton overlay needs exact logical lengths for counters and
/// a safe wire bound before the prefix commits. Only the slab knows the eventual
/// codec, so size each chunk as the widest pointer without hashing or staging it.
fn sizing_extent(len: usize) -> Result<ExtentPtr> {
    use contracts::slab::{BaseCodec, BasePtr, Codec, ContentId, SlabId};

    let raw_len = u32::try_from(len)
        .map_err(|_| Error::InvalidArgument("slab chunk length exceeds u32".into()))?;
    let base = BasePtr {
        content_id: ContentId::ZERO,
        slab_id: SlabId(1),
        byte_offset: 0,
        stored_len: raw_len,
        raw_len,
        codec: BaseCodec::Raw,
    };
    Ok(ExtentPtr {
        codec: Codec::Delta,
        delta_base: Some(base),
        ..base.into_ptr()
    })
}

impl TableWriteTx {
    pub fn new(snapshot: Snapshot, slab_port: Arc<dyn SlabPort>) -> Self {
        let staged_extents = StagedExtents::new(Arc::clone(&slab_port));
        Self {
            manifest: None,
            snapshot: Some(snapshot),
            guarded: None,
            merge_preimage: None,
            publication: None,
            slab_port,
            staged: BTreeMap::new(),
            estimated_bytes: 8,
            tx_ops: 0,
            table_op_limit: None,
            sizing_only: false,
            history_classes: TxHistoryClasses::default(),
            hybrid_extent_added: 0,
            hybrid_extent_removed: 0,
            touched_vec_deltas: Vec::new(),
            payload_deltas: Vec::new(),
            multivec_cache: None,
            multivec_deltas: Vec::new(),
            staged_extents: Staging {
                local: staged_extents,
                bridge: super::BridgeSlot::none(),
                groups: Vec::new(),
            },
            pending_slab_releases: Vec::new(),
            row_releases: Vec::new(),
            savepoints: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn slab_port(&self) -> &dyn SlabPort {
        self.slab_port.as_ref()
    }

    #[inline]
    pub(crate) fn slab_port_arc(&self) -> &Arc<dyn SlabPort> {
        &self.slab_port
    }

    pub(crate) fn slab_put_chunk(&mut self, raw: &[u8]) -> Result<ExtentPtr> {
        let mut ptrs = self.slab_put_chunks(&[raw])?;
        ptrs.pop()
            .ok_or_else(|| Error::backend_message("put_chunks returned empty result"))
    }

    pub(crate) fn slab_put_chunks(&mut self, slices: &[&[u8]]) -> Result<Vec<ExtentPtr>> {
        if slices.is_empty() {
            return Ok(Vec::new());
        }
        if self.sizing_only {
            return slices.iter().map(|raw| sizing_extent(raw.len())).collect();
        }
        if let Some(write) = self.manifest.as_mut() {
            return write.put_batch(slices);
        }
        if let Some(mut journal) = self.publication.take() {
            let result = slices
                .iter()
                .map(|raw| journal.acquire(self, raw))
                .collect();
            self.publication = Some(journal);
            return result;
        }
        let batch: Vec<(&[u8], model::cdc::Sketch)> = slices
            .iter()
            .map(|&s| (s, model::cdc::GearTable::DEFAULT.sketch(s)))
            .collect();
        self.staged_extents.put_batch(&batch)
    }

    pub(crate) fn journal_publication(
        &mut self,
        journal: crate::auto_rag::publication::pins::Journal,
    ) -> Result<()> {
        // Pool publishes replicated receipts, predicates and retirements together.
        // Only standalone slabs require the crash-safe local pin journal.
        self.staged_extents.open()?;
        if self.staged_extents.groups.is_empty() {
            self.publication = Some(Box::new(journal));
        }
        Ok(())
    }

    pub(super) fn journaled(&self) -> bool {
        self.publication.is_some()
    }

    pub(crate) fn take_local_releases(&mut self) -> Result<Vec<ExtentPtr>> {
        if !self.pending_slab_releases.is_empty() {
            self.staged_extents.open()?;
        }
        if self.staged_extents.groups.is_empty() {
            Ok(std::mem::take(&mut self.pending_slab_releases))
        } else {
            Ok(Vec::new())
        }
    }

    pub(crate) fn schedule_slab_release(&mut self, ptr: ExtentPtr) {
        self.pending_slab_releases.push(ptr);
    }

    /// Redirect a dedicated, incomplete LIRE batch before committing it. The live
    /// keys still own all old slab references until the staged values are installed.
    pub(crate) fn defer_lire_batch(&mut self, keys: &crate::keys::LireKeys) -> Result<()> {
        let entries = std::mem::take(&mut self.staged);
        self.tx_ops = 0;
        self.estimated_bytes = 8;
        self.pending_slab_releases.clear();
        for (key, value) in entries {
            // None of the four LIRE value formats permits an empty payload.
            let bytes = match value {
                StagedValue::Put { bytes, .. } if !bytes.is_empty() => bytes,
                StagedValue::Delete => Vec::new(),
                _ => return Err(Error::corruption("empty LIRE value")),
            };
            self.put_owned(keys.staged(&key)?, bytes)?;
        }
        Ok(())
    }

    pub(crate) fn commit_slab_actions(&mut self) -> Vec<ExtentPtr> {
        let _ = self.staged_extents.local.disarm_after_kv_commit();
        #[cfg(test)]
        preimage_tests::record_releases(&self.pending_slab_releases);
        std::mem::take(&mut self.pending_slab_releases)
    }

    pub(crate) fn snapshot_ref(&self) -> Option<&Snapshot> {
        self.snapshot.as_ref()
    }

    /// Evaluate an independent write against the same snapshot, discarding its staging.
    pub(crate) fn probe_empty_overlay(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        let snapshot = self
            .snapshot
            .take()
            .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
        let mut probe = Self::new(snapshot, Arc::clone(&self.slab_port));
        probe.table_op_limit = self.table_op_limit;
        probe.sizing_only = true;
        probe.history_classes = self.history_classes.clone();
        probe.staged_extents.bridge = self.staged_extents.bridge.clone();
        let result = f(&mut probe);
        self.snapshot = probe.snapshot.take();
        result
    }

    pub(crate) fn record_vec_delta_touch(&mut self, table_id: TableId, vidx_id: u32) {
        let pair = (table_id, vidx_id);
        if !self.touched_vec_deltas.contains(&pair) {
            self.touched_vec_deltas.push(pair);
        }
    }

    pub(crate) fn take_touched_vec_deltas(&mut self) -> Vec<(TableId, u32)> {
        std::mem::take(&mut self.touched_vec_deltas)
    }

    pub(crate) fn stage_payload_delta(&mut self, delta: PayloadDelta) {
        self.payload_deltas.push(delta);
    }

    pub(crate) fn can_stage_multivec(&self, table_id: TableId, mv_id: u32, prev_ver: u64) -> bool {
        let Some(cache) = &self.multivec_cache else {
            return false;
        };
        let indexes = cache.load();
        let Some(cached) = indexes.get(&(table_id, mv_id)) else {
            return false;
        };
        // A combined write advances the staged version before the resident one.
        // Savepoint rollback truncates this same delta chain.
        cached.read_at(prev_ver).is_some()
            || self.multivec_deltas.iter().rev().any(|delta| {
                delta.table_id == table_id && delta.mv_id == mv_id && delta.new_ver == prev_ver
            })
    }

    pub(crate) fn stage_multivec_delta(&mut self, delta: MultiVecDelta) {
        self.multivec_deltas.push(delta);
    }

    pub(crate) fn take_hybrid_deltas(&mut self) -> (Vec<PayloadDelta>, Vec<MultiVecDelta>) {
        (
            std::mem::take(&mut self.payload_deltas),
            std::mem::take(&mut self.multivec_deltas),
        )
    }

    pub(crate) fn record_hybrid_extent_delta(&mut self, added: u64, removed: u64) {
        self.hybrid_extent_added = self.hybrid_extent_added.saturating_add(added);
        self.hybrid_extent_removed = self.hybrid_extent_removed.saturating_add(removed);
    }

    pub(crate) fn take_hybrid_extent_delta(&mut self) -> (u64, u64) {
        let res = (self.hybrid_extent_added, self.hybrid_extent_removed);
        self.hybrid_extent_added = 0;
        self.hybrid_extent_removed = 0;
        res
    }

    pub(crate) fn retain_merge_preimage(&mut self, key: Vec<u8>) -> Result<()> {
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
        let value = snap.get(&key)?;
        self.merge_preimage = Some((key, value));
        Ok(())
    }

    pub(crate) fn with_snapshot_value<R>(
        &self,
        key: &[u8],
        f: impl FnOnce(&[u8]) -> Result<R>,
    ) -> Result<Option<R>> {
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
        if let Some((row, value)) = &self.merge_preimage
            && row == key
        {
            return value.as_deref().map(f).transpose();
        }
        #[cfg(test)]
        preimage_tests::record_read(key);
        snap.get_with(key, f)
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.with_value(key, |raw| {
            #[cfg(test)]
            preimage_tests::record_copy(key, raw.len());
            Ok(raw.to_vec())
        })
    }

    /// Borrows the current value for `key` (staged or snapshot) without heap-copying inline bytes.
    pub(crate) fn with_value<R>(
        &self,
        key: &[u8],
        f: impl FnOnce(&[u8]) -> Result<R>,
    ) -> Result<Option<R>> {
        if let Some(entry) = self.staged.get(key) {
            return match entry.as_slice() {
                Some(bytes) => Ok(Some(f(bytes)?)),
                None => Ok(None),
            };
        }
        self.with_snapshot_value(key, f)
    }

    /// Checks whether `key` currently has a live value (staged or snapshot) without copying it.
    pub(crate) fn contains_key(&self, key: &[u8]) -> Result<bool> {
        if let Some(entry) = self.staged.get(key) {
            return Ok(entry.as_slice().is_some());
        }
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
        Ok(snap.get_with(key, |_| Ok(()))?.is_some())
    }

    /// Compares the current live value at `key` against `expected` without cloning inline bytes.
    pub(crate) fn value_equals(&self, key: &[u8], expected: &[u8]) -> Result<bool> {
        Ok(self
            .with_value(key, |v| Ok(v == expected))?
            .unwrap_or(false))
    }

    fn stage_validated_put(
        &mut self,
        key: &[u8],
        value: impl AsRef<[u8]> + Into<Vec<u8>>,
        validate_key: fn(&[u8]) -> Result<()>,
    ) -> Result<()> {
        validate_key(key)?;
        if value.as_ref().len() > MAX_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "table value exceeds volume max value bytes".into(),
            ));
        }
        self.stage_entry(
            key,
            StagedValue::Put {
                bytes: value.into(),
                cold_manifest_bytes: None,
            },
        )
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.stage_validated_put(key, value, validate_table_key)
    }

    pub(crate) fn put_branch_kv(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.stage_validated_put(key, value, validate_branch_key)
    }

    pub(crate) fn delete_branch_kv(&mut self, key: &[u8]) -> Result<()> {
        validate_branch_key(key)?;
        self.stage_entry(key, StagedValue::Delete)
    }

    pub(crate) fn put_auto_rag_kv(&mut self, key: &[u8], value: Vec<u8>) -> Result<()> {
        self.stage_validated_put(key, value, validate_auto_rag_key)
    }

    pub(crate) fn delete_auto_rag_kv(&mut self, key: &[u8]) -> Result<()> {
        validate_auto_rag_key(key)?;
        self.stage_entry(key, StagedValue::Delete)
    }

    /// Stages an owned `(key, value)` put without copying either buffer.
    pub(crate) fn put_owned(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        self.stage_owned_put(key, value, None, None)
    }

    pub(crate) fn put_cold_manifest(
        &mut self,
        table: TableId,
        key: Vec<u8>,
        encoded: Vec<u8>,
        logical_bytes: u64,
    ) -> Result<()> {
        let old_raw = self.get(&key)?;
        if let Some(raw) = old_raw {
            self.retire_blob(table, &key, &raw)?;
        }
        let stored = crate::engine::codec::encode_raw_or_slab_owned_tx(self, encoded, None)?;
        self.stage_owned_put(key, stored, Some(logical_bytes), None)
    }

    pub(super) fn stage_projected_row(
        &mut self,
        key: Vec<u8>,
        value: Option<Vec<u8>>,
        old: &RowPreimage,
    ) -> Result<()> {
        match value {
            Some(value) => self.stage_owned_put(key, value, None, Some(old)),
            None => {
                validate_table_key(&key)?;
                self.stage_entry_owned(key, StagedValue::Delete, Some(old))
            }
        }
    }

    fn stage_owned_put(
        &mut self,
        key: Vec<u8>,
        value: Vec<u8>,
        cold_manifest_bytes: Option<u64>,
        old: Option<&RowPreimage>,
    ) -> Result<()> {
        validate_table_key(&key)?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "table value exceeds volume max value bytes".into(),
            ));
        }
        self.stage_entry_owned(
            key,
            StagedValue::Put {
                bytes: value,
                cold_manifest_bytes,
            },
            old,
        )
    }

    /// Stages an owned value put for a borrowed key without copying the value buffer.
    pub(crate) fn put_value_owned(&mut self, key: &[u8], value: Vec<u8>) -> Result<()> {
        self.stage_validated_put(key, value, validate_table_key)
    }

    pub fn delete(&mut self, key: &[u8]) -> Result<()> {
        validate_table_key(key)?;
        self.stage_entry(key, StagedValue::Delete)
    }

    /// Stages an owned key deletion without cloning the key buffer.
    pub(crate) fn delete_owned(&mut self, key: Vec<u8>) -> Result<()> {
        validate_table_key(&key)?;
        self.stage_entry_owned(key, StagedValue::Delete, None)
    }

    pub(in crate::engine) fn clear_history_classes(&mut self) {
        self.history_classes.clear();
    }

    pub(in crate::engine) fn record_history_class(
        &mut self,
        table_id: TableId,
        class: TableHistoryClass,
    ) {
        self.history_classes.record(table_id, class);
    }

    pub(in crate::engine) fn record_table_schema(&mut self, schema: &TableSchema) {
        self.history_classes
            .record(schema.id, schema.history_class());
    }

    pub(in crate::engine) fn table_history_class(
        &self,
        table_id: TableId,
    ) -> Option<TableHistoryClass> {
        self.history_classes.get(table_id)
    }

    pub(crate) fn set_table_op_limit(&mut self, limit: usize) {
        self.table_op_limit = Some(limit);
    }

    fn check_table_op_limit(&self, key: &[u8]) -> Result<()> {
        if self
            .table_op_limit
            .is_some_and(|limit| self.tx_ops >= limit)
            && key.starts_with(TABLE_KEY_PREFIX)
            && !self.staged.contains_key(key)
        {
            return Err(Error::InvalidArgument(WRITE_OP_LIMIT_ERROR.into()));
        }
        Ok(())
    }

    fn stage_entry(&mut self, key: &[u8], next: StagedValue) -> Result<()> {
        self.check_table_op_limit(key)?;
        self.track_row(key, &next, None)?;
        let next_cost = entry_wire_len(key, &next);
        let next_ops = next.tx_ops();
        if let Some(old) = self.staged.get_mut(key) {
            let prev_cost = entry_wire_len(key, old);
            let prev_ops = old.tx_ops();
            let prev = std::mem::replace(old, next);
            if let Some(sp) = self.savepoints.last_mut() {
                sp.record(key.to_vec(), Some(prev));
            }
            self.estimated_bytes = self.estimated_bytes - prev_cost + next_cost;
            self.tx_ops = self.tx_ops - prev_ops + next_ops;
        } else {
            if let Some(sp) = self.savepoints.last_mut() {
                sp.record(key.to_vec(), None);
            }
            self.staged.insert(key.to_vec(), next);
            self.estimated_bytes += next_cost;
            self.tx_ops += next_ops;
        }
        Ok(())
    }

    fn stage_entry_owned(
        &mut self,
        key: Vec<u8>,
        next: StagedValue,
        old: Option<&RowPreimage>,
    ) -> Result<()> {
        self.check_table_op_limit(&key)?;
        self.track_row(&key, &next, old)?;
        let key_len = key.len();
        let next_cost = entry_wire_len_parts(key_len, &next);
        let next_ops = next.tx_ops();
        let undo_key = (!self.savepoints.is_empty()).then(|| key.clone());
        let prev = self.staged.insert(key, next);
        let (prev_cost, prev_ops) = prev.as_ref().map_or((0, 0), |old| {
            (entry_wire_len_parts(key_len, old), old.tx_ops())
        });
        if let Some(uk) = undo_key
            && let Some(sp) = self.savepoints.last_mut()
        {
            sp.record(uk, prev);
        }
        self.estimated_bytes = self.estimated_bytes - prev_cost + next_cost;
        self.tx_ops = self.tx_ops - prev_ops + next_ops;
        Ok(())
    }

    pub fn read_bytes(&self, address: Address, output: &mut [u8]) -> Result<()> {
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
        snap.read_bytes(address, output)
    }

    pub fn is_empty(&self) -> bool {
        self.staged.is_empty()
    }

    pub fn staged_len(&self) -> usize {
        self.staged.len()
    }

    pub fn staged_tx_ops(&self) -> usize {
        self.tx_ops
    }

    pub fn estimated_tkv1_bytes(&self) -> usize {
        self.estimated_bytes
    }

    pub fn drop_snapshot(&mut self) {
        self.merge_preimage = None;
        self.snapshot.take();
    }

    /// Iterates staged `\x82tbl/` mutations (`(key, is_put)`) without allocating an intermediate `Vec`.
    pub(crate) fn staged_table_ops(&self) -> impl Iterator<Item = (&[u8], bool)> {
        self.staged
            .iter()
            .filter(|(k, _)| k.starts_with(TABLE_KEY_PREFIX))
            .map(|(k, v)| (k.as_slice(), matches!(v, StagedValue::Put { .. })))
    }
}

#[cfg(test)]
mod slab_batch_tests {
    use super::*;
    use crate::engine::cold_runtime::test_slab_port_for_store;
    use tempfile::TempDir;
    use volume::{Limits, Store, device::Group};

    #[test]
    fn slab_put_chunks_tracks_pending_commits_and_releases_on_abort() -> Result<()> {
        let dir = TempDir::new()?;
        let store = Arc::new(Store::new(
            Group::create_image(dir.path().join("wtx.img"), 64 << 20)?,
            Limits::default(),
        )?);
        let slab = test_slab_port_for_store(&store);
        let snap = store.snapshot()?;
        let mut tx = TableWriteTx::new(snap, slab.clone());
        let ptrs = tx.slab_put_chunks(&[b"row-slice-a", b"row-slice-b"])?;
        assert_eq!(ptrs.len(), 2);
        assert_eq!(tx.staged_extents.len(), 2);
        drop(tx);
        assert!(matches!(slab.pin(&ptrs[0]), Err(Error::NotFound)));
        Ok(())
    }
}
