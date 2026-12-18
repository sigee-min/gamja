//! Durable pending slab shard deletion queue and O(1) atomic cardinality counter.

use super::{
    MAX_PENDING_DELETE_SCAN_LIMIT, PENDING_DELETE_BINARY_BYTES, PENDING_DELETE_KEY_BYTES,
    PENDING_SHARD_DELETE_COUNT_KEY, PENDING_SHARD_DELETE_PREFIX, PENDING_SHARD_DELETE_PREFIX_END,
    PendingShardDelete, PendingShardDeleteKey, ReplState, StoredPendingShardDelete,
    codec::{
        decode_pending_delete, decode_pending_delete_count, decode_pending_delete_key,
        encode_pending_delete, encode_pending_delete_count, pending_delete_key,
    },
};
use crate::WRITE_WAIT;
use contracts::{
    replication::ReplicaId,
    slab::SlabId,
    storage::{KvBatchOp, KvCommitStatus, encode_tkv1_ops},
};
use model::{DatasetId, Error, Result};
use std::collections::BTreeMap;
#[cfg(test)]
use std::sync::atomic::Ordering as AtomicOrdering;
use volume::{KvGuard, KvOp, Snapshot};

const PENDING_DELETE_CAS_RETRIES: usize = 32;

/// Bounded page of pending shard deletes within a finite sweep pass.
pub(crate) struct PendingDeletePage {
    pub(crate) entries: Vec<(PendingShardDelete, u64)>,
    pub(crate) pass_tail: Option<PendingShardDeleteKey>,
    pub(crate) reached_pass_end: bool,
    /// Actual store rows visited to build this page and (when requested) capture `pass_tail`.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) rows_visited: usize,
}

impl ReplState {
    /// Durably enqueue one obsolete shard with its known payload byte size for telemetry.
    pub fn enqueue_pending_shard_delete_with_bytes(
        &self,
        entry: &PendingShardDelete,
        shard_bytes: u64,
    ) -> Result<()> {
        self.enqueue_shard_deletes(&[(*entry, shard_bytes)])?;
        Ok(())
    }

    /// Atomically enqueue a batch of obsolete shards into `\x80repl/pending-shard-delete/v1/`.
    pub fn enqueue_pending_shard_deletes(&self, entries: &[PendingShardDelete]) -> Result<usize> {
        let sized: Vec<(PendingShardDelete, u64)> = entries.iter().map(|e| (*e, 0)).collect();
        self.enqueue_shard_deletes(&sized)
    }

    /// Atomically enqueue a batch of obsolete shards together with their payload byte sizes.
    pub fn enqueue_shard_deletes(&self, entries: &[(PendingShardDelete, u64)]) -> Result<usize> {
        self.enqueue_shard_deletes_inner(entries, |_| {})
    }

    #[cfg(test)]
    pub(crate) fn enqueue_shard_deletes_with_hook<F>(
        &self,
        entries: &[(PendingShardDelete, u64)],
        on_before_commit: F,
    ) -> Result<usize>
    where
        F: FnMut(usize),
    {
        self.enqueue_shard_deletes_inner(entries, on_before_commit)
    }

    fn enqueue_shard_deletes_inner<F>(
        &self,
        entries: &[(PendingShardDelete, u64)],
        mut on_before_commit: F,
    ) -> Result<usize>
    where
        F: FnMut(usize),
    {
        if entries.is_empty() {
            return Ok(0);
        }
        for (entry, _) in entries {
            entry.validate()?;
        }
        for attempt in 0..PENDING_DELETE_CAS_RETRIES {
            let durability = self.durability()?;
            durability.before_write(DatasetId::SYSTEM.0)?;
            let snap = self.store.snapshot()?;
            let mut expected_by_key: BTreeMap<_, Option<Vec<u8>>> = BTreeMap::new();
            let mut merged_by_key: BTreeMap<_, StoredPendingShardDelete> = BTreeMap::new();
            for &(entry, shard_bytes) in entries {
                let key =
                    pending_delete_key(entry.slab_id, entry.shard_index, entry.target_replica);
                let existing = if let Some(prev) = merged_by_key.get(&key) {
                    Some(*prev)
                } else {
                    let raw = snap.get(&key)?;
                    let decoded = raw.as_deref().map(decode_pending_delete).transpose()?;
                    expected_by_key.insert(key, raw.as_deref().map(<[u8]>::to_vec));
                    decoded
                };
                let merged = match existing {
                    Some(prev) => StoredPendingShardDelete {
                        entry: PendingShardDelete {
                            grace_until_ms: prev.entry.grace_until_ms.max(entry.grace_until_ms),
                            enqueued_at_ms: prev.entry.enqueued_at_ms.min(entry.enqueued_at_ms),
                            ..entry
                        },
                        shard_bytes: prev.shard_bytes.max(shard_bytes),
                    },
                    None => StoredPendingShardDelete { entry, shard_bytes },
                };
                merged_by_key.insert(key, merged);
            }
            let added = expected_by_key.values().filter(|v| v.is_none()).count() as u64;
            let count_raw = snap
                .get(PENDING_SHARD_DELETE_COUNT_KEY)?
                .as_deref()
                .map(<[u8]>::to_vec);
            let count_update = if added > 0 || count_raw.is_none() {
                let base_count = match count_raw.as_deref() {
                    Some(raw) => {
                        drop(snap);
                        decode_pending_delete_count(raw)?
                    }
                    None => self.scan_pending_delete_count_in_snapshot(snap)?,
                };
                let new_count = base_count.checked_add(added).ok_or_else(|| {
                    Error::Corruption("pending shard delete count overflow".into())
                })?;
                Some((count_raw, encode_pending_delete_count(new_count)))
            } else {
                drop(snap);
                None
            };

            on_before_commit(attempt);

            let mut encoded_entries = Vec::with_capacity(merged_by_key.len());
            for (key, merged) in merged_by_key {
                let expected = expected_by_key.remove(&key).flatten();
                encoded_entries.push((key, expected, encode_pending_delete(&merged)?));
            }
            let extra_count_bytes = usize::from(count_update.is_some())
                * (PENDING_SHARD_DELETE_COUNT_KEY.len() * 2 + 32);
            let capacity_hint = encoded_entries.len()
                * (PENDING_DELETE_KEY_BYTES * 2 + PENDING_DELETE_BINARY_BYTES * 2 + 16)
                + extra_count_bytes;
            let mut tkv1_ops = Vec::with_capacity(
                encoded_entries.len() * 2 + usize::from(count_update.is_some()) * 2,
            );
            for (k, expected, _) in &encoded_entries {
                match expected.as_deref() {
                    Some(prev_raw) => tkv1_ops.push(KvBatchOp::AssertEq(k.as_slice(), prev_raw)),
                    None => tkv1_ops.push(KvBatchOp::AssertAbsent(k.as_slice())),
                }
            }
            if let Some((expected_count, _)) = &count_update {
                match expected_count.as_deref() {
                    Some(prev_raw) => tkv1_ops.push(KvBatchOp::AssertEq(
                        PENDING_SHARD_DELETE_COUNT_KEY,
                        prev_raw,
                    )),
                    None => tkv1_ops.push(KvBatchOp::AssertAbsent(PENDING_SHARD_DELETE_COUNT_KEY)),
                }
            }
            for (k, _, v) in &encoded_entries {
                tkv1_ops.push(KvBatchOp::Put(k.as_slice(), v.as_slice()));
            }
            if let Some((_, new_count_bytes)) = &count_update {
                tkv1_ops.push(KvBatchOp::Put(
                    PENDING_SHARD_DELETE_COUNT_KEY,
                    new_count_bytes.as_slice(),
                ));
            }
            let encoded = encode_tkv1_ops(tkv1_ops, capacity_hint)?;
            let committed = match durability
                .commit_conditional_kv_ops(DatasetId::SYSTEM.0, &encoded)?
            {
                KvCommitStatus::Committed => true,
                KvCommitStatus::ConditionFailed => false,
                KvCommitStatus::Unbridged => {
                    let mut guards: Vec<KvGuard<'_>> = encoded_entries
                        .iter()
                        .map(|(k, expected, _)| match expected.as_deref() {
                            Some(prev_raw) => KvGuard::Equal(k.as_slice(), prev_raw),
                            None => KvGuard::Absent(k.as_slice()),
                        })
                        .collect();
                    if let Some((expected_count, _)) = &count_update {
                        match expected_count.as_deref() {
                            Some(prev_raw) => guards
                                .push(KvGuard::Equal(PENDING_SHARD_DELETE_COUNT_KEY, prev_raw)),
                            None => guards.push(KvGuard::Absent(PENDING_SHARD_DELETE_COUNT_KEY)),
                        }
                    }
                    let mut kv_ops: Vec<KvOp<'_>> = encoded_entries
                        .iter()
                        .map(|(k, _, v)| KvOp::Put(k.as_slice(), v.as_slice()))
                        .collect();
                    if let Some((_, new_count_bytes)) = &count_update {
                        kv_ops.push(KvOp::Put(
                            PENDING_SHARD_DELETE_COUNT_KEY,
                            new_count_bytes.as_slice(),
                        ));
                    }
                    self.store
                        .commit_kv_ops_checked(&guards, &kv_ops, WRITE_WAIT)?
                }
            };
            if committed {
                return Ok(entries.len());
            }
        }
        Err(Error::Conflict(
            "concurrent pending shard delete enqueue exceeded retry limit".into(),
        ))
    }

    /// List up to `limit` pending shard deletions in lexicographic order.
    pub fn list_pending_shard_deletes(&self, limit: usize) -> Result<Vec<PendingShardDelete>> {
        let page = self.list_shard_deletes_page(None, None, limit, false)?;
        // Without a sweep bound or tail capture, only a short page signals exhaustion.
        debug_assert_eq!(page.pass_tail, None);
        debug_assert_eq!(
            page.reached_pass_end,
            page.entries.len() < limit.min(MAX_PENDING_DELETE_SCAN_LIMIT)
        );
        Ok(page.entries.into_iter().map(|(entry, _)| entry).collect())
    }

    /// List up to `limit` pending shard deletions strictly after `after` and at most `until`,
    /// optionally capturing the queue's current tail key from the same snapshot when starting a
    /// new finite sweep pass.
    pub(crate) fn list_shard_deletes_page(
        &self,
        after: Option<PendingShardDeleteKey>,
        until: Option<PendingShardDeleteKey>,
        limit: usize,
        capture_tail: bool,
    ) -> Result<PendingDeletePage> {
        if limit == 0 {
            return Ok(PendingDeletePage {
                entries: Vec::new(),
                pass_tail: until,
                reached_pass_end: false,
                #[cfg(test)]
                rows_visited: 0,
            });
        }
        if let (Some(a), Some(u)) = (after, until)
            && a >= u
        {
            return Ok(PendingDeletePage {
                entries: Vec::new(),
                pass_tail: Some(u),
                reached_pass_end: true,
                #[cfg(test)]
                rows_visited: 0,
            });
        }
        let capped = limit.min(MAX_PENDING_DELETE_SCAN_LIMIT);
        #[cfg(test)]
        self.queue_scans.fetch_add(1, AtomicOrdering::Relaxed);
        let snap = self.store.snapshot()?;
        #[cfg(test)]
        let mut rows_visited = 0usize;
        // When starting a new finite pass, capture the queue's current tail on this exact
        // snapshot via one O(log N) reverse seek before consuming `snap` into `export`.
        let captured_tail = if until.is_none() && capture_tail {
            let tail_scan = snap.scan_reverse(Some(PENDING_SHARD_DELETE_PREFIX_END), 1)?;
            #[cfg(test)]
            if !tail_scan.entries.is_empty() {
                rows_visited += 1;
            }
            match tail_scan.entries.first() {
                Some((raw_key, _)) if raw_key.starts_with(PENDING_SHARD_DELETE_PREFIX) => {
                    let (slab_id, shard_index, target_replica) =
                        decode_pending_delete_key(raw_key)?;
                    Some(PendingShardDeleteKey {
                        slab_id,
                        shard_index,
                        target_replica,
                    })
                }
                _ => {
                    return Ok(PendingDeletePage {
                        entries: Vec::new(),
                        pass_tail: None,
                        reached_pass_end: true,
                        #[cfg(test)]
                        rows_visited,
                    });
                }
            }
        } else {
            None
        };
        let after_key =
            after.map(|key| pending_delete_key(key.slab_id, key.shard_index, key.target_replica));
        let start = after_key
            .as_ref()
            .map_or(PENDING_SHARD_DELETE_PREFIX, |key| key.as_slice());
        let mut export = snap.export(Some(start))?;
        let mut entries = Vec::new();
        let mut reached_pass_end = false;
        while entries.len() < capped {
            let Some(row) = export.next_row()? else {
                reached_pass_end = true;
                break;
            };
            #[cfg(test)]
            {
                rows_visited += 1;
            }
            if !row.key().starts_with(PENDING_SHARD_DELETE_PREFIX) {
                reached_pass_end = true;
                break;
            }
            let (expected_slab, expected_shard, expected_replica) =
                decode_pending_delete_key(row.key())?;
            let key = PendingShardDeleteKey {
                slab_id: expected_slab,
                shard_index: expected_shard,
                target_replica: expected_replica,
            };
            if until.is_some_and(|bound| key > bound) {
                reached_pass_end = true;
                break;
            }
            let stored = decode_pending_delete(row.value())?;
            if stored.entry.slab_id != expected_slab
                || stored.entry.shard_index != expected_shard
                || stored.entry.target_replica != expected_replica
            {
                return Err(Error::Corruption(
                    "pending shard delete key disagrees with stored payload".into(),
                ));
            }
            entries.push((stored.entry, stored.shard_bytes));
        }

        let pass_tail = if let Some(bound) = until {
            if !reached_pass_end {
                if entries
                    .last()
                    .is_some_and(|(entry, _)| PendingShardDeleteKey::from(*entry) == bound)
                {
                    reached_pass_end = true;
                } else {
                    match export.next_row()? {
                        None => reached_pass_end = true,
                        Some(row) => {
                            #[cfg(test)]
                            {
                                rows_visited += 1;
                            }
                            if !row.key().starts_with(PENDING_SHARD_DELETE_PREFIX) {
                                reached_pass_end = true;
                            } else {
                                let (slab_id, shard_index, target_replica) =
                                    decode_pending_delete_key(row.key())?;
                                let next_key = PendingShardDeleteKey {
                                    slab_id,
                                    shard_index,
                                    target_replica,
                                };
                                if next_key > bound {
                                    reached_pass_end = true;
                                }
                            }
                        }
                    }
                }
            }
            Some(bound)
        } else if capture_tail {
            if reached_pass_end {
                entries
                    .last()
                    .map(|(entry, _)| PendingShardDeleteKey::from(*entry))
            } else {
                match (captured_tail, entries.last()) {
                    (Some(tail), Some((last_entry, _)))
                        if PendingShardDeleteKey::from(*last_entry) >= tail =>
                    {
                        reached_pass_end = true;
                        Some(PendingShardDeleteKey::from(*last_entry))
                    }
                    (Some(tail), _) => Some(tail),
                    (None, last) => {
                        reached_pass_end = true;
                        last.map(|(entry, _)| PendingShardDeleteKey::from(*entry))
                    }
                }
            }
        } else {
            None
        };

        Ok(PendingDeletePage {
            entries,
            pass_tail,
            reached_pass_end,
            #[cfg(test)]
            rows_visited,
        })
    }

    /// Remove one completed or superseded entry from `\x80repl/pending-shard-delete/v1/`
    /// and atomically decrement `\x80repl/pending-shard-delete-count/v1`.
    pub fn remove_pending_shard_delete(
        &self,
        slab_id: SlabId,
        shard_index: u8,
        target_replica: ReplicaId,
    ) -> Result<bool> {
        if slab_id.0 == 0 {
            return Err(Error::InvalidArgument(
                "pending shard delete slab_id must be nonzero".into(),
            ));
        }
        target_replica.validate()?;
        let db_key = pending_delete_key(slab_id, shard_index, target_replica);
        for _attempt in 0..PENDING_DELETE_CAS_RETRIES {
            let durability = self.durability()?;
            durability.before_write(DatasetId::SYSTEM.0)?;
            let snap = self.store.snapshot()?;
            let Some(prev_raw) = snap.get(&db_key)?.as_deref().map(<[u8]>::to_vec) else {
                return Ok(false);
            };
            let count_raw = snap
                .get(PENDING_SHARD_DELETE_COUNT_KEY)?
                .as_deref()
                .map(<[u8]>::to_vec);
            let base_count = match count_raw.as_deref() {
                Some(raw) => {
                    drop(snap);
                    decode_pending_delete_count(raw)?
                }
                None => self.scan_pending_delete_count_in_snapshot(snap)?,
            };
            let new_count = base_count.checked_sub(1).ok_or_else(|| {
                Error::Corruption(
                    "pending shard delete count underflow: durable counter is zero while entry exists"
                        .into(),
                )
            })?;

            let new_count_bytes = encode_pending_delete_count(new_count);
            let mut tkv1_ops = Vec::with_capacity(4);
            tkv1_ops.push(KvBatchOp::AssertEq(&db_key, prev_raw.as_slice()));
            match count_raw.as_deref() {
                Some(prev_count) => tkv1_ops.push(KvBatchOp::AssertEq(
                    PENDING_SHARD_DELETE_COUNT_KEY,
                    prev_count,
                )),
                None => tkv1_ops.push(KvBatchOp::AssertAbsent(PENDING_SHARD_DELETE_COUNT_KEY)),
            }
            tkv1_ops.push(KvBatchOp::Delete(&db_key));
            tkv1_ops.push(KvBatchOp::Put(
                PENDING_SHARD_DELETE_COUNT_KEY,
                new_count_bytes.as_slice(),
            ));
            let capacity_hint = PENDING_DELETE_KEY_BYTES * 2
                + PENDING_DELETE_BINARY_BYTES
                + PENDING_SHARD_DELETE_COUNT_KEY.len() * 2
                + 64;
            let encoded = encode_tkv1_ops(tkv1_ops, capacity_hint)?;
            let committed =
                match durability.commit_conditional_kv_ops(DatasetId::SYSTEM.0, &encoded)? {
                    KvCommitStatus::Committed => true,
                    KvCommitStatus::ConditionFailed => false,
                    KvCommitStatus::Unbridged => {
                        let count_guard = match count_raw.as_deref() {
                            Some(prev_count) => {
                                KvGuard::Equal(PENDING_SHARD_DELETE_COUNT_KEY, prev_count)
                            }
                            None => KvGuard::Absent(PENDING_SHARD_DELETE_COUNT_KEY),
                        };
                        let guards = [KvGuard::Equal(&db_key, prev_raw.as_slice()), count_guard];
                        let kv_ops = [
                            KvOp::Delete(&db_key),
                            KvOp::Put(PENDING_SHARD_DELETE_COUNT_KEY, new_count_bytes.as_slice()),
                        ];
                        self.store
                            .commit_kv_ops_checked(&guards, &kv_ops, WRITE_WAIT)?
                    }
                };
            if committed {
                return Ok(true);
            }
        }
        Err(Error::Conflict(
            "concurrent pending shard delete removal exceeded retry limit".into(),
        ))
    }

    /// Return `true` if any pending shard deletion remains persisted for `slab_id`.
    pub fn has_pending_shard_deletes_for_slab(&self, slab_id: SlabId) -> Result<bool> {
        let mut prefix = [0u8; PENDING_SHARD_DELETE_PREFIX.len() + 8];
        let p = PENDING_SHARD_DELETE_PREFIX.len();
        prefix[..p].copy_from_slice(PENDING_SHARD_DELETE_PREFIX);
        prefix[p..].copy_from_slice(&slab_id.0.to_be_bytes());
        let snap = self.store.snapshot()?;
        let mut export = snap.export(Some(&prefix))?;
        Ok(export
            .next_row()?
            .is_some_and(|row| row.key().starts_with(&prefix)))
    }

    /// Return the persisted pending shard deletion count in O(1) via a single point read.
    pub fn count_pending_shard_deletes(&self) -> Result<u64> {
        match self.store.get(PENDING_SHARD_DELETE_COUNT_KEY)? {
            Some(raw) => decode_pending_delete_count(&raw),
            None => Ok(0),
        }
    }

    /// Ensure `\x80repl/pending-shard-delete-count/v1` is initialized from persisted queue rows.
    ///
    /// Takes an O(1) fast path when the counter key already exists. Only when the key is absent
    /// (e.g. a store reopened after upgrading from an earlier layout) does it scan once outside
    /// request handling and atomically seed the durable counter.
    pub fn reconcile_pending_shard_delete_count(&self) -> Result<u64> {
        if let Some(raw) = self.store.get(PENDING_SHARD_DELETE_COUNT_KEY)? {
            return decode_pending_delete_count(&raw);
        }
        for _attempt in 0..PENDING_DELETE_CAS_RETRIES {
            let snap = self.store.snapshot()?;
            if let Some(raw) = snap.get(PENDING_SHARD_DELETE_COUNT_KEY)? {
                return decode_pending_delete_count(&raw);
            }
            let count = self.scan_pending_delete_count_in_snapshot(snap)?;
            if count == 0 {
                return Ok(0);
            }
            let durability = self.durability()?;
            durability.before_write(DatasetId::SYSTEM.0)?;
            let count_bytes = encode_pending_delete_count(count);
            let encoded = encode_tkv1_ops(
                [
                    KvBatchOp::AssertAbsent(PENDING_SHARD_DELETE_COUNT_KEY),
                    KvBatchOp::Put(PENDING_SHARD_DELETE_COUNT_KEY, count_bytes.as_slice()),
                ],
                PENDING_SHARD_DELETE_COUNT_KEY.len() * 2 + 32,
            )?;
            let committed =
                match durability.commit_conditional_kv_ops(DatasetId::SYSTEM.0, &encoded)? {
                    KvCommitStatus::Committed => true,
                    KvCommitStatus::ConditionFailed => false,
                    KvCommitStatus::Unbridged => self.store.commit_kv_ops_checked(
                        &[KvGuard::Absent(PENDING_SHARD_DELETE_COUNT_KEY)],
                        &[KvOp::Put(
                            PENDING_SHARD_DELETE_COUNT_KEY,
                            count_bytes.as_slice(),
                        )],
                        WRITE_WAIT,
                    )?,
                };
            if committed {
                return Ok(count);
            }
        }
        Err(Error::Conflict(
            "concurrent pending shard delete count reconciliation exceeded retry limit".into(),
        ))
    }

    fn scan_pending_delete_count_in_snapshot(&self, snap: Snapshot) -> Result<u64> {
        #[cfg(test)]
        self.queue_scans.fetch_add(1, AtomicOrdering::Relaxed);
        let mut export = snap.export(Some(PENDING_SHARD_DELETE_PREFIX))?;
        let mut count = 0u64;
        while let Some(row) = export.next_row()? {
            if !row.key().starts_with(PENDING_SHARD_DELETE_PREFIX) {
                break;
            }
            count = count.saturating_add(1);
        }
        Ok(count)
    }
}
