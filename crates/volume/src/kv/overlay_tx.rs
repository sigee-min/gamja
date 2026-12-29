//! Bounded WAL-backed write overlay over an immutable `volume::Snapshot`.

use super::{Error, Result, database::WRITE_SHARDS, encoding};
use crate::{
    CommitGuard, CommitGuards, KvCommitFailure, KvGuard, KvOp, Scan, Snapshot, Store, Value,
    budget::{MemoryLease, WriteCost},
    transaction::{OverlayWriteGuard, staging_entry_bytes},
    tree,
};
use std::{collections::BTreeMap, ops::Bound, time::Duration};

const COMMIT_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) struct OverlayWriter<'db> {
    snapshot: Option<Snapshot>,
    store_id: [u8; 16],
    snapshot_generation: u64,
    staged: StagedMutations,
    publisher: Option<&'db super::database::Publisher>,
    overlay_guard: OverlayWriteGuard<'db>,
    operations: usize,
    logical_bytes: usize,
    write_limit: WriteCost,
    failed: bool,
    /// Must remain the last field so rollback guards drop after `snapshot` and `overlay_guard`.
    commit_guards: CommitGuards,
}

impl<'db> OverlayWriter<'db> {
    pub fn new(
        store: &Store,
        snapshot: Snapshot,
        publisher: Option<&'db super::database::Publisher>,
        overlay_guard: OverlayWriteGuard<'db>,
    ) -> Result<Self> {
        let write_limit = store.limits().write_limit();
        let store_id = snapshot.id();
        let snapshot_generation = snapshot.generation();
        let staged = StagedMutations {
            entries: BTreeMap::new(),
            guards: BTreeMap::new(),
            lease: snapshot.reserve_memory(0)?,
        };
        Ok(Self {
            snapshot: Some(snapshot),
            store_id,
            snapshot_generation,
            staged,
            publisher,
            overlay_guard,
            operations: 0,
            logical_bytes: 0,
            write_limit,
            failed: false,
            commit_guards: CommitGuards::new(),
        })
    }

    pub fn attach_commit_guard(&mut self, guard: Box<dyn CommitGuard>) {
        self.commit_guards.push(guard);
    }

    pub fn id(&self) -> [u8; 16] {
        self.store_id
    }

    pub fn generation(&self) -> u64 {
        self.snapshot_generation
    }

    fn snapshot_ref(&self) -> Result<&Snapshot> {
        self.snapshot
            .as_ref()
            .ok_or_else(|| Error::Conflict("overlay read view already released".into()))
    }

    pub fn write_cost(&self) -> WriteCost {
        WriteCost {
            operations: self.operations,
            bytes: self.logical_bytes,
        }
    }

    pub fn write_limit(&self) -> WriteCost {
        self.write_limit
    }

    pub fn retain_bytes(&self, bytes: &[u8]) -> Result<Value> {
        self.snapshot_ref()?.retain_bytes(bytes)
    }

    pub fn get(&mut self, key: &[u8]) -> Result<Option<Value>> {
        self.run(key.len(), |writer| {
            if key.len() > tree::MAX_KEY_BYTES {
                return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
            }
            let snap = writer.snapshot_ref()?;
            match writer.staged.entries.get(key) {
                Some(Some(value)) => Ok(Some(snap.retain_bytes(value)?)),
                Some(None) => Ok(None),
                None => {
                    let value = snap.get(key)?;
                    if writer.publisher.is_some() {
                        writer.stage_guard_op(key, value.as_deref())?;
                    }
                    Ok(value)
                }
            }
        })
    }

    pub fn get_with<R>(
        &mut self,
        key: &[u8],
        f: impl FnOnce(&[u8]) -> Result<R>,
    ) -> Result<Option<R>> {
        if self.publisher.is_some() {
            return self
                .get(key)?
                .as_deref()
                .map(f)
                .transpose()
                .inspect_err(|_| self.failed = true);
        }
        self.run(key.len(), |writer| {
            if key.len() > tree::MAX_KEY_BYTES {
                return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
            }
            match writer.staged.entries.get(key) {
                Some(Some(value)) => f(value).map(Some),
                Some(None) => Ok(None),
                None => writer.snapshot_ref()?.get_with(key, f),
            }
        })
    }

    pub fn load_shard_deltas(&mut self, delta_prefix: &[u8]) -> Result<(i128, Vec<Vec<u8>>)> {
        if self.failed {
            return Err(Error::Conflict("raw transaction is already failed".into()));
        }
        let mut sum = 0i128;
        let mut keys = Vec::new();
        {
            let snap = self.snapshot_ref()?;
            snap.scan_prefix_iter(delta_prefix, WRITE_SHARDS)
                .visit(|key, val| {
                    if !self.staged.entries.contains_key(key) {
                        sum += encoding::decode_shard_delta(val)? as i128;
                        keys.push(key.to_vec());
                    }
                    Ok(())
                })?;
        }
        let end = encoding::successor(delta_prefix)?;
        for (key, value) in self.staged.entries.range::<[u8], _>((
            Bound::Included(delta_prefix),
            Bound::Excluded(end.as_slice()),
        )) {
            if let Some(bytes) = value {
                sum += encoding::decode_shard_delta(bytes)? as i128;
                keys.push(key.clone());
            }
        }
        Ok((sum, keys))
    }

    fn stage_guard_op(&mut self, key: &[u8], expected: Option<&[u8]>) -> Result<()> {
        if self.staged.entries.contains_key(key) {
            return Ok(());
        }
        if let Some(prior) = self.staged.guards.get(key) {
            if prior.as_deref() == expected {
                return Ok(());
            }
            self.failed = true;
            return Err(Error::Conflict(
                "inconsistent transaction predicates".into(),
            ));
        }
        let bytes = key
            .len()
            .checked_add(expected.map_or(0, <[u8]>::len))
            .ok_or_else(|| Error::InvalidArgument("raw guard length overflow".into()))?;
        self.run(bytes, |writer| {
            validate_kv_bounds(key, expected)?;
            writer.staged.stage_guard(key, expected)
        })
    }

    fn stage_write_op(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<()> {
        if self.publisher.is_some()
            && !self.staged.entries.contains_key(key)
            && !self.staged.guards.contains_key(key)
        {
            let prior = self.snapshot_ref()?.get(key)?;
            self.stage_guard_op(key, prior.as_deref())?;
        }
        let bytes = key
            .len()
            .checked_add(value.map_or(0, <[u8]>::len))
            .ok_or_else(|| Error::InvalidArgument("raw mutation length overflow".into()))?;
        self.run(bytes, |writer| {
            validate_kv_bounds(key, value)?;
            writer.staged.stage_mutation(key, value)
        })
    }

    pub fn assert_absent(&mut self, key: &[u8]) -> Result<()> {
        self.stage_guard_op(key, None)
    }

    pub fn assert_eq(&mut self, key: &[u8], expected: &[u8]) -> Result<()> {
        self.stage_guard_op(key, Some(expected))
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.stage_write_op(key, Some(value))
    }

    pub fn delete(&mut self, key: &[u8]) -> Result<()> {
        self.stage_write_op(key, None)
    }

    pub fn scan(
        &mut self,
        prefix: &[u8],
        cursor: Option<&[u8]>,
        opposite: Bound<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<Scan> {
        self.run(cursor.map_or(0, <[u8]>::len), |writer| {
            let page = writer.snapshot_ref()?.scan_with_staged(
                &writer.staged.entries,
                prefix,
                cursor,
                opposite,
                reverse,
                limit,
            )?;
            if writer.publisher.is_some() {
                for (key, value) in &page.entries {
                    writer.stage_guard_op(key, Some(value))?;
                }
            }
            Ok(page)
        })
    }

    pub fn commit(self) -> Result<bool> {
        let Self {
            snapshot,
            publisher,
            overlay_guard,
            staged,
            failed,
            mut commit_guards,
            ..
        } = self;

        if failed {
            drop(staged);
            drop(overlay_guard);
            return Err(Error::Conflict("native facade transaction failed".into()));
        }
        if staged.entries.is_empty() && staged.guards.is_empty() {
            drop(staged);
            drop(overlay_guard);
            commit_guards.disarm_all();
            return Ok(true);
        }
        if let Some(publish) = publisher {
            let (guards, ops) = staged.borrowed_batch();
            drop(snapshot);
            drop(overlay_guard);
            let result = publish(&guards, &ops);
            match result {
                Ok(true) => commit_guards.disarm_all(),
                Err(Error::OutcomeUnknown(_)) => commit_guards.retain_unresolved(),
                _ => {}
            }
            return result;
        }
        drop(snapshot);
        let result = {
            let (guards, ops) = staged.borrowed_batch();
            overlay_guard.commit_kv_ops_with_generation(&guards, &ops, COMMIT_TIMEOUT)
        };
        drop(staged);
        match result {
            Ok(Some(_)) => {
                commit_guards.disarm_all();
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(KvCommitFailure::MayBeDurable(error)) => {
                commit_guards.retain_unresolved();
                Err(error)
            }
            Err(KvCommitFailure::RejectedBeforeDurability(error)) => Err(error),
        }
    }

    fn run<T>(
        &mut self,
        bytes: usize,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        if self.failed {
            return Err(Error::Conflict("raw transaction is already failed".into()));
        }
        let next_ops = self.operations.checked_add(1).ok_or_else(|| {
            self.failed = true;
            Error::ResourceExhausted("overlay write batch exceeds operation limit".into())
        })?;
        let next_bytes = self.logical_bytes.checked_add(bytes).ok_or_else(|| {
            self.failed = true;
            Error::ResourceExhausted("overlay write batch exceeds byte limit".into())
        })?;
        if next_ops > self.write_limit.operations {
            self.failed = true;
            return Err(Error::ResourceExhausted(
                "overlay write batch exceeds operation limit".into(),
            ));
        }
        if next_bytes > self.write_limit.bytes {
            self.failed = true;
            return Err(Error::ResourceExhausted(
                "overlay write batch exceeds byte limit".into(),
            ));
        }
        self.operations = next_ops;
        self.logical_bytes = next_bytes;
        let result = operation(self);
        if result.is_err() {
            self.failed = true;
        }
        result
    }
}

struct StagedMutations {
    entries: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    guards: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    lease: MemoryLease,
}

impl StagedMutations {
    fn stage_mutation(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<()> {
        if let Some(slot) = self.entries.get_mut(key) {
            let old_bytes = slot.as_ref().map_or(0, Vec::len);
            let new_bytes = value.map_or(0, <[u8]>::len);
            self.lease.replace_allocations(new_bytes, old_bytes, || {
                *slot = value.map(<[u8]>::to_vec);
                Ok(())
            })
        } else {
            let charge = staging_entry_bytes(key.len(), value.map(<[u8]>::len))?;
            self.lease.replace_allocations(charge, 0, || {
                self.entries.insert(key.to_vec(), value.map(<[u8]>::to_vec));
                Ok(())
            })
        }
    }

    fn stage_guard(&mut self, key: &[u8], expected: Option<&[u8]>) -> Result<()> {
        let charge = staging_entry_bytes(key.len(), expected.map(<[u8]>::len))?;
        self.lease.replace_allocations(charge, 0, || {
            self.guards
                .insert(key.to_vec(), expected.map(<[u8]>::to_vec));
            Ok(())
        })
    }

    fn borrowed_batch(&self) -> (Vec<KvGuard<'_>>, Vec<KvOp<'_>>) {
        let ops = self
            .entries
            .iter()
            .map(|(key, value)| match value {
                Some(bytes) => KvOp::Put(key.as_slice(), bytes.as_slice()),
                None => KvOp::Delete(key.as_slice()),
            })
            .collect();
        let guards = self
            .guards
            .iter()
            .map(|(key, expected)| match expected {
                Some(value) => KvGuard::Equal(key.as_slice(), value.as_slice()),
                None => KvGuard::Absent(key.as_slice()),
            })
            .collect();
        (guards, ops)
    }
}

fn validate_kv_bounds(key: &[u8], value: Option<&[u8]>) -> Result<()> {
    if key.len() > tree::MAX_KEY_BYTES {
        return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
    }
    if value.is_some_and(|v| v.len() > tree::MAX_VALUE_BYTES) {
        return Err(Error::InvalidArgument(
            "raw value exceeds tree limit".into(),
        ));
    }
    Ok(())
}
