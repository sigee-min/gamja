//! SPFresh LIRE (Lightweight Incremental RE-balancing) online split/merge/reassignment engine.

#![forbid(unsafe_code)]

mod merge;
mod rebalance;
mod split;

use std::collections::{BTreeMap, BTreeSet};

use rebalance::LireState;

use super::{CentroidDirectory, PostingListId, VectorRecordId, list::PostingList};
use crate::{Error, Result};

const MAX_REBALANCE_ROUNDS: usize = 8;

/// Lazy storage abstraction used by [`apply_mutations`] to load only touched posting lists.
pub trait PostingStorage {
    fn load_list(&mut self, list_id: PostingListId) -> Result<PostingList>;
}

/// Simple in-memory [`PostingStorage`] implementation for tests and microbenchmarks.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default, Clone)]
pub struct InMemoryPostingStorage {
    lists: BTreeMap<PostingListId, PostingList>,
}

#[cfg(any(test, feature = "test-support"))]
impl InMemoryPostingStorage {
    /// Creates an empty in-memory posting storage.
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies a [`LireOutcome`] atomically to this in-memory store.
    pub fn apply(&mut self, outcome: &LireOutcome) {
        for id in &outcome.deleted_list_ids {
            self.lists.remove(id);
        }
        for list in &outcome.updated_lists {
            self.lists.insert(list.list_id, list.clone());
        }
    }

    /// Returns a reference to the stored posting list for `list_id`.
    pub fn get(&self, list_id: PostingListId) -> Option<&PostingList> {
        self.lists.get(&list_id)
    }

    /// Number of posting lists currently stored.
    pub fn len(&self) -> usize {
        self.lists.len()
    }

    /// Returns `true` if no posting lists are stored.
    pub fn is_empty(&self) -> bool {
        self.lists.is_empty()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PostingStorage for InMemoryPostingStorage {
    fn load_list(&mut self, list_id: PostingListId) -> Result<PostingList> {
        self.lists.get(&list_id).cloned().ok_or(Error::NotFound)
    }
}

/// Vector insert or update mutation applied incrementally by LIRE.
#[derive(Debug, Clone, Copy)]
pub struct VectorUpsert<'a> {
    pub id: VectorRecordId,
    pub version: u64,
    pub pk_hash: u64,
    pub old_list_id: Option<PostingListId>,
    pub vector: &'a [f32],
}

/// Vector deletion mutation applied incrementally by LIRE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VectorDelete {
    pub id: VectorRecordId,
    pub list_id: PostingListId,
}

/// Atomic delta output from [`apply_mutations`].
#[derive(Debug, Clone)]
pub struct LireOutcome {
    pub directory: CentroidDirectory,
    pub updated_lists: Vec<PostingList>,
    pub deleted_list_ids: Vec<PostingListId>,
    pub moved_records: Vec<(VectorRecordId, PostingListId, u64)>,
    pub splits: u64,
    pub merges: u64,
    pub reassigned_vectors: u64,
}

/// Incrementally applies `upserts` and `deletes` to `dir` + `storage`, running bounded
/// LIRE split (with `k_neighbors` boundary reassignment) and LIRE merge.
pub fn apply_mutations<S: PostingStorage>(
    dir: &CentroidDirectory,
    storage: &mut S,
    upserts: &[VectorUpsert<'_>],
    deletes: &[VectorDelete],
) -> Result<LireOutcome> {
    apply_mutations_checked(dir, storage, upserts, deletes, |_| Ok(()))
}

/// Phase of a cooperative cancellation checkpoint in a LIRE mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LirePhase {
    /// Validation, mutation staging, and outcome assembly.
    Prepare,
    /// Training the centroids for an empty directory.
    SeedTraining,
    /// Splitting oversized lists and reassigning neighbor records.
    Split,
    /// Merging underfilled lists.
    Merge,
}

/// Applies one atomic LIRE mutation group, with cooperative checks throughout
/// its in-memory preparation. Checks may abort and discard the staged outcome,
/// but never alter how the upserts are seeded, assigned, or rebalanced.
pub fn apply_mutations_checked<S: PostingStorage, E: From<Error>>(
    dir: &CentroidDirectory,
    storage: &mut S,
    upserts: &[VectorUpsert<'_>],
    deletes: &[VectorDelete],
    mut check: impl FnMut(LirePhase) -> std::result::Result<(), E>,
) -> std::result::Result<LireOutcome, E> {
    check(LirePhase::Prepare)?;
    dir.config.validate()?;
    for u in upserts {
        check(LirePhase::Prepare)?;
        if u.vector.len() != dir.config.dim {
            return Err(Error::InvalidArgument("upsert vector dimension mismatch".into()).into());
        }
    }

    if upserts.is_empty() && deletes.is_empty() {
        return Ok(LireOutcome {
            directory: dir.clone(),
            updated_lists: Vec::new(),
            deleted_list_ids: Vec::new(),
            moved_records: Vec::new(),
            splits: 0,
            merges: 0,
            reassigned_vectors: 0,
        });
    }

    let original_list_ids: BTreeSet<PostingListId> =
        dir.entries.iter().map(|e| e.list_id).collect();
    let mut state = LireState::new(dir.clone());

    // 1. Delete explicit tombstones and stale copies for updated records in per-list batches.
    let mut removals_by_list: BTreeMap<PostingListId, Vec<VectorRecordId>> = BTreeMap::new();
    for del in deletes {
        check(LirePhase::Prepare)?;
        removals_by_list
            .entry(del.list_id)
            .or_default()
            .push(del.id);
    }

    // Deduplicate upserts by record_id (last write wins), while scheduling stale old_list_id removals.
    let mut dedup_upserts: BTreeMap<VectorRecordId, usize> = BTreeMap::new();
    for (idx, u) in upserts.iter().enumerate() {
        check(LirePhase::Prepare)?;
        if let Some(old_id) = u.old_list_id {
            removals_by_list.entry(old_id).or_default().push(u.id);
        }
        dedup_upserts.insert(u.id, idx);
    }
    state.apply_removals(storage, &removals_by_list, &mut || {
        check(LirePhase::Prepare)
    })?;
    let mut effective_upserts = Vec::with_capacity(dedup_upserts.len());
    for &idx in dedup_upserts.values() {
        check(LirePhase::Prepare)?;
        effective_upserts.push(&upserts[idx]);
    }

    // 2. Seed initial list(s) if directory is currently empty.
    if state.dir.entries.is_empty() && !effective_upserts.is_empty() {
        state.seed_initial_lists(&effective_upserts, &mut check)?;
    }

    // 3. Append upserts directly to nearest centroid's posting list (no full rebuild).
    for u in &effective_upserts {
        check(LirePhase::Prepare)?;
        let target_index =
            state
                .dir
                .assign_nearest_index(u.vector)
                .ok_or(Error::InvalidArgument(
                    "no posting lists in directory".into(),
                ))?;
        let entry = &mut state.dir.entries[target_index];
        let list_id = entry.list_id;
        let list = rebalance::load_list_mut(&mut state.lists, storage, list_id)?;
        list.append_vector_with_scratch(
            u.id,
            u.version,
            u.pk_hash,
            u.vector,
            &mut state.append_scratch,
        )?;
        entry.count = model::binary::checked_u32_len(list.len(), "posting list count")?;
        entry.version = list.version;
        state.touched.insert(list_id);
        state.dirty.insert(list_id);
        state.moved.insert(u.id, (list_id, u.version));
    }

    // Splits can empty neighbors. Prune after each split pass, then spend at
    // most one centroid search per round. Underfilled lists remain valid
    // and are eligible again when touched by a later mutation group.
    for round in 0..MAX_REBALANCE_ROUNDS {
        let split = state.run_splits(storage, &mut || check(LirePhase::Split))?;
        if round == 0 || split {
            state.prune_empty_lists(&mut || check(LirePhase::Merge))?;
        }
        let merged = state.merge_next(storage, &mut || check(LirePhase::Merge))?;
        if !split && !merged {
            break;
        }
    }
    // Always conclude with a split pass so max_list_size is never left violated.
    if state.run_splits(storage, &mut || check(LirePhase::Split))? {
        state.prune_empty_lists(&mut || check(LirePhase::Merge))?;
    }

    check(LirePhase::Prepare)?;
    let outcome = state.finish(&original_list_ids, &mut || check(LirePhase::Prepare))?;
    check(LirePhase::Prepare)?;
    Ok(outcome)
}
