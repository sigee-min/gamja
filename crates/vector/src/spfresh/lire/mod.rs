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
        let target_id = state
            .dir
            .assign_nearest(u.vector)
            .ok_or(Error::InvalidArgument(
                "no posting lists in directory".into(),
            ))?;
        state.append_to_list(storage, target_id, u.id, u.version, u.pk_hash, u.vector)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DistanceMetric, QuantizerKind,
        spfresh::{DirEntry, SpfreshConfig},
    };
    use std::cell::Cell;

    thread_local! {
        pub(super) static STAGING_VISITS: Cell<usize> = const { Cell::new(0) };
        pub(super) static MERGE_VISITS: Cell<usize> = const { Cell::new(0) };
        pub(super) static DISTANCES: Cell<usize> = const { Cell::new(0) };
    }

    const RESTART_DIR: &str = "LIRE_TEST_RESTART_DIRECTORY";

    fn resume(dir: &CentroidDirectory, storage: &mut InMemoryPostingStorage) -> CentroidDirectory {
        let upserts = [VectorUpsert {
            id: 0,
            version: 2,
            pk_hash: 0,
            old_list_id: None,
            vector: &[0.0; 4],
        }];
        let next = apply_mutations(dir, storage, &upserts, &[]).unwrap();
        storage.apply(&next);
        next.directory
    }

    // Give the new process only the persisted directory, posting frames and
    // raw companions. Compare its next publication with uninterrupted execution.
    fn check_reopen(dir: &CentroidDirectory, storage: &mut InMemoryPostingStorage) {
        use std::process::Command;
        let module = module_path!().split_once("::").unwrap().1;
        let mut child = Command::new(std::env::current_exe().unwrap());
        child.args([
            "--exact",
            &format!("{module}::empty_and_mixed_deletions_have_linear_directory_work"),
            "--nocapture",
        ]);
        child.env(RESTART_DIR, model::hex::encode(&dir.encode().unwrap()));
        assert_eq!(storage.len(), dir.entries.len());
        for entry in &dir.entries {
            let id = entry.list_id;
            let list = storage.get(id).unwrap();
            list.check_generation(entry, &dir.config).unwrap();
            child.env(
                format!("POSTING_{id}"),
                model::hex::encode(&list.encode().unwrap()),
            );
            child.env(format!("RAW_{id}"), model::hex::encode(&list.raw_vecs));
        }
        let next = resume(dir, storage);
        child.env(
            "EXPECTED_DIRECTORY",
            model::hex::encode(&next.encode().unwrap()),
        );
        for entry in &next.entries {
            let id = entry.list_id;
            child.env(
                format!("EXPECTED_POSTING_{id}"),
                model::hex::encode(&storage.get(id).unwrap().encode().unwrap()),
            );
        }
        let output = child.output().unwrap();
        assert!(output.status.success(), "restart failed: {output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("verified resumed publication"));
    }

    fn verify_restart(encoded: &str) {
        let bytes = |key: String| model::hex::decode_vec(&std::env::var(key).unwrap()).unwrap();
        let dir = CentroidDirectory::decode(&model::hex::decode_vec(encoded).unwrap()).unwrap();
        let mut storage = InMemoryPostingStorage::new();
        for entry in &dir.entries {
            let id = entry.list_id;
            let mut list = PostingList::decode(&bytes(format!("POSTING_{id}"))).unwrap();
            list.restore_raw(bytes(format!("RAW_{id}"))).unwrap();
            list.check_generation(entry, &dir.config).unwrap();
            storage.lists.insert(id, list);
        }
        let next = resume(&dir, &mut storage);
        assert_eq!(next.encode().unwrap(), bytes("EXPECTED_DIRECTORY".into()));
        assert_eq!(storage.len(), next.entries.len());
        for entry in next.entries {
            let id = entry.list_id;
            assert_eq!(
                storage.get(id).unwrap().encode().unwrap(),
                bytes(format!("EXPECTED_POSTING_{id}"))
            );
        }
        println!("verified resumed publication");
    }

    fn delete_batch(n: usize, mixed: bool) {
        let mut cfg = SpfreshConfig::new(4, DistanceMetric::L2, QuantizerKind::Float32);
        cfg.min_list_size = 2;
        let mut dir = CentroidDirectory::new(cfg).unwrap();
        let mut storage = InMemoryPostingStorage::new();
        let mut deletes = Vec::new();
        let mut expected = Vec::new();
        for i in 0..n {
            let list_id = (2 * i + 1) as u32;
            let centroid = vec![i as f32; 4];
            let mut list = PostingList::new(&dir.config, list_id, 1, centroid.clone());
            let id = 2 * i as u64;
            list.append_vector(id, 1, id, &centroid).unwrap();
            deletes.push(VectorDelete { id, list_id });
            if mixed && i % 2 == 1 {
                list.append_vector(id + 1, 1, id + 1, &centroid).unwrap();
                expected.push(id + 1);
            }
            dir.entries.push(DirEntry {
                list_id,
                version: list.version,
                count: list.len() as u32,
                centroid,
            });
            storage.lists.insert(list_id, list);
        }
        dir.next_list_id = (2 * n) as u32;
        dir.entries.reverse();
        STAGING_VISITS.set(0);
        MERGE_VISITS.set(0);
        DISTANCES.set(0);
        let out = apply_mutations(&dir, &mut storage, &[], &deletes).unwrap();
        assert_eq!(STAGING_VISITS.get(), n);
        let searches = if mixed { MAX_REBALANCE_ROUNDS } else { 0 };
        let distances: usize = (1..=searches).map(|i| n / 2 - i).sum();
        assert_eq!(DISTANCES.get(), distances);
        assert_eq!(MERGE_VISITS.get(), n + 2 * distances + searches);
        assert_eq!(out.directory.next_list_id, dir.next_list_id);
        assert_eq!(
            out.directory.entries.len(),
            if mixed { n / 2 - searches } else { 1 }
        );
        assert_eq!(out.merges as usize, n - out.directory.entries.len());
        assert_eq!(out.deleted_list_ids.len(), out.merges as usize);
        if mixed {
            assert!(
                out.directory
                    .entries
                    .iter()
                    .all(|e| e.list_id % 4 == 3 && e.count > 0)
            );
        } else {
            assert_eq!(out.directory.entries[0].list_id, dir.next_list_id - 1);
            assert_eq!(out.updated_lists.len(), 1);
            assert!(out.moved_records.is_empty());
        }
        storage.apply(&out);
        let mut actual: Vec<_> = storage
            .lists
            .values()
            .flat_map(|l| l.record_ids.iter().copied())
            .collect();
        actual.sort_unstable();
        assert_eq!(actual, expected);
        check_reopen(&out.directory, &mut storage);
    }

    #[test]
    fn empty_and_mixed_deletions_have_linear_directory_work() {
        if let Ok(encoded) = std::env::var(RESTART_DIR) {
            return verify_restart(&encoded);
        }
        for n in [64, 128] {
            delete_batch(n, false);
            delete_batch(n, true);
        }
    }
}
