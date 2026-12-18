use crate::{
    engine::{
        codec::{decode_vec_delta_into, snapshot_row_is_visible},
        hybrid::cache::resolve_doc_id_from_snap,
        store_io::scan_snapshot_prefix,
    },
    keys,
};
use contracts::table::{KeyScalar, TableId, TableKey};
use model::Result;
use std::{
    cmp::Ordering,
    collections::{BinaryHeap, HashSet},
    sync::atomic::{AtomicU64, Ordering as AtomicOrdering},
};
use vector::{DistanceMetric, DistanceMetricExt, DocBitset};
use volume::Snapshot;

const VEC_DELTA_UNKNOWN: u32 = 0x00FF_FFFF;
const VEC_DELTA_CNT_MASK: u64 = 0x00FF_FFFF;
const VEC_DELTA_EPOCH_MASK: u64 = 0x00FF_FFFF_FFFF;

/// Lock-free per-`(table_id, vidx_id)` tracker enabling `0ns` empty `vec_delta` skips.
#[derive(Debug)]
pub(crate) struct VecDeltaTracker {
    /// Upper 40 bits: monotonic `write_epoch`; lower 24 bits: `0` (cleanly empty),
    /// `1..VEC_DELTA_UNKNOWN-1` (active writes), or `VEC_DELTA_UNKNOWN` (not yet probed).
    state: AtomicU64,
    in_flight: AtomicU64,
    last_write_store_gen: AtomicU64,
    drained_store_gen: AtomicU64,
}

impl Default for VecDeltaTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl VecDeltaTracker {
    pub(crate) fn new() -> Self {
        Self {
            state: AtomicU64::new(u64::from(VEC_DELTA_UNKNOWN)),
            in_flight: AtomicU64::new(0),
            last_write_store_gen: AtomicU64::new(0),
            drained_store_gen: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(crate) fn begin_write(&self) {
        self.in_flight.fetch_add(1, AtomicOrdering::AcqRel);
        let mut cur = self.state.load(AtomicOrdering::Acquire);
        loop {
            let epoch = (cur >> 24).wrapping_add(1) & VEC_DELTA_EPOCH_MASK;
            let cnt = (cur & VEC_DELTA_CNT_MASK) as u32;
            let next_cnt = if cnt == VEC_DELTA_UNKNOWN {
                VEC_DELTA_UNKNOWN
            } else {
                cnt.saturating_add(1).min(VEC_DELTA_UNKNOWN - 1)
            };
            let next = (epoch << 24) | u64::from(next_cnt);
            match self.state.compare_exchange_weak(
                cur,
                next,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    pub(crate) fn end_write(&self, store_gen: u64) {
        if store_gen > 0 {
            self.last_write_store_gen
                .fetch_max(store_gen, AtomicOrdering::AcqRel);
        }
        let mut cur = self.state.load(AtomicOrdering::Acquire);
        loop {
            let epoch = (cur >> 24).wrapping_add(1) & VEC_DELTA_EPOCH_MASK;
            let cnt = cur & VEC_DELTA_CNT_MASK;
            let next = (epoch << 24) | cnt;
            match self.state.compare_exchange_weak(
                cur,
                next,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        self.in_flight.fetch_sub(1, AtomicOrdering::AcqRel);
    }

    #[inline]
    pub(crate) fn is_clean_empty_at(&self, snap_gen: u64) -> bool {
        let cur = self.state.load(AtomicOrdering::Acquire);
        (cur & VEC_DELTA_CNT_MASK) == 0
            && self.in_flight.load(AtomicOrdering::Acquire) == 0
            && snap_gen >= self.drained_store_gen.load(AtomicOrdering::Acquire)
    }

    #[inline]
    pub(crate) fn snapshot_state(&self) -> u64 {
        self.state.load(AtomicOrdering::Acquire)
    }

    pub(crate) fn mark_clean_empty_if_unchanged(&self, observed_state: u64, store_gen: u64) {
        if self.in_flight.load(AtomicOrdering::Acquire) != 0
            || store_gen < self.last_write_store_gen.load(AtomicOrdering::Acquire)
        {
            return;
        }
        self.drained_store_gen
            .fetch_max(store_gen, AtomicOrdering::AcqRel);
        let observed_epoch = observed_state >> 24;
        let next = observed_epoch << 24;
        let _ = self.state.compare_exchange(
            observed_state,
            next,
            AtomicOrdering::AcqRel,
            AtomicOrdering::Acquire,
        );
    }

    pub(crate) fn reset_unknown(&self) {
        let mut cur = self.state.load(AtomicOrdering::Acquire);
        loop {
            let epoch = (cur >> 24).wrapping_add(1) & VEC_DELTA_EPOCH_MASK;
            let next = (epoch << 24) | u64::from(VEC_DELTA_UNKNOWN);
            match self.state.compare_exchange_weak(
                cur,
                next,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}

#[derive(Clone)]
struct DeltaCandidate {
    score: f32,
    key: TableKey,
}

impl PartialEq for DeltaCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for DeltaCandidate {}

impl Ord for DeltaCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .total_cmp(&other.score)
            .then_with(|| cmp_table_key(&self.key, &other.key))
    }
}

impl PartialOrd for DeltaCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub(in crate::engine) fn cmp_table_key(a: &TableKey, b: &TableKey) -> Ordering {
    let pk_ord = a.pk.cmp_canonical(&b.pk).unwrap_or(Ordering::Equal);
    if pk_ord != Ordering::Equal {
        return pk_ord;
    }
    match (&a.sk, &b.sk) {
        (Some(sa), Some(sb)) => sa.cmp_canonical(sb).unwrap_or(Ordering::Equal),
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
    }
}

pub(super) struct DeltaQuerySpec<'a> {
    pub(super) table_id: TableId,
    pub(super) vidx_id: u32,
    pub(super) dim: usize,
    pub(super) metric: DistanceMetric,
    pub(super) query: &'a [f32],
    pub(super) cap: usize,
    pub(super) target_pk: Option<&'a KeyScalar>,
    pub(super) bitset: Option<&'a DocBitset>,
    pub(super) check_visibility: bool,
}

pub(super) struct DeltaScanOutput<'a> {
    pub(super) shadowed: &'a mut HashSet<TableKey>,
    pub(super) candidates: &'a mut Vec<(f32, TableKey)>,
}

pub(super) fn scan_hot_vec_delta(
    snap: &Snapshot,
    tracker: &VecDeltaTracker,
    observed_state: u64,
    spec: &DeltaQuerySpec<'_>,
    out: DeltaScanOutput<'_>,
) -> Result<()> {
    let snap_gen = snap.generation();
    if tracker.is_clean_empty_at(snap_gen) {
        return Ok(());
    }

    let prefix = match spec.target_pk {
        Some(pk) => keys::vec_delta_pk_prefix(spec.table_id, spec.vidx_id, pk)?,
        None => keys::vec_delta_index_prefix(spec.table_id, spec.vidx_id)?,
    };
    if !snap.may_contain_prefix(&prefix) {
        if spec.target_pk.is_none() {
            tracker.mark_clean_empty_if_unchanged(observed_state, snap_gen);
        }
        return Ok(());
    }

    let cap = spec.cap.max(1);
    let mut heap: BinaryHeap<DeltaCandidate> = BinaryHeap::with_capacity(cap.min(256));
    let mut vec_buf = Vec::with_capacity(spec.dim);
    let mut saw_any = false;

    scan_snapshot_prefix(snap, &prefix, None, true, |k, v| {
        saw_any = true;
        let key = keys::decode_vec_delta_key(spec.table_id, spec.vidx_id, k)?;
        if decode_vec_delta_into(v, spec.dim, &mut vec_buf)? {
            if let Some(bs) = spec.bitset
                && !resolve_doc_id_from_snap(snap, spec.table_id, &key)?
                    .is_some_and(|id| bs.contains(id))
            {
                out.shadowed.insert(key);
                return Ok(true);
            }
            if spec.check_visibility
                && !snapshot_row_is_visible(snap, &keys::row_key(spec.table_id, &key)?)?
            {
                out.shadowed.insert(key);
                return Ok(true);
            }
            let score = spec.metric.distance(spec.query, &vec_buf);
            if heap.len() < cap {
                out.shadowed.insert(key.clone());
                heap.push(DeltaCandidate { score, key });
            } else if let Some(worst) = heap.peek()
                && score
                    .total_cmp(&worst.score)
                    .then_with(|| cmp_table_key(&key, &worst.key))
                    == Ordering::Less
            {
                out.shadowed.insert(key.clone());
                heap.pop();
                heap.push(DeltaCandidate { score, key });
            } else {
                out.shadowed.insert(key);
            }
        } else {
            out.shadowed.insert(key);
        }
        Ok(true)
    })?;

    if !saw_any && spec.target_pk.is_none() {
        tracker.mark_clean_empty_if_unchanged(observed_state, snap_gen);
    }

    out.candidates
        .extend(heap.into_iter().map(|c| (c.score, c.key)));
    Ok(())
}
