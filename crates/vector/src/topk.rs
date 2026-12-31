//! Bounded Top-K collection ordered by descending score, then ascending key.

#![forbid(unsafe_code)]

use std::{cmp::Ordering, collections::BinaryHeap};

/// Sorts better entries first, so the top of a heap is the worst one.
#[derive(Debug)]
struct Ranked<K> {
    score: f32,
    key: K,
}

impl<K: Ord> PartialEq for Ranked<K> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl<K: Ord> Eq for Ranked<K> {}

impl<K: Ord> Ord for Ranked<K> {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .score
            .total_cmp(&self.score)
            .then_with(|| self.key.cmp(&other.key))
    }
}

impl<K: Ord> PartialOrd for Ranked<K> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Selects the best `limit` entries and keeps its buffers for the next search.
#[derive(Debug)]
pub(crate) struct TopK<K: Ord> {
    limit: usize,
    heap: BinaryHeap<Ranked<K>>,
    ranked: Vec<Ranked<K>>,
}

impl<K: Ord> Default for TopK<K> {
    fn default() -> Self {
        Self {
            limit: 0,
            heap: BinaryHeap::new(),
            ranked: Vec::new(),
        }
    }
}

impl<K: Ord> TopK<K> {
    /// Starts a search, dropping whatever a failed one left behind.
    pub(crate) fn begin(&mut self, limit: usize) {
        self.limit = limit;
        self.heap.clear();
        self.heap.reserve(limit);
    }

    /// Score of the worst kept entry once `limit` entries are kept.
    #[inline]
    pub(crate) fn worst_score(&self) -> Option<f32> {
        if self.heap.len() < self.limit {
            return None;
        }
        self.heap.peek().map(|worst| worst.score)
    }

    /// Resolves `key` only if `score` can still enter; an equal score is decided by key.
    #[inline]
    pub(crate) fn offer<E>(
        &mut self,
        score: f32,
        key: impl FnOnce() -> Result<K, E>,
    ) -> Result<(), E> {
        let worst = self.worst_score();
        if worst.is_some_and(|worst| score.total_cmp(&worst).is_lt()) {
            return Ok(());
        }
        let entry = Ranked { score, key: key()? };
        if worst.is_none() {
            self.heap.push(entry);
        } else if let Some(mut worst) = self.heap.peek_mut()
            && entry < *worst
        {
            *worst = entry;
        }
        Ok(())
    }

    /// Empties the collector, best entry first.
    pub(crate) fn drain_ranked(&mut self) -> Vec<(K, f32)> {
        self.ranked.extend(self.heap.drain());
        self.ranked.sort();
        self.ranked.drain(..).map(|r| (r.key, r.score)).collect()
    }

    pub(crate) fn reserved_bytes(&self) -> usize {
        (self.heap.capacity() + self.ranked.capacity()) * size_of::<Ranked<K>>()
    }
}
