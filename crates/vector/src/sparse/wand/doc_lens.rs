//! Hybrid dense-slice + sparse-map document length lookup table for BM25 scoring.

#![forbid(unsafe_code)]

use model::IntHashMap;

/// Maximum `doc_id + 1` placed into the dense `Vec<u32>` fast-path (4 MiB).
const MAX_DENSE_DOCS: usize = 1 << 20;

/// Document-length lookup table combining a zero-hash dense `Vec<u32>` fast-path
/// with an [`IntHashMap<u64, u32>`] fallback for high or sparse document IDs.
///
/// Positive document lengths within the dense range are stored directly at
/// `dense[doc_id]` (`0` indicates absence in the dense slice); any document ID
/// outside the dense range or explicitly assigned length `0` is stored in `sparse`.
#[derive(Debug, Clone, Default)]
pub struct DocLenTable {
    dense: Vec<u32>,
    sparse: IntHashMap<u64, u32>,
    count: usize,
}

impl DocLenTable {
    /// Creates an empty [`DocLenTable`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Looks up the length of `doc_id` without hashing on the dense fast-path.
    #[inline]
    pub fn get(&self, doc_id: u64) -> Option<u32> {
        if let Ok(idx) = usize::try_from(doc_id)
            && let Some(&dl) = self.dense.get(idx)
            && dl != 0
        {
            return Some(dl);
        }
        if self.sparse.is_empty() {
            None
        } else {
            self.sparse.get(&doc_id).copied()
        }
    }

    /// Returns the length of `doc_id`, defaulting to `1` if absent.
    #[inline]
    pub fn get_or_one(&self, doc_id: u64) -> u32 {
        self.get(doc_id).unwrap_or(1)
    }

    /// Inserts or updates `doc_id` with `doc_len`, returning any previous length.
    pub fn insert(&mut self, doc_id: u64, doc_len: u32) -> Option<u32> {
        if doc_len == 0 {
            if let Ok(idx) = usize::try_from(doc_id)
                && idx < self.dense.len()
                && self.dense[idx] != 0
            {
                let old = std::mem::replace(&mut self.dense[idx], 0);
                self.sparse.insert(doc_id, 0);
                return Some(old);
            }
            let prev = self.sparse.insert(doc_id, 0);
            if prev.is_none() {
                self.count += 1;
            }
            return prev;
        }

        let adaptive_cap = self
            .dense
            .len()
            .max((self.count.saturating_add(1).saturating_mul(4)).max(1024))
            .min(MAX_DENSE_DOCS);

        if let Ok(idx) = usize::try_from(doc_id)
            && idx < adaptive_cap
        {
            let prev_sparse = if self.sparse.is_empty() {
                None
            } else {
                self.sparse.remove(&doc_id)
            };
            if idx >= self.dense.len() {
                self.dense.resize(idx + 1, 0);
            }
            let prev_dense = self.dense[idx];
            self.dense[idx] = doc_len;
            if prev_dense != 0 {
                return Some(prev_dense);
            }
            if let Some(old) = prev_sparse {
                return Some(old);
            }
            self.count += 1;
            return None;
        }

        let prev = self.sparse.insert(doc_id, doc_len);
        if prev.is_none() {
            self.count += 1;
        }
        prev
    }
}
