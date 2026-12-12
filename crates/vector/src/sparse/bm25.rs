//! BM25 scoring primitives and 128-doc block-partitioned inverted posting lists.

#![forbid(unsafe_code)]

use crate::{Error, Result};

/// Fixed maximum posting count per Block-Max WAND block.
pub const BLOCK_SIZE: usize = 128;

/// Small multiplicative slack (`1 + 1e-5`) ensuring floating-point rounding never
/// causes Block-Max WAND to falsely prune a boundary candidate.
pub(crate) const BOUND_EPSILON: f32 = 1.000_01;

/// Okapi BM25 tuning parameters (`k1`, `b`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bm25Params {
    pub k1: f32,
    pub b: f32,
}

impl Default for Bm25Params {
    fn default() -> Self {
        Self { k1: 1.2, b: 0.75 }
    }
}

impl Bm25Params {
    /// Constructs [`Bm25Params`] from milli-unit integers (`k1_millis / 1000`, `b_millis / 1000`).
    pub fn from_millis(k1_millis: u16, b_millis: u16) -> Result<Self> {
        let params = Self {
            k1: k1_millis as f32 / 1000.0,
            b: b_millis as f32 / 1000.0,
        };
        params.validate()?;
        Ok(params)
    }

    /// Validates parameter bounds fail-closed (`k1 >= 0`, `0 <= b <= 1`).
    pub fn validate(&self) -> Result<()> {
        if !self.k1.is_finite() || self.k1 < 0.0 {
            return Err(Error::InvalidArgument(
                "BM25 k1 must be finite and >= 0".into(),
            ));
        }
        if !self.b.is_finite() || !(0.0..=1.0).contains(&self.b) {
            return Err(Error::InvalidArgument("BM25 b must be in 0.0..=1.0".into()));
        }
        Ok(())
    }
}

/// Computes non-negative Lucene/Robertson-Sparck Jones BM25 IDF:
/// `ln(1 + (N - df + 0.5) / (df + 0.5))`.
#[inline]
pub fn bm25_idf(df: u64, num_docs: u64) -> f32 {
    if num_docs == 0 || df == 0 {
        return 0.0;
    }
    let n = num_docs as f64;
    let d = (df.min(num_docs)) as f64;
    (1.0 + (n - d + 0.5) / (d + 0.5)).ln().max(0.0) as f32
}

/// Computes the normalized BM25 TF component (without IDF or query term weight).
#[inline]
pub fn bm25_tf(tf: f32, doc_len: f32, avg_doc_len: f32, params: Bm25Params) -> f32 {
    if tf <= 0.0 {
        return 0.0;
    }
    let avg = avg_doc_len.max(1e-6);
    let dl = doc_len.max(0.0);
    let norm = 1.0 - params.b + params.b * (dl / avg);
    let denom = tf + params.k1 * norm;
    if denom <= 0.0 {
        return 0.0;
    }
    (tf * (params.k1 + 1.0)) / denom
}

/// Contiguous 128-doc block inside a sparse inverted posting list.
#[derive(Debug, Clone, PartialEq)]
pub struct PostingBlock {
    pub max_doc_id: u64,
    pub block_max_score: f32,
    pub built_avg_dl: f32,
    pub max_tf: f32,
    pub min_doc_len: u32,
    pub doc_ids: Vec<u64>,
    pub weights: Vec<f32>,
}

impl PostingBlock {
    pub(crate) fn new() -> Self {
        Self {
            max_doc_id: 0,
            block_max_score: 0.0,
            built_avg_dl: 0.0,
            max_tf: 0.0,
            min_doc_len: u32::MAX,
            doc_ids: Vec::new(),
            weights: Vec::new(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.doc_ids.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.doc_ids.is_empty()
    }

    fn set_bounds(&mut self, max_tf: f32, min_dl: u32, avg_dl: f32, params: Bm25Params) {
        self.max_doc_id = self.doc_ids[self.len() - 1];
        self.max_tf = max_tf;
        self.min_doc_len = min_dl;
        self.built_avg_dl = avg_dl;
        self.block_max_score = bm25_tf(max_tf, min_dl as f32, avg_dl, params);
    }

    // Collect extrema before publishing edits so a failed read leaves the list intact.
    fn extrema_except<E>(
        &self,
        excluded: u64,
        lookup: &mut impl FnMut(u64) -> std::result::Result<u32, E>,
    ) -> std::result::Result<(f32, u32), E> {
        let mut max_tf = 0.0_f32;
        let mut min_dl = u32::MAX;
        for (&id, &tf) in self.doc_ids.iter().zip(&self.weights) {
            if id != excluded {
                max_tf = max_tf.max(tf);
                min_dl = min_dl.min(lookup(id)?.max(1));
            }
        }
        Ok((max_tf, min_dl))
    }

    /// The frame stores no scoring parameters, so even with an unchanged
    /// average its cached score may have been computed under a different k1 or b.
    #[inline]
    pub fn bm25_upper_bound(&self, current_avg_dl: f32, params: Bm25Params) -> f32 {
        bm25_tf(self.max_tf, self.min_doc_len as f32, current_avg_dl, params) * BOUND_EPSILON
    }

    /// Returns a guaranteed upper bound on posting weight for inner-product scoring.
    #[inline]
    pub fn dot_upper_bound(&self) -> f32 {
        self.max_tf * BOUND_EPSILON
    }
}

/// Inverted posting list partitioned into blocks of up to [`BLOCK_SIZE`] (128) documents.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PostingList {
    pub blocks: Vec<PostingBlock>,
    pub doc_freq: u64,
}

impl PostingList {
    pub fn new() -> Self {
        Self::default()
    }

    /// Total number of postings stored across all blocks.
    pub fn total_postings(&self) -> usize {
        self.blocks.iter().map(PostingBlock::len).sum()
    }

    /// Insert or replace one posting. The supplied length is authoritative for
    /// this document. Only a replacement or split needs other lengths.
    pub fn upsert(
        &mut self,
        doc_id: u64,
        weight: f32,
        doc_len: u32,
        avg_dl: f32,
        params: Bm25Params,
        mut lookup: impl FnMut(u64) -> Result<u32>,
    ) -> Result<BlockChange> {
        if !weight.is_finite() || weight <= 0.0 {
            return Err(Error::InvalidArgument(
                "sparse posting weight must be finite and positive".into(),
            ));
        }
        let dl = doc_len.max(1);
        let index = if self.blocks.last().is_none_or(|b| b.max_doc_id < doc_id) {
            if self.blocks.last().is_none_or(|b| b.len() == BLOCK_SIZE) {
                self.blocks.push(PostingBlock::new());
            }
            self.blocks.len() - 1
        } else {
            self.blocks.partition_point(|b| b.max_doc_id < doc_id)
        };
        let block = &mut self.blocks[index];
        let position = if block.is_empty() || doc_id > block.max_doc_id {
            Err(block.len())
        } else {
            block.doc_ids.binary_search(&doc_id)
        };
        let pos = match position {
            Ok(pos) => {
                let (tf, len) = block.extrema_except(doc_id, &mut lookup)?;
                block.weights[pos] = weight;
                block.set_bounds(tf.max(weight), len.min(dl), avg_dl, params);
                return Ok(BlockChange::Updated(index));
            }
            Err(pos) => pos,
        };
        let change = if block.len() == BLOCK_SIZE {
            // Stage only the full block until both halves have been read.
            let mut left = block.clone();
            left.doc_ids.insert(pos, doc_id);
            left.weights.insert(pos, weight);
            let mid = left.len() / 2;
            let mut right = PostingBlock::new();
            right.doc_ids = left.doc_ids.split_off(mid);
            right.weights = left.weights.split_off(mid);
            for half in [&mut left, &mut right] {
                let (tf, len) = half.extrema_except(doc_id, &mut lookup)?;
                if half.doc_ids.binary_search(&doc_id).is_ok() {
                    half.set_bounds(tf.max(weight), len.min(dl), avg_dl, params);
                } else {
                    half.set_bounds(tf, len, avg_dl, params);
                }
            }
            *block = left;
            self.blocks.insert(index + 1, right);
            BlockChange::Split(index)
        } else {
            block.doc_ids.insert(pos, doc_id);
            block.weights.insert(pos, weight);
            block.set_bounds(
                block.max_tf.max(weight),
                block.min_doc_len.min(dl),
                avg_dl,
                params,
            );
            BlockChange::Updated(index)
        };
        self.doc_freq += 1;
        Ok(change)
    }

    /// Remove a posting, returning None when absent. Only survivors of the
    /// affected block are looked up, before any mutation takes place.
    pub fn remove<E>(
        &mut self,
        doc_id: u64,
        avg_dl: f32,
        params: Bm25Params,
        mut lookup: impl FnMut(u64) -> std::result::Result<u32, E>,
    ) -> std::result::Result<Option<BlockChange>, E> {
        let index = self.blocks.partition_point(|b| b.max_doc_id < doc_id);
        let Some(block) = self.blocks.get_mut(index) else {
            return Ok(None);
        };
        let Ok(pos) = block.doc_ids.binary_search(&doc_id) else {
            return Ok(None);
        };
        let change = if block.len() == 1 {
            self.blocks.remove(index);
            BlockChange::Removed(index)
        } else {
            let (tf, len) = block.extrema_except(doc_id, &mut lookup)?;
            block.doc_ids.remove(pos);
            block.weights.remove(pos);
            block.set_bounds(tf, len, avg_dl, params);
            BlockChange::Updated(index)
        };
        self.doc_freq -= 1;
        Ok(Some(change))
    }
}

/// Block slots touched by a successful posting mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockChange {
    /// One new or modified block at this index.
    Updated(usize),
    /// Two resulting blocks starting at this index.
    Split(usize),
    /// The block at this former index was removed.
    Removed(usize),
}
