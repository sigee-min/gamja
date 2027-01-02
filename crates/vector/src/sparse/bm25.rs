//! BM25 scoring primitives and 128-doc block-partitioned inverted posting lists.

#![forbid(unsafe_code)]

use crate::{Error, Result};

/// Fixed maximum posting count per Block-Max WAND block.
pub(crate) const BLOCK_SIZE: usize = 128;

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

    fn set_bounds(&mut self, (max_tf, min_dl): (f32, u32), avg_dl: f32, params: Bm25Params) {
        self.max_doc_id = self.doc_ids[self.len() - 1];
        self.max_tf = max_tf;
        self.min_doc_len = min_dl;
        self.built_avg_dl = avg_dl;
        self.block_max_score = bm25_tf(max_tf, min_dl as f32, avg_dl, params);
    }

    // Collect extrema before publishing edits so a failed read leaves the list intact.
    fn extrema<E>(
        &self,
        range: std::ops::Range<usize>,
        skip: Option<u64>,
        lookup: &mut impl FnMut(u64) -> std::result::Result<u32, E>,
    ) -> std::result::Result<(f32, u32), E> {
        let (mut max_tf, mut min_dl) = (0.0_f32, u32::MAX);
        for (&id, &tf) in self.doc_ids[range.clone()].iter().zip(&self.weights[range]) {
            if skip != Some(id) {
                (max_tf, min_dl) = (max_tf.max(tf), min_dl.min(lookup(id)?.max(1)));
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

fn split_vec<T: Copy>(src: &mut Vec<T>, split: usize, pos: usize, val: T) -> Vec<T> {
    let mut right = Vec::with_capacity(BLOCK_SIZE + 1 - BLOCK_SIZE / 2);
    right.extend_from_slice(&src[split..pos.max(split)]);
    right.extend((pos >= BLOCK_SIZE / 2).then_some(val));
    right.extend_from_slice(&src[pos.max(split)..]);
    src.truncate(split);
    if pos < BLOCK_SIZE / 2 {
        src.insert(pos, val);
    }
    right
}

/// Inverted posting list partitioned into blocks of up to 128 documents.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PostingList {
    pub blocks: Vec<PostingBlock>,
    pub doc_freq: u64,
}

impl PostingList {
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
    ) -> Result<()> {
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
                let (tf, len) = block.extrema(0..block.len(), Some(doc_id), &mut lookup)?;
                block.weights[pos] = weight;
                block.set_bounds((tf.max(weight), len.min(dl)), avg_dl, params);
                return Ok(());
            }
            Err(pos) => pos,
        };
        if block.len() == BLOCK_SIZE {
            let in_right = usize::from(pos >= BLOCK_SIZE / 2);
            let split = BLOCK_SIZE / 2 - (1 - in_right);
            let mut ext = [
                block.extrema(0..split, None, &mut lookup)?,
                block.extrema(split..BLOCK_SIZE, None, &mut lookup)?,
            ];
            ext[in_right] = (ext[in_right].0.max(weight), ext[in_right].1.min(dl));
            let mut right = PostingBlock::new();
            right.doc_ids = split_vec(&mut block.doc_ids, split, pos, doc_id);
            right.weights = split_vec(&mut block.weights, split, pos, weight);
            block.set_bounds(ext[0], avg_dl, params);
            right.set_bounds(ext[1], avg_dl, params);
            self.blocks.insert(index + 1, right);
        } else {
            block.doc_ids.insert(pos, doc_id);
            block.weights.insert(pos, weight);
            let ext = (block.max_tf.max(weight), block.min_doc_len.min(dl));
            block.set_bounds(ext, avg_dl, params);
        }
        self.doc_freq += 1;
        Ok(())
    }

    /// Remove a posting when present. Only survivors of the affected block are
    /// looked up, before any mutation takes place.
    pub fn remove<E>(
        &mut self,
        doc_id: u64,
        avg_dl: f32,
        params: Bm25Params,
        mut lookup: impl FnMut(u64) -> std::result::Result<u32, E>,
    ) -> std::result::Result<(), E> {
        let index = self.blocks.partition_point(|b| b.max_doc_id < doc_id);
        let Some(block) = self.blocks.get_mut(index) else {
            return Ok(());
        };
        let Ok(pos) = block.doc_ids.binary_search(&doc_id) else {
            return Ok(());
        };
        if block.len() == 1 {
            self.blocks.remove(index);
        } else {
            let ext = block.extrema(0..block.len(), Some(doc_id), &mut lookup)?;
            block.doc_ids.remove(pos);
            block.weights.remove(pos);
            block.set_bounds(ext, avg_dl, params);
        }
        self.doc_freq -= 1;
        Ok(())
    }
}
