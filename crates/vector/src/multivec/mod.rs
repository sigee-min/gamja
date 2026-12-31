//! Multi-Vector & ColBERT late-interaction `MaxSim` index supporting both lossless
//! `ExactF32` token matrices and SIMD FastScan32-accelerated `RaBitQ4` tokens.

#![forbid(unsafe_code)]

pub mod maxsim;

use std::collections::HashSet;

use model::IntHashMap;

pub use maxsim::{MultiVectorCompression, MultiVectorDoc, max_sim_exact, max_sim_metric_exact};

use crate::{
    DistanceMetric, Error, PreparedQuery, Quantizer, RaBitQ4Quantizer, Result, fwht::FwhtRotator,
    topk::TopK,
};

/// Reusable per-worker buffers for [`MultiVectorIndex`] queries avoiding per-token `PreparedQuery`
/// and Top-K heap allocations across searches.
#[derive(Debug)]
pub struct MultiVectorSearchScratch<K: Ord = u64> {
    prepared: Vec<PreparedQuery>,
    top: TopK<K>,
}

impl<K: Ord> Default for MultiVectorSearchScratch<K> {
    fn default() -> Self {
        Self {
            prepared: Vec::new(),
            top: TopK::default(),
        }
    }
}

impl<K: Ord> MultiVectorSearchScratch<K> {
    /// Creates an empty [`MultiVectorSearchScratch`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Approximate heap byte capacity currently retained across reusable buffers.
    pub fn reserved_bytes(&self) -> usize {
        self.prepared
            .iter()
            .map(PreparedQuery::capacity_bytes)
            .sum::<usize>()
            + self.prepared.capacity() * std::mem::size_of::<PreparedQuery>()
            + self.top.reserved_bytes()
    }
}

/// Multi-Vector ColBERT index supporting `ExactF32` and `RaBitQ4` token compression.
#[derive(Debug, Clone)]
pub struct MultiVectorIndex {
    dim: usize,
    compression: MultiVectorCompression,
    metric: DistanceMetric,
    rabitq4: Option<RaBitQ4Quantizer>,
    docs: IntHashMap<u64, MultiVectorDoc>,
}

impl MultiVectorIndex {
    /// Creates an empty [`MultiVectorIndex`] using inner-product (`Dot`) `MaxSim` similarity.
    pub fn new(dim: usize, compression: MultiVectorCompression) -> Result<Self> {
        Self::with_metric(dim, compression, DistanceMetric::Dot)
    }

    /// Creates an empty [`MultiVectorIndex`] with an explicit [`DistanceMetric`].
    pub fn with_metric(
        dim: usize,
        compression: MultiVectorCompression,
        metric: DistanceMetric,
    ) -> Result<Self> {
        Self::with_rotation_seed(dim, compression, metric, FwhtRotator::default_seed())
    }

    /// Creates an empty [`MultiVectorIndex`] with explicit [`DistanceMetric`] and FWHT seed.
    pub fn with_rotation_seed(
        dim: usize,
        compression: MultiVectorCompression,
        metric: DistanceMetric,
        rotation_seed: u64,
    ) -> Result<Self> {
        if dim == 0 {
            return Err(Error::InvalidArgument(
                "multi-vector dimension must be >= 1".into(),
            ));
        }
        let rabitq4 = match compression {
            MultiVectorCompression::ExactF32 => None,
            MultiVectorCompression::RaBitQ4 => {
                Some(RaBitQ4Quantizer::with_seed(dim, rotation_seed))
            }
        };
        Ok(Self {
            dim,
            compression,
            metric,
            rabitq4,
            docs: IntHashMap::default(),
        })
    }

    /// Configured token embedding dimension.
    #[inline]
    pub fn dim(&self) -> usize {
        self.dim
    }

    /// Configured compression mode.
    #[inline]
    pub fn compression(&self) -> MultiVectorCompression {
        self.compression
    }

    /// Configured similarity metric.
    #[inline]
    pub fn metric(&self) -> DistanceMetric {
        self.metric
    }

    /// Number of indexed documents.
    #[inline]
    pub fn len(&self) -> usize {
        self.docs.len()
    }

    /// Returns `true` if no documents are indexed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.docs.is_empty()
    }

    /// Retrieves a stored [`MultiVectorDoc`] by `doc_id`.
    pub fn get(&self, doc_id: u64) -> Option<&MultiVectorDoc> {
        self.docs.get(&doc_id)
    }

    /// Inserts or replaces `doc_id` with its token embedding matrix.
    pub fn upsert_doc(&mut self, doc_id: u64, tokens: &[&[f32]]) -> Result<()> {
        self.upsert_doc_slices(doc_id, tokens)
    }

    /// Convenience wrapper for `&[Vec<f32>]` token matrices without intermediate slice vector allocation.
    pub fn upsert_doc_vecs(&mut self, doc_id: u64, tokens: &[Vec<f32>]) -> Result<()> {
        self.upsert_doc_slices(doc_id, tokens)
    }

    fn upsert_doc_slices<T: AsRef<[f32]>>(&mut self, doc_id: u64, tokens: &[T]) -> Result<()> {
        let doc = match &self.rabitq4 {
            None => MultiVectorDoc::from_f32_slices(self.dim, tokens)?,
            Some(rq) => MultiVectorDoc::from_rabitq4_slices(rq, tokens)?,
        };
        self.docs.insert(doc_id, doc);
        Ok(())
    }

    /// Removes `doc_id` from the index, returning `true` if present.
    pub fn remove_doc(&mut self, doc_id: u64) -> bool {
        self.docs.remove(&doc_id).is_some()
    }

    /// Searches for the Top-K documents maximizing `MaxSim`, optionally restricted to `allowed_docs`.
    pub fn search(
        &self,
        query_tokens: &[&[f32]],
        top_k: usize,
        allowed_docs: Option<&HashSet<u64>>,
    ) -> Result<Vec<(u64, f32)>> {
        let mut scratch = MultiVectorSearchScratch::new();
        self.search_with_scratch(query_tokens, top_k, allowed_docs, &mut scratch)
    }

    /// Searches for the Top-K documents maximizing `MaxSim` reusing `scratch` buffers.
    pub fn search_with_scratch(
        &self,
        query_tokens: &[&[f32]],
        top_k: usize,
        allowed_docs: Option<&HashSet<u64>>,
        scratch: &mut MultiVectorSearchScratch,
    ) -> Result<Vec<(u64, f32)>> {
        let exact_ids = allowed_docs
            .filter(|allow| allow.len() < self.docs.len())
            .map(|allow| allow.iter().copied());
        self.search_ranked_with_scratch(
            query_tokens,
            top_k,
            exact_ids,
            |doc_id| allowed_docs.is_none_or(|allow| allow.contains(&doc_id)),
            Ok,
            scratch,
        )
    }

    /// Searches for the Top-K documents maximizing `MaxSim` passing `allow_doc`, reusing `scratch`.
    pub fn search_filtered_with_scratch<F: FnMut(u64) -> bool>(
        &self,
        query_tokens: &[&[f32]],
        top_k: usize,
        allow_doc: F,
        scratch: &mut MultiVectorSearchScratch,
    ) -> Result<Vec<(u64, f32)>> {
        self.search_ranked_with_scratch(
            query_tokens,
            top_k,
            None::<std::iter::Empty<u64>>,
            allow_doc,
            Ok,
            scratch,
        )
    }

    /// Ranks by descending score, then ascending caller-supplied key. Resolves keys only
    /// for candidates that can enter the bounded heap. Exact IDs, when supplied, are unique.
    pub fn search_ranked_with_scratch<K: Ord>(
        &self,
        query_tokens: &[&[f32]],
        top_k: usize,
        exact_ids: Option<impl Iterator<Item = u64>>,
        mut allow_doc: impl FnMut(u64) -> bool,
        mut rank_key: impl FnMut(u64) -> Result<K>,
        scratch: &mut MultiVectorSearchScratch<K>,
    ) -> Result<Vec<(K, f32)>> {
        let prepared_len = self.validate_and_prepare_query(query_tokens, scratch)?;
        if top_k == 0 || query_tokens.is_empty() || self.docs.is_empty() {
            return Ok(Vec::new());
        }
        scratch.top.begin(top_k);
        let mut score_candidate = |doc_id, doc: &MultiVectorDoc| -> Result<()> {
            if !allow_doc(doc_id) {
                return Ok(());
            }
            let score = self.score_doc(doc, query_tokens, &scratch.prepared, prepared_len)?;
            scratch.top.offer(score, || rank_key(doc_id))
        };
        if let Some(ids) = exact_ids {
            for doc_id in ids {
                if let Some(doc) = self.docs.get(&doc_id) {
                    score_candidate(doc_id, doc)?;
                }
            }
        } else {
            for (&doc_id, doc) in &self.docs {
                score_candidate(doc_id, doc)?;
            }
        }
        Ok(scratch.top.drain_ranked())
    }

    fn validate_and_prepare_query<K: Ord>(
        &self,
        query_tokens: &[&[f32]],
        scratch: &mut MultiVectorSearchScratch<K>,
    ) -> Result<usize> {
        for q in query_tokens {
            if q.len() != self.dim {
                return Err(Error::InvalidArgument(
                    "query token dimension mismatch".into(),
                ));
            }
            if q.iter().any(|v| !v.is_finite()) {
                return Err(Error::InvalidArgument(
                    "query token contains non-finite value".into(),
                ));
            }
        }
        let Some(rq) = &self.rabitq4 else {
            return Ok(0);
        };
        if scratch.prepared.len() < query_tokens.len() {
            scratch
                .prepared
                .resize_with(query_tokens.len(), PreparedQuery::default);
        }
        for (idx, q) in query_tokens.iter().enumerate() {
            rq.prepare_query_into(q, &mut scratch.prepared[idx])?;
        }
        Ok(query_tokens.len())
    }

    fn score_doc(
        &self,
        doc: &MultiVectorDoc,
        query_tokens: &[&[f32]],
        prepared: &[PreparedQuery],
        prepared_len: usize,
    ) -> Result<f32> {
        if self.rabitq4.is_some() {
            doc.score_rabitq4_prepared(&prepared[..prepared_len], self.metric)
        } else {
            doc.score_exact_slices(query_tokens, self.metric)
        }
    }
}
