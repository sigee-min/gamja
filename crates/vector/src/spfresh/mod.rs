//! SPFresh online LIRE (Lightweight Incremental RE-balancing) posting-list vector engine.
//!
//! `unsafe` is strictly forbidden in this module tree (`#![forbid(unsafe_code)]`);
//! SIMD kernels are invoked via [`crate::simd`].

#![forbid(unsafe_code)]

pub mod batch;
pub mod cascade;
mod codec;
pub mod lire;
pub mod list;
pub mod loader;
pub mod microbatch;
pub mod search;

pub use batch::{BatchQuery, search_spfresh_batch, search_spfresh_batch_with_rerank};
pub use cascade::CascadeStats;
#[cfg(any(test, feature = "test-support"))]
pub use lire::InMemoryPostingStorage;
pub use lire::{LireOutcome, PostingStorage, VectorDelete, VectorUpsert, apply_mutations};
pub use list::{PostingList, PostingListAppendScratch};
pub use loader::PostingListLoader;
pub use microbatch::{MicroBatchConfig, MicroBatchFusion, MicroBatchStats};
pub use search::{
    SearchHit, SearchParams, SearchScratch, SpfreshSearchCtx, search_spfresh,
    search_spfresh_cascade, search_spfresh_with_cascade, search_spfresh_with_rerank,
};

use std::cmp::Ordering;

use crate::{
    DistanceMetric, DistanceMetricExt, Error, FwhtRotator, QuantizerKind, RawEncoding, Result,
};

/// Magic bytes identifying an encoded SPFresh posting list (`GJSPFR01`).
pub const POSTING_MAGIC: [u8; 8] = model::binary::Magic::VectorSpfreshPosting.as_8();

/// Magic bytes identifying an encoded SPFresh centroid directory (`GJSPCD01`).
pub const DIRECTORY_MAGIC: [u8; 8] = model::binary::Magic::VectorSpfreshDirectory.as_8();

/// Stable identifier of a posting list within an SPFresh index.
pub type PostingListId = u32;

/// Stable logical identifier of a vector record within an SPFresh index.
pub type VectorRecordId = u64;

/// Configured centroid target or a target computed from the current seeding batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NlistTarget {
    Configured(u16),
    Unconfigured,
}

impl NlistTarget {
    fn for_seeding(self, rows: usize, max_list_size: usize) -> usize {
        match self {
            Self::Configured(nlist) => usize::from(nlist),
            Self::Unconfigured => {
                (rows / max_list_size).clamp(1, usize::from(contracts::table::MAX_VECTOR_NLIST))
            }
        }
    }
}

/// Configuration for an SPFresh online LIRE vector index.
#[derive(Debug, Clone, PartialEq)]
pub struct SpfreshConfig {
    pub max_list_size: usize,
    pub min_list_size: usize,
    pub k_neighbors: usize,
    pub dim: usize,
    pub metric: DistanceMetric,
    pub quantizer_kind: QuantizerKind,
    pub raw_encoding: RawEncoding,
    pub rotation_seed: u64,
    /// Target used to seed empty indexes, subject to training resource limits.
    /// The live centroid count is the directory entry count.
    pub nlist_target: NlistTarget,
}

impl SpfreshConfig {
    /// Creates an [`SpfreshConfig`] with SPFresh defaults (`max_list_size = 128`,
    /// `min_list_size = 16`, `k_neighbors = 8`, `raw_encoding = RawEncoding::Float32`,
    /// `rotation_seed = FwhtRotator::default_seed()`, `nlist_target = Configured(1)`).
    pub fn new(dim: usize, metric: DistanceMetric, quantizer_kind: QuantizerKind) -> Self {
        Self {
            max_list_size: 128,
            min_list_size: 16,
            k_neighbors: 8,
            dim,
            metric,
            quantizer_kind,
            raw_encoding: RawEncoding::Float32,
            rotation_seed: FwhtRotator::default_seed(),
            nlist_target: NlistTarget::Configured(1),
        }
    }

    /// Validates SPFresh configuration invariants fail-closed.
    pub fn validate(&self) -> Result<()> {
        if self.dim == 0 || self.dim > u32::MAX as usize {
            return Err(Error::InvalidArgument(
                "vector dimension must be in 1..=u32::MAX".into(),
            ));
        }
        if self.max_list_size < 2 || self.max_list_size > u32::MAX as usize {
            return Err(Error::InvalidArgument(
                "max_list_size must be in 2..=u32::MAX".into(),
            ));
        }
        if self.min_list_size > self.max_list_size {
            return Err(Error::InvalidArgument(
                "min_list_size cannot exceed max_list_size".into(),
            ));
        }
        if self.k_neighbors > u32::MAX as usize {
            return Err(Error::InvalidArgument(
                "k_neighbors exceeds u32::MAX".into(),
            ));
        }
        if let NlistTarget::Configured(nlist) = self.nlist_target
            && !(1..=contracts::table::MAX_VECTOR_NLIST).contains(&nlist)
        {
            return Err(Error::InvalidArgument(
                format!(
                    "configured nlist must be within 1..={}",
                    contracts::table::MAX_VECTOR_NLIST
                )
                .into(),
            ));
        }
        Ok(())
    }
}

/// Directory entry for a single SPFresh posting list.
#[derive(Debug, Clone, PartialEq)]
pub struct DirEntry {
    pub list_id: PostingListId,
    pub version: u64,
    pub count: u32,
    pub centroid: Vec<f32>,
}

/// Coarse centroid directory mapping [`PostingListId`]s to centroids and versions.
#[derive(Debug, Clone, PartialEq)]
pub struct CentroidDirectory {
    pub config: SpfreshConfig,
    pub next_list_id: PostingListId,
    pub global_version: u64,
    pub entries: Vec<DirEntry>,
}

impl CentroidDirectory {
    /// Creates an empty [`CentroidDirectory`] after validating `config`.
    pub fn new(config: SpfreshConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            next_list_id: 0,
            global_version: 0,
            entries: Vec::new(),
        })
    }

    /// Looks up a directory entry by `list_id`.
    pub fn entry(&self, list_id: PostingListId) -> Option<&DirEntry> {
        self.entries.iter().find(|e| e.list_id == list_id)
    }

    /// Looks up a mutable directory entry by `list_id`.
    pub(crate) fn entry_mut(&mut self, list_id: PostingListId) -> Option<&mut DirEntry> {
        self.entries.iter_mut().find(|e| e.list_id == list_id)
    }

    /// Scores valid centroids using the same metric and dimension checks for routing and probing.
    fn centroid_distances(
        &self,
        query: &[f32],
        mut include: impl FnMut(PostingListId) -> bool,
    ) -> impl Iterator<Item = (usize, (f32, PostingListId))> {
        let entries = if query.len() == self.config.dim {
            self.entries.as_slice()
        } else {
            &[]
        };
        entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.centroid.len() == self.config.dim)
            .filter(move |(_, entry)| include(entry.list_id))
            .map(move |(index, entry)| {
                let distance = self.config.metric.distance(query, &entry.centroid);
                (index, (distance, entry.list_id))
            })
    }

    fn assign_nearest_index(&self, vec: &[f32]) -> Option<usize> {
        self.centroid_distances(vec, |_| true)
            .min_by(|a, b| compare_centroid_candidates(&a.1, &b.1))
            .map(|(index, _)| index)
    }

    /// Returns the nearest [`PostingListId`] for `vec`, or `None` if the directory is empty.
    pub fn assign_nearest(&self, vec: &[f32]) -> Option<PostingListId> {
        self.assign_nearest_index(vec)
            .map(|index| self.entries[index].list_id)
    }

    /// Populates `out` with up to `nprobe` nearest `(distance, list_id)` pairs sorted ascending.
    pub fn top_nprobe(&self, query: &[f32], nprobe: usize, out: &mut Vec<(f32, PostingListId)>) {
        self.select_probes(query, nprobe, out, |_| true);
    }

    fn select_probes(
        &self,
        query: &[f32],
        nprobe: usize,
        out: &mut Vec<(f32, PostingListId)>,
        include: impl FnMut(PostingListId) -> bool,
    ) {
        out.clear();
        let probe = nprobe.min(self.entries.len());
        if probe == 0 {
            return;
        }
        out.extend(self.centroid_distances(query, include).map(|(_, d)| d));
        let actual_probe = probe.min(out.len());
        if actual_probe == 0 {
            return;
        }
        if actual_probe < out.len() {
            out.select_nth_unstable_by(actual_probe - 1, compare_centroid_candidates);
            out.truncate(actual_probe);
        }
        out.sort_by(compare_centroid_candidates);
    }
}

// Distance is the primary key; the stable list ID breaks only equal-distance ties.
fn compare_centroid_candidates(a: &(f32, PostingListId), b: &(f32, PostingListId)) -> Ordering {
    a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1))
}
