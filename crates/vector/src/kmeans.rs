//! Bounded K-means++ / Lloyd trainer for coarse IVF centroids.

#![forbid(unsafe_code)]

use crate::{DistanceMetric, Error, Result, simd};

/// Configuration for deterministic bounded K-means++ / Lloyd training.
#[derive(Debug, Clone, Copy)]
pub struct KmeansConfig {
    pub nlist: usize,
    pub max_iters: usize,
    pub seed: u64,
    pub max_train_samples: usize,
    pub tolerance: f32,
    pub metric: DistanceMetric,
}

impl KmeansConfig {
    /// Creates default K-means configuration for `nlist` centroids.
    pub fn new(nlist: usize) -> Self {
        Self {
            nlist,
            max_iters: 20,
            seed: 0x517c_c1b7_2722_0a95,
            max_train_samples: 65_536,
            tolerance: 1e-5,
            metric: DistanceMetric::L2,
        }
    }
}

/// Trained coarse IVF centroid codebook.
#[derive(Debug, Clone)]
pub struct KmeansModel {
    pub dim: usize,
    pub nlist: usize,
    pub metric: DistanceMetric,
    pub centroids: Vec<f32>,
    pub iters: usize,
    pub inertia: f64,
}

impl KmeansModel {
    /// Returns the centroid slice for cluster `list_idx`.
    pub fn centroid(&self, list_idx: usize) -> &[f32] {
        let start = list_idx * self.dim;
        &self.centroids[start..start + self.dim]
    }

    /// Assigns `vec` to its nearest centroid index.
    pub fn assign_nearest(&self, vec: &[f32]) -> usize {
        let mut best_idx = 0usize;
        let mut best_dist = f32::INFINITY;
        for list_idx in 0..self.nlist {
            let d = centroid_distance(self.metric, vec, self.centroid(list_idx));
            if d < best_dist {
                best_dist = d;
                best_idx = list_idx;
            }
        }
        best_idx
    }

    /// Populates `out` with the top `nprobe` nearest `(distance, list_idx)` centroids.
    pub fn top_nprobe(&self, query: &[f32], nprobe: usize, out: &mut Vec<(f32, usize)>) {
        select_nearest_candidates(
            (0..self.nlist).map(|i| (centroid_distance(self.metric, query, self.centroid(i)), i)),
            nprobe,
            self.nlist,
            out,
        );
    }
}

pub(crate) fn cmp_scored<Id: Ord>(a: &(f32, Id), b: &(f32, Id)) -> std::cmp::Ordering {
    a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1))
}

/// Keeps up to `nprobe` smallest `(distance, id)` items without allocating the full input.
/// Exhausts `candidates` so filtering closures that validate requested IDs visit every item.
pub(crate) fn select_nearest_candidates<Id: Copy + Ord>(
    candidates: impl IntoIterator<Item = (f32, Id)>,
    nprobe: usize,
    max_eligible: usize,
    out: &mut Vec<(f32, Id)>,
) {
    out.clear();
    let probe = nprobe.min(max_eligible);
    if probe == 0 {
        return;
    }
    let batch_cap = if probe == 1 {
        1
    } else {
        probe.saturating_mul(2).min(max_eligible)
    };
    let mut cutoff = None;
    for candidate in candidates {
        if cutoff.is_some_and(|limit| !cmp_scored(&candidate, &limit).is_lt()) {
            continue;
        }
        if probe == 1 {
            out.clear();
            cutoff = Some(candidate);
        }
        if out.is_empty() {
            out.reserve_exact(batch_cap);
        }
        out.push(candidate);
        if out.len() == batch_cap && batch_cap > probe {
            out.select_nth_unstable_by(probe - 1, cmp_scored);
            out.truncate(probe);
            cutoff = Some(out[probe - 1]);
        }
    }
    if out.len() > probe {
        out.select_nth_unstable_by(probe - 1, cmp_scored);
        out.truncate(probe);
    }
    out.sort_by(cmp_scored);
}

/// Trains `config.nlist` coarse centroids over `vectors` (flattened `num_vectors * dim`).
pub fn train_kmeans(vectors: &[f32], dim: usize, config: &KmeansConfig) -> Result<KmeansModel> {
    train_kmeans_checked(vectors, dim, config, &mut || Ok(()))
}

pub(crate) fn train_kmeans_checked<E: From<Error>>(
    vectors: &[f32],
    dim: usize,
    config: &KmeansConfig,
    check: &mut impl FnMut() -> std::result::Result<(), E>,
) -> std::result::Result<KmeansModel, E> {
    check()?;
    if dim == 0 {
        return Err(Error::InvalidArgument("vector dimension must be >= 1".into()).into());
    }
    if !vectors.len().is_multiple_of(dim) {
        return Err(
            Error::InvalidArgument("vectors length must be a multiple of dim".into()).into(),
        );
    }
    let total_vecs = vectors.len() / dim;
    if config.nlist == 0 || total_vecs < config.nlist {
        return Err(
            Error::InvalidArgument("nlist must be >= 1 and <= number of vectors".into()).into(),
        );
    }

    let mut rng = SplitMix64::new(config.seed);
    let sample_indices = select_samples(total_vecs, config.max_train_samples, &mut rng, check)?;
    let samples = TrainingSamples::new(vectors, sample_indices, dim, config.metric, check)?;
    let n_train = samples.len();

    let mut centroids = init_kmeans_pp(&samples, config.nlist, &mut rng, check)?;
    if config.metric == DistanceMetric::Cosine {
        for chunk in centroids.chunks_exact_mut(dim) {
            check()?;
            crate::normalize_l2_in_place(chunk);
        }
    }

    let mut accum = vec![0.0f64; config.nlist * dim];
    let mut counts = vec![0usize; config.nlist];
    let mut prev_centroids = vec![0.0f32; config.nlist * dim];
    let mut iters = 0usize;
    let mut inertia = 0.0f64;

    for iter in 0..config.max_iters {
        check()?;
        iters = iter + 1;
        prev_centroids.copy_from_slice(&centroids);
        accum.fill(0.0);
        counts.fill(0);
        inertia = 0.0;

        let mut worst_idx = 0usize;
        // Dot distances are negative inner products and have no finite lower bound.
        let mut worst_dist = f32::NEG_INFINITY;

        for i in 0..n_train {
            check()?;
            let v = samples.row(i);
            let mut best_c = 0usize;
            let mut best_d = f32::INFINITY;
            for c in 0..config.nlist {
                let d = centroid_distance(config.metric, v, &centroids[c * dim..(c + 1) * dim]);
                if d < best_d {
                    best_d = d;
                    best_c = c;
                }
            }
            inertia += best_d as f64;
            counts[best_c] += 1;
            let acc_c = &mut accum[best_c * dim..(best_c + 1) * dim];
            for (dst, &val) in acc_c.iter_mut().zip(v.iter()) {
                *dst += val as f64;
            }
            if best_d > worst_dist {
                worst_dist = best_d;
                worst_idx = i;
            }
        }

        for c in 0..config.nlist {
            check()?;
            let dst = &mut centroids[c * dim..(c + 1) * dim];
            if counts[c] == 0 {
                // Deterministic empty-cluster recovery using highest-error sample.
                let src = samples.row(worst_idx);
                dst.copy_from_slice(src);
                worst_idx = (worst_idx + 1) % n_train;
            } else {
                let inv = 1.0 / (counts[c] as f64);
                let acc_c = &accum[c * dim..(c + 1) * dim];
                for (out, &sum) in dst.iter_mut().zip(acc_c.iter()) {
                    *out = (sum * inv) as f32;
                }
                if config.metric == DistanceMetric::Cosine {
                    crate::normalize_l2_in_place(dst);
                }
            }
        }

        let mut max_shift = 0.0f32;
        for c in 0..config.nlist {
            check()?;
            let shift = simd::l2_squared_f32(
                &centroids[c * dim..(c + 1) * dim],
                &prev_centroids[c * dim..(c + 1) * dim],
            );
            max_shift = max_shift.max(shift);
        }
        if max_shift <= config.tolerance {
            break;
        }
    }

    Ok(KmeansModel {
        dim,
        nlist: config.nlist,
        metric: config.metric,
        centroids,
        iters,
        inertia,
    })
}

#[inline]
fn centroid_distance(metric: DistanceMetric, a: &[f32], b: &[f32]) -> f32 {
    match metric {
        DistanceMetric::L2 => simd::l2_squared_f32(a, b),
        DistanceMetric::Cosine => simd::cosine_distance_f32(a, b),
        DistanceMetric::Dot => -simd::dot_f32(a, b),
    }
}

/// A stable sample order over resident vectors, or owned rows when cosine
/// normalization requires mutation. The trainer reads both through one view.
struct TrainingSamples<'a> {
    rows: SampleRows<'a>,
    dim: usize,
}

enum SampleRows<'a> {
    Indexed {
        vectors: &'a [f32],
        indices: Vec<usize>,
    },
    Normalized(Vec<f32>),
}

impl<'a> TrainingSamples<'a> {
    fn new<E>(
        vectors: &'a [f32],
        indices: Vec<usize>,
        dim: usize,
        metric: DistanceMetric,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<Self, E> {
        let rows = if metric == DistanceMetric::Cosine {
            let mut normalized = Vec::with_capacity(indices.len() * dim);
            for idx in indices {
                check()?;
                let start = normalized.len();
                normalized.extend_from_slice(&vectors[idx * dim..(idx + 1) * dim]);
                crate::normalize_l2_in_place(&mut normalized[start..]);
            }
            SampleRows::Normalized(normalized)
        } else {
            SampleRows::Indexed { vectors, indices }
        };
        Ok(Self { rows, dim })
    }

    fn len(&self) -> usize {
        match &self.rows {
            SampleRows::Indexed { indices, .. } => indices.len(),
            SampleRows::Normalized(vectors) => vectors.len() / self.dim,
        }
    }

    #[inline]
    fn row(&self, i: usize) -> &[f32] {
        let (vectors, idx) = match &self.rows {
            SampleRows::Indexed { vectors, indices } => (*vectors, indices[i]),
            SampleRows::Normalized(vectors) => (vectors.as_slice(), i),
        };
        &vectors[idx * self.dim..(idx + 1) * self.dim]
    }
}

fn init_kmeans_pp<E>(
    samples: &TrainingSamples<'_>,
    nlist: usize,
    rng: &mut SplitMix64,
    check: &mut impl FnMut() -> std::result::Result<(), E>,
) -> std::result::Result<Vec<f32>, E> {
    let dim = samples.dim;
    let n_train = samples.len();
    let mut centroids = Vec::with_capacity(nlist * dim);
    let first = (rng.next_u64() as usize) % n_train;
    centroids.extend_from_slice(samples.row(first));

    let mut min_dist_sq = vec![f32::INFINITY; n_train];
    for c in 1..nlist {
        let last_centroid = &centroids[(c - 1) * dim..c * dim];
        let mut total_weight = 0.0f64;
        for (i, d_min) in min_dist_sq.iter_mut().enumerate() {
            check()?;
            let d = simd::l2_squared_f32(samples.row(i), last_centroid);
            if d < *d_min {
                *d_min = d;
            }
            total_weight += (*d_min).max(0.0) as f64;
        }
        let chosen = if total_weight > 0.0 && total_weight.is_finite() {
            let target = rng.next_unit_f64() * total_weight;
            let mut acc = 0.0f64;
            let mut pick = n_train - 1;
            for (i, &w) in min_dist_sq.iter().enumerate() {
                check()?;
                acc += w.max(0.0) as f64;
                if acc >= target {
                    pick = i;
                    break;
                }
            }
            pick
        } else {
            c % n_train
        };
        centroids.extend_from_slice(samples.row(chosen));
    }
    Ok(centroids)
}

fn select_samples<E>(
    total: usize,
    max_samples: usize,
    rng: &mut SplitMix64,
    check: &mut impl FnMut() -> std::result::Result<(), E>,
) -> std::result::Result<Vec<usize>, E> {
    let sample_count = if max_samples == 0 {
        total
    } else {
        total.min(max_samples)
    };
    let mut samples = Vec::with_capacity(sample_count);
    for i in 0..sample_count {
        check()?;
        samples.push(i);
    }
    // Reservoir sampling (Algorithm R) for uniform bounded subset.
    for i in sample_count..total {
        check()?;
        let j = (rng.next_u64() as usize) % (i + 1);
        if j < sample_count {
            samples[j] = i;
        }
    }
    Ok(samples)
}

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(model::hash::SPLITMIX_GAMMA);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_unit_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}
