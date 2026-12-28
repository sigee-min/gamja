//! Stage 1 (1-bit binary Hamming screening) and Stage 2 (4-bit FastScan block scoring).

#![forbid(unsafe_code)]

use std::collections::BinaryHeap;

use super::{
    CascadeListQuery, DedupMap, OrderedF32, STAGE1_MIN_LIST_LEN, push_bounded, record_latest_approx,
};
use crate::{
    DistanceMetric, PreparedQuery, Quantizer,
    fastscan::{FASTSCAN_BLOCK_LANES, FastScanBlock32},
    quantizer::read_f32_le,
    simd,
    spfresh::{PostingListId, VectorRecordId, list::PostingList},
};

/// Mutable scratch buffers used during Stage 1 binary Hamming screening.
pub(crate) struct Stage1Scratch<'a> {
    pub(crate) s1_upper_heap: &'a mut BinaryHeap<OrderedF32>,
    pub(crate) s1_candidates: &'a mut Vec<(f32, usize)>,
    pub(crate) block_masks: &'a mut Vec<u32>,
}

/// Active-lane slice of a single `FastScanBlock32` for Stage 2 scoring.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FastScanBlockSlice<'a> {
    pub(crate) list_id: PostingListId,
    pub(crate) start_slot: usize,
    pub(crate) lane_mask: u32,
    pub(crate) acc_u32: &'a [u32; FASTSCAN_BLOCK_LANES],
}

/// Ensures `cos_table[h] == cos(pi * h / padded_dim)` for `0..=padded_dim`.
pub(crate) fn ensure_cos_table(padded_dim: usize, cos_table: &mut Vec<f32>) {
    let target_len = padded_dim + 1;
    if cos_table.len() == target_len {
        return;
    }
    cos_table.resize(target_len, 1.0);
    let denom = padded_dim as f32;
    for (h, slot) in cos_table.iter_mut().enumerate() {
        *slot = (std::f32::consts::PI * (h as f32) / denom).cos();
    }
}

/// Computes Stage 1 1-bit binary Hamming lower/upper distance bounds for allowed slots in `list`.
pub(crate) fn stage1_score_candidates<F>(
    list: &PostingList,
    query: CascadeListQuery<'_>,
    cos_table: &[f32],
    mut allow_slot: F,
    s1_candidates: &mut Vec<(f32, usize)>,
    mut on_upper: impl FnMut(f32),
) -> usize
where
    F: FnMut(usize, VectorRecordId) -> bool,
{
    let total = list.len();
    let bin_stride = list.binary_code_stride();
    let q_bits = &query.prepared.rabitq1_bits;
    let q_eff_norm = query.prepared.norm_sq.max(0.0).sqrt();
    let q_norm = query.query_norm_sq.max(0.0).sqrt();
    let max_h = cos_table.len().saturating_sub(1);
    let padded_dim = max_h.max(1);
    let eps_cos = (2.75 / (padded_dim as f32).sqrt()).min(0.40);
    let mut screened = 0usize;
    s1_candidates.clear();

    for slot in 0..total {
        let id = list.record_ids[slot];
        if !allow_slot(slot, id) {
            continue;
        }
        screened += 1;
        let slot_bits = &list.rabitq1_codes[slot * bin_stride..(slot + 1) * bin_stride];
        let h = (simd::hamming_binary(q_bits, slot_bits) as usize).min(max_h);
        let cos_est = cos_table[h];
        let cos_hi = (cos_est + eps_cos).min(1.0);
        let cos_lo = (cos_est - eps_cos).max(-1.0);
        let m_slice = &list.rabitq4_metas[slot * 16..(slot + 1) * 16];
        let res_norm_sq = read_f32_le(m_slice, 0);
        let vec_norm_sq = read_f32_le(m_slice, 4);
        let res_norm = res_norm_sq.max(0.0).sqrt();
        let (s1_lower, s1_upper) = match query.metric {
            DistanceMetric::L2 => {
                let lo = (query.prepared.norm_sq + res_norm_sq
                    - 2.0 * q_eff_norm * res_norm * cos_hi)
                    .max(0.0);
                let hi = (query.prepared.norm_sq + res_norm_sq
                    - 2.0 * q_eff_norm * res_norm * cos_lo)
                    .max(0.0);
                (lo, hi)
            }
            DistanceMetric::Dot => (
                -(query.centroid_dot_q + q_eff_norm * res_norm * cos_hi),
                -(query.centroid_dot_q + q_eff_norm * res_norm * cos_lo),
            ),
            DistanceMetric::Cosine => {
                let denom = q_norm * vec_norm_sq.max(0.0).sqrt();
                if denom == 0.0 || !denom.is_finite() {
                    (1.0, 1.0)
                } else {
                    (
                        1.0 - (query.centroid_dot_q + q_eff_norm * res_norm * cos_hi) / denom,
                        1.0 - (query.centroid_dot_q + q_eff_norm * res_norm * cos_lo) / denom,
                    )
                }
            }
        };
        on_upper(s1_upper);
        s1_candidates.push((s1_lower, slot));
    }

    screened
}

/// Populates `block_masks` from Stage 1 candidates whose lower bound `s1_lower <= s1_tau`.
pub(crate) fn fill_block_masks_from_s1(
    s1_candidates: &[(f32, usize)],
    s1_tau: f32,
    block_masks: &mut [u32],
) -> usize {
    block_masks.fill(0);
    let mut kept = 0usize;
    for &(s1_lower, slot) in s1_candidates {
        if s1_lower <= s1_tau {
            block_masks[slot / FASTSCAN_BLOCK_LANES] |= 1u32 << (slot % FASTSCAN_BLOCK_LANES);
            kept += 1;
        }
    }
    kept
}

/// Returns the active Stage 1 pruning threshold `s1_tau` once `upper_heap` reaches `candidate_cap`.
#[inline]
pub(crate) fn stage1_tau(upper_heap: &BinaryHeap<OrderedF32>, candidate_cap: usize) -> f32 {
    if upper_heap.len() >= candidate_cap {
        upper_heap.peek().map_or(f32::INFINITY, |w| w.0)
    } else {
        f32::INFINITY
    }
}

/// Runs Stage 1 (1-bit binary Hamming screening) on `list` when `list.len() >= STAGE1_MIN_LIST_LEN`.
///
/// Maintains a cross-list error-safe `s1_upper_heap` of `candidate_cap` Stage 1 upper distance
/// bounds and keeps candidates whose error-safe lower bound `s1_lower <= s1_tau`, ensuring 0%
/// Recall@10 regression while pruning distant lists/candidates before Stage 2 FastScan.
pub(crate) fn stage1_screen_list<F>(
    list: &PostingList,
    query: CascadeListQuery<'_>,
    candidate_cap: usize,
    cos_table: &[f32],
    allow_id: &mut F,
    scratch: Stage1Scratch<'_>,
) -> (bool, usize, usize)
where
    F: FnMut(u64) -> bool,
{
    let total = list.len();
    let num_blocks = list.packed_fastscan.len();
    scratch.block_masks.resize(num_blocks, 0);
    if total < STAGE1_MIN_LIST_LEN || list.rabitq1_codes.is_empty() {
        for (b_idx, mask) in scratch.block_masks.iter_mut().enumerate() {
            let start = b_idx * FASTSCAN_BLOCK_LANES;
            let lanes = (total - start).min(FASTSCAN_BLOCK_LANES);
            *mask = if lanes == FASTSCAN_BLOCK_LANES {
                u32::MAX
            } else {
                (1u32 << lanes) - 1
            };
        }
        return (false, 0, 0);
    }

    let s1_upper_heap = scratch.s1_upper_heap;
    let screened = stage1_score_candidates(
        list,
        query,
        cos_table,
        |_, id| allow_id(id),
        scratch.s1_candidates,
        |s1_upper| push_bounded(s1_upper_heap, OrderedF32(s1_upper), candidate_cap),
    );

    let s1_tau = stage1_tau(s1_upper_heap, candidate_cap);

    let kept = fill_block_masks_from_s1(scratch.s1_candidates, s1_tau, scratch.block_masks);
    (true, screened, kept)
}

/// Scores all allowed records in a non-RaBitQ4 posting list and records their latest approximate
/// distance in `dedup_map`, returning the number of scored slots.
#[allow(clippy::too_many_arguments)]
pub(crate) fn score_std_list<F: FnMut(u64) -> bool>(
    metric: DistanceMetric,
    q: &dyn Quantizer,
    prepared: &PreparedQuery,
    list_id: PostingListId,
    list: &PostingList,
    allow_id: &mut F,
    decode_scratch: &mut Vec<f32>,
    dedup_map: &mut DedupMap,
) -> usize {
    let code_stride = q.code_bytes();
    let meta_stride = q.meta_bytes();
    let mut scored = 0usize;
    for slot in 0..list.len() {
        let id = list.record_ids[slot];
        if !allow_id(id) {
            continue;
        }
        scored += 1;
        let rec_ver = list.slot_meta.record_versions[slot];
        let c_slice = &list.std_codes[slot * code_stride..(slot + 1) * code_stride];
        let m_slice = &list.std_metas[slot * meta_stride..(slot + 1) * meta_stride];
        let approx_dist = q.score_prepared(prepared, metric, c_slice, m_slice, decode_scratch);
        record_latest_approx(dedup_map, id, rec_ver, approx_dist, list_id, slot);
    }
    scored
}

/// Parameter object for [`score_block_lanes`].
pub(crate) struct LaneScoreCtx<'a, F> {
    pub(crate) list: &'a PostingList,
    pub(crate) block: FastScanBlockSlice<'a>,
    pub(crate) query: CascadeListQuery<'a>,
    pub(crate) allow_id: Option<&'a mut F>,
    pub(crate) dedup_map: &'a mut DedupMap,
}

/// Parameter object for [`scan_rabitq4_list_blocks`].
pub(crate) struct BlockScanCtx<'a, F> {
    pub(crate) list: &'a PostingList,
    pub(crate) list_id: PostingListId,
    pub(crate) block_masks: &'a [u32],
    pub(crate) query: CascadeListQuery<'a>,
    pub(crate) allow_id: Option<&'a mut F>,
    pub(crate) dedup_map: &'a mut DedupMap,
}

/// Scores active lanes in one `FastScanBlock32` (`acc_u32` already computed) and updates `dedup_map`.
pub(crate) fn score_block_lanes<F>(mut ctx: LaneScoreCtx<'_, F>) -> usize
where
    F: FnMut(u64) -> bool,
{
    let list = ctx.list;
    let block = ctx.block;
    let query = ctx.query;
    let total = list.len();
    let mut scored = 0usize;
    let mut mask = block.lane_mask;
    while mask != 0 {
        let lane = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        let slot = block.start_slot + lane;
        if slot >= total {
            break;
        }
        let id = list.record_ids[slot];
        if ctx.allow_id.as_deref_mut().is_some_and(|allow| !allow(id)) {
            continue;
        }
        scored += 1;
        let rec_ver = list.slot_meta.record_versions[slot];
        let m_slice = &list.rabitq4_metas[slot * 16..(slot + 1) * 16];
        let res_norm_sq = read_f32_le(m_slice, 0);
        let vec_norm_sq = read_f32_le(m_slice, 4);
        let scale = read_f32_le(m_slice, 8);
        let offset = read_f32_le(m_slice, 12);
        let est_dot_res =
            query
                .prepared
                .rabitq4_lut
                .estimate_dot(block.acc_u32[lane], scale, offset);
        let approx_dist = match query.metric {
            DistanceMetric::L2 => {
                (query.prepared.norm_sq + res_norm_sq - 2.0 * est_dot_res).max(0.0)
            }
            DistanceMetric::Dot => -(query.centroid_dot_q + est_dot_res),
            DistanceMetric::Cosine => simd::finish_cosine_distance(
                query.centroid_dot_q + est_dot_res,
                query.query_norm_sq,
                vec_norm_sq,
            ),
        };
        record_latest_approx(ctx.dedup_map, id, rec_ver, approx_dist, block.list_id, slot);
    }
    scored
}

/// Scans all blocks of a `RaBitQ4` `PostingList` using `FastScan64` on adjacent active pairs
/// and `FastScan32` on single active blocks, skipping all-zero Stage 1 blocks.
pub(crate) fn scan_rabitq4_list_blocks<F>(mut ctx: BlockScanCtx<'_, F>) -> usize
where
    F: FnMut(u64) -> bool,
{
    let list = ctx.list;
    let num_blocks = list.packed_fastscan.len();
    let mut scored = 0usize;
    let mut acc_u32 = [0u32; FASTSCAN_BLOCK_LANES];
    let mut acc_u64 = [0u32; FASTSCAN_BLOCK_LANES * 2];
    let mut block_idx = 0usize;

    while block_idx < num_blocks {
        let mask0 = ctx.block_masks[block_idx];
        if mask0 == 0 {
            block_idx += 1;
            continue;
        }
        if block_idx + 1 < num_blocks && ctx.block_masks[block_idx + 1] != 0 {
            FastScanBlock32::accumulate_pair(
                &list.packed_fastscan[block_idx],
                &list.packed_fastscan[block_idx + 1],
                &ctx.query.prepared.rabitq4_lut,
                &mut acc_u64,
            );
            let mut lo = [0u32; FASTSCAN_BLOCK_LANES];
            let mut hi = [0u32; FASTSCAN_BLOCK_LANES];
            lo.copy_from_slice(&acc_u64[..FASTSCAN_BLOCK_LANES]);
            hi.copy_from_slice(&acc_u64[FASTSCAN_BLOCK_LANES..]);
            scored += score_block_lanes(LaneScoreCtx {
                list,
                block: FastScanBlockSlice {
                    list_id: ctx.list_id,
                    start_slot: block_idx * FASTSCAN_BLOCK_LANES,
                    lane_mask: mask0,
                    acc_u32: &lo,
                },
                query: ctx.query,
                allow_id: ctx.allow_id.as_deref_mut(),
                dedup_map: ctx.dedup_map,
            });
            scored += score_block_lanes(LaneScoreCtx {
                list,
                block: FastScanBlockSlice {
                    list_id: ctx.list_id,
                    start_slot: (block_idx + 1) * FASTSCAN_BLOCK_LANES,
                    lane_mask: ctx.block_masks[block_idx + 1],
                    acc_u32: &hi,
                },
                query: ctx.query,
                allow_id: ctx.allow_id.as_deref_mut(),
                dedup_map: ctx.dedup_map,
            });
            block_idx += 2;
        } else {
            list.packed_fastscan[block_idx]
                .accumulate(&ctx.query.prepared.rabitq4_lut, &mut acc_u32);
            scored += score_block_lanes(LaneScoreCtx {
                list,
                block: FastScanBlockSlice {
                    list_id: ctx.list_id,
                    start_slot: block_idx * FASTSCAN_BLOCK_LANES,
                    lane_mask: mask0,
                    acc_u32: &acc_u32,
                },
                query: ctx.query,
                allow_id: ctx.allow_id.as_deref_mut(),
                dedup_map: ctx.dedup_map,
            });
            block_idx += 1;
        }
    }
    scored
}
