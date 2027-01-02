//! Multi-threaded Stage 1 + Stage 2 RaBitQ4 list scoring for high-nprobe SPFresh queries
//! using the shared bounded [`model::exec::global_fanout_pool`].

#![forbid(unsafe_code)]

use std::{mem, ops::Range, sync::Arc};

use model::exec::global_fanout_pool;

use super::super::{
    PostingListId,
    cascade::{
        BlockScanCtx, CascadeListQuery, CascadeStats, DedupMap, OrderedF32, STAGE1_MIN_LIST_LEN,
        fill_block_masks_from_s1, prepare_rabitq4_query, push_bounded, record_latest_approx,
        scan_rabitq4_list_blocks, stage1_score_candidates, stage1_tau,
    },
    list::PostingList,
};
use super::scratch::{MAX_RERANK_CANDIDATES, QueryScratch, SearchScratch, map_bytes, vec_bytes};
use crate::{
    DistanceMetric, PreparedQuery, RaBitQ4Quantizer, Result, fastscan::FASTSCAN_BLOCK_LANES, simd,
};

pub(super) const PARALLEL_MIN_LISTS: usize = 16;
pub(super) const PARALLEL_MIN_TOTAL_VECS: usize = 8_192;
pub(super) const MAX_SEARCH_WORKERS: usize = 4;

type PostingListPair = (PostingListId, Arc<PostingList>);

#[derive(Debug, Default, Clone, Copy)]
struct ListStage1Meta {
    centroid_dot_q: f32,
    s1_ran: bool,
    screened: usize,
    mask_end: usize,
}

#[derive(Debug, Default)]
struct WorkerScratch {
    query: QueryScratch,
    entries: Vec<ListStage1Meta>,
    block_masks: Vec<u32>,
    list_candidates: Vec<(f32, usize)>,
    s1_candidates: Vec<(f32, usize)>,
    s1_uppers: Vec<f32>,
    dedup_map: DedupMap,
}

fn reset_vec<T>(buf: &mut Vec<T>) {
    buf.clear();
    if buf.capacity() > MAX_RERANK_CANDIDATES {
        buf.shrink_to(MAX_RERANK_CANDIDATES);
    }
}

impl WorkerScratch {
    fn clear_transient(&mut self) {
        self.entries.clear();
        self.query.query_residual.clear();
        reset_vec(&mut self.block_masks);
        reset_vec(&mut self.list_candidates);
        reset_vec(&mut self.s1_candidates);
        reset_vec(&mut self.s1_uppers);
        self.dedup_map.clear();
        if self.dedup_map.capacity() > MAX_RERANK_CANDIDATES {
            self.dedup_map.shrink_to(MAX_RERANK_CANDIDATES);
        }
    }

    fn prepare_masks<F: FnMut(u64) -> bool>(
        &mut self,
        lists: &[PostingListPair],
        allow_id: &mut F,
    ) {
        let total_blocks: usize = lists.iter().map(|(_, l)| l.packed_fastscan.len()).sum();
        self.block_masks.clear();
        self.block_masks.resize(total_blocks, 0);
        self.entries.clear();
        self.entries.reserve(lists.len());
        self.s1_candidates.clear();
        self.s1_uppers.clear();
        let mut block_off = 0usize;
        for (_, list) in lists {
            let num_blocks = list.packed_fastscan.len();
            let masks = &mut self.block_masks[block_off..block_off + num_blocks];
            for (slot, &id) in list.record_ids.iter().enumerate() {
                if allow_id(id) {
                    masks[slot / FASTSCAN_BLOCK_LANES] |= 1u32 << (slot % FASTSCAN_BLOCK_LANES);
                }
            }
            block_off += num_blocks;
            self.entries.push(ListStage1Meta {
                mask_end: block_off,
                ..ListStage1Meta::default()
            });
        }
    }

    fn capacity_bytes(&self) -> usize {
        self.query.capacity_bytes()
            + vec_bytes(&self.entries)
            + vec_bytes(&self.block_masks)
            + vec_bytes(&self.list_candidates)
            + vec_bytes(&self.s1_candidates)
            + vec_bytes(&self.s1_uppers)
            + map_bytes(&self.dedup_map)
    }
}

#[derive(Debug)]
struct ParallelShared {
    metric: DistanceMetric,
    query: Vec<f32>,
    query_norm_sq: f32,
    rq: Option<Arc<RaBitQ4Quantizer>>,
    prepared: PreparedQuery,
    cos_table: Vec<f32>,
    lists: Vec<PostingListPair>,
}

impl ParallelShared {
    fn capacity_bytes(&self) -> usize {
        vec_bytes(&self.query)
            + self.prepared.capacity_bytes()
            + vec_bytes(&self.cos_table)
            + vec_bytes(&self.lists)
    }
}

/// Reusable per-query parallel scoring state owned by [`SearchScratch`].
#[derive(Debug, Default)]
pub(crate) struct ParallelScratch {
    shared: Option<Arc<ParallelShared>>,
    workers: Vec<WorkerScratch>,
}

impl ParallelScratch {
    pub(crate) fn capacity_bytes(&self) -> usize {
        self.workers
            .iter()
            .map(WorkerScratch::capacity_bytes)
            .sum::<usize>()
            + self
                .shared
                .as_deref()
                .map_or(0, ParallelShared::capacity_bytes)
    }
}

fn partition_lists_by_vecs(
    lists: &[PostingListPair],
    workers: usize,
) -> ([Range<usize>; MAX_SEARCH_WORKERS], usize) {
    let mut ranges = [const { 0..0 }; MAX_SEARCH_WORKERS];
    let (mut count, mut start) = (0usize, 0usize);
    let mut remaining_vecs: usize = lists.iter().map(|(_, l)| l.len()).sum();
    let workers = workers.min(MAX_SEARCH_WORKERS).min(lists.len());
    for w in 0..workers {
        let rem_w = workers - w;
        if rem_w == 1 || start >= lists.len() {
            if start < lists.len() {
                ranges[count] = start..lists.len();
                count += 1;
            }
            break;
        }
        let target = remaining_vecs.div_ceil(rem_w);
        let max_end = lists.len() - (rem_w - 1);
        let (mut acc, mut end) = (0usize, start);
        while end < max_end && acc < target {
            acc += lists[end].1.len();
            end += 1;
        }
        remaining_vecs = remaining_vecs.saturating_sub(acc);
        ranges[count] = start..end;
        count += 1;
        start = end;
    }
    (ranges, count)
}

pub(super) struct ParallelScoreCtx<'a> {
    pub(super) metric: DistanceMetric,
    pub(super) query: &'a [f32],
    pub(super) query_norm_sq: f32,
    pub(super) candidate_cap: usize,
    pub(super) rq: &'a Arc<RaBitQ4Quantizer>,
    pub(super) lists: &'a mut Vec<PostingListPair>,
    pub(super) workers: usize,
}

struct WorkerTask {
    shared: Arc<ParallelShared>,
    range: Range<usize>,
    scratch: WorkerScratch,
    scored: usize,
}

fn active_prepared<'a>(
    s: &'a ParallelShared,
    centroid: &[f32],
    residual: &mut Vec<f32>,
    prepared: &'a mut PreparedQuery,
) -> Result<&'a PreparedQuery> {
    if let Some(rq) = s.rq.as_deref() {
        prepare_rabitq4_query(
            s.metric,
            rq,
            &s.query,
            centroid,
            &s.prepared,
            residual,
            prepared,
        )
    } else {
        Ok(&s.prepared)
    }
}

fn run_stage1_task(mut task: WorkerTask) -> (WorkerTask, Result<()>) {
    let (s, w) = (&task.shared, &mut task.scratch);
    let (mut mask_start, mut res) = (0usize, Ok(()));
    for ((_, list), entry) in s.lists[task.range.clone()].iter().zip(&mut w.entries) {
        let prepared = match active_prepared(
            s,
            &list.centroid,
            &mut w.query.query_residual,
            &mut w.query.prepared,
        ) {
            Ok(p) => p,
            Err(err) => {
                res = Err(err);
                break;
            }
        };
        entry.centroid_dot_q = simd::dot_f32(&s.query, &list.centroid);
        entry.s1_ran = list.len() >= STAGE1_MIN_LIST_LEN && !list.rabitq1_codes.is_empty();
        if entry.s1_ran {
            let allow_mask = &w.block_masks[mask_start..entry.mask_end];
            let query = CascadeListQuery {
                prepared,
                metric: s.metric,
                query_norm_sq: s.query_norm_sq,
                centroid_dot_q: entry.centroid_dot_q,
            };
            entry.screened = stage1_score_candidates(
                list,
                query,
                &s.cos_table,
                |slot, _| {
                    (allow_mask[slot / FASTSCAN_BLOCK_LANES] >> (slot % FASTSCAN_BLOCK_LANES)) & 1
                        != 0
                },
                &mut w.list_candidates,
                |u| w.s1_uppers.push(u),
            );
            w.s1_candidates.extend_from_slice(&w.list_candidates);
        }
        mask_start = entry.mask_end;
    }
    (task, res)
}

fn run_stage2_task(mut task: WorkerTask) -> (WorkerTask, Result<()>) {
    let (s, w) = (&task.shared, &mut task.scratch);
    let desired_dedup = w
        .block_masks
        .iter()
        .map(|m| m.count_ones() as usize)
        .sum::<usize>()
        .min(4096);
    w.dedup_map.clear();
    if w.dedup_map.capacity() < desired_dedup {
        w.dedup_map.reserve(desired_dedup);
    }
    let mut no_filter: Option<&mut fn(u64) -> bool> = None;
    let (mut scored, mut mask_start, mut res) = (0usize, 0usize, Ok(()));
    for ((list_id, list), entry) in s.lists[task.range.clone()].iter().zip(&w.entries) {
        let block_masks = &w.block_masks[mask_start..entry.mask_end];
        mask_start = entry.mask_end;
        if block_masks.iter().all(|&m| m == 0) {
            continue;
        }
        let prepared = match active_prepared(
            s,
            &list.centroid,
            &mut w.query.query_residual,
            &mut w.query.prepared,
        ) {
            Ok(p) => p,
            Err(err) => {
                res = Err(err);
                break;
            }
        };
        let query = CascadeListQuery {
            prepared,
            metric: s.metric,
            query_norm_sq: s.query_norm_sq,
            centroid_dot_q: entry.centroid_dot_q,
        };
        scored += scan_rabitq4_list_blocks(BlockScanCtx {
            list,
            list_id: *list_id,
            block_masks,
            query,
            allow_id: no_filter.take(),
            dedup_map: &mut w.dedup_map,
        });
    }
    task.scored = scored;
    (task, res)
}

fn restore_shared(
    mut shared_arc: Arc<ParallelShared>,
    scratch: &mut SearchScratch,
    lists: &mut Vec<PostingListPair>,
) {
    if let Some(shared) = Arc::get_mut(&mut shared_arc) {
        scratch.query.prepared = mem::take(&mut shared.prepared);
        scratch.stage1.cos_table = mem::take(&mut shared.cos_table);
        mem::swap(lists, &mut shared.lists);
        shared.lists.clear();
        shared.rq = None;
        scratch.parallel.shared = Some(shared_arc);
    }
}

fn run_stage(
    tasks: Vec<WorkerTask>,
    f: fn(WorkerTask) -> (WorkerTask, Result<()>),
    scratch: &mut SearchScratch,
) -> Result<Vec<WorkerTask>> {
    let raw = global_fanout_pool().map(tasks, f)?;
    let mut first_err = None;
    let mut out = Vec::with_capacity(raw.len());
    for (task, res) in raw {
        if let Err(err) = res
            && first_err.is_none()
        {
            first_err = Some(err);
        }
        out.push(task);
    }
    if let Some(err) = first_err {
        for mut task in out {
            task.scratch.clear_transient();
            scratch.parallel.workers.push(task.scratch);
        }
        return Err(err);
    }
    Ok(out)
}

pub(super) fn score_rabitq4_lists_parallel<F: FnMut(u64) -> bool>(
    ctx: ParallelScoreCtx<'_>,
    allow_id: &mut F,
    scratch: &mut SearchScratch,
    stats: &mut CascadeStats,
) -> Result<()> {
    let (ranges, range_count) = partition_lists_by_vecs(ctx.lists, ctx.workers);
    if range_count == 0 {
        return Ok(());
    }
    if scratch.parallel.workers.len() < range_count {
        scratch
            .parallel
            .workers
            .resize_with(range_count, WorkerScratch::default);
    }
    for (range, worker) in ranges[..range_count]
        .iter()
        .zip(&mut scratch.parallel.workers)
    {
        worker.prepare_masks(&ctx.lists[range.clone()], allow_id);
    }
    let mut shared_arc = scratch
        .parallel
        .shared
        .take()
        .filter(|a| Arc::strong_count(a) == 1 && Arc::weak_count(a) == 0)
        .unwrap_or_else(|| {
            Arc::new(ParallelShared {
                metric: ctx.metric,
                query: Vec::new(),
                query_norm_sq: 0.0,
                rq: None,
                prepared: PreparedQuery::default(),
                cos_table: Vec::new(),
                lists: Vec::new(),
            })
        });
    if let Some(shared) = Arc::get_mut(&mut shared_arc) {
        shared.metric = ctx.metric;
        shared.query_norm_sq = ctx.query_norm_sq;
        shared.query.clear();
        shared.query.extend_from_slice(ctx.query);
        shared.rq = Some(Arc::clone(ctx.rq));
        shared.prepared = mem::take(&mut scratch.query.prepared);
        shared.cos_table = mem::take(&mut scratch.stage1.cos_table);
        mem::swap(&mut shared.lists, ctx.lists);
    }
    let tasks: Vec<WorkerTask> = ranges[..range_count]
        .iter()
        .zip(scratch.parallel.workers.drain(..range_count))
        .map(|(range, worker)| WorkerTask {
            shared: Arc::clone(&shared_arc),
            range: range.clone(),
            scratch: worker,
            scored: 0,
        })
        .collect();
    let res = (|| {
        let mut tasks = run_stage(tasks, run_stage1_task, scratch)?;
        // Replay Stage 1 upper-bound heap in exact list order so `s1_tau` and `block_masks`
        // match the single-threaded path bit-for-bit.
        for task in &mut tasks {
            let w = &mut task.scratch;
            let (mut mask_start, mut cand_off) = (0usize, 0usize);
            for entry in &w.entries {
                if entry.s1_ran {
                    let cand_end = cand_off + entry.screened;
                    for &s1_upper in &w.s1_uppers[cand_off..cand_end] {
                        push_bounded(
                            &mut scratch.stage1.upper_heap,
                            OrderedF32(s1_upper),
                            ctx.candidate_cap,
                        );
                    }
                    let s1_tau = stage1_tau(&scratch.stage1.upper_heap, ctx.candidate_cap);
                    stats.stage1_screened += entry.screened;
                    stats.stage1_kept += fill_block_masks_from_s1(
                        &w.s1_candidates[cand_off..cand_end],
                        s1_tau,
                        &mut w.block_masks[mask_start..entry.mask_end],
                    );
                    cand_off = cand_end;
                }
                mask_start = entry.mask_end;
            }
        }
        let tasks = run_stage(tasks, run_stage2_task, scratch)?;
        for mut task in tasks {
            stats.stage2_scored += task.scored;
            for (id, (rec_ver, approx_dist, list_id, slot)) in task.scratch.dedup_map.drain() {
                record_latest_approx(
                    &mut scratch.rerank.dedup_map,
                    id,
                    rec_ver,
                    approx_dist,
                    list_id,
                    slot,
                );
            }
            task.scratch.clear_transient();
            scratch.parallel.workers.push(task.scratch);
        }
        Ok(())
    })();
    restore_shared(shared_arc, scratch, ctx.lists);
    res
}

#[cfg(test)]
mod tests {
    use super::super::super::loader::PostingListLoader;
    use super::super::{
        SearchParams as P, SpfreshSearchCtx as Ctx, exec::search_spfresh_with_cascade_inner as s,
    };
    use super::*;
    use crate::{Quantizer, QuantizerKind::RaBitQ4, spfresh::*};
    use std::array::from_fn;

    #[test]
    fn parallel_parity_reuse_and_reserved_bytes_bounded() {
        let cfg = SpfreshConfig::new(16, DistanceMetric::L2, RaBitQ4);
        let val = |a: usize, b| ((a.wrapping_mul(2_654_435_761) ^ b) % 251) as f32 / 251.0 - 0.5;
        let (mut par, mut prev) = (SearchScratch::new(), 0);
        for (n, seed, q, filter) in [
            (66, 1, [0.1f32; 16], (|_| true) as fn(u64) -> bool),
            (64, 999, [-0.2; 16], (|id| id % 10 == 0) as fn(u64) -> bool),
        ] {
            let (mut dir, mut lists) = (CentroidDirectory::new(cfg.clone()).unwrap(), vec![]);
            for i in 0..n {
                let c: [f32; 16] = from_fn(|d| val(seed + i, d));
                let mut pl = PostingList::new(&cfg, i as u32, 1, c.to_vec());
                for j in 0..128 {
                    let id = (i * 128 + j + 1) as u64;
                    let v: [f32; 16] = from_fn(|d| c[d] + val(seed + id as usize, d) * 0.25);
                    pl.append_vector(id, 1, id, &v).unwrap();
                }
                dir.entries.push(DirEntry {
                    list_id: i as u32,
                    version: 1,
                    count: 128,
                    centroid: c.to_vec(),
                });
                lists.push(Arc::new(pl));
            }
            (dir.next_list_id, dir.global_version) = (n as u32, 1);
            let l = PostingListLoader::with_capacity(16, n, |i| Ok(Arc::clone(&lists[i as usize])));
            let run = |sc: &mut _, on| {
                let (p, ld) = (Ctx::new(&dir, &q, P::new(10, n)).plan().unwrap(), |i| {
                    l.load(i)
                });
                let (h, pr, st) = s(p, filter, ld, |t, o| l.fetch_rerank(t, o), sc, on).unwrap();
                let ids: Vec<_> = h.iter().map(|x| (x.id, x.distance.to_bits())).collect();
                (ids, pr, st)
            };
            assert_eq!(run(&mut par, true), run(&mut SearchScratch::new(), false));
            let cap = par.reserved_bytes();
            assert!(cap > 0 && (prev == 0 || cap == prev));
            prev = cap;
        }
    }

    #[test]
    fn omitted_buffers_accounted_and_retained_after_clear() {
        let (mut s, mut base) = (SearchScratch::new(), 0);
        macro_rules! check {
            ($buf:expr, $t:ty) => {{
                $buf.reserve(8);
                let d = $buf.capacity() * mem::size_of::<$t>();
                assert!(d > 0 && s.reserved_bytes() == base + d);
                $buf.clear();
                assert_eq!(s.reserved_bytes(), base + d);
                base += d;
            }};
        }
        check!(s.stage1.cos_table, f32);
        check!(s.stage1.upper_heap, OrderedF32);
        check!(s.stage1.candidates, (f32, usize));
        check!(s.stage1.block_masks, u32);
        check!(s.rerank.loaded_lists, (PostingListId, Arc<PostingList>));
        check!(s.rerank.work.shortlist, cascade::ShortlistEntry);
        RaBitQ4Quantizer::new(16)
            .prepare_query_into(&[0.5; 16], &mut s.rerank.work.temp_prepared)
            .unwrap();
        let d = s.rerank.work.temp_prepared.capacity_bytes();
        assert!(d > 0 && s.reserved_bytes() == base + d);
        s.rerank.work.temp_prepared.rabitq1_bits.clear();
        assert_eq!(s.reserved_bytes(), base + d);
    }
}
