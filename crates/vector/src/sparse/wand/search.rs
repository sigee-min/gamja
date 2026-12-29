//! Block-Max WAND query execution engine over caller-supplied posting lists
//! using reusable [`WandSearchScratch`] buffers.

#![forbid(unsafe_code)]

use std::{cmp::Reverse, convert::Infallible};

use super::{
    super::bm25::{BOUND_EPSILON, PostingBlock, PostingList, bm25_idf, bm25_tf},
    CursorState, ScoredDoc, SparseScoreMode, WandSearchScratch,
};
use crate::Result;

const INLINE_LIST_CAP: usize = 64;

struct ListRefs<'a> {
    inline: [Option<&'a PostingList>; INLINE_LIST_CAP],
    len: usize,
    overflow: Vec<&'a PostingList>,
}

impl<'a> ListRefs<'a> {
    fn new() -> Self {
        Self {
            inline: [None; INLINE_LIST_CAP],
            len: 0,
            overflow: Vec::new(),
        }
    }

    fn push(&mut self, list: &'a PostingList) -> usize {
        let idx = self.len;
        if idx < INLINE_LIST_CAP {
            self.inline[idx] = Some(list);
        } else {
            self.overflow.push(list);
        }
        self.len += 1;
        idx
    }

    #[inline]
    fn blocks(&self, idx: usize) -> &'a [PostingBlock] {
        let list = if idx < INLINE_LIST_CAP {
            self.inline[idx]
        } else {
            self.overflow.get(idx - INLINE_LIST_CAP).copied()
        };
        list.map_or(&[], |l| l.blocks.as_slice())
    }
}

impl CursorState {
    fn new(
        list_idx: usize,
        list: &PostingList,
        term_scale: f32,
        mode: SparseScoreMode<'_>,
    ) -> Option<Self> {
        let first_doc = *list.blocks.first()?.doc_ids.first()?;
        let term_max_ub = list
            .blocks
            .iter()
            .map(|b| eval_block_ub(b, term_scale, mode))
            .fold(0.0f32, f32::max);
        Some(Self {
            list_idx,
            block_idx: 0,
            pos_in_block: 0,
            doc_id: first_doc,
            exhausted: false,
            term_scale,
            term_max_ub,
        })
    }

    #[inline]
    fn block_ub_covering(
        &self,
        lists: &ListRefs<'_>,
        target_doc: u64,
        mode: SparseScoreMode<'_>,
    ) -> (f32, u64) {
        let blocks = lists.blocks(self.list_idx);
        if self.exhausted || self.block_idx >= blocks.len() {
            return (0.0, u64::MAX);
        }
        let rem = &blocks[self.block_idx..];
        let rel = rem.partition_point(|b| b.max_doc_id < target_doc);
        match rem.get(rel) {
            Some(blk) => (eval_block_ub(blk, self.term_scale, mode), blk.max_doc_id),
            None => (0.0, u64::MAX),
        }
    }

    fn advance_to(&mut self, lists: &ListRefs<'_>, target_doc: u64) {
        if self.exhausted || self.doc_id >= target_doc {
            return;
        }
        let blocks = lists.blocks(self.list_idx);
        let skip = blocks[self.block_idx..].partition_point(|b| b.max_doc_id < target_doc);
        if skip > 0 {
            self.block_idx += skip;
            self.pos_in_block = 0;
        }
        let Some(blk) = blocks.get(self.block_idx) else {
            self.exhausted = true;
            return;
        };
        self.pos_in_block +=
            blk.doc_ids[self.pos_in_block..].partition_point(|&id| id < target_doc);
        if let Some(&id) = blk.doc_ids.get(self.pos_in_block) {
            self.doc_id = id;
            return;
        }
        self.block_idx += 1;
        self.pos_in_block = 0;
        if let Some(&id) = blocks.get(self.block_idx).and_then(|n| n.doc_ids.first()) {
            self.doc_id = id;
        } else {
            self.exhausted = true;
        }
    }

    #[inline]
    fn current_score(&self, lists: &ListRefs<'_>, mode: SparseScoreMode<'_>) -> f32 {
        let blk = &lists.blocks(self.list_idx)[self.block_idx];
        let w = blk.weights[self.pos_in_block];
        match mode {
            SparseScoreMode::Bm25Table {
                doc_lens,
                avg_dl,
                params,
                ..
            } => {
                let dl = doc_lens.get_or_one(self.doc_id) as f32;
                self.term_scale * bm25_tf(w, dl, avg_dl, params)
            }
            SparseScoreMode::Dot => self.term_scale * w,
        }
    }

    fn advance_next(&mut self, lists: &ListRefs<'_>) {
        if self.exhausted {
            return;
        }
        let blocks = lists.blocks(self.list_idx);
        self.pos_in_block += 1;
        if let Some(&id) = blocks
            .get(self.block_idx)
            .and_then(|b| b.doc_ids.get(self.pos_in_block))
        {
            self.doc_id = id;
            return;
        }
        self.block_idx += 1;
        self.pos_in_block = 0;
        while let Some(blk) = blocks.get(self.block_idx) {
            if let Some(&id) = blk.doc_ids.first() {
                self.doc_id = id;
                return;
            }
            self.block_idx += 1;
        }
        self.exhausted = true;
    }
}

#[inline]
fn eval_block_ub(block: &PostingBlock, term_scale: f32, mode: SparseScoreMode<'_>) -> f32 {
    match mode {
        SparseScoreMode::Bm25Table { avg_dl, params, .. } => {
            term_scale * block.bm25_upper_bound(avg_dl, params)
        }
        SparseScoreMode::Dot => term_scale * block.dot_upper_bound(),
    }
}

/// Executes Block-Max WAND over caller-supplied `(query_weight, PostingList)` pairs, reusing `scratch`.
pub fn wand_search_lists_with_scratch<F: FnMut(u64) -> bool>(
    query_lists: &[(f32, &PostingList)],
    mode: SparseScoreMode<'_>,
    top_k: usize,
    filter: F,
    scratch: &mut WandSearchScratch,
) -> Vec<(u64, f32)> {
    if top_k == 0 || query_lists.is_empty() {
        return Vec::new();
    }
    scratch.cursors.clear();
    let mut lists = ListRefs::new();
    for &(qw, list) in query_lists {
        push_weighted_list(
            &mut lists,
            &mut scratch.cursors,
            qw,
            list.doc_freq,
            list,
            mode,
        );
    }
    run_wand(&lists, mode, top_k, filter, scratch)
}

/// Executes Block-Max WAND over caller-supplied `(query_weight, effective_df, PostingList)`
/// tuples using `mode` and reusable `scratch`.
///
/// Allows branch-aware queries to score main posting lists under branch-adjusted
/// `(df, num_docs, avg_dl)` statistics without mutating main's cached index.
pub fn wand_search_lists_with_df_and_scratch<K: Ord>(
    query_lists: &[(f32, u64, &PostingList)],
    mode: SparseScoreMode<'_>,
    top_k: usize,
    filter: impl FnMut(u64) -> bool,
    rank_key: impl FnMut(u64) -> Result<K>,
    scratch: &mut WandSearchScratch<K>,
) -> Result<Vec<(K, f32)>> {
    if top_k == 0 || query_lists.is_empty() {
        return Ok(Vec::new());
    }
    scratch.cursors.clear();
    let mut lists = ListRefs::new();
    for &(qw, df, list) in query_lists {
        push_weighted_list(&mut lists, &mut scratch.cursors, qw, df, list, mode);
    }
    run_wand_ranked(&lists, mode, top_k, filter, rank_key, scratch)
}

#[inline]
fn push_weighted_list<'a>(
    lists: &mut ListRefs<'a>,
    cursors: &mut Vec<CursorState>,
    qw: f32,
    doc_freq: u64,
    list: &'a PostingList,
    mode: SparseScoreMode<'_>,
) {
    if !qw.is_finite() || qw <= 0.0 || list.blocks.is_empty() {
        return;
    }
    let scale = match mode {
        SparseScoreMode::Bm25Table { num_docs, .. } => qw * bm25_idf(doc_freq, num_docs),
        SparseScoreMode::Dot => qw,
    };
    push_cursor(lists, cursors, list, scale, mode);
}

#[inline]
fn push_cursor<'a>(
    lists: &mut ListRefs<'a>,
    cursors: &mut Vec<CursorState>,
    list: &'a PostingList,
    scale: f32,
    mode: SparseScoreMode<'_>,
) {
    if scale > 0.0 {
        let list_idx = lists.push(list);
        if let Some(cur) = CursorState::new(list_idx, list, scale, mode) {
            cursors.push(cur);
        }
    }
}

fn run_wand<F: FnMut(u64) -> bool>(
    lists: &ListRefs<'_>,
    mode: SparseScoreMode<'_>,
    top_k: usize,
    filter: F,
    scratch: &mut WandSearchScratch,
) -> Vec<(u64, f32)> {
    match run_wand_ranked(lists, mode, top_k, filter, Ok::<_, Infallible>, scratch) {
        Ok(hits) => hits,
        Err(impossible) => match impossible {},
    }
}

fn run_wand_ranked<K: Ord, E>(
    lists: &ListRefs<'_>,
    mode: SparseScoreMode<'_>,
    top_k: usize,
    mut filter: impl FnMut(u64) -> bool,
    mut rank_key: impl FnMut(u64) -> std::result::Result<K, E>,
    scratch: &mut WandSearchScratch<K>,
) -> std::result::Result<Vec<(K, f32)>, E> {
    scratch.heap.clear();
    if scratch.heap.capacity() < top_k {
        scratch.heap.reserve(top_k);
    }
    let cursors = &mut scratch.cursors;

    loop {
        cursors.retain(|c| !c.exhausted);
        if cursors.is_empty() {
            break;
        }
        cursors.sort_unstable_by_key(|c| (c.doc_id, c.list_idx));

        let heap_full = scratch.heap.len() >= top_k;
        let threshold = if heap_full {
            scratch.heap.peek().map_or(0.0, |r| r.0.score)
        } else {
            0.0
        };

        let mut ub_sum = 0.0f32;
        let mut pivot_idx = None;
        for (idx, cur) in cursors.iter().enumerate() {
            ub_sum += cur.term_max_ub;
            if !heap_full || ub_sum * BOUND_EPSILON >= threshold {
                pivot_idx = Some(idx);
                break;
            }
        }
        let Some(mut p) = pivot_idx else {
            break;
        };
        let pivot_doc = cursors[p].doc_id;
        while p + 1 < cursors.len() && cursors[p + 1].doc_id == pivot_doc {
            p += 1;
        }

        if heap_full {
            let mut block_sum = 0.0f32;
            let mut min_block_end = u64::MAX;
            for cur in &cursors[..=p] {
                let (b_ub, b_end) = cur.block_ub_covering(lists, pivot_doc, mode);
                block_sum += b_ub;
                min_block_end = min_block_end.min(b_end);
            }
            if block_sum < threshold {
                let next_other = cursors.get(p + 1).map_or(u64::MAX, |c| c.doc_id);
                let jump_target = min_block_end
                    .saturating_add(1)
                    .min(next_other)
                    .max(pivot_doc.saturating_add(1));
                for cur in &mut cursors[..=p] {
                    cur.advance_to(lists, jump_target);
                }
                continue;
            }
        }

        if cursors[0].doc_id < pivot_doc {
            for cur in &mut cursors[..p] {
                cur.advance_to(lists, pivot_doc);
            }
            continue;
        }

        if filter(pivot_doc) {
            let mut doc_score = 0.0f32;
            for cur in &cursors[..=p] {
                doc_score += cur.current_score(lists, mode);
            }
            if !heap_full || !doc_score.total_cmp(&threshold).is_lt() {
                let cand = ScoredDoc {
                    score: doc_score,
                    key: rank_key(pivot_doc)?,
                };
                if !heap_full {
                    scratch.heap.push(Reverse(cand));
                } else if let Some(mut worst) = scratch.heap.peek_mut()
                    && cand > worst.0
                {
                    *worst = Reverse(cand);
                }
            }
        }
        for cur in &mut cursors[..=p] {
            cur.advance_next(lists);
        }
    }

    scratch.scored_buf.clear();
    scratch.scored_buf.extend(scratch.heap.drain().map(|r| r.0));
    scratch.scored_buf.sort_by(|a, b| b.cmp(a));
    Ok(scratch
        .scored_buf
        .drain(..)
        .map(|s| (s.key, s.score))
        .collect())
}
