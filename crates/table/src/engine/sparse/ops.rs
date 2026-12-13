//! Block-Max WAND query execution.

use vector::sparse::PostingList;

pub use vector::sparse::{
    SparseScoreMode, WandSearchScratch, wand_search_lists_with_df_and_scratch,
    wand_search_lists_with_scratch,
};

/// Executes Block-Max WAND over loaded per-term `PostingList`s (hot or Cold Tier 2).
pub fn wand_search_lists<F: FnMut(u64) -> bool>(
    query_lists: &[(f32, &PostingList)],
    mode: SparseScoreMode<'_>,
    top_k: usize,
    filter: F,
) -> Vec<(u64, f32)> {
    let mut scratch = WandSearchScratch::new();
    wand_search_lists_with_scratch(query_lists, mode, top_k, filter, &mut scratch)
}
