//! Posting-list and document mutation operations for [`BlockMaxWandIndex`].

#![forbid(unsafe_code)]

use super::{BlockMaxWandIndex, coalesce_sparse_terms};
use crate::Result;

impl BlockMaxWandIndex {
    /// Upserts a document with `(term_id, weight)` pairs and `doc_len`.
    /// Duplicate `term_id` entries in `sparse_terms` are summed before indexing.
    pub fn upsert_doc(
        &mut self,
        doc_id: u64,
        sparse_terms: &[(u32, f32)],
        doc_len: u32,
    ) -> Result<()> {
        let merged = coalesce_sparse_terms(sparse_terms.iter().copied())?;
        self.upsert_merged(doc_id, doc_len, &merged)
    }

    /// Convenience wrapper accepting integer `(term_id, tf)` pairs (e.g. from
    /// [`crate::sparse::tokenizer::tokenize_for_bm25`]).
    pub fn upsert_bm25_doc(
        &mut self,
        doc_id: u64,
        term_freqs: &[(u32, u32)],
        doc_len: u32,
    ) -> Result<()> {
        let merged = coalesce_sparse_terms(term_freqs.iter().map(|&(tid, tf)| (tid, tf as f32)))?;
        self.upsert_merged(doc_id, doc_len, &merged)
    }

    fn upsert_merged(&mut self, doc_id: u64, doc_len: u32, merged: &[(u32, f32)]) -> Result<()> {
        if self.doc_lens.contains_key(&doc_id) {
            self.remove_doc(doc_id);
        }

        let effective_dl = doc_len.max(1);
        self.doc_lens.insert(doc_id, effective_dl);
        self.total_doc_len = self.total_doc_len.saturating_add(effective_dl as u64);
        let avg_dl = self.avg_doc_len();

        if !merged.is_empty() {
            let mut tids = Vec::with_capacity(merged.len());
            for &(tid, weight) in merged {
                tids.push(tid);
                let list = self.lists.entry(tid).or_default();
                list.upsert(doc_id, weight, effective_dl, avg_dl, self.params, |id| {
                    Ok(self.doc_lens.get(&id).copied().unwrap_or(1))
                })?;
            }
            self.doc_terms.insert(doc_id, tids);
        }
        Ok(())
    }

    /// Removes `doc_id` from all posting lists and corpus length statistics.
    pub fn remove_doc(&mut self, doc_id: u64) -> bool {
        let Some(old_dl) = self.doc_lens.remove(&doc_id) else {
            return false;
        };
        self.total_doc_len = self.total_doc_len.saturating_sub(old_dl as u64);
        let avg_dl = self.avg_doc_len();
        if let Some(tids) = self.doc_terms.remove(&doc_id) {
            for tid in tids {
                let remove_list = if let Some(list) = self.lists.get_mut(&tid) {
                    list.remove(doc_id, avg_dl, self.params, |id| {
                        Ok::<_, std::convert::Infallible>(
                            self.doc_lens.get(&id).copied().unwrap_or(1),
                        )
                    })
                    .unwrap_or_else(|never| match never {});
                    list.blocks.is_empty()
                } else {
                    false
                };
                if remove_list {
                    self.lists.remove(&tid);
                }
            }
        }
        true
    }
}
