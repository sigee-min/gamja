#![forbid(unsafe_code)]
//! Bounded Auto-RAG prefix selection, slab-release ownership, and transactional row deletion.

use super::super::{catchup, store};
use crate::engine::{TableEngine, codec, store_io, write_tx::TableWriteTx};
use model::{Error, Result};

enum Rule {
    Idx(Vec<u8>, Option<u64>),
    Plain(Vec<u8>),
    Dlq(Vec<u8>),
}

/// Drain bounded prefix batches from snapshots, releasing slab extents before deleting each row.
/// For policy cleanup (`generation` is `None`), intermediate batches decrement DLQ stats and the
/// final batch runs `on_final` in the same guarded commit as the remaining rows.
pub(super) fn delete_bounded(
    engine: &TableEngine,
    policy_id: &str,
    generation: Option<u64>,
    mut guard: impl FnMut(&mut TableWriteTx) -> Result<()>,
    mut on_final: impl FnMut(&mut TableWriteTx) -> Result<()>,
) -> Result<usize> {
    let cap = (engine.store().limits().write_limit().operations / 2).max(16);
    let rules = match generation {
        Some(g) => vec![
            Rule::Idx(store::idx_generation_prefix(policy_id, g), Some(g)),
            Rule::Plain(store::doc_generation_prefix(policy_id, g)),
            Rule::Plain(catchup::dirty_generation_prefix(policy_id, g)),
        ],
        None => vec![
            Rule::Idx(store::idx_policy_prefix(policy_id), None),
            Rule::Plain(store::doc_policy_prefix(policy_id)),
            Rule::Plain(catchup::dirty_policy_prefix(policy_id)),
            Rule::Dlq(store::dlq_policy_prefix(policy_id)),
        ],
    };
    let mut rows = Vec::new();
    let mut dlq_count = 0u64;
    let mut next = 0;
    let mut total = 0usize;
    loop {
        let snap = engine.store().snapshot()?;
        let mut more = false;
        while let Some(rule) = rules.get(next) {
            let prefix = match rule {
                Rule::Idx(p, _) | Rule::Plain(p) | Rule::Dlq(p) => p,
            };
            store_io::scan_snapshot_prefix(&snap, prefix, None, true, |k, v| {
                if rows.len() >= cap {
                    more = true;
                    return Ok(false);
                }
                if matches!(rule, Rule::Idx(_, Some(g)) if !store::is_idx_key_for_generation(policy_id, *g, k))
                {
                    return Ok(true);
                }
                let raw = !matches!(rule, Rule::Plain(_));
                rows.push((k.to_vec(), raw.then(|| v.to_vec())));
                dlq_count += u64::from(matches!(rule, Rule::Dlq(_)));
                Ok(true)
            })?;
            if more {
                break;
            }
            next += 1;
        }
        drop(snap);
        if generation.is_none() || !rows.is_empty() {
            engine.commit_auto_rag_tx(|tx| {
                guard(tx)?;
                if more && dlq_count > 0 {
                    let snap = tx
                        .snapshot_ref()
                        .ok_or_else(|| Error::backend_message("auto-rag snapshot unavailable"))?;
                    let mut stats = store::load_stats_snap(snap, policy_id)?;
                    remove_dlq_entries(&mut stats, dlq_count);
                    let stats_bytes = store::encode_stats_inline(&stats)?;
                    tx.put_auto_rag_kv(&store::stats_key(policy_id), stats_bytes)?;
                }
                for (key, raw) in &rows {
                    codec::release_slab_blob_tx(tx, raw.as_deref())?;
                    tx.delete_auto_rag_kv(key)?;
                }
                if !more {
                    on_final(tx)?;
                }
                Ok(())
            })?;
            total = total.saturating_add(rows.len());
            rows.clear();
            dlq_count = 0;
        }
        if !more {
            return Ok(total);
        }
    }
}

pub(super) fn delete_if_present(tx: &mut TableWriteTx, key: &[u8]) -> Result<()> {
    if tx.contains_key(key)? {
        tx.delete_auto_rag_kv(key)?;
    }
    Ok(())
}

pub(super) fn remove_dlq_entries(stats: &mut contracts::auto_rag::AutoRagStats, count: u64) {
    stats.dlq_count = stats.dlq_count.saturating_sub(count);
    if stats.dlq_count == 0 {
        stats.last_error = None;
    }
}
