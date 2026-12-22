#![forbid(unsafe_code)]
//! Bounded Auto-RAG prefix selection, slab-release ownership, and transactional row deletion.

use super::super::{catchup, store};
use crate::engine::{TableEngine, codec, write_tx::TableWriteTx};
use model::{Error, Result};
use volume::tree::{MAX_SCAN, MAX_VALUE_BYTES};

enum Rule {
    Idx(Vec<u8>, Option<u64>),
    Plain(Vec<u8>),
    Dlq(Vec<u8>),
}

impl Rule {
    fn prefix(&self) -> &[u8] {
        match self {
            Self::Idx(p, _) | Self::Plain(p) | Self::Dlq(p) => p,
        }
    }
}

/// Per-call resource bounds for retiring-generation and policy metadata cleanup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CleanupBudget {
    pub(super) max_raw_keys: usize,
    pub(super) max_bytes: usize,
    pub(super) max_commits: usize,
}

impl CleanupBudget {
    pub(super) const UNBOUNDED: Self = Self {
        max_raw_keys: usize::MAX,
        max_bytes: usize::MAX,
        max_commits: usize::MAX,
    };

    pub(super) const BACKGROUND: Self = Self {
        max_raw_keys: 32,
        max_bytes: 256 * 1024,
        max_commits: 1,
    };
}

/// Volatile scan-acceleration hint; never persisted and never trusted across restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CleanupCursor {
    rule: usize,
    after_key: Option<Vec<u8>>,
    clean_from_start: bool,
}

impl CleanupCursor {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + self.after_key.as_ref().map_or(0, Vec::len));
        out.push(self.rule as u8);
        out.push(u8::from(self.clean_from_start));
        match &self.after_key {
            Some(key) => {
                out.push(1);
                out.extend_from_slice(key);
            }
            None => out.push(0),
        }
        out
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 3 || bytes[1] > 1 || bytes[2] > 1 {
            return None;
        }
        let after_key = if bytes[2] == 1 {
            Some(bytes[3..].to_vec())
        } else if bytes.len() == 3 {
            None
        } else {
            return None;
        };
        Some(Self {
            rule: bytes[0] as usize,
            after_key,
            clean_from_start: bytes[1] == 1,
        })
    }
}

/// Accounting returned by a bounded cleanup call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct CleanupProgress {
    pub(super) deleted_rows: usize,
    pub(super) raw_keys_scanned: usize,
    pub(super) commits: usize,
    pub(super) complete: bool,
    pub(super) next_cursor: Option<CleanupCursor>,
}

enum LastPos {
    None,
    Key(Vec<u8>),
    Row,
}

impl LastPos {
    fn as_deref<'a>(&'a self, rows: &'a [(Vec<u8>, Option<Vec<u8>>)]) -> Option<&'a [u8]> {
        match self {
            Self::None => None,
            Self::Key(key) => Some(key.as_slice()),
            Self::Row => rows.last().map(|(key, _)| key.as_slice()),
        }
    }

    fn take(self, rows: &mut Vec<(Vec<u8>, Option<Vec<u8>>)>) -> Option<Vec<u8>> {
        match self {
            Self::None => None,
            Self::Key(key) => Some(key),
            Self::Row => rows.pop().map(|(key, _)| key),
        }
    }
}

/// Drain bounded prefix batches from snapshots, releasing slab extents before deleting each row.
/// For policy cleanup (`generation` is `None`), intermediate batches decrement DLQ stats and the
/// final batch runs `on_final` in the same guarded commit as the remaining rows.
#[allow(clippy::too_many_arguments)]
pub(super) fn delete_bounded(
    engine: &TableEngine,
    policy_id: &str,
    generation: Option<u64>,
    budget: CleanupBudget,
    mut cursor: Option<CleanupCursor>,
    mut guard: impl FnMut(&mut TableWriteTx) -> Result<()>,
    mut on_final: impl FnMut(&mut TableWriteTx) -> Result<()>,
    rmw_shard: Option<usize>,
) -> Result<CleanupProgress> {
    let limits = engine.store().limits();
    let op_cap = (limits.write_limit().operations / 2).max(16);
    let byte_cap = budget
        .max_bytes
        .min((limits.write_limit().bytes / 2).max(MAX_VALUE_BYTES));
    let max_raw = budget.max_raw_keys.max(1);
    let max_commits = budget.max_commits.max(1);
    let max_page = (byte_cap / MAX_VALUE_BYTES).clamp(1, MAX_SCAN);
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
    let mut progress = CleanupProgress::default();
    let mut rows: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
    loop {
        let (mut next, mut last_pos, mut clean_from_start) = match cursor.take() {
            Some(c) if c.rule < rules.len() => (
                c.rule,
                c.after_key.map_or(LastPos::None, LastPos::Key),
                c.clean_from_start,
            ),
            _ => (0, LastPos::None, true),
        };
        let snap = engine.store().snapshot()?;
        let mut more = false;
        let mut dlq_count = 0u64;
        let mut retained_bytes = 0usize;
        let mut last_rule = next;
        while let Some(rule) = rules.get(next) {
            let prefix = rule.prefix();
            if !snap.may_contain_prefix(prefix) {
                next += 1;
                last_rule = next;
                last_pos = LastPos::None;
                continue;
            }
            let mut rule_done = false;
            while !rule_done {
                let raw_left = max_raw.saturating_sub(progress.raw_keys_scanned);
                if raw_left == 0 || rows.len() >= op_cap {
                    more = true;
                    break;
                }
                let page_limit = match rule {
                    Rule::Plain(_) => raw_left.min(MAX_SCAN),
                    Rule::Idx(_, _) | Rule::Dlq(_) => raw_left.min(max_page),
                };
                let page = snap.scan_prefix(prefix, last_pos.as_deref(&rows), page_limit)?;
                if page.entries.is_empty() {
                    break;
                }
                let has_next_page = page.next_cursor.is_some();
                let mut stopped_early = false;
                let mut consumed = 0usize;
                let mut last_skipped = None;
                for (k, v) in page.into_entries() {
                    let match_row = !matches!(
                        rule,
                        Rule::Idx(_, Some(g))
                            if !store::is_idx_key_for_generation(policy_id, *g, &k)
                    );
                    let raw = match_row && !matches!(rule, Rule::Plain(_));
                    let row_bytes = if match_row {
                        k.len().saturating_add(if raw { v.len() } else { 0 })
                    } else {
                        0
                    };
                    if rows.len() >= op_cap
                        || (!rows.is_empty() && retained_bytes.saturating_add(row_bytes) > byte_cap)
                    {
                        more = true;
                        stopped_early = true;
                        break;
                    }
                    consumed += 1;
                    if match_row {
                        retained_bytes = retained_bytes.saturating_add(row_bytes);
                        rows.push((k, raw.then_some(v)));
                        dlq_count += u64::from(matches!(rule, Rule::Dlq(_)));
                        last_skipped = None;
                    } else {
                        last_skipped = Some(k);
                    }
                }
                if consumed > 0 {
                    last_rule = next;
                    last_pos = last_skipped.map_or(LastPos::Row, LastPos::Key);
                }
                progress.raw_keys_scanned = progress.raw_keys_scanned.saturating_add(consumed);
                if stopped_early {
                    break;
                }
                if !has_next_page {
                    rule_done = true;
                }
            }
            if more {
                break;
            }
            next += 1;
            last_rule = next;
            last_pos = LastPos::None;
        }
        let mut idle_checked = false;
        if generation.is_some() && !more && rows.is_empty() && clean_from_start {
            store::require_idle_snap(&snap, policy_id)?;
            idle_checked = true;
        }
        drop(snap);

        if generation.is_none() || !rows.is_empty() {
            let mut commit_tx = || {
                engine.commit_auto_rag_tx(|tx| {
                    guard(tx)?;
                    if more && dlq_count > 0 {
                        let snap = tx.snapshot_ref().ok_or_else(|| {
                            Error::backend_message("auto-rag snapshot unavailable")
                        })?;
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
                })
            };
            match rmw_shard {
                Some(shard) => {
                    let _rmw_guard = super::WORKER_RMW_LOCKS[shard].lock();
                    commit_tx()?;
                }
                None => commit_tx()?,
            }
            let committed = rows.len();
            progress.deleted_rows = progress.deleted_rows.saturating_add(committed);
            progress.commits = progress.commits.saturating_add(1);
            if more && committed > 0 && generation.is_some() {
                clean_from_start = false;
            }
            if generation.is_some() && !more && !idle_checked {
                idle_checked = clean_from_start;
            }
        }
        let after_key = more.then(|| last_pos.take(&mut rows)).flatten();
        rows.clear();

        if !more {
            if generation.is_none() || (clean_from_start && idle_checked) {
                progress.complete = true;
                progress.next_cursor = None;
                return Ok(progress);
            }
            cursor = None;
            if progress.commits >= max_commits || progress.raw_keys_scanned >= max_raw {
                return Ok(progress);
            }
            continue;
        }

        cursor = (last_rule < rules.len()).then_some(CleanupCursor {
            rule: last_rule,
            after_key,
            clean_from_start,
        });
        if progress.commits >= max_commits || progress.raw_keys_scanned >= max_raw {
            progress.next_cursor = cursor;
            return Ok(progress);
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
