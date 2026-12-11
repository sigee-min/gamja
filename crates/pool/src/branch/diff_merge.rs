#![forbid(unsafe_code)]
//! `O(|delta|)` typed branch diff and resumable per-service write-path merge.

use super::{
    commit::{OwnedKvOp, commit_branch_ops},
    diff_scan::{ScanCtx, scan_typed_page},
    registry::MergeApplierRegistry,
};
use branch::{
    codec::{MergeProgress, decode_merge_progress, encode_merge_progress, encode_ref},
    keys,
    view::get_branch_from_snapshot,
};
use contracts::{
    branch::{
        BranchDiffEntry, BranchStatus, DiffBranchReq, DiffPage, MAX_BRANCH_DIFF_LIMIT,
        MemberService, MergeBranchReq, MergeCtx, MergeReport, MergeStrategy, TypedChange,
    },
    storage::KvDurabilityPort,
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};
use volume::Store;

/// Exact data-key read counters recorded during a typed diff or merge operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiffReadStats {
    pub overlay_entries_scanned: u64,
    pub main_point_reads: u64,
    pub hist_lookups: u64,
}

impl DiffReadStats {
    pub const fn total_data_reads(self) -> u64 {
        self.overlay_entries_scanned
            .saturating_add(self.main_point_reads)
            .saturating_add(self.hist_lookups)
    }
}

/// Scan ONLY `\x82br/<source>\0` (and `\x82br/<target>\0` for branch-to-branch diffs) in `O(|delta|)`
/// and return one typed [`DiffPage`] (at most [`MAX_BRANCH_DIFF_LIMIT`] = 1,000 entries).
pub(super) fn diff_branches_with_stats(
    store: &Arc<Store>,
    registry: &MergeApplierRegistry,
    req: &DiffBranchReq,
) -> Result<(DiffPage, DiffReadStats)> {
    let snap = store.snapshot()?;
    let source_ref = get_branch_from_snapshot(&snap, &req.source_branch)?;
    let _target_ref = get_branch_from_snapshot(&snap, &req.target_branch)?;
    if req.source_branch == req.target_branch {
        return Ok((DiffPage::default(), DiffReadStats::default()));
    }
    let after = req.cursor.as_deref().map(decode_cursor).transpose()?;
    let limit = req
        .limit
        .unwrap_or(MAX_BRANCH_DIFF_LIMIT)
        .min(MAX_BRANCH_DIFF_LIMIT);
    let mut stats = DiffReadStats::default();
    let mut scan_ctx = ScanCtx {
        snap: &snap,
        registry,
        source_ref: &source_ref,
        decode_payload: false,
        stats: &mut stats,
    };
    let page = scan_typed_page(&mut scan_ctx, &req.target_branch, after.as_deref(), limit)?;
    let next_cursor = if page.has_more {
        page.last_raw_key.as_deref().map(encode_cursor)
    } else {
        None
    };
    let entries = page.changes.into_iter().map(|c| c.entry).collect();
    Ok((
        DiffPage {
            entries,
            next_cursor,
        },
        stats,
    ))
}

/// Resumable, three-way, per-service write-path branch merge.
pub(super) fn merge_branch_with_page_size(
    store: &Arc<Store>,
    bridge: &dyn KvDurabilityPort,
    registry: &MergeApplierRegistry,
    req: &MergeBranchReq,
    now_ms: u64,
    page_size: usize,
) -> Result<(MergeReport, DiffReadStats)> {
    bridge.before_write(0)?;
    if !req.target_branch.is_main() {
        return Err(Error::InvalidArgument(
            "typed branch merge currently supports target_branch = 'main' only".into(),
        ));
    }
    let page_limit = page_size.clamp(1, MAX_BRANCH_DIFF_LIMIT);
    let merge_id = match &req.merge_id {
        Some(id) => id.clone(),
        None => generate_merge_id()?,
    };
    let merge_key = keys::branch_merge_key(&merge_id)?;
    let mut stats = DiffReadStats::default();

    // Step 1: Check durable checkpoint for resumable / idempotent execution.
    let existing_progress = store
        .snapshot()?
        .get_with(&merge_key, decode_merge_progress)?;
    if let Some(progress) = &existing_progress {
        if progress.source_branch != req.source_branch
            || progress.target_branch != req.target_branch
            || progress.strategy != req.strategy
        {
            return Err(Error::Conflict(
                "merge_id is already bound to different merge parameters".into(),
            ));
        }
        if progress.completed {
            return Ok((
                MergeReport {
                    merge_id: progress.merge_id.clone(),
                    source_branch: progress.source_branch.clone(),
                    target_branch: progress.target_branch.clone(),
                    strategy: progress.strategy,
                    applied: progress.applied,
                    skipped: progress.skipped,
                    conflicts: Vec::new(),
                    committed_generation: progress.committed_generation,
                    merged_at_ms: progress.merged_at_ms,
                },
                stats,
            ));
        }
    }

    let snap = store.snapshot()?;
    let mut source_ref = get_branch_from_snapshot(&snap, &req.source_branch)?;
    if source_ref.status != BranchStatus::Active {
        return Err(Error::Conflict(
            format!("source branch '{}' is not active", req.source_branch).into(),
        ));
    }
    drop(snap);

    // Step 2: Fresh merge pre-flight conflict scan across all pages BEFORE writing anything.
    if existing_progress.is_none() && req.strategy == MergeStrategy::FailOnConflict {
        let mut conflicts = Vec::new();
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let snap = store.snapshot()?;
            let mut scan_ctx = ScanCtx {
                snap: &snap,
                registry,
                source_ref: &source_ref,
                decode_payload: false,
                stats: &mut stats,
            };
            let page = scan_typed_page(
                &mut scan_ctx,
                &req.target_branch,
                cursor.as_deref(),
                page_limit,
            )?;
            drop(snap);
            for change in &page.changes {
                if is_conflict(&change.entry) {
                    conflicts.push(change.entry.clone());
                }
            }
            if !page.has_more {
                break;
            }
            cursor = page.last_raw_key;
        }
        if !conflicts.is_empty() {
            return Ok((
                MergeReport {
                    merge_id,
                    source_branch: req.source_branch.clone(),
                    target_branch: req.target_branch.clone(),
                    strategy: req.strategy,
                    applied: 0,
                    skipped: 0,
                    conflicts,
                    committed_generation: None,
                    merged_at_ms: now_ms,
                },
                stats,
            ));
        }
    }

    // Step 3: Paged apply through per-service BranchMergeAppliers with durable per-page checkpoint.
    let mut progress = existing_progress.unwrap_or_else(|| MergeProgress {
        merge_id: merge_id.clone(),
        source_branch: req.source_branch.clone(),
        target_branch: req.target_branch.clone(),
        strategy: req.strategy,
        next_cursor: None,
        applied: 0,
        skipped: 0,
        completed: false,
        committed_generation: None,
        merged_at_ms: now_ms,
    });
    let ctx = MergeCtx {
        merge_id: merge_id.clone(),
        source_branch: req.source_branch.clone(),
        target_branch: req.target_branch.clone(),
        strategy: req.strategy,
        now_ms,
    };

    loop {
        let snap = store.snapshot()?;
        let mut scan_ctx = ScanCtx {
            snap: &snap,
            registry,
            source_ref: &source_ref,
            decode_payload: true,
            stats: &mut stats,
        };
        let page = scan_typed_page(
            &mut scan_ctx,
            &req.target_branch,
            progress.next_cursor.as_deref(),
            page_limit,
        )?;
        drop(snap);

        let mut by_service: BTreeMap<MemberService, Vec<TypedChange>> = BTreeMap::new();
        let mut page_skipped = 0u64;
        for change in page.changes {
            if is_conflict(&change.entry) && req.strategy == MergeStrategy::PreferMain {
                page_skipped = page_skipped.saturating_add(1);
                continue;
            }
            by_service
                .entry(change.entry.service)
                .or_default()
                .push(change);
        }

        let mut page_applied = 0u64;
        for (service, batch) in &by_service {
            let applier = registry.applier(*service).ok_or_else(|| {
                Error::InvalidArgument(
                    format!("no BranchMergeApplier registered for service '{service}'").into(),
                )
            })?;
            let report = applier.apply(batch, &ctx)?;
            page_applied = page_applied.saturating_add(report.applied);
            page_skipped = page_skipped.saturating_add(report.skipped);
        }

        progress.applied = progress.applied.saturating_add(page_applied);
        progress.skipped = progress.skipped.saturating_add(page_skipped);

        if page.has_more {
            progress.next_cursor = page.last_raw_key;
            let encoded = encode_merge_progress(&progress)?;
            commit_branch_ops(
                store,
                bridge,
                &[OwnedKvOp::Put(merge_key.clone(), encoded)],
                true,
            )?;
        } else {
            let committed_gen = store.generation()?;
            progress.next_cursor = None;
            progress.completed = true;
            progress.committed_generation = Some(committed_gen);
            progress.merged_at_ms = now_ms;
            source_ref.status = BranchStatus::Merged;
            let ops = [
                OwnedKvOp::Put(
                    keys::branch_meta_key(&req.source_branch),
                    encode_ref(&source_ref)?,
                ),
                OwnedKvOp::Put(merge_key, encode_merge_progress(&progress)?),
            ];
            commit_branch_ops(store, bridge, &ops, true)?;
            return Ok((
                MergeReport {
                    merge_id: progress.merge_id,
                    source_branch: progress.source_branch,
                    target_branch: progress.target_branch,
                    strategy: progress.strategy,
                    applied: progress.applied,
                    skipped: progress.skipped,
                    conflicts: Vec::new(),
                    committed_generation: progress.committed_generation,
                    merged_at_ms: progress.merged_at_ms,
                },
                stats,
            ));
        }
    }
}

fn is_conflict(entry: &BranchDiffEntry) -> bool {
    entry.main_etag != entry.base_etag
}

fn generate_merge_id() -> Result<String> {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf)
        .map_err(|_| Error::Backend("failed to generate merge_id entropy".into()))?;
    Ok(format!("mrg-{}", model::hex::encode(&buf)))
}

const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_cursor(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_URL[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_URL[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_URL[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64_URL[(n & 0x3f) as usize] as char);
        }
    }
    out
}

fn decode_cursor(s: &str) -> Result<Vec<u8>> {
    fn val(b: u8) -> Result<u32> {
        match b {
            b'A'..=b'Z' => Ok(u32::from(b - b'A')),
            b'a'..=b'z' => Ok(u32::from(b - b'a' + 26)),
            b'0'..=b'9' => Ok(u32::from(b - b'0' + 52)),
            b'-' => Ok(62),
            b'_' => Ok(63),
            _ => Err(Error::InvalidArgument(
                "invalid diff cursor encoding".into(),
            )),
        }
    }
    let raw = s.as_bytes();
    if raw.len() % 4 == 1 {
        return Err(Error::InvalidArgument("invalid diff cursor length".into()));
    }
    let mut out = Vec::with_capacity((raw.len() * 3) / 4);
    for chunk in raw.chunks(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push(((a << 2) | (b >> 4)) as u8);
        if chunk.len() > 2 {
            let c = val(chunk[2])?;
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            if chunk.len() > 3 {
                let d = val(chunk[3])?;
                out.push((((c & 0x03) << 6) | d) as u8);
            }
        }
    }
    Ok(out)
}
