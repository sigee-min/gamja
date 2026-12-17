#![forbid(unsafe_code)]
//! Typed branch diff and resumable per-service write-path merge. Main-target scans are delta-only.

use super::{
    commit::{OwnedKvOp, commit_branch_ops},
    diff_scan::{ScanCtx, scan_typed_page},
};
use branch::{
    codec::{MergeProgress, decode_merge_progress, encode_branch_ref, encode_merge_progress},
    keys,
    view::{get_branch_from_snapshot, stored_branch_from_snapshot},
};
use contracts::{
    branch::{
        ApplyOutcome, ApplyReport, BranchDiffEntry, BranchDiffKind, BranchScope, BranchStatus,
        DiffBranchReq, DiffKey, DiffPage, MAX_BRANCH_DIFF_LIMIT, MemberService, MergeBranchReq,
        MergeCtx, MergeReport, MergeStrategy,
    },
    storage::KvDurabilityPort,
    table::{MAX_ITEM_BYTES, validated_item_bytes},
};
use model::{Error, Result};
use std::sync::Arc;
use volume::Store;

const MAX_CONFLICT_KEY_BYTES: usize = 256 * 1024;

/// Logical volume read delta across the entire operation (including service writes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiffReadStats {
    pub logical_key_reads: u64,
    pub history_index_visits: u64,
    /// Largest history candidate batch retained by the diff scanner.
    pub peak_history_keys: usize,
}

impl DiffReadStats {
    pub const fn total_data_reads(self) -> u64 {
        self.logical_key_reads
    }
}

impl super::BranchStore {
    pub fn diff_page(
        &self,
        req: &DiffBranchReq,
        images: Option<&mut Vec<contracts::branch::DiffImages>>,
    ) -> Result<DiffPage> {
        req.validate()?;
        if images.is_some() && !req.target_branch.is_main() {
            return Err(Error::InvalidArgument(
                "images require a main target".into(),
            ));
        }
        Ok(diff_branches(self, req, images)?.0)
    }

    /// Compute `O(|delta|)` typed differences between `source_branch` and `target_branch`.
    pub fn diff_branches(&self, req: &DiffBranchReq) -> Result<DiffPage> {
        self.diff_page(req, None)
    }

    /// Compute `O(|delta|)` typed differences and return exact data-key read counters.
    pub fn diff_branches_with_stats(
        &self,
        req: &DiffBranchReq,
    ) -> Result<(DiffPage, DiffReadStats)> {
        req.validate()?;
        let before = self.store().logical_key_reads();
        let (page, mut stats) = diff_branches(self, req, None)?;
        stats.logical_key_reads = self.store().logical_key_reads().saturating_sub(before);
        Ok((page, stats))
    }

    /// Merge `source_branch` into `target_branch` through registered per-service write-path appliers.
    pub fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        Ok(self
            .merge_branch_with_page_size(req, MAX_BRANCH_DIFF_LIMIT)?
            .0)
    }

    /// Merge `source_branch` with an explicit page size (bounded to `1..=1000`) and return read stats.
    pub fn merge_branch_with_page_size(
        &self,
        req: &MergeBranchReq,
        page_size: usize,
    ) -> Result<(MergeReport, DiffReadStats)> {
        self.merge_branch_checked(
            req,
            page_size,
            contracts::branch::MergePass::Apply,
            |_| Ok(()),
            || Ok(()),
        )
    }

    /// Routed callers validate merge-ID uniqueness across shards while the canonical execution
    /// lock is held. A single-store caller has no additional shards to check.
    pub fn merge_branch_checked(
        &self,
        req: &MergeBranchReq,
        page_size: usize,
        pass: contracts::branch::MergePass,
        check_identity: impl FnOnce(&str) -> Result<()>,
        check_lease: impl Fn() -> Result<()>,
    ) -> Result<(MergeReport, DiffReadStats)> {
        req.validate()?;
        let before = self.store().logical_key_reads();
        let report = merge_branch_with_page_size(
            self,
            req,
            self.now_ms(),
            (page_size, pass, check_lease),
            check_identity,
        )?;
        Ok((
            report,
            DiffReadStats {
                history_index_visits: 0,
                peak_history_keys: 0,
                logical_key_reads: self.store().logical_key_reads().saturating_sub(before),
            },
        ))
    }

    #[cfg(feature = "test-raw-store")]
    pub fn merge_progress(&self, id: &str) -> Result<MergeProgress> {
        self.store()
            .snapshot()?
            .get_with(&keys::branch_merge_key(id)?, decode_merge_progress)?
            .ok_or(Error::NotFound)
    }

    /// A retained merge identity is never reusable on another shard or incarnation.
    pub fn has_merge_id(&self, id: &str) -> Result<bool> {
        Ok(self
            .store()
            .snapshot()?
            .get_with(&keys::branch_merge_key(id)?, |_| Ok(()))?
            .is_some())
    }
}
/// Scan the source overlay for main-target diffs, and effective historical table candidates
/// for branch-to-branch diffs; return one bounded typed page.
fn diff_branches(
    catalog: &super::BranchStore,
    req: &DiffBranchReq,
    mut details: Option<&mut Vec<contracts::branch::DiffImages>>,
) -> Result<(DiffPage, DiffReadStats)> {
    let registry = catalog.merge_registry();
    let snap = catalog.store().snapshot()?;
    let source_ref = get_branch_from_snapshot(&snap, &req.source_branch)?;
    if req.source_branch == req.target_branch {
        return Ok((DiffPage::default(), DiffReadStats::default()));
    }
    let after = req.cursor.as_deref().map(decode_cursor).transpose()?;
    let limit = req
        .limit
        .unwrap_or(MAX_BRANCH_DIFF_LIMIT)
        .min(MAX_BRANCH_DIFF_LIMIT);
    let mut scan_ctx = ScanCtx::new(catalog, &snap, registry, &source_ref);
    scan_ctx.detail = details.is_some();
    let page = scan_typed_page(&mut scan_ctx, &req.target_branch, after.as_deref(), limit)?;
    let next_cursor = if page.has_more {
        page.last_raw_key.as_deref().map(encode_cursor)
    } else {
        None
    };
    let mut entries = Vec::new();
    for change in page.changes {
        if let Some(out) = &mut details {
            out.push(
                change
                    .typed
                    .detail
                    .ok_or_else(|| Error::corruption("missing diff image"))?,
            );
        }
        entries.push(change.typed.entry);
    }
    if next_cursor
        .as_ref()
        .is_some_and(|cursor| cursor.len() > contracts::branch::MAX_DIFF_CURSOR_BYTES)
    {
        return Err(Error::InvalidArgument(
            "diff key exceeds cursor capacity".into(),
        ));
    }
    Ok((
        DiffPage {
            entries,
            next_cursor,
        },
        DiffReadStats {
            history_index_visits: scan_ctx.history_index_visits,
            peak_history_keys: scan_ctx.peak_history_keys,
            ..Default::default()
        },
    ))
}

/// Resumable, three-way, per-service write-path branch merge.
fn merge_branch_with_page_size(
    catalog: &super::BranchStore,
    req: &MergeBranchReq,
    now_ms: u64,
    (page_size, mut pass, check_lease): (
        usize,
        contracts::branch::MergePass,
        impl Fn() -> Result<()>,
    ),
    check_identity: impl FnOnce(&str) -> Result<()>,
) -> Result<MergeReport> {
    use contracts::branch::MergePass;
    let store = catalog.store();
    let bridge = catalog.bridge();
    let registry = catalog.merge_registry();
    if !pass.checking() {
        bridge.before_write(0)?;
    }
    let page_limit = page_size.clamp(1, MAX_BRANCH_DIFF_LIMIT);
    let binding_key = keys::branch_merge_binding_key(&req.source_branch);
    // A caller without an explicit ID can retry an interrupted invocation by its durable source
    // binding. A completed ID cannot attach to a different incarnation after deletion.
    let merge_id = match &req.merge_id {
        Some(id) => id.clone(),
        None => match store.snapshot()?.get(&binding_key)? {
            Some(raw) => decode_binding(&raw)?,
            None => generate_merge_id()?,
        },
    };
    let _execution = keys::lock_merge(&merge_id);
    check_identity(&merge_id)?;
    let merge_key = keys::branch_merge_key(&merge_id)?;

    let (source_ref, mut progress) = {
        let snap = store.snapshot()?;
        let mut source = stored_branch_from_snapshot(&snap, &req.source_branch)?;
        let binding = snap.get(&binding_key)?;
        let existing = snap.get_with(&merge_key, decode_merge_progress)?;
        let recovering = existing.as_ref().is_some_and(|progress| {
            !progress.completed
                && progress.strategy == MergeStrategy::FailOnConflict
                && (req.strategy == MergeStrategy::PreferMain
                    || (has_no_committed_effects(progress)
                        && matches!(source.scope, BranchScope::Bucket(_))
                        && req.strategy == MergeStrategy::PreferBranch))
        });
        let mut progress = match existing {
            Some(progress) => {
                if binding.as_deref() != Some(merge_id.as_bytes())
                    || progress.source_branch != req.source_branch
                    || progress.target_branch != req.target_branch
                    || (progress.strategy != req.strategy && !recovering)
                {
                    return Err(Error::Conflict(
                        "merge_id is bound to another source incarnation or merge parameters"
                            .into(),
                    ));
                }
                if progress.completed {
                    if source.status != BranchStatus::Merged {
                        return Err(Error::Corruption(
                            "completed merge source is not merged".into(),
                        ));
                    }
                    return Ok(report(&progress, Vec::new()));
                }
                if source.status != BranchStatus::Merging {
                    return Err(Error::Corruption(
                        "unfinished merge has no source lifecycle fence".into(),
                    ));
                }
                progress
            }
            None => {
                if source.status != BranchStatus::Active || binding.is_some() {
                    return Err(Error::Conflict(
                        "source branch already has a merge or is not active".into(),
                    ));
                }
                MergeProgress {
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
                }
            }
        };

        // The binding and Merging fence are committed only after admission.
        // Check-only calls still need a live conflict report.
        if source.status == BranchStatus::Active || pass.checking() {
            let mut conflicts = Vec::new();
            let mut conflict_key_bytes = 0usize;
            let mut cursor = progress.next_cursor.clone();
            let overflow = 'pages: loop {
                let mut scan_ctx = ScanCtx::new(catalog, &snap, registry, &source);
                scan_ctx.read_only = pass.checking();
                scan_ctx.restore_cut = pass.restore_cut();
                scan_ctx.merge_candidates = true;
                let page = scan_typed_page(
                    &mut scan_ctx,
                    &req.target_branch,
                    cursor.as_deref(),
                    page_limit,
                )?;
                for change in page.changes {
                    if registry.applier(change.typed.entry.service).is_none() {
                        return Err(Error::InvalidArgument(
                            "no registered service merge applier".into(),
                        ));
                    }
                    if let contracts::branch::TypedChangePayload::S3Object {
                        receipt,
                        application_metadata,
                        ..
                    } = &change.typed.payload
                        && !(change.main_changed && req.strategy == MergeStrategy::PreferMain)
                    {
                        let mut next = progress.clone();
                        next.next_cursor = Some(change.raw_key.clone());
                        crate::approval::object_merge::merge_frames(
                            store,
                            &next,
                            receipt.as_ref(),
                            application_metadata,
                        )?;
                    }
                    if change.main_changed {
                        if let MergePass::Check(record) = &mut pass {
                            record(&change.typed.entry.key)?;
                        } else if req.strategy == MergeStrategy::FailOnConflict
                            && !retain_conflict(
                                &mut conflicts,
                                &mut conflict_key_bytes,
                                change.typed.entry,
                            )?
                        {
                            break 'pages true;
                        }
                    }
                }
                if !page.has_more {
                    break false;
                }
                cursor = page.last_raw_key;
            };
            if overflow || !conflicts.is_empty() {
                if overflow {
                    return Err(Error::ResourceExhausted(
                        "merge conflict report exceeds entry or key byte limit".into(),
                    ));
                }
                return Ok(report(&progress, conflicts));
            }
        }
        if pass.checking() {
            return Ok(report(&progress, vec![]));
        }
        // Do not serialize unrelated catalog operations behind the scan. Recheck
        // the incarnation and overlay generation under the lifecycle lock order.
        let _catalog = keys::lock_catalog();
        let _source = keys::lock_overlay(&req.source_branch);
        let live = store.snapshot()?;
        let state = keys::branch_state_key(&req.source_branch);
        if stored_branch_from_snapshot(&live, &req.source_branch)? != source
            || live.get(&state)?.as_deref() != snap.get(&state)?.as_deref()
            || live.get(&binding_key)?.as_deref() != binding.as_deref()
            || live.get(&merge_key)?.as_deref() != snap.get(&merge_key)?.as_deref()
        {
            return Err(Error::conflict("merge source changed during admission"));
        }
        drop((live, snap));
        check_lease()?;
        if recovering {
            // Persist the recovery policy before the writer consumes the existing cursor.
            progress.strategy = req.strategy;
            commit_branch_ops(
                store,
                bridge,
                &[OwnedKvOp::Put(
                    merge_key.clone(),
                    encode_merge_progress(&progress)?,
                )],
                true,
            )?;
        }
        if source.status == BranchStatus::Active {
            source.status = BranchStatus::Merging;
            progress.merged_at_ms = now_ms;
            commit_branch_ops(
                store,
                bridge,
                &[
                    OwnedKvOp::Put(
                        keys::branch_meta_key(&source.branch_id),
                        encode_branch_ref(&source)?,
                    ),
                    OwnedKvOp::Put(binding_key.clone(), merge_id.as_bytes().to_vec()),
                    OwnedKvOp::Put(merge_key.clone(), encode_merge_progress(&progress)?),
                ],
                true,
            )?;
        }
        (source, progress)
    };

    // Interrupted callers should not have to rebuild a full page to make
    // one more durable step. Grow back to normal batches on forward progress.
    let mut batch = if progress.next_cursor.is_some() {
        1
    } else {
        page_limit
    };
    loop {
        check_lease()?;
        let snap = store.snapshot()?;
        let mut scan_ctx = ScanCtx::new(catalog, &snap, registry, &source_ref);
        scan_ctx.read_only = pass.checking();
        scan_ctx.decode_payload = true;
        scan_ctx.restore_cut = pass.restore_cut();
        scan_ctx.merge_candidates = true;
        let page = scan_typed_page(
            &mut scan_ctx,
            &req.target_branch,
            progress.next_cursor.as_deref(),
            batch,
        )?;
        batch = (batch * 2).min(page_limit);
        drop(snap);

        // Execute in raw-key order; service appliers advance this exact cursor in the same
        // transaction as their effect. No checkpoint can leap over an uncommitted operation.
        let mut verify_final_effect = false;
        let mut changes = page.changes.into_iter();
        while let Some(change) = changes.next() {
            let service = change.typed.entry.service;
            let ctx = MergeCtx {
                merge_id: merge_id.clone(),
                source_branch: req.source_branch.clone(),
                target_branch: req.target_branch.clone(),
                strategy: req.strategy,
                now_ms,
                cursor: change.raw_key,
            };
            // Table writers recheck main and checkpoint even their skips atomically.
            let scan_conflict = service != MemberService::Table && change.main_changed;
            let outcome = if scan_conflict && req.strategy == MergeStrategy::PreferMain {
                ApplyOutcome::Advanced(ApplyReport::Skipped)
            } else if scan_conflict && req.strategy == MergeStrategy::FailOnConflict {
                if has_no_committed_effects(&progress) {
                    unfence_zero_effect_merge(
                        store,
                        bridge,
                        &req.source_branch,
                        &merge_id,
                        &binding_key,
                        &merge_key,
                        &progress,
                    )?;
                }
                return Ok(report(&progress, vec![change.typed.entry]));
            } else {
                let applier = registry.applier(service).ok_or_else(|| {
                    Error::InvalidArgument(
                        format!("no BranchMergeApplier registered for service '{service}'").into(),
                    )
                })?;
                applier.apply(&change.typed.entry, change.typed.payload, &ctx)?
            };
            let result = match outcome {
                ApplyOutcome::Advanced(result) => result,
                ApplyOutcome::Conflict {
                    main_etag,
                    main_version,
                } => {
                    let mut entry = change.typed.entry;
                    entry.change = match (&entry.branch_etag, &main_etag) {
                        (None, _) => BranchDiffKind::Deleted,
                        (Some(_), None) => BranchDiffKind::Added,
                        (Some(_), Some(_)) => BranchDiffKind::Modified,
                    };
                    entry.main_etag = main_etag;
                    if let contracts::branch::DiffKey::S3 { version_id, .. } = &mut entry.key {
                        *version_id = main_version.map(|version| version.to_string());
                    }
                    if service != MemberService::Table && has_no_committed_effects(&progress) {
                        unfence_zero_effect_merge(
                            store,
                            bridge,
                            &req.source_branch,
                            &merge_id,
                            &binding_key,
                            &merge_key,
                            &progress,
                        )?;
                    }
                    return Ok(report(&progress, vec![entry]));
                }
            };
            progress.advance(&ctx, result)?;
            if service == MemberService::Table || result == ApplyReport::Applied {
                // Completion verifies the final checkpoint under the catalog and overlay
                // locks before publishing the merge. No subsequent effect needs this read.
                if !page.has_more && changes.len() == 0 {
                    verify_final_effect = true;
                    break;
                }
                let durable = store
                    .snapshot()?
                    .get_with(&merge_key, decode_merge_progress)?;
                if durable.as_ref() != Some(&progress) {
                    return Err(Error::Corruption(
                        "service merge effect did not atomically advance its checkpoint".into(),
                    ));
                }
            } else {
                // Both a scan skip and a lost conditional write need one Pool checkpoint.
                commit_branch_ops(
                    store,
                    bridge,
                    &[OwnedKvOp::Put(
                        merge_key.clone(),
                        encode_merge_progress(&progress)?,
                    )],
                    true,
                )?;
            }
        }
        if page.has_more {
            continue;
        }

        // Completion is serialized with deletion/recreation and concurrent branch writers.
        let _catalog = keys::lock_catalog();
        let _source = keys::lock_overlay(&req.source_branch);
        let snap = store.snapshot()?;
        let mut source_ref = stored_branch_from_snapshot(&snap, &req.source_branch)?;
        let durable = snap.get_with(&merge_key, decode_merge_progress)?;
        if verify_final_effect && durable.as_ref() != Some(&progress) {
            return Err(Error::Corruption(
                "service merge effect did not atomically advance its checkpoint".into(),
            ));
        }
        if source_ref.status != BranchStatus::Merging
            || snap.get(&binding_key)?.as_deref() != Some(merge_id.as_bytes())
            || durable.as_ref() != Some(&progress)
        {
            return Err(Error::Conflict(
                "source lifecycle or merge checkpoint changed during merge".into(),
            ));
        }
        let committed_gen = branch::view::effective_latest_gen(&snap)?;
        drop(snap);
        progress.next_cursor = None;
        progress.completed = true;
        progress.committed_generation = Some(committed_gen);
        progress.merged_at_ms = now_ms;
        source_ref.status = BranchStatus::Merged;
        commit_branch_ops(
            store,
            bridge,
            &[
                OwnedKvOp::Put(
                    keys::branch_meta_key(&req.source_branch),
                    encode_branch_ref(&source_ref)?,
                ),
                OwnedKvOp::Put(merge_key, encode_merge_progress(&progress)?),
            ],
            true,
        )?;
        return Ok(report(&progress, Vec::new()));
    }
}

fn retain_conflict(
    entries: &mut Vec<BranchDiffEntry>,
    key_bytes: &mut usize,
    entry: BranchDiffEntry,
) -> Result<bool> {
    if entries.len() >= MAX_BRANCH_DIFF_LIMIT {
        return Ok(false);
    }
    let bytes = match &entry.key {
        DiffKey::S3 {
            bucket,
            key,
            version_id,
        } => bucket.len() + key.len() + version_id.as_ref().map_or(0, String::len),
        DiffKey::Table { table, pk } => table.len() + validated_item_bytes(pk, MAX_ITEM_BYTES)?,
        DiffKey::Kv {
            cluster,
            key,
            r#type,
            ..
        } => cluster.len() + key.len() + r#type.len(),
        DiffKey::Rdb { .. } | DiffKey::RdbSchema { .. } => {
            return Err(Error::InvalidArgument(
                "database conflicts require the RDB branch adapter".into(),
            ));
        }
    };
    if bytes > MAX_CONFLICT_KEY_BYTES - *key_bytes {
        return Ok(false);
    }
    *key_bytes += bytes;
    entries.push(entry);
    Ok(true)
}

fn has_no_committed_effects(progress: &MergeProgress) -> bool {
    !progress.completed
        && progress.applied == 0
        && progress.skipped == 0
        && progress.next_cursor.is_none()
}

fn unfence_zero_effect_merge(
    store: &Arc<Store>,
    bridge: &dyn KvDurabilityPort,
    source_branch: &contracts::branch::BranchId,
    merge_id: &str,
    binding_key: &[u8],
    merge_key: &[u8],
    expected: &MergeProgress,
) -> Result<()> {
    let _catalog = keys::lock_catalog();
    let _source = keys::lock_overlay(source_branch);
    let snap = store.snapshot()?;
    let mut source = stored_branch_from_snapshot(&snap, source_branch)?;
    if source.status != BranchStatus::Merging
        || snap.get(binding_key)?.as_deref() != Some(merge_id.as_bytes())
        || snap.get_with(merge_key, decode_merge_progress)?.as_ref() != Some(expected)
    {
        return Err(Error::Conflict(
            "source lifecycle or merge checkpoint changed during merge".into(),
        ));
    }
    drop(snap);
    source.status = BranchStatus::Active;
    commit_branch_ops(
        store,
        bridge,
        &[
            OwnedKvOp::Put(
                keys::branch_meta_key(&source.branch_id),
                encode_branch_ref(&source)?,
            ),
            OwnedKvOp::Delete(binding_key.to_vec()),
            OwnedKvOp::Delete(merge_key.to_vec()),
        ],
        true,
    )
}

fn decode_binding(raw: &[u8]) -> Result<String> {
    let id = std::str::from_utf8(raw)
        .map_err(|_| Error::Corruption("invalid merge binding encoding".into()))?;
    contracts::branch::validate_merge_id(id)
        .map_err(|_| Error::Corruption("invalid merge binding identity".into()))?;
    Ok(id.to_owned())
}

fn report(progress: &MergeProgress, conflicts: Vec<BranchDiffEntry>) -> MergeReport {
    MergeReport {
        merge_id: progress.merge_id.clone(),
        source_branch: progress.source_branch.clone(),
        target_branch: progress.target_branch.clone(),
        strategy: progress.strategy,
        applied: progress.applied,
        skipped: progress.skipped,
        conflicts,
        committed_generation: progress.committed_generation,
        merged_at_ms: progress.merged_at_ms,
    }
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
