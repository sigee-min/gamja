//! Each bounded page, including its retry checkpoint, is one SQL transaction.
use super::{
    RdbBranchAdapter,
    delta::{Delta, DeltaCut},
};
use crate::mvcc::BeginTxParams;
use branch::{
    codec::{MergeProgress, decode_merge_progress},
    keys,
};
use contracts::{
    branch::*,
    rdb::{RdbIsolationLevel, RdbSessionContext},
};
use model::{Error, Result, time::now_ms};

fn report(p: MergeProgress, conflicts: Vec<BranchDiffEntry>) -> MergeReport {
    MergeReport {
        merge_id: p.merge_id,
        source_branch: p.source_branch,
        target_branch: p.target_branch,
        strategy: p.strategy,
        applied: p.applied,
        skipped: p.skipped,
        conflicts,
        committed_generation: p.committed_generation,
        merged_at_ms: p.merged_at_ms,
    }
}

fn conflict(e: &BranchDiffEntry) -> bool {
    e.main_etag != e.base_etag && e.main_etag != e.branch_etag
}

impl RdbBranchAdapter<'_> {
    /// Each row expands into multiple index, history and overlay mutations.
    /// Bound a single atomic write independently of the read-only diff limit.
    pub const MERGE_PAGE_ROWS: usize = 32;

    pub fn merge_pass(
        &self,
        req: &MergeBranchReq,
        pass: MergePass,
        check_lease: impl Fn() -> Result<()>,
    ) -> Result<MergeReport> {
        req.validate()?;
        if self.session.read_only {
            return Err(Error::Unauthorized);
        }
        let _schema = self.engine.schema_guard.lock();
        let meta = self.get_branch(&req.source_branch)?;
        let BranchScope::Database(name) = &meta.scope else {
            return Err(Error::InvalidArgument("expected database scope".into()));
        };
        let db = self.database(name)?;
        let id = req.merge_id.clone().unwrap_or_else(|| {
            let mut hash = blake3::Hasher::new();
            hash.update(req.source_branch.as_bytes());
            hash.update(&meta.created_at_ms.to_be_bytes());
            hash.finalize().to_hex().to_string()
        });
        let _merge = keys::lock_merge(&id);
        let key = keys::branch_merge_key(&id)?;
        let mut progress = MergeProgress {
            merge_id: id,
            source_branch: req.source_branch.clone(),
            target_branch: req.target_branch.clone(),
            strategy: req.strategy,
            next_cursor: None,
            applied: 0,
            skipped: 0,
            completed: false,
            committed_generation: None,
            merged_at_ms: 0,
        };
        let store = if pass == MergePass::Check {
            self.engine.store_for_database(db.db_id)
        } else {
            self.engine.pin_store_for_database(db.db_id)
        }
        .map_err(Error::backend)?;
        for shard in self.engine.store_router.all_stores() {
            if let Some(prior) = shard.snapshot()?.get_with(&key, decode_merge_progress)? {
                if shard.id() != store.id()
                    || prior.source_branch != req.source_branch
                    || prior.target_branch != req.target_branch
                    || prior.strategy != req.strategy
                    || prior.merge_id != progress.merge_id
                    || prior.merged_at_ms < meta.created_at_ms
                {
                    return Err(Error::conflict("merge_id already bound"));
                }
                if prior.completed {
                    return Ok(report(prior, vec![]));
                }
                progress = prior;
            }
        }
        let mut preflight = req.strategy == MergeStrategy::FailOnConflict;
        loop {
            // The checkpoint already binds the source id. Replace its overlay
            // prefix with the revision so even maximum-length keys still fit.
            let resume = progress
                .next_cursor
                .as_deref()
                .map(|bytes| -> Result<_> {
                    let (revision, raw) = bytes
                        .split_at_checked(8)
                        .ok_or_else(|| Error::corruption("short SQL merge cursor"))?;
                    Ok((
                        model::binary::read_u64_be(revision)?,
                        model::hex::encode(&if pass.restore_cut().is_some() {
                            keys::branch_hist_key(raw, u64::MAX)?
                        } else {
                            keys::branch_overlay_key(&req.source_branch, raw)?
                        }),
                    ))
                })
                .transpose()?;
            let (cut, delta) = self.delta(
                &DiffBranchReq {
                    source_branch: req.source_branch.clone(),
                    target_branch: req.target_branch.clone(),
                    cursor: resume.as_ref().map(|(_, key)| key.clone()),
                    limit: Some(Self::MERGE_PAGE_ROWS),
                },
                pass.restore_cut(),
            )?;
            if resume.is_some_and(|(revision, _)| revision != cut.source_revision) {
                return Err(Error::conflict(
                    "SQL merge source changed; start a new merge",
                ));
            }
            if delta
                .page
                .entries
                .iter()
                .any(|e| matches!(e.key, DiffKey::RdbSchema { .. }))
            {
                return Err(Error::conflict("RdbSchemaDrift"));
            }
            if req.strategy == MergeStrategy::FailOnConflict {
                // Check the remaining rows once on the first publication cut.
                // Later writes still need fresh page checks against concurrent DML.
                let conflicts = self.merge_conflicts(&cut, &delta.page, preflight)?;
                if !conflicts.is_empty() {
                    return Ok(report(progress, conflicts));
                }
                preflight = false;
            }
            if pass == MergePass::Check {
                return Ok(report(progress, vec![]));
            }
            progress.next_cursor = delta
                .page
                .next_cursor
                .as_deref()
                .map(|cursor| -> Result<_> {
                    let key = model::hex::decode_vec(cursor)?;
                    let raw = if pass.restore_cut().is_some() {
                        keys::decode_branch_hist_key(&key)?.0
                    } else {
                        keys::decode_branch_overlay_key(&key)?.1
                    };
                    Ok([cut.source_revision.to_be_bytes().as_slice(), raw].concat())
                })
                .transpose()?;
            progress.completed = progress.next_cursor.is_none();
            progress.merged_at_ms = now_ms();
            check_lease()?;
            self.apply_page(&db, &cut, &delta, &mut progress)?;
            if progress.completed {
                return Ok(report(progress, vec![]));
            }
        }
    }

    fn merge_conflicts(
        &self,
        cut: &DeltaCut,
        first: &DiffPage,
        preflight: bool,
    ) -> Result<Vec<BranchDiffEntry>> {
        let conflicts = |page: &DiffPage| {
            page.entries
                .iter()
                .filter(|e| conflict(e))
                .cloned()
                .collect::<Vec<_>>()
        };
        let found = conflicts(first);
        if !preflight || !found.is_empty() {
            return Ok(found);
        }
        let mut cursor = first.next_cursor.clone();
        while let Some(key) = cursor {
            let page = self.scan_rows(cut, Some(&key), MAX_BRANCH_DIFF_LIMIT)?.page;
            let found = conflicts(&page);
            if !found.is_empty() {
                return Ok(found);
            }
            cursor = page.next_cursor;
        }
        Ok(vec![])
    }

    fn apply_page(
        &self,
        db: &crate::catalog::DatabaseMeta,
        cut: &DeltaCut,
        delta: &Delta,
        progress: &mut MergeProgress,
    ) -> Result<()> {
        let manager = &self.engine.tx_manager;
        let tx_id = manager
            .begin(BeginTxParams {
                database: db.name.clone(),
                branch: None,
                isolation: RdbIsolationLevel::Serializable,
                read_only: false,
                store: cut.store.clone(),
                slab: self.engine.slab.clone(),
                durability: self.engine.store_router.durability_for_store(&cut.store)?,
            })
            .map_err(Error::backend)?;
        let session = RdbSessionContext {
            database: db.name.clone(),
            branch: None,
            as_of: None,
            tx_id: Some(tx_id),
            ..self.session.clone()
        };
        let staged = (|| -> Result<()> {
            // Release all replaced/deleted rows before claiming any index
            // entries. Both passes share the transaction and its reservations.
            let mut claims = Vec::new();
            for (entry, (oid, row)) in delta.page.entries.iter().zip(&delta.rows) {
                if entry.main_etag == entry.branch_etag
                    || (progress.strategy == MergeStrategy::PreferMain && conflict(entry))
                {
                    progress.skipped += 1;
                    continue;
                }
                let DiffKey::Rdb { pk, .. } = &entry.key else {
                    return Err(Error::conflict("RdbSchemaDrift"));
                };
                let table = cut
                    .tables
                    .get(oid)
                    .ok_or_else(|| Error::conflict("RdbSchemaDrift"))?;
                if entry.main_etag.is_some() {
                    self.engine
                        .stage_merge_row(&session, db, table, pk, None)
                        .map_err(Error::backend)?;
                }
                if let Some(values) = row {
                    claims.push((table, pk, values));
                }
                progress.applied += 1;
            }
            for (table, pk, values) in claims {
                self.engine
                    .stage_merge_row(&session, db, table, pk, Some(values))
                    .map_err(Error::backend)?;
            }
            manager
                .with_tx_mut(tx_id, |tx| {
                    tx.merge = Some((cut.seq, progress.clone()));
                    Ok(())
                })
                .map_err(Error::backend)
        })();
        if let Err(err) = staged {
            let _ = manager.rollback(tx_id);
            return Err(err);
        }
        let commit = manager
            .commit_durable(
                tx_id,
                self.engine.slab.as_ref(),
                None,
                &self.engine.vector_indexes,
            )
            .map_err(Error::backend)?;
        progress.committed_generation = Some(commit.seq);
        Ok(())
    }
}
