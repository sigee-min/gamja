//! Each bounded page, including its retry checkpoint, is one SQL transaction.
use super::{
    RdbBranchAdapter,
    delta::{Delta, DeltaCut},
};
use crate::{exec::dml::MergeRow, mvcc::BeginTxParams};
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

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Direct,
    Release(u64),
    Claim(u64),
}

impl RdbBranchAdapter<'_> {
    /// Each row expands into multiple index, history and overlay mutations.
    /// Bound a single atomic write independently of the read-only diff limit.
    pub const MERGE_PAGE_ROWS: usize = 32;

    pub fn merge_pass(
        &self,
        req: &MergeBranchReq,
        mut pass: MergePass,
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
        let store = if pass.checking() {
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
            // Ordinary cursors contain the source revision followed by a raw
            // row key. For two-pass merges replace the database prefix with
            // the phase and original sequence. An empty suffix starts claims.
            let prefix = crate::storage::keys::db_row_prefix(db.db_id);
            let mut phase = Phase::Direct;
            let mut revision = None;
            let mut cursor = None;
            if let Some(bytes) = progress.next_cursor.as_deref() {
                let (rev, raw) = bytes
                    .split_at_checked(8)
                    .ok_or_else(|| Error::corruption("short SQL merge cursor"))?;
                revision = Some(model::binary::read_u64_be(rev)?);
                let key = if raw.starts_with(&prefix) {
                    raw.to_vec()
                } else {
                    let (header, suffix) = raw
                        .split_at_checked(9)
                        .ok_or_else(|| Error::corruption("short SQL phase cursor"))?;
                    let seq = model::binary::read_u64_be(&header[1..])?;
                    phase = match header[0] {
                        1 => Phase::Release(seq),
                        2 => Phase::Claim(seq),
                        _ => return Err(Error::corruption("invalid SQL merge phase")),
                    };
                    [prefix.as_slice(), suffix].concat()
                };
                if key.len() > prefix.len() {
                    cursor = Some(model::hex::encode(&if pass.restore_cut().is_some() {
                        keys::branch_hist_key(&key, u64::MAX)?
                    } else {
                        keys::branch_overlay_key(&req.source_branch, &key)?
                    }));
                }
            }
            let (cut, delta) = self.delta(
                &DiffBranchReq {
                    source_branch: req.source_branch.clone(),
                    target_branch: req.target_branch.clone(),
                    cursor,
                    limit: Some(Self::MERGE_PAGE_ROWS),
                },
                pass.restore_cut(),
                match phase {
                    Phase::Claim(seq) => Some(seq),
                    _ => None,
                },
                None,
            )?;
            if phase != Phase::Direct && progress.committed_generation != Some(cut.seq) {
                return Err(Error::conflict("SQL merge cut changed between phases"));
            }
            if revision.is_some_and(|rev| rev != cut.source_revision) {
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
            if pass.checking() || req.strategy == MergeStrategy::FailOnConflict {
                // Check the remaining rows once on the first publication cut.
                // Later writes still need fresh page checks against concurrent DML.
                let conflicts = self.merge_conflicts(&cut, &delta.page, preflight, &mut pass)?;
                if !conflicts.is_empty() {
                    return Ok(report(progress, conflicts));
                }
                preflight = false;
            }
            if pass.checking() {
                return Ok(report(progress, vec![]));
            }
            if revision.is_none()
                && delta.page.next_cursor.is_some()
                && self
                    .engine
                    .catalog
                    .list_indexes(db.db_id)
                    .map_err(Error::backend)?
                    .iter()
                    .any(|index| index.unique)
            {
                phase = Phase::Release(cut.seq);
            }
            let mut next = delta
                .page
                .next_cursor
                .as_deref()
                .map(|cursor| -> Result<_> {
                    let key = model::hex::decode_vec(cursor)?;
                    let raw = if pass.restore_cut().is_some() {
                        keys::decode_branch_hist_key(&key)?.0
                    } else {
                        keys::decode_branch_overlay_key(&key)?.1.to_vec()
                    };
                    Ok(raw)
                })
                .transpose()?;
            let mut following = phase;
            if next.is_none()
                && let Phase::Release(seq) = phase
            {
                following = Phase::Claim(seq);
                next = Some(prefix.clone());
            }
            progress.next_cursor = next
                .map(|raw| -> Result<_> {
                    let mut out = cut.source_revision.to_be_bytes().to_vec();
                    match following {
                        Phase::Direct => out.extend(raw),
                        Phase::Release(seq) | Phase::Claim(seq) => {
                            out.push(if matches!(following, Phase::Release(_)) {
                                1
                            } else {
                                2
                            });
                            out.extend(seq.to_be_bytes());
                            out.extend(
                                raw.strip_prefix(prefix.as_slice())
                                    .ok_or_else(|| Error::corruption("invalid SQL merge key"))?,
                            );
                        }
                    }
                    Ok(out)
                })
                .transpose()?;
            progress.completed = progress.next_cursor.is_none();
            progress.merged_at_ms = now_ms();
            check_lease()?;
            self.apply_page(&db, &cut, &delta, &mut progress, phase)?;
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
        pass: &mut MergePass,
    ) -> Result<Vec<BranchDiffEntry>> {
        let mut page = first;
        let mut next;
        loop {
            let conflicts = page.entries.iter().filter(|e| conflict(e));
            if let MergePass::Check(record) = pass {
                for entry in conflicts {
                    record(&entry.key)?;
                }
            } else {
                let found: Vec<_> = conflicts.cloned().collect();
                if !preflight || !found.is_empty() {
                    return Ok(found);
                }
            }
            let Some(key) = &page.next_cursor else {
                return Ok(vec![]);
            };
            next = self
                .scan_rows(cut, Some(key), MAX_BRANCH_DIFF_LIMIT, None)?
                .page;
            page = &next;
        }
    }

    fn apply_page(
        &self,
        db: &crate::catalog::DatabaseMeta,
        cut: &DeltaCut,
        delta: &Delta,
        progress: &mut MergeProgress,
        phase: Phase,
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
            // Direct pages release and claim together. Otherwise count each
            // row only in the claim pass, including skips and tombstones.
            let mut claims = Vec::new();
            for (entry, (oid, row)) in delta.page.entries.iter().zip(&delta.rows) {
                if entry.main_etag == entry.branch_etag
                    || (progress.strategy == MergeStrategy::PreferMain && conflict(entry))
                {
                    if !matches!(phase, Phase::Release(_)) {
                        progress.skipped += 1;
                    }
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
                    let op = if matches!(phase, Phase::Release(_)) {
                        MergeRow::ReleaseTransfers(cut)
                    } else {
                        MergeRow::Delete
                    };
                    self.engine
                        .stage_merge_row(&session, db, table, pk, op)
                        .map_err(Error::backend)?;
                }
                if matches!(phase, Phase::Release(_)) {
                    continue;
                }
                if let Some(values) = row {
                    claims.push((table, pk, values));
                }
                progress.applied += 1;
            }
            for (table, pk, values) in claims {
                self.engine
                    .stage_merge_row(&session, db, table, pk, MergeRow::Claim(values))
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
