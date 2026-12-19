//! Each bounded page, including its retry checkpoint, is one SQL transaction.
use super::{
    RdbBranchAdapter,
    delta::{Delta, DeltaCut, is_conflict},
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

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Direct,
    Release(u64),
    Claim(u64),
}

fn decode_cursor(bytes: &[u8], prefix: &[u8]) -> Result<(u64, Phase, Vec<u8>)> {
    let (rev, raw) = bytes
        .split_at_checked(8)
        .ok_or_else(|| Error::corruption("short SQL merge cursor"))?;
    let revision = model::binary::read_u64_be(rev)?;
    if raw.starts_with(prefix) {
        return Ok((revision, Phase::Direct, raw.to_vec()));
    }
    let (header, suffix) = raw
        .split_at_checked(9)
        .ok_or_else(|| Error::corruption("short SQL phase cursor"))?;
    let seq = model::binary::read_u64_be(&header[1..])?;
    let phase = match header[0] {
        1 => Phase::Release(seq),
        2 => Phase::Claim(seq),
        _ => return Err(Error::corruption("invalid SQL merge phase")),
    };
    Ok((revision, phase, [prefix, suffix].concat()))
}

fn encode_cursor(revision: u64, phase: Phase, raw: &[u8], prefix: &[u8]) -> Result<Vec<u8>> {
    let mut out = revision.to_be_bytes().to_vec();
    match phase {
        Phase::Direct => out.extend(raw),
        Phase::Release(seq) | Phase::Claim(seq) => {
            out.push(if matches!(phase, Phase::Release(_)) {
                1
            } else {
                2
            });
            out.extend(seq.to_be_bytes());
            out.extend(
                raw.strip_prefix(prefix)
                    .ok_or_else(|| Error::corruption("invalid SQL merge key"))?,
            );
        }
    }
    Ok(out)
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
        let mut cut = DeltaCut::open(
            self,
            &req.source_branch,
            &req.target_branch,
            pass.restore_cut(),
            !pass.checking(),
        )?;
        let id = req.merge_id.clone().unwrap_or_else(|| {
            let mut hash = blake3::Hasher::new();
            hash.update(req.source_branch.as_bytes());
            hash.update(&cut.meta.created_at_ms.to_be_bytes());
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
        for shard in self.engine.store_router.all_stores() {
            if let Some(prior) = shard.snapshot()?.get_with(&key, decode_merge_progress)? {
                if shard.id() != cut.store.id()
                    || prior.source_branch != req.source_branch
                    || prior.target_branch != req.target_branch
                    || prior.strategy != req.strategy
                    || prior.merge_id != progress.merge_id
                    || prior.merged_at_ms < cut.meta.created_at_ms
                {
                    return Err(Error::conflict("merge_id already bound"));
                }
                if prior.completed {
                    return Ok(report(prior, vec![]));
                }
                progress = prior;
            }
        }
        if !cut.drift.is_empty() {
            return Err(Error::conflict("RdbSchemaDrift"));
        }
        if cut.tables.values().any(|t| t.primary_key_cols.is_empty()) {
            return Err(Error::InvalidArgument("RdbTableWithoutPrimaryKey".into()));
        }

        let prefix = crate::storage::keys::db_row_prefix(cut.main.db_id);
        let mut preflight = req.strategy == MergeStrategy::FailOnConflict;
        let mut fresh = false;
        loop {
            let resume = progress
                .next_cursor
                .as_deref()
                .map(|bytes| decode_cursor(bytes, &prefix))
                .transpose()?;
            let mut phase = resume.as_ref().map_or(Phase::Direct, |c| c.1);
            let original = match phase {
                Phase::Claim(seq) => Some(seq),
                _ => None,
            };
            cut.sync(fresh, original)?;
            fresh = true;
            if phase != Phase::Direct && progress.committed_generation != Some(cut.seq) {
                return Err(Error::conflict("SQL merge cut changed between phases"));
            }
            if resume.as_ref().is_some_and(|c| c.0 != cut.source_revision) {
                return Err(Error::conflict(
                    "SQL merge source changed; start a new merge",
                ));
            }
            let cursor = resume
                .as_ref()
                .filter(|c| c.2.len() > prefix.len())
                .map(|c| cut.cursor_key(&c.2, true))
                .transpose()?;
            let delta =
                cut.scan_rows(self, cursor.as_deref(), Self::MERGE_PAGE_ROWS, None, None)?;
            if pass.checking() || req.strategy == MergeStrategy::FailOnConflict {
                // Check remaining rows once on the first publication cut; later writes
                // still check their current page against concurrent DML.
                let mut found = Vec::new();
                for entry in delta.entries.iter().filter(|e| is_conflict(e)) {
                    match &mut pass {
                        MergePass::Check(record) => record(&entry.key)?,
                        _ => found.push(entry.clone()),
                    }
                }
                if (matches!(pass, MergePass::Check(_)) || (preflight && found.is_empty()))
                    && let Some(after) = delta.next_cursor.as_deref()
                {
                    found = cut
                        .scan_rows(
                            self,
                            Some(after),
                            MAX_BRANCH_DIFF_LIMIT,
                            None,
                            Some(&mut pass),
                        )?
                        .entries;
                }
                if !found.is_empty() {
                    return Ok(report(progress, found));
                }
                preflight = false;
            }
            if pass.checking() {
                return Ok(report(progress, vec![]));
            }
            if resume.is_none() && delta.next_cursor.is_some() && cut.has_unique_indexes {
                phase = Phase::Release(cut.seq);
            }
            let mut next = delta
                .next_cursor
                .as_deref()
                .map(|c| cut.cursor_key(c, false))
                .transpose()?;
            let mut following = phase;
            if next.is_none()
                && let Phase::Release(seq) = phase
            {
                following = Phase::Claim(seq);
                next = Some(prefix.clone());
            }
            progress.next_cursor = next
                .as_deref()
                .map(|raw| encode_cursor(cut.source_revision, following, raw, &prefix))
                .transpose()?;
            progress.completed = progress.next_cursor.is_none();
            progress.merged_at_ms = now_ms();
            check_lease()?;
            self.apply_page(&cut, &delta, &mut progress, phase)?;
            if progress.completed {
                return Ok(report(progress, vec![]));
            }
        }
    }

    fn apply_page(
        &self,
        cut: &DeltaCut,
        delta: &Delta,
        progress: &mut MergeProgress,
        phase: Phase,
    ) -> Result<()> {
        let db = &cut.main;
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
            let mut pending_fks = crate::exec::dml::PendingInboundFkChecks::default();
            for (entry, (oid, row)) in delta.entries.iter().zip(&delta.rows) {
                if entry.main_etag == entry.branch_etag
                    || (progress.strategy == MergeStrategy::PreferMain && is_conflict(entry))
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
                        .stage_merge_row(&session, db, table, pk, op, &mut pending_fks)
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
                    .stage_merge_row(
                        &session,
                        db,
                        table,
                        pk,
                        MergeRow::Claim(values),
                        &mut pending_fks,
                    )
                    .map_err(Error::backend)?;
            }
            self.engine
                .validate_merge_inbound_fks(&session, db, &pending_fks)
                .map_err(Error::backend)?;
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
