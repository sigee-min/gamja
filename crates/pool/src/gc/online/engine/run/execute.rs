//! Phase 1 mark, Phase 2 pruning/compaction, and Phase 3 epoch-deferred reclamation execution.

use super::{CompactionSummary, ReclaimSummary};
use crate::gc::{
    mark::{self, OnlineMarks},
    native,
    online::{
        engine::OnlineGcEngine,
        plan::{Verification, reference},
        prune::Prune,
    },
    trace,
};
use model::{Error, Result};
use std::sync::atomic::Ordering;
use volume::tree::Tree;

use crate::approval::PublicationCut;
use std::time::Instant;

pub(in crate::gc::online::engine) struct Pass {
    pub(super) snapshot: volume::Snapshot,
    pub(super) cut: Option<PublicationCut>,
    pub(super) prune: Prune,
    term: Option<u64>,
    ttl: std::time::Duration,
    started: Instant,
    phase: Phase,
}

enum Phase {
    Survey(volume::Export, trace::Survey),
    Initialize(OnlineMarks, u64),
    Tree(OnlineMarks, volume::tree::PageCursor),
    Roots(OnlineMarks, crate::roots::ReceiptCursor),
    Stages(OnlineMarks, volume::Export),
    Prune(OnlineMarks),
    Verify(OnlineMarks, Box<Verification>),
    Verified(Box<Verification>),
    Ready,
}

impl Pass {
    pub(super) fn begin(engine: &OnlineGcEngine) -> Result<Self> {
        let term = engine.runtime.as_ref().map(|r| r.last_term());
        let cut = engine
            .runtime
            .as_ref()
            .map(|r| r.pin_publication())
            .transpose()?;
        let snapshot = match &cut {
            Some(view) => view.snapshot().try_clone()?,
            None => engine.store.snapshot()?,
        };
        let rows = snapshot.try_clone()?.export(None)?;
        Ok(Self {
            snapshot,
            cut,
            prune: Prune::default(),
            term,
            ttl: if engine.snapshot().disk_usage_pct >= volume::HIGH_PRESSURE_DISK_USAGE_PCT {
                engine.config.high_pressure_pin_ttl
            } else {
                engine.config.snapshot_pin_ttl
            },
            started: Instant::now(),
            phase: Phase::Survey(rows, trace::Survey::default()),
        })
    }

    pub(super) fn validate(&self, engine: &OnlineGcEngine) -> Result<()> {
        if self.snapshot.is_pin_revoked()
            || engine
                .store
                .get(contracts::replication::Configuration::KEY)?
                .as_deref()
                != self
                    .snapshot
                    .get(contracts::replication::Configuration::KEY)?
                    .as_deref()
            || self.started.elapsed() >= self.ttl
            || engine.runtime.as_ref().map(|r| r.last_term()) != self.term
            || engine.store.is_draining()
            || engine.store.is_fenced()
            || engine.stop.load(Ordering::Acquire)
        {
            return Err(Error::Conflict("GC publication view expired".into()));
        }
        if let Some(runtime) = &engine.runtime {
            runtime.require_healthy()?;
        }
        Ok(())
    }

    pub(super) fn finish(self) -> (Prune, Box<Verification>) {
        let Phase::Verified(plan) = self.phase else {
            unreachable!()
        };
        (self.prune, plan)
    }

    pub(super) fn mark(
        &mut self,
        engine: &OnlineGcEngine,
        deadline: Instant,
        dry_run: bool,
    ) -> Result<Option<OnlineMarks>> {
        self.validate(engine)?;
        let prefix = native::kind_prefix(native::STAGE);
        let mut allowance = deadline
            .saturating_duration_since(Instant::now())
            .as_nanos()
            .saturating_mul(u128::from(engine.config.max_bytes_per_sec))
            / 1_000_000_000;
        let mut bytes = 0usize;
        let mut chunks = 0usize;
        loop {
            let snap = &self.snapshot;
            match &mut self.phase {
                Phase::Survey(rows, survey) => {
                    if let Some(row) = rows.next_row()? {
                        survey.observe(row.key())?;
                        bytes += row.key().len() + row.value().len();
                    } else {
                        let segments = snap
                            .space_stats()?
                            .allocated_extent_bytes
                            .div_ceil(volume::SEGMENT_BYTES);
                        let pages = OnlineMarks::pages_for(
                            survey.mark_bound(segments.saturating_add(128))?,
                        )?;
                        if pages > engine.config.max_mark_pages {
                            return Err(Error::ResourceExhausted(
                                "online GC exact mark scratch limit exceeded".into(),
                            ));
                        }
                        self.phase = Phase::Initialize(
                            OnlineMarks::create(
                                &engine.store,
                                pages,
                                engine.config.max_probes,
                                engine.config.scratch_dir.as_deref(),
                            )?,
                            0,
                        );
                    }
                }
                Phase::Initialize(marks, ordinal) => {
                    if marks.initialize(*ordinal)? {
                        *ordinal += 1;
                        bytes += volume::PAGE_BYTES;
                    } else {
                        let Phase::Initialize(marks, _) =
                            std::mem::replace(&mut self.phase, Phase::Ready)
                        else {
                            unreachable!()
                        };
                        self.phase = Phase::Tree(marks, Tree::new(snap.root()).page_cursor());
                    }
                }
                Phase::Tree(marks, cursor) => {
                    let done =
                        cursor.visit_batch(snap, std::num::NonZeroUsize::MIN, true, |item| {
                            if let Some(address) = reference(item)? {
                                marks.insert(&mark::segment(address), 1)?;
                                bytes += volume::PAGE_BYTES;
                            }
                            Ok(())
                        })?;
                    if done {
                        let Phase::Tree(marks, _) =
                            std::mem::replace(&mut self.phase, Phase::Ready)
                        else {
                            unreachable!()
                        };
                        self.phase = Phase::Roots(marks, Default::default());
                    }
                }
                Phase::Roots(marks, cursor) => {
                    if cursor.step(snap, &mut |domain, root| {
                        *self.prune.roots.entry(domain).or_default() += 1;
                        if engine.stop.load(Ordering::Acquire) || snap.is_pin_revoked() {
                            return Err(Error::conflict("GC root view revoked"));
                        }
                        trace::mark_root_receipt(snap, marks, root)
                    })? {
                        let Phase::Roots(mut marks, _) =
                            std::mem::replace(&mut self.phase, Phase::Ready)
                        else {
                            unreachable!()
                        };
                        if let Some(view) = &self.cut {
                            mark_pending(view, &mut marks)?;
                        }
                        self.phase = Phase::Stages(marks, snap.try_clone()?.export(Some(&prefix))?);
                    }
                }
                Phase::Stages(marks, rows) => {
                    if let Some(row) = rows.next_row()?
                        && row.key().starts_with(&prefix)
                    {
                        trace::mark_stage(snap, marks, row.key(), row.value())?;
                        bytes += row.key().len() + row.value().len();
                    } else {
                        let Phase::Stages(mut marks, _) =
                            std::mem::replace(&mut self.phase, Phase::Ready)
                        else {
                            unreachable!()
                        };
                        if dry_run {
                            return Ok(Some(marks));
                        }
                        self.prune
                            .catch_up(engine, snap, self.cut.as_ref(), &mut marks)?;
                        self.phase = Phase::Prune(marks);
                    }
                }
                Phase::Prune(marks) => {
                    if self.prune.step(engine, snap, marks)? {
                        let Phase::Prune(marks) = std::mem::replace(&mut self.phase, Phase::Ready)
                        else {
                            unreachable!()
                        };
                        // Its view would hold back the segments retired below.
                        self.prune.target = None;
                        let next = engine.state.lock().segments;
                        self.phase = Phase::Verify(
                            marks,
                            Box::new(Verification::begin(
                                engine.store.snapshot()?,
                                snap.generation(),
                                next,
                                engine.config.max_segments_per_run,
                            )?),
                        );
                    }
                }
                Phase::Verify(_, plan) => {
                    bytes += volume::PAGE_BYTES;
                    if plan.step()? {
                        let Phase::Verify(marks, plan) =
                            std::mem::replace(&mut self.phase, Phase::Ready)
                        else {
                            unreachable!()
                        };
                        self.phase = Phase::Verified(plan);
                        return Ok(Some(marks));
                    }
                }
                Phase::Verified(_) | Phase::Ready => unreachable!(),
            }
            chunks += 1;
            if bytes as u128 >= allowance && !dry_run {
                return Ok(None);
            }
            if chunks >= engine.config.max_batch_chunks || bytes >= engine.config.max_batch_bytes {
                self.validate(engine)?;
                allowance = allowance.saturating_sub(bytes as u128);
                chunks = 0;
                bytes = 0;
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
        }
    }
}

pub(in crate::gc::online) fn mark_pending(
    view: &PublicationCut,
    marks: &mut OnlineMarks,
) -> Result<()> {
    view.visit_pending(|_, receipt, attempt, ptrs| {
        for ptr in ptrs {
            ptr.validate()?;
        }
        let ds = receipt.dataset_id;
        marks.insert(&mark::operation(ds, receipt.operation_id), 1)?;
        if let Some(op) = attempt {
            marks.insert(&mark::operation(ds, op), 1)?;
            if let Some(raw) = view.snapshot().get(&native::stage(ds, op))? {
                let stage = native::Stage::decode(&raw)?;
                marks.insert(&mark::manifest(ds, stage.manifest_id(op)), 1)?;
            }
        }
        Ok(())
    })
}

impl OnlineGcEngine {
    /// A parked pass whose roots are marked, so its candidates are fixed.
    #[cfg(test)]
    pub(in crate::gc::online) fn parked_after_roots(&self) -> bool {
        let state = self.state.lock();
        matches!(
            state.pass.as_ref().map(|pass| &pass.phase),
            Some(Phase::Stages(..))
        )
    }

    /// Releases and compaction read the slab index, not the mark: both go on
    /// page by page until the tick ends, and always take at least one page.
    pub(super) fn run_compaction_phase(
        &self,
        prune_stats: Prune,
        deadline: Instant,
    ) -> Result<CompactionSummary> {
        let mut summary = CompactionSummary {
            pruned_manifest_blocks: prune_stats.blocks,
            released_slab_extents: prune_stats.extents,
            cas_skipped: prune_stats.skipped,
            held: prune_stats.held,
            roots: prune_stats.roots,
            ..CompactionSummary::default()
        };

        drop(prune_stats.target); // Release the catch-up view before checking the reader floor.
        if let Some(blob) = &self.blob {
            let mut releases = std::mem::take(&mut self.state.lock().releases);
            let settled = loop {
                match releases.settle(&self.store, blob.slab().as_ref()) {
                    Ok((true, _)) if Instant::now() < deadline => {}
                    settled => break settled,
                }
            };
            self.state.lock().releases = releases;
            let (_, held) = settled?;
            if held > 0 {
                summary.held.insert("reader_intent", held);
            }
            let Some(fabric) = blob.fabric() else {
                return Ok(summary);
            };
            let mut slab = self.state.lock().slab;
            let compacted = loop {
                let page = fabric.compact_page(
                    &mut slab,
                    self.config.max_segments_per_run,
                    &mut summary.held,
                );
                let (report, shared) = match page {
                    Ok(page) => page,
                    Err(error) => break Err(error),
                };
                summary.partial_dead_bytes = summary.partial_dead_bytes.saturating_add(shared);
                summary.compacted_slabs += report.compacted_slabs as u64;
                summary.relocated_extents += report.relocated_extents as u64;
                summary.slab_reclaimed_bytes += report.reclaimed_bytes;
                // The cursor is back at the start: every slab was seen once.
                if slab == Default::default()
                    || Instant::now() >= deadline
                    || self.stop.load(Ordering::Acquire)
                {
                    break Ok(());
                }
            };
            self.state.lock().slab = slab;
            summary.unsized_slabs = fabric.unsized_slabs();
            compacted?;
        }
        Ok(summary)
    }

    pub(super) fn reclaim_unreachable_segments(
        &self,
        plan: Box<Verification>,
    ) -> Result<ReclaimSummary> {
        if plan.view.is_pin_revoked() {
            return Err(Error::conflict("segment verification expired"));
        }
        let generation = plan.view.generation();
        let retained_segments = plan.inspected - plan.candidates.len() as u64;
        let unreachable: Vec<_> = plan.candidates.into_iter().collect();
        let newly_retired = self
            .store
            .retire_closed_segments(&unreachable, generation)?;
        self.state.lock().segments = plan.next;
        drop(plan.view);
        let reclaimed = self
            .store
            .reclaim_eligible_segments_wait(self.config.tx_wait_timeout)?;
        Ok(ReclaimSummary {
            newly_retired,
            retained_segments,
            reclaimed_segments: reclaimed.reclaimed_segments,
            reclaimed_bytes: reclaimed.reclaimed_bytes,
            final_gen: self.store.generation()?,
            expired_pins: 0,
        })
    }
}
