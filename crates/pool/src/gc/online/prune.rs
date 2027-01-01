//! Conditional retirement. Every deleted manifest page carries its own durable release.
use super::engine::OnlineGcEngine;
use crate::{
    approval::PublicationCut,
    gc::{
        mark::{self, OnlineMarks},
        native,
    },
};
use contracts::{branch_cow::pins, replication::Configuration};
use model::{DatasetId, Error, OperationId, Result};
use std::collections::BTreeMap;
use volume::{KvGuard, KvOp, Snapshot, journal::approval::ApprovalJournal};

#[derive(Default)]
pub(super) struct Prune {
    pub(super) blocks: u64,
    pub(super) extents: u64,
    pub(super) skipped: u64,
    pub(super) held: BTreeMap<&'static str, u64>,
    pub(super) roots: BTreeMap<&'static str, u64>,
    after: Option<Vec<u8>>,
    pub(super) target: Option<PublicationCut>,
}

impl Prune {
    pub(super) fn catch_up(
        &mut self,
        engine: &OnlineGcEngine,
        source: &Snapshot,
        prior: Option<&PublicationCut>,
        marks: &mut OnlineMarks,
    ) -> Result<()> {
        let Some((runtime, previous)) = engine.runtime.as_ref().zip(prior) else {
            return Ok(());
        };
        let target = runtime.pin_publication()?;
        target.visit_suffix(previous, |_, _| Ok(()))?;
        super::engine::mark_pending(&target, marks)?;
        // Projected edits are fenced by the original stage epoch and pin marker.
        // A shared manifest is held until every alias was retired at the cut.
        if target.snapshot().get(Configuration::KEY)?.as_deref()
            != source.get(Configuration::KEY)?.as_deref()
        {
            return Err(Error::conflict("GC configuration changed"));
        }
        self.target = Some(target);
        Ok(())
    }

    pub(super) fn step(
        &mut self,
        engine: &OnlineGcEngine,
        source: &Snapshot,
        marks: &mut OnlineMarks,
    ) -> Result<bool> {
        let prefix = native::kind_prefix(native::STAGE);
        let page = source.scan_prefix(&prefix, self.after.as_deref(), 1)?;
        let Some((key, value)) = page.entries.first() else {
            return Ok(true);
        };
        let (ds, op) = native::decode_stage(key)?;
        let stage = native::Stage::decode(value)?;
        if stage.kind == native::StageKind::Committed
            && marks.get(&mark::operation(ds, op))?.is_none()
            && !self.retire(engine, source, marks, (ds, op, stage))?
        {
            return Ok(false);
        }
        self.after = Some(key.to_vec());
        Ok(page.next_cursor.is_none())
    }

    fn retire(
        &mut self,
        engine: &OnlineGcEngine,
        source: &Snapshot,
        marks: &mut OnlineMarks,
        (ds, op, stage): (DatasetId, OperationId, native::Stage),
    ) -> Result<bool> {
        let latest = engine
            .runtime
            .as_ref()
            .map(|r| r.pin_publication())
            .transpose()?;
        let current = match (&latest, self.target.as_ref()) {
            (Some(view), Some(previous)) => {
                view.visit_suffix(previous, |_, _| Ok(()))?;
                super::engine::mark_pending(view, marks)?;
                view.snapshot().try_clone()?
            }
            (None, None) => engine.store.snapshot()?,
            _ => return Err(Error::corruption("GC publication identity changed")),
        };
        let body = stage.manifest_id(op);
        let header = native::shared_manifest(ds, body);
        let stage_key = native::stage(ds, op);
        let receipt = stage.receipt(ds, op)?;
        let retired = native::retired(&current, ds, op)?;
        if retired.as_ref().is_some_and(|old| old != &receipt) {
            return Err(Error::corruption("retired owner identity changed"));
        }
        let manifest = native::manifest_prefix(ds, body);
        let limit = engine
            .config
            .max_batch_chunks
            .min(engine.store.limits().max_write_operations.saturating_sub(3))
            .max(1);
        let blocks = current.scan_prefix(&manifest, None, limit)?;
        let shared = current.get(&header)?;
        if retired.is_some() && blocks.entries.is_empty() && shared.is_none() {
            return Ok(true);
        }
        if let Some(raw) = &shared {
            native::SharedManifest::decode(raw)?.check_stage(&stage)?;
        }

        if source.is_pin_revoked()
            || current.get(Configuration::KEY)?.as_deref()
                != source.get(Configuration::KEY)?.as_deref()
        {
            return Err(Error::conflict("GC publication changed"));
        }
        if shared.as_deref() != source.get(&header)?.as_deref() {
            self.skipped += 1;
            return Ok(true);
        }
        // A pin published after catch-up can retain a whole generation without
        // referring to this particular operation by name.
        let pins = crate::roots::PinBounds::read(&current)?;
        let pinned = if let Some((_, raw)) = blocks.entries.first()
            && let Some(bound) = pins.max_generation()
        {
            let generation = native::Block::decode(raw)?.store_generation;
            (generation <= bound).then(|| pins.attribute(generation).reason())
        } else {
            None
        };
        let reason = if pinned.is_some() {
            pinned
        } else if marks.get(&mark::operation(ds, op))?.is_some() {
            Some("pending")
        } else if engine
            .store
            .min_active_reader_gen()
            .is_some_and(|g| g < source.generation())
        {
            Some("reader")
        } else if engine.blob.is_none() {
            Some("missing_blob")
        } else if engine
            .runtime
            .as_ref()
            .is_some_and(|r| r.last_order() > r.projected_order())
        {
            Some("projection_lag")
        } else {
            None
        };
        if let Some(reason) = reason {
            let held = self.held.entry(reason).or_default();
            for (_, raw) in &blocks.entries {
                for ptr in native::Block::decode(raw)?.ptrs {
                    *held = held.saturating_add(u64::from(ptr.stored_len));
                }
            }
            return Ok(true);
        }
        let keep_body = marks.get(&mark::manifest(ds, body))?.is_some();
        if keep_body && retired.is_some() {
            return Ok(true);
        }
        let retired_key = native::retired_key(ds, op);
        let encoded = native::encode_retired(&receipt);
        if retired.is_none() {
            if engine.runtime.as_ref().is_some_and(|r| r.is_follower()) {
                return Ok(true);
            }
            let pinned = source.get(pins::LAST_MADE)?;

            let bytes = stage.encode();
            let guards = [
                KvGuard::Equal(&stage_key, &bytes),
                KvGuard::Absent(&retired_key),
                pinned
                    .as_deref()
                    .map_or(KvGuard::Absent(pins::LAST_MADE), |v| {
                        KvGuard::Equal(pins::LAST_MADE, v)
                    }),
            ];
            let ops = [KvOp::Put(&retired_key, &encoded)];
            let applied = match &engine.runtime {
                Some(runtime) => {
                    let published = {
                        let _permit = runtime.decision_permit()?;
                        if engine.store.get(Configuration::KEY)?.as_deref()
                            != source.get(Configuration::KEY)?.as_deref()
                        {
                            return Err(Error::conflict("GC membership changed"));
                        }
                        runtime.publish_roots(&guards, &ops)
                    };
                    match published {
                        // Decisions fill the window until a checkpoint folds
                        // them. Make room and keep the cursor on this owner.
                        Err(error) if ApprovalJournal::needs_checkpoint(&error) => {
                            drop(latest);
                            runtime.checkpoint(runtime.checkpoint_batch_limit())?;
                            return Ok(false);
                        }
                        published => published?,
                    }
                }
                None => engine
                    .store
                    .commit_kv_ops_checked_with_generation(
                        &guards,
                        &ops,
                        engine.config.tx_wait_timeout,
                    )?
                    .is_some(),
            };
            self.skipped += u64::from(!applied);
            return Ok(!applied || keep_body);
        }
        let mut tx = engine
            .store
            .begin_write_wait(engine.config.tx_wait_timeout)?;
        if source.is_pin_revoked()
            || tx.get(Configuration::KEY)?.as_deref() != source.get(Configuration::KEY)?.as_deref()
            || tx.get(pins::LAST_MADE)?.as_deref() != current.get(pins::LAST_MADE)?.as_deref()
            || tx.get(&retired_key)?.as_deref() != Some(encoded.as_slice())
            || tx.get(&stage_key)?.as_deref() != Some(stage.encode().as_slice())
            || tx.get(&header)?.as_deref() != shared.as_deref()
        {
            tx.abort()?;
            self.skipped += 1;
            return Ok(true);
        }
        let mut released = Vec::new();
        for (key, raw) in &blocks.entries {
            if tx.get(key)?.as_deref() != Some(raw.as_slice()) {
                tx.abort()?;
                self.skipped += 1;
                return Ok(true);
            }
            released.extend(native::Block::decode(raw)?.ptrs);
            tx.delete(key)?;
        }
        if let Some((first, _)) = blocks.entries.first()
            && let Some((key, value)) = contracts::slab::release_intent::build_release_intent_entry(
                b"pool-gc-prune",
                first,
                &released,
            )?
        {
            tx.put(&key, &value)?;
        }
        if blocks.next_cursor.is_none() && shared.is_some() {
            tx.delete(&header)?;
        }
        tx.commit()?;
        self.blocks += blocks.entries.len() as u64;
        self.extents += released.len() as u64;
        Ok(blocks.next_cursor.is_none())
    }
}
