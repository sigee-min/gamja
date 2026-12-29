//! Retirement is an ordered, guarded decision of the primary. Removing what a
//! retired operation held is local, after this member has projected it.

use super::{MAX_CHECKPOINT_SETTLE_ROUNDS, MAX_PRUNE_CAS_RETRIES, engine::OnlineGcEngine};
use crate::gc::{
    Stats,
    mark::{self, OnlineMarks},
    native,
};
use contracts::branch_cow::pins;
use model::{DatasetId, Error, OperationId, Result};
use std::collections::{BTreeMap, BTreeSet};
use volume::{KvGuard, KvOp, Snapshot};

#[derive(Default)]
pub(super) struct PruneStats {
    pub(super) gc: Stats,
    pub(super) cas_skipped: u64,
}

enum DeleteTarget {
    SharedManifest(Vec<u8>),
    ManifestBlock(Vec<u8>),
}

impl DeleteTarget {
    fn key(&self) -> &[u8] {
        match self {
            Self::SharedManifest(key) | Self::ManifestBlock(key) => key,
        }
    }
}

/// Return `true` when `stage` is a dead committed operation that has not yet been retired.
fn is_dead_committed_stage(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    dataset: DatasetId,
    operation: OperationId,
    stage: &native::Stage,
) -> Result<bool> {
    Ok(stage.kind == native::StageKind::Committed
        && marks.get(&mark::operation(dataset, operation))?.is_none()
        && native::retired(source, dataset, operation)?.is_none())
}

/// Return `true` when the independent `SHARED_MANIFEST` header for `body` is marked live.
fn shared_manifest_is_live(
    marks: &mut OnlineMarks,
    dataset: DatasetId,
    body: native::ManifestId,
) -> Result<bool> {
    Ok(marks.get(&mark::manifest(dataset, body))?.is_some())
}

/// Retire dead stages, then remove the manifests of bodies that every stage has
/// left, releasing their slab extents after commit.
pub(super) fn prune_dead_metadata(
    engine: &OnlineGcEngine,
    snap_mark: &Snapshot,
    marks: &mut OnlineMarks,
    check: &dyn Fn() -> Result<()>,
) -> Result<PruneStats> {
    let mut stats = PruneStats::default();

    if let Some(runtime) = &engine.runtime {
        let batch_limit = runtime.checkpoint_batch_limit();
        for _ in 0..MAX_CHECKPOINT_SETTLE_ROUNDS {
            check()?;
            if runtime.pending_status()?.total == 0 {
                break;
            }
            match runtime.try_checkpoint(batch_limit) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(Error::ResourceExhausted(_)) => break,
                Err(err) => return Err(err),
            }
        }
        if runtime.pending_status()?.total > 0 {
            return Ok(stats);
        }
    }

    // A follower only projects retirements; it proposes none.
    if !engine.runtime.as_ref().is_some_and(|r| r.is_follower()) {
        retire_dead_stages(engine, snap_mark, marks, check, &mut stats)?;
    }
    remove_retired_bodies(engine, marks, check, &mut stats)?;
    Ok(stats)
}

fn batch_operations(engine: &OnlineGcEngine) -> usize {
    (engine.store.limits().max_write_operations / 2)
        .saturating_sub(1)
        .max(2)
}

fn retire_dead_stages(
    engine: &OnlineGcEngine,
    snap_mark: &Snapshot,
    marks: &mut OnlineMarks,
    check: &dyn Fn() -> Result<()>,
    stats: &mut PruneStats,
) -> Result<()> {
    let limit = engine.config.max_batch_chunks.min(batch_operations(engine));
    let stage_prefix = native::kind_prefix(native::STAGE);
    let pinned = snap_mark.get(pins::LAST_MADE)?;
    let pinned = pinned.as_deref();
    let mut dead: Vec<(DatasetId, OperationId, native::Stage)> = Vec::new();
    let mut export = snap_mark.try_clone()?.export(Some(&stage_prefix))?;
    while let Some(row) = export.next_row()? {
        check()?;
        if !row.key().starts_with(&stage_prefix) {
            break;
        }
        let (dataset, op) = native::decode_stage(row.key())?;
        let stage = native::Stage::decode(row.value())?;
        if !is_dead_committed_stage(snap_mark, marks, dataset, op, &stage)? {
            continue;
        }
        dead.push((dataset, op, stage));
        if dead.len() >= limit {
            retire_batch(engine, snap_mark, pinned, &dead, stats)?;
            dead.clear();
        }
    }
    drop(export);
    if !dead.is_empty() {
        retire_batch(engine, snap_mark, pinned, &dead, stats)?;
    }
    Ok(())
}

/// Write the retirement records in one decision, guarded by what the mark saw:
/// a new name or clone rewrites its source stage, a new pin the pin marker.
fn retire_batch(
    engine: &OnlineGcEngine,
    snap_mark: &Snapshot,
    pinned: Option<&[u8]>,
    batch: &[(DatasetId, OperationId, native::Stage)],
    stats: &mut PruneStats,
) -> Result<()> {
    for _ in 0..MAX_PRUNE_CAS_RETRIES {
        let snap_check = engine.store.snapshot()?;
        let resurrected = collect_resurrected_operations(snap_mark, &snap_check, batch)?;
        let mut rows = Vec::with_capacity(batch.len());
        for (dataset, op, stage) in batch {
            if resurrected.contains(&(*dataset, *op))
                || native::retired(&snap_check, *dataset, *op)?.is_some()
            {
                continue;
            }
            rows.push((
                native::stage(*dataset, *op),
                stage.encode(),
                native::retired_key(*dataset, *op),
                native::encode_retired(&stage.receipt(*dataset, *op)?),
            ));
        }
        let mut guards = Vec::with_capacity(2 * rows.len() + 1);
        guards.push(match pinned {
            Some(value) => KvGuard::Equal(pins::LAST_MADE, value),
            None => KvGuard::Absent(pins::LAST_MADE),
        });
        let mut ops = Vec::with_capacity(rows.len());
        for (stage_key, stage, retired_key, retired) in &rows {
            guards.push(KvGuard::Equal(stage_key, stage));
            guards.push(KvGuard::Absent(retired_key));
            ops.push(KvOp::Put(retired_key, retired));
        }
        let applied = rows.is_empty()
            || match &engine.runtime {
                Some(runtime) => runtime.publish_roots(&guards, &ops)?,
                None => engine
                    .store
                    .commit_kv_ops_checked_with_generation(
                        &guards,
                        &ops,
                        engine.config.tx_wait_timeout,
                    )?
                    .is_some(),
            };
        if applied {
            stats.cas_skipped += (batch.len() - rows.len()) as u64;
            for _ in &rows {
                stats.gc.record_retired_operation()?;
            }
            return Ok(());
        }
    }
    stats.cas_skipped += batch.len() as u64;
    Ok(())
}

/// The bodies of retired operations that still have rows and that no other
/// stage keeps. A retired operation gains no root and no alias, so a body
/// listed here stays unreachable.
fn removable_bodies(
    snap: &Snapshot,
    marks: &mut OnlineMarks,
    check: &dyn Fn() -> Result<()>,
) -> Result<BTreeMap<(DatasetId, OperationId), bool>> {
    let stage_prefix = native::kind_prefix(native::STAGE);
    let mut bodies = BTreeMap::new();
    let mut export = snap.try_clone()?.export(Some(&stage_prefix))?;
    while let Some(row) = export.next_row()? {
        check()?;
        if !row.key().starts_with(&stage_prefix) {
            break;
        }
        let (dataset, op) = native::decode_stage(row.key())?;
        if native::retired(snap, dataset, op)?.is_none() {
            continue;
        }
        let stage = native::Stage::decode(row.value())?;
        let body = stage.manifest_id(op);
        // A canonical body gains a `SharedManifest` header when it is first
        // cloned while its own stage keeps `shared = None`.
        let has_header =
            stage.shared.is_some() || snap.get(&native::shared_manifest(dataset, body))?.is_some();
        let prefix = native::manifest_prefix(dataset, body);
        let has_blocks = snap
            .try_clone()?
            .export(Some(&prefix))?
            .next_row()?
            .is_some_and(|row| row.key().starts_with(&prefix));
        if (has_header || has_blocks) && !shared_manifest_is_live(marks, dataset, body)? {
            bodies.insert((dataset, OperationId(body.0)), has_header);
        }
    }
    drop(export);
    if bodies.values().any(|has_header| *has_header) {
        let mut export = snap.try_clone()?.export(Some(&stage_prefix))?;
        while let Some(row) = export.next_row()? {
            check()?;
            if !row.key().starts_with(&stage_prefix) {
                break;
            }
            let (dataset, op) = native::decode_stage(row.key())?;
            if native::retired(snap, dataset, op)?.is_none() {
                let body = native::Stage::decode(row.value())?.manifest_id(op);
                bodies.remove(&(dataset, OperationId(body.0)));
            }
        }
    }
    Ok(bodies)
}

fn remove_retired_bodies(
    engine: &OnlineGcEngine,
    marks: &mut OnlineMarks,
    check: &dyn Fn() -> Result<()>,
    stats: &mut PruneStats,
) -> Result<()> {
    let snap_listed = engine.store.snapshot()?;
    let mut remaining: Vec<((DatasetId, OperationId), bool)> =
        removable_bodies(&snap_listed, marks, check)?
            .into_iter()
            .collect();
    let max_ops = batch_operations(engine);

    while !remaining.is_empty() {
        let mut next_remaining_start = None;

        for _ in 0..MAX_PRUNE_CAS_RETRIES {
            check()?;
            let snap_check = engine.store.snapshot()?;
            let g_check = snap_check.generation();
            let changed = collect_resurrected_operations(&snap_listed, &snap_check, &[])?;
            let mut keys_to_delete = Vec::new();
            let mut released_extents = Vec::new();
            let mut done_through = 0usize;

            for (idx, &((dataset, body), has_header)) in remaining.iter().enumerate() {
                if changed.contains(&(dataset, body)) {
                    stats.cas_skipped += 1;
                    done_through = idx + 1;
                    continue;
                }
                if keys_to_delete.len() >= max_ops {
                    break;
                }
                let id = native::ManifestId(body.0);
                let prefix = native::manifest_prefix(dataset, id);
                let mut export = snap_check.try_clone()?.export(Some(&prefix))?;
                let mut body_complete = true;
                while let Some(row) = export.next_row()? {
                    if !row.key().starts_with(&prefix) {
                        break;
                    }
                    if keys_to_delete.len() + 1 + usize::from(has_header) > max_ops
                        && !keys_to_delete.is_empty()
                    {
                        body_complete = false;
                        break;
                    }
                    let block = native::Block::decode(row.value())?;
                    released_extents.extend(block.ptrs);
                    keys_to_delete.push(DeleteTarget::ManifestBlock(row.key().to_vec()));
                }
                drop(export);

                // The header stays until the batch that removes the last block.
                if !body_complete {
                    break;
                }
                if has_header {
                    keys_to_delete.push(DeleteTarget::SharedManifest(
                        native::shared_manifest(dataset, id).to_vec(),
                    ));
                }
                done_through = idx + 1;
            }
            drop(snap_check);

            if keys_to_delete.is_empty() {
                next_remaining_start = Some(done_through);
                break;
            }
            let mut tx = engine
                .store
                .begin_write_wait(engine.config.tx_wait_timeout)?;
            if tx.generation() != g_check {
                tx.abort()?;
                continue;
            }
            for target in &keys_to_delete {
                tx.delete(target.key())?;
            }
            if engine.blob.is_some()
                && !released_extents.is_empty()
                && let Some(first_key) = keys_to_delete.first().map(DeleteTarget::key)
                && let Some((intent_key, intent_val)) =
                    contracts::slab::release_intent::build_release_intent_entry(
                        b"pool-gc-prune",
                        first_key,
                        &released_extents,
                    )?
            {
                tx.put(&intent_key, &intent_val)?;
            }
            tx.commit()?;
            if let Some(blob) = &engine.blob {
                let _ = crate::gc::drain_slab_release_intents(&engine.store, blob.slab().as_ref())?;
            }
            stats
                .gc
                .record_released_slab_extents(released_extents.len() as u64)?;
            for target in &keys_to_delete {
                match target {
                    DeleteTarget::SharedManifest(_) => stats.gc.record_pruned_shared_manifest()?,
                    DeleteTarget::ManifestBlock(_) => stats.gc.record_pruned_manifest_block()?,
                }
            }
            next_remaining_start = Some(done_through);
            break;
        }

        let Some(done) = next_remaining_start else {
            stats.cas_skipped += remaining.len() as u64;
            return Ok(());
        };
        remaining.drain(..done);
    }
    Ok(())
}

/// Detect any stage/body from `batch` that was touched or cloned between `snap_mark` and `snap_check`.
fn collect_resurrected_operations(
    snap_mark: &Snapshot,
    snap_check: &Snapshot,
    batch: &[(DatasetId, OperationId, native::Stage)],
) -> Result<BTreeSet<(DatasetId, OperationId)>> {
    let mut resurrected = BTreeSet::new();
    if snap_check.generation() == snap_mark.generation() {
        return Ok(resurrected);
    }
    let stage_prefix = native::kind_prefix(native::STAGE);
    snap_check.visit_prefix_changes(snap_mark, &stage_prefix, |key, value| {
        if let Some(bytes) = value {
            let (dataset, op) = native::decode_stage(key)?;
            let stage = native::Stage::decode(bytes)?;
            resurrected.insert((dataset, op));
            if let Some(shared) = stage.shared {
                resurrected.insert((dataset, OperationId(shared.0)));
            }
        }
        Ok(())
    })?;
    let shared_prefix = native::kind_prefix(native::SHARED_MANIFEST);
    snap_check.visit_prefix_changes(snap_mark, &shared_prefix, |key, _| {
        let (dataset, id) = native::decode_shared_manifest_key(key)?;
        resurrected.insert((dataset, OperationId(id.0)));
        Ok(())
    })?;
    for (dataset, op, stage) in batch {
        if let Some(cur_bytes) = snap_check.get(&native::stage(*dataset, *op))? {
            if cur_bytes.as_ref() != stage.encode().as_ref() {
                resurrected.insert((*dataset, *op));
            }
        } else {
            resurrected.insert((*dataset, *op));
        }
    }
    Ok(resurrected)
}
