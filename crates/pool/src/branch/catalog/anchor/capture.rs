//! Pin a shard while sampling, then atomically replace that reservation with the immutable cut.

use super::{
    AnchorPhase, BranchStore, ShardSnapshotAnchor, read_main_last_write_gen_snap, validate_stack_id,
};
use crate::branch::{
    catalog::history_pins::{release_pins, stage_pins},
    commit::{OwnedKvOp, commit_branch_ops, lock_catalog},
};
use branch::{codec::State, keys, view::resolve_as_of_snapshot};
use contracts::{branch::AsOfPoint, branch_cow::pins::HistoryPinKind};
use model::{DatasetId, Error, Result};

use contracts::branch_stack::StackShardCut;

struct Capture<'a> {
    published: Option<&'a StackShardCut>,
    as_of: AsOfPoint,
    timestamp_ms: Option<u64>,
    lease_epoch: u64,
    phase: AnchorPhase,
}

impl BranchStore {
    /// Establish (or idempotently load) an immutable shard snapshot cut for `stack_id`, pinned
    /// by a real `\x82branch_pin/<gen>/stk/<stack_id>/_anchor` entry so GC retains historical
    /// receipts and COW history captures concurrent `main` writes immediately.
    ///
    /// Recovery or lease takeover (`lease_epoch > existing.lease_epoch`) preserves the exact
    /// persisted `(base_generation, base_timestamp_ms)` and never substitutes a later generation.
    pub fn anchor_snapshot_cut(
        &self,
        stack_id: &str,
        as_of: AsOfPoint,
        cut_timestamp_ms: Option<u64>,
        lease_epoch: u64,
    ) -> Result<ShardSnapshotAnchor> {
        self.anchor_snapshot_cut_for_datasets(
            stack_id,
            as_of,
            cut_timestamp_ms,
            lease_epoch,
            &[],
            true,
        )
    }

    /// Anchor the cut via a separate PIT saga pin for each dataset on this shard.
    pub fn anchor_snapshot_cut_for_datasets(
        &self,
        stack_id: &str,
        as_of: AsOfPoint,
        cut_timestamp_ms: Option<u64>,
        lease_epoch: u64,
        datasets: &[DatasetId],
        pin_non_dataset_members: bool,
    ) -> Result<ShardSnapshotAnchor> {
        self.capture_stack_cut(
            stack_id,
            Capture {
                published: None,
                as_of,
                timestamp_ms: cut_timestamp_ms,
                lease_epoch,
                phase: AnchorPhase::Active,
            },
            datasets,
            pin_non_dataset_members,
        )
    }

    /// Activate an exact published cut. The new holder fences the original
    /// sampler without changing the epoch covered by its proof.
    pub fn activate_stack_cut(
        &self,
        stack_id: &str,
        cut: &StackShardCut,
        lease_epoch: u64,
        datasets: &[DatasetId],
        pin_non_dataset_members: bool,
    ) -> Result<ShardSnapshotAnchor> {
        self.capture_stack_cut(
            stack_id,
            Capture {
                published: Some(cut),
                as_of: if cut.latest {
                    AsOfPoint::Generation(cut.base_generation)
                } else {
                    AsOfPoint::TimestampMs(cut.base_timestamp_ms)
                },
                timestamp_ms: Some(cut.base_timestamp_ms),
                lease_epoch,
                phase: AnchorPhase::Active,
            },
            datasets,
            pin_non_dataset_members,
        )
    }

    /// Hold pre-images while the coordinator samples a consistent cut across shards.
    pub fn reserve_stack_cut(
        &self,
        stack_id: &str,
        lease_epoch: u64,
        datasets: &[DatasetId],
        pin_non_dataset_members: bool,
    ) -> Result<()> {
        self.capture_stack_cut(
            stack_id,
            Capture {
                published: None,
                as_of: AsOfPoint::Latest,
                timestamp_ms: None,
                lease_epoch,
                phase: AnchorPhase::Sampling,
            },
            datasets,
            pin_non_dataset_members,
        )?;
        self.settle_pending_before_snapshot()
    }

    fn capture_stack_cut(
        &self,
        stack_id: &str,
        capture: Capture<'_>,
        datasets: &[DatasetId],
        pin_non_dataset_members: bool,
    ) -> Result<ShardSnapshotAnchor> {
        let Capture {
            published,
            as_of,
            timestamp_ms,
            lease_epoch,
            phase,
        } = capture;
        let anchor_branch_id = validate_stack_id(stack_id)?;
        if lease_epoch == 0 {
            return Err(Error::InvalidArgument(
                "stack lease_epoch must be >= 1".into(),
            ));
        }

        if as_of == AsOfPoint::Latest {
            self.settle_pending_before_snapshot()?;
        }

        let now_ms = timestamp_ms.unwrap_or_else(|| self.now_ms());
        let _catalog_guard = lock_catalog();
        let _frontier = self.pin_cache.exclusive_frontier();
        let snap = self.store.snapshot()?;
        let anchor_key = keys::branch_anchor_key(stack_id);

        let existing = snap.get_with(&anchor_key, ShardSnapshotAnchor::decode)?;
        if let Some(cut) = published {
            if cut.latest {
                self.verify_cut(&snap, stack_id, cut, lease_epoch, existing)?;
            } else if cut.proof.is_some()
                || existing.is_some_and(|a| a.phase == AnchorPhase::Sampling)
                || snap.get(&super::frontier::proof_key(stack_id))?.is_some()
            {
                return Err(Error::Conflict("invalid timestamp cut".into()));
            }
        } else if phase == AnchorPhase::Active
            && (existing.is_some_and(|a| a.phase == AnchorPhase::Sampling)
                || snap.get(&super::frontier::proof_key(stack_id))?.is_some())
        {
            return Err(Error::Conflict(
                "sampled stack cut requires a published proof".into(),
            ));
        }
        if let Some(existing) = existing {
            if (existing.phase == AnchorPhase::Active && phase == AnchorPhase::Sampling)
                || published.is_some_and(|cut| {
                    existing.phase == AnchorPhase::Active
                        && (existing.base_generation != cut.base_generation
                            || existing.base_timestamp_ms != cut.base_timestamp_ms)
                })
            {
                return Err(Error::Conflict("immutable stack cut mismatch".into()));
            }
            if lease_epoch < existing.lease_epoch
                || !matches!(existing.phase, AnchorPhase::Sampling | AnchorPhase::Active)
            {
                return Err(Error::Conflict(
                    format!(
                        "stack '{stack_id}' anchor is fenced (phase={:?}, lease={})",
                        existing.phase, existing.lease_epoch
                    )
                    .into(),
                ));
            }
            if existing.phase == phase && lease_epoch == existing.lease_epoch {
                return Ok(existing);
            }
            // A fresh sampling lease replaces the abandoned retention pin below.
            // Its old local generation may be unreachable on the new primary.
            if existing.phase == AnchorPhase::Active {
                let updated = ShardSnapshotAnchor {
                    lease_epoch,
                    ..existing
                };
                let ops = [OwnedKvOp::Put(anchor_key, updated.encode().to_vec())];
                self.commit_anchor_ops(datasets, &ops)?;
                return Ok(updated);
            }
        }

        let current_gen = snap.generation().max(read_main_last_write_gen_snap(&snap)?);
        let (base_generation, base_timestamp_ms) = match as_of {
            AsOfPoint::Latest => (current_gen, now_ms),
            AsOfPoint::Generation(g) => (
                resolve_as_of_snapshot(&snap, AsOfPoint::Generation(g))?,
                now_ms,
            ),
            AsOfPoint::TimestampMs(ts) => (
                resolve_as_of_snapshot(&snap, AsOfPoint::TimestampMs(ts))?,
                ts,
            ),
        };
        // A timestamp may have been released or rebound since planning. Only
        // first activation needs the lookup: an active anchor owns its pin.
        if published.is_some_and(|cut| cut.base_generation != base_generation) {
            return Err(Error::NotFound);
        }
        let base_main_write_gen = read_main_last_write_gen_snap(&snap)?.min(base_generation);
        let stamp_marker = branch::should_stamp_ready_marker(&snap)?;

        let anchor = ShardSnapshotAnchor {
            base_generation,
            base_timestamp_ms,
            lease_epoch,
            phase,
        };
        let pin_state = State {
            base_main_write_gen,
            base_target_overlay_gen: 0,
            last_overlay_gen: 0,
        };
        let mut ops = vec![OwnedKvOp::Put(anchor_key, anchor.encode().to_vec())];
        if phase == AnchorPhase::Sampling && existing.is_some() {
            ops.push(OwnedKvOp::Delete(super::frontier::proof_key(stack_id)));
        }
        // A replacement can change the retained datasets even at the same cut.
        // Retire the previous set before publishing its successor in this batch.
        if let Some(reserved) = existing {
            release_pins(
                &snap,
                &mut ops,
                reserved.base_generation,
                &anchor_branch_id,
                HistoryPinKind::PitSaga,
            )?;
        }
        stage_pins(
            &mut ops,
            base_generation,
            &anchor_branch_id,
            HistoryPinKind::PitSaga,
            datasets,
            pin_non_dataset_members.then(|| pin_state.encode().to_vec()),
            None,
        )?;
        drop(snap);
        if stamp_marker {
            ops.push(OwnedKvOp::Put(
                keys::HIST_GEN_MARKER.to_vec(),
                keys::HIST_GEN_MARKER_VALUE.to_vec(),
            ));
        }
        self.pin_cache.note_pin_created();
        let result = self.commit_anchor_ops(datasets, &ops);
        if result.is_err() {
            self.pin_cache.note_pin_deleted();
        }
        result.map(|()| anchor)
    }

    pub(super) fn commit_anchor_ops(
        &self,
        datasets: &[DatasetId],
        ops: &[OwnedKvOp],
    ) -> Result<()> {
        if datasets.is_empty() {
            return commit_branch_ops(&self.store, self.bridge(), ops, true);
        }
        let ops: Vec<_> = ops.iter().map(OwnedKvOp::as_kv_op).collect();
        self.commit_catalog_changes(datasets, &[], &ops)
    }
}
