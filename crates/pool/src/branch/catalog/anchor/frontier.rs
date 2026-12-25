//! The sampling pin bounds retention. Only the ordered proof authorizes publication.
use super::{AnchorPhase, BranchStore, ShardSnapshotAnchor, validate_stack_id};
use crate::branch::{commit::lock_catalog, read_main_last_write_gen_snap};
use branch::keys;
use contracts::{
    branch_stack::{StackCutProof, StackShardCut},
    storage::{KvBatchOp, encode_tkv1_ops},
};
use model::{Error, Result};
use volume::Snapshot;

/// Opaque observation, bound to one reservation on one local store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackCutSample {
    stack_id: String,
    store: [u8; 16],
    shard_id: u32,
    generation: u64,
    reservation: ShardSnapshotAnchor,
    proof: StackCutProof,
}

pub(super) fn proof_key(stack_id: &str) -> Vec<u8> {
    // Stack identifiers cannot contain '/', so this cannot alias another anchor.
    let mut key = keys::branch_anchor_key(stack_id);
    key.extend_from_slice(b"/proof");
    key
}

fn digest(stack_id: &str, cut: &StackShardCut, proof: StackCutProof) -> blake3::Hash {
    let mut hash = blake3::Hasher::new();
    hash.update(stack_id.as_bytes());
    hash.update(&cut.shard_id.to_be_bytes());
    for value in [
        cut.base_generation,
        cut.base_timestamp_ms,
        proof.sampling_epoch,
        proof.leadership_term,
        proof.approval_order,
        proof.approval_sequences[0],
        proof.approval_sequences[1],
        proof.store_generation,
    ] {
        hash.update(&value.to_be_bytes());
    }
    hash.finalize()
}

fn stale() -> Error {
    Error::Conflict("missing or stale stack cut proof".into())
}

impl BranchStore {
    /// Drain only before a new collect, never between its two observations.
    pub fn settle_stack_cut(&self) -> Result<()> {
        self.settle_pending_before_snapshot()
    }

    fn cut_shard(&self) -> u32 {
        self.runtime.as_ref().map_or(0, |rt| rt.shard_id())
    }

    /// Observe a settled reservation for the coordinator's double collect.
    pub fn sample_stack_cut(
        &self,
        stack_id: &str,
        sampling_epoch: u64,
    ) -> Result<Option<StackCutSample>> {
        validate_stack_id(stack_id)?;
        let watermark = || -> Result<_> {
            let Some(rt) = &self.runtime else {
                return Ok((0, 0, [0; 2]));
            };
            rt.require_writable()?;
            Ok((
                rt.quorum().map_or(0, |coord| coord.term().get()),
                rt.last_order(),
                rt.visible_sequences(),
            ))
        };
        let before = watermark()?;
        if let Some(rt) = &self.runtime
            && !rt.pending_status()?.is_empty()
        {
            return Ok(None);
        }
        let snap = self.store.snapshot()?;
        let reservation = snap
            .get_with(
                &keys::branch_anchor_key(stack_id),
                ShardSnapshotAnchor::decode,
            )?
            .ok_or_else(stale)?;
        if reservation.phase != AnchorPhase::Sampling || reservation.lease_epoch != sampling_epoch {
            return Err(stale());
        }
        let generation = branch::view::effective_latest_gen(&snap)?;
        if generation < reservation.base_generation || watermark()? != before {
            return Ok(None);
        }
        contracts::branch_cow::next_history_generation(generation, 0)?;
        Ok(Some(StackCutSample {
            stack_id: stack_id.to_owned(),
            store: snap.id(),
            shard_id: self.cut_shard(),
            generation,
            reservation,
            proof: StackCutProof {
                sampling_epoch,
                leadership_term: before.0,
                approval_order: before.1,
                approval_sequences: before.2,
                store_generation: snap.generation(),
            },
        }))
    }

    /// Replace an abandoned attempt's proof atomically with the new frontier. The
    /// original retention pin stays in place until the registry wins its CAS.
    pub fn commit_stack_cut(
        &self,
        sample: &StackCutSample,
        timestamp_ms: u64,
    ) -> Result<StackShardCut> {
        let proof = sample.proof;
        // Role changes take this fence exclusively before the quorum lock. Keep
        // standalone authority stable from resampling through commit without
        // nesting the quorum lock inside the volume writer (or vice versa).
        let _role = (proof.leadership_term == 0 && self.runtime.is_some())
            .then(crate::WormRetentionFence::enter);
        let _catalog = lock_catalog();
        let _frontier = self.pin_cache.exclusive_frontier();
        if self
            .sample_stack_cut(&sample.stack_id, proof.sampling_epoch)?
            .as_ref()
            != Some(sample)
        {
            return Err(stale());
        }
        let cut = StackShardCut {
            shard_id: sample.shard_id,
            anchored: false,
            latest: true,
            proof: Some(proof),
            base_generation: sample.generation,
            base_timestamp_ms: timestamp_ms,
        };
        let key = proof_key(&sample.stack_id);
        let hash = digest(&sample.stack_id, &cut, proof);
        let anchor = keys::branch_anchor_key(&sample.stack_id);
        let expected = sample.reservation.encode();
        let generation = sample.generation.to_be_bytes();
        if proof.leadership_term != 0 {
            let rt = self.runtime.as_ref().ok_or_else(stale)?;
            let ops = [
                KvBatchOp::AssertEq(&anchor, &expected),
                KvBatchOp::Put(keys::MAIN_LAST_GEN, &generation),
                KvBatchOp::Put(&key, hash.as_bytes()),
            ];
            let encoded = encode_tkv1_ops(ops, 256)?.into();
            rt.project_guarded_batch(0, encoded, Some(proof), &mut volume::CommitGuards::new())?
                .ok_or_else(stale)?;
        } else {
            self.bridge().before_write(0)?;
            self.store.transaction_wait(crate::WRITE_WAIT, |tx| {
                if tx.generation() != proof.store_generation
                    || tx.get(&anchor)?.as_deref() != Some(expected.as_slice())
                {
                    return Err(stale());
                }
                if let Some(rt) = &self.runtime {
                    rt.require_healthy()?;
                    if rt.visible_sequences() != proof.approval_sequences
                        || rt.last_order() != proof.approval_order
                    {
                        return Err(stale());
                    }
                }
                tx.put(keys::MAIN_LAST_GEN, &generation)?;
                tx.put(&key, hash.as_bytes())
            })?;
            self.bridge().after_commit(0, self.store.generation()?)?;
        }
        Ok(cut)
    }

    pub(super) fn verify_cut(
        &self,
        snap: &Snapshot,
        stack_id: &str,
        cut: &StackShardCut,
        holder: u64,
        anchor: Option<ShardSnapshotAnchor>,
    ) -> Result<()> {
        let proof = cut.proof.ok_or_else(stale)?;
        let anchor = anchor.ok_or_else(stale)?;
        if !cut.latest
            || cut.shard_id != self.cut_shard()
            || proof.sampling_epoch == 0
            || proof.sampling_epoch > holder
            || anchor.lease_epoch > holder
            || !match anchor.phase {
                AnchorPhase::Sampling => {
                    anchor.lease_epoch == proof.sampling_epoch
                        && anchor.base_generation <= cut.base_generation
                }
                AnchorPhase::Active => {
                    anchor.lease_epoch >= proof.sampling_epoch
                        && anchor.base_generation == cut.base_generation
                        && anchor.base_timestamp_ms == cut.base_timestamp_ms
                }
                _ => false,
            }
            || read_main_last_write_gen_snap(snap)? < cut.base_generation
            || snap.get(&proof_key(stack_id))?.as_deref()
                != Some(digest(stack_id, cut, proof).as_bytes().as_slice())
        {
            return Err(stale());
        }
        Ok(())
    }

    /// Recheck all proofs and the sampling authority before publishing the vector.
    pub fn verify_stack_cut_publication(
        &self,
        stack_id: &str,
        cut: &StackShardCut,
        epoch: u64,
    ) -> Result<()> {
        let proof = cut.proof.ok_or_else(stale)?;
        if let Some(rt) = &self.runtime {
            rt.require_writable()?;
            if rt.quorum().map_or(0, |coord| coord.term().get()) != proof.leadership_term {
                return Err(stale());
            }
        }
        let snap = self.store.snapshot()?;
        let anchor = snap.get_with(
            &keys::branch_anchor_key(stack_id),
            ShardSnapshotAnchor::decode,
        )?;
        if proof.sampling_epoch != epoch
            || !anchor.is_some_and(|a| a.phase == AnchorPhase::Sampling)
        {
            return Err(stale());
        }
        self.verify_cut(&snap, stack_id, cut, epoch, anchor)
    }
}
