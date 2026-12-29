//! Tier 2 `SlabFabric` BLAKE3 shard bit-rot verification and RS/LRC reconstruction repair.

use super::{
    BitRotScrubber, ScrubFinding, ScrubPassSummary, ScrubReport, Tier2RepairFailure,
    Tier2ShardIdentity,
};
use contracts::{
    replication::ReplicaId,
    slab::{ShardLoc, SlabRef},
};
use model::{ChunkId, Result, crypto::ct_eq};
use replication::{ShardProbeState, SlabFabric, StripeRecord};

#[derive(Default)]
pub(super) struct Tier2Progress {
    after: Option<(SlabRef, u32)>,
    counts: Tier2Counts,
}

#[derive(Default)]
struct Tier2Counts {
    shards_checked: u64,
    corruptions_detected: u64,
    corruptions_repaired: u64,
}

impl Tier2Counts {
    fn add(&mut self, stripe: &Self) {
        self.shards_checked = self.shards_checked.saturating_add(stripe.shards_checked);
        self.corruptions_detected = self
            .corruptions_detected
            .saturating_add(stripe.corruptions_detected);
        self.corruptions_repaired = self
            .corruptions_repaired
            .saturating_add(stripe.corruptions_repaired);
    }
}

impl BitRotScrubber {
    pub(super) fn scrub_tier2_stripes_inner(
        &self,
        fabric: &SlabFabric,
        eligible: impl FnOnce() -> bool,
    ) -> Result<ScrubReport> {
        let mut report = ScrubReport::default();
        // Serialize Tier 2 ticks so each stripe contributes to the pass exactly once.
        // This scope belongs to the fabric, not the local Store: individual shard
        // availability is checked by the fabric transport.
        let mut progress = self.tier2_progress.lock();
        if !eligible() {
            return Ok(report);
        }

        let dir = fabric.directory();
        let active_slab = fabric.active_slab_id();
        let (batch, has_more) = dir.page_stripes(
            progress.after,
            active_slab,
            self.config.max_stripes_per_tick,
        );
        let mut tick_counts = Tier2Counts::default();
        for record in batch {
            let counts = self.scrub_one_slab_stripe(fabric, &record, &mut report)?;
            progress.after = Some(record.cursor());
            progress.counts.add(&counts);
            tick_counts.add(&counts);
        }

        report.shards_checked = tick_counts.shards_checked;
        report.corruptions_detected = tick_counts.corruptions_detected;
        report.corruptions_repaired = tick_counts.corruptions_repaired;

        if !has_more {
            let finding = ScrubFinding::PassCompleted(ScrubPassSummary::Tier2Stripes {
                shards_checked: progress.counts.shards_checked,
                corruptions_detected: progress.counts.corruptions_detected,
                corruptions_repaired: progress.counts.corruptions_repaired,
            });
            self.record_finding(&mut report, finding)?;
            *progress = Tier2Progress::default();
        }

        Ok(report)
    }

    fn scrub_one_slab_stripe(
        &self,
        fabric: &SlabFabric,
        record: &StripeRecord,
        report: &mut ScrubReport,
    ) -> Result<Tier2Counts> {
        let slab_id = record.header.slab_id;
        let shards = record.validated_shards()?;
        let probed = fabric.probe_stripe_shards(record)?;
        let shards_checked = probed.states().len() as u64;
        let corrupt: Vec<_> = shards
            .zip(probed.states().iter().copied())
            .filter_map(|(shard, health)| (health == ShardProbeState::Corrupt).then_some(shard))
            .collect();
        let mut counts = Tier2Counts {
            shards_checked,
            corruptions_detected: corrupt.len() as u64,
            corruptions_repaired: 0,
        };
        if corrupt.is_empty() {
            return Ok(counts);
        }

        let reconstruction = fabric.reconstruct_probed_stripe(record, probed);
        for (loc, offset, digest) in corrupt {
            let shard = Tier2ShardIdentity {
                segment: format!("slab-{slab_id}:{}", record.header.stripe_index),
                shard_index: loc.index,
                replica: ReplicaId(loc.replica).to_hex(),
                node: loc.node.clone(),
                digest: model::hex::encode(&digest.0),
                shard_bytes: u64::from(record.header.shard_bytes),
            };
            self.record_finding(
                report,
                ScrubFinding::Tier2ShardDetected {
                    shard: shard.clone(),
                    detail: "shard integrity check failed".into(),
                },
            )?;

            let repair = match &reconstruction {
                Ok(recon) => repair_shard(
                    fabric,
                    record,
                    loc,
                    offset,
                    digest,
                    recon.shards.get(usize::from(loc.index)).map(Vec::as_slice),
                ),
                Err(_) => Err(Tier2RepairFailure::ReconstructionFailed),
            };
            let finding = match repair {
                Ok(()) => {
                    counts.corruptions_repaired += 1;
                    ScrubFinding::Tier2ShardRepaired(shard)
                }
                Err(repair_failure) => ScrubFinding::Tier2ShardRepairFailed {
                    shard,
                    repair_failure,
                },
            };
            self.record_finding(report, finding)?;
        }

        Ok(counts)
    }
}

/// A repair is successful only once the physical shard has been read back and verified.
fn repair_shard(
    fabric: &SlabFabric,
    record: &StripeRecord,
    loc: &ShardLoc,
    offset: Option<u64>,
    digest: ChunkId,
    payload: Option<&[u8]>,
) -> std::result::Result<(), Tier2RepairFailure> {
    let offset = offset.ok_or(Tier2RepairFailure::MissingOffset)?;
    let shard_len = record.header.shard_bytes as usize;
    let payload = payload
        .filter(|p| p.len() == shard_len)
        .ok_or(Tier2RepairFailure::InvalidReconstructedShard)?;
    let transport = fabric.transport();
    let replica = ReplicaId(loc.replica);
    let slab = record.header.slab_id;
    transport
        .repair_range(replica, slab, loc.index, offset, payload)
        .map_err(|_| Tier2RepairFailure::WriteFailed)?;
    let readback = transport
        .read_range(replica, slab, loc.index, offset, shard_len)
        .map_err(|_| Tier2RepairFailure::ReadbackFailed)?;
    if !shard_matches(&readback, shard_len, digest) {
        return Err(Tier2RepairFailure::ReadbackMismatch);
    }
    Ok(())
}

fn shard_matches(buf: &[u8], shard_len: usize, digest: ChunkId) -> bool {
    buf.len() == shard_len && ct_eq(&ChunkId::from_bytes(buf).0, &digest.0)
}
