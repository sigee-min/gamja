//! Stage D (part 2): 1-Pass `RS`/`LRC` stripe encoder with cached Galois matrices,
//! parallel EC parity + per-peer `append_batch` 1-RPC flush, and 16-shard [`StripeDir`].
#![forbid(unsafe_code)]

use super::{
    format::{ErasureProfile, SegmentHeader, SlabBinding, SlabShardStripeFrame, StripeHeader},
    packer::PackedStripe,
    topology::PlacementPlan,
    transport::ShardTransport,
};
use bytes::Bytes;
use contracts::{
    replication::ReplicaId,
    slab::{ExtentPtr, SlabAppendItem, SlabLoc, SlabRef},
};
use erasure::{LocalReconstructionCode, ReedSolomon};
use model::{ChunkId, Error, Result, exec::global_fanout_pool};
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};

pub use super::dir::{StripeDir, StripeRecord};

pub(super) struct StripeWriteFailure {
    pub(super) error: Error,
    pub(super) failed_replicas: Vec<ReplicaId>,
    /// Target slab layout whenever transport fan-out was attempted (including partial batch
    /// persistence, ambiguous/unknown responses, or fan-out errors). `None` if failure occurred
    /// locally during stripe preparation before any transport call.
    pub(super) location: Option<Arc<SlabLoc>>,
    pub(super) packed: Box<PackedStripe>,
}

pub(super) struct PreparedStripeWrite {
    pub(super) header: StripeHeader,
    pub(super) extents: Vec<ExtentPtr>,
    pub(super) meta: Vec<(u32, u32)>,
    pub(super) stripe_frame: Vec<u8>,
    pub(super) shard_digests: Vec<ChunkId>,
    pub(super) shard_payloads: Vec<Bytes>,
    pub(super) seg_headers: Vec<Vec<u8>>,
    pub(super) plan: Arc<PlacementPlan>,
}

/// A stripe its write quorum holds, not yet published.
pub(super) struct StagedStripe {
    pub(super) record: Arc<StripeRecord>,
    pub(super) plan: Arc<PlacementPlan>,
    pub(super) extents: Vec<ExtentPtr>,
    pub(super) meta: Vec<(u32, u32)>,
}

pub(super) struct StripeBatchOutcome {
    pub(super) committed: Vec<StagedStripe>,
    pub(super) failures: Vec<StripeWriteFailure>,
}

/// Encode `packed.stripe_bytes` with `crates/erasure` (`1x / RS / LRC`), fan out fused 1-RPC
/// shard appends via `global_fanout_pool()`, enforce `q = k + f` quorum, and record the stripe.
pub fn write_packed_stripe(
    packed: PackedStripe,
    plan: &Arc<PlacementPlan>,
    epoch: u64,
    transport: &Arc<dyn ShardTransport>,
    directory: &StripeDir,
) -> Result<Arc<StripeRecord>> {
    write_packed_stripe_inner(packed, plan, epoch, transport)
        .map(|staged| directory.insert_arc(staged.record))
        .map_err(|f| f.error)
}

pub(super) fn write_packed_stripe_inner(
    packed: PackedStripe,
    plan: &Arc<PlacementPlan>,
    epoch: u64,
    transport: &Arc<dyn ShardTransport>,
) -> std::result::Result<StagedStripe, StripeWriteFailure> {
    let mut outcome =
        write_packed_stripes_batch(vec![(packed, Arc::clone(plan))], epoch, transport);
    if let Some(committed) = outcome.committed.pop() {
        Ok(committed)
    } else if let Some(failure) = outcome.failures.pop() {
        Err(failure)
    } else {
        unreachable!("single-stripe batch must produce one outcome")
    }
}

pub(super) fn write_packed_stripes_batch(
    stripes: Vec<(PackedStripe, Arc<PlacementPlan>)>,
    epoch: u64,
    transport: &Arc<dyn ShardTransport>,
) -> StripeBatchOutcome {
    if stripes.is_empty() {
        return StripeBatchOutcome {
            committed: Vec::new(),
            failures: Vec::new(),
        };
    }

    let now_ms = model::time::now_ms();
    let prepared_res: Vec<std::result::Result<PreparedStripeWrite, StripeWriteFailure>> =
        if stripes.len() == 1 {
            let Some((packed, plan)) = stripes.into_iter().next() else {
                unreachable!("stripes.len() == 1");
            };
            vec![prepare_stripe(packed, plan, epoch, now_ms)]
        } else {
            match global_fanout_pool().map(stripes, move |(packed, plan)| {
                prepare_stripe(packed, plan, epoch, now_ms)
            }) {
                Ok(v) => v,
                Err(error) => {
                    return StripeBatchOutcome {
                        committed: Vec::new(),
                        failures: vec![StripeWriteFailure {
                            error,
                            failed_replicas: Vec::new(),
                            location: None,
                            packed: Box::new(PackedStripe {
                                header: StripeHeader {
                                    version: StripeHeader::VERSION,
                                    slab_id: SlabRef::ZERO,
                                    stripe_index: 0,
                                    logical_offset: 0,
                                    payload_bytes: 1,
                                    padded_stripe_bytes: 4096,
                                    shard_bytes: 4096,
                                    profile: ErasureProfile::Single,
                                },
                                stripe_bytes: Vec::new(),
                                extents: Vec::new(),
                                meta: Vec::new(),
                                binding: Arc::new(SlabBinding::General),
                            }),
                        }],
                    };
                }
            }
        };

    let mut prepared: Vec<PreparedStripeWrite> = Vec::with_capacity(prepared_res.len());
    let mut failures: Vec<StripeWriteFailure> = Vec::new();
    for res in prepared_res {
        match res {
            Ok(p) => prepared.push(p),
            Err(f) => failures.push(f),
        }
    }
    if prepared.is_empty() {
        return StripeBatchOutcome {
            committed: Vec::new(),
            failures,
        };
    }

    // Group shard appends by target ReplicaId across all stripes in the batch (`1 RPC + 1 sync` per peer).
    let mut peer_jobs: HashMap<ReplicaId, Vec<(usize, usize)>> = HashMap::new();
    for (stripe_idx, prep) in prepared.iter().enumerate() {
        for (shard_idx, target) in prep.plan.targets.iter().enumerate() {
            peer_jobs
                .entry(target.replica)
                .or_default()
                .push((stripe_idx, shard_idx));
        }
    }

    let mut peer_batches: Vec<(ReplicaId, Vec<(usize, usize)>)> = peer_jobs.into_iter().collect();
    peer_batches.sort_unstable_by_key(|(rep, _)| *rep);

    let mut stripe_acks: Vec<Vec<Option<u64>>> = prepared
        .iter()
        .map(|p| vec![None; p.plan.targets.len()])
        .collect();
    let mut stripe_errs: Vec<Vec<(ReplicaId, Error)>> =
        (0..prepared.len()).map(|_| Vec::new()).collect();

    type PeerBatchResult = (ReplicaId, Vec<(usize, usize)>, Result<Vec<u64>>);
    let peer_outcomes: Result<Vec<PeerBatchResult>> = if peer_batches.len() == 1 {
        let Some((replica, coords)) = peer_batches.into_iter().next() else {
            unreachable!("peer_batches.len() == 1");
        };
        let res = run_peer_append_batch(transport.as_ref(), &prepared, &coords);
        Ok(vec![(replica, coords, res)])
    } else {
        let prep_ref = &prepared;
        let tx_ref = transport.as_ref();
        let items: Vec<(ReplicaId, Vec<(usize, usize)>)> = peer_batches;
        // Use `std::thread::scope`? No — `FanoutPool::map` requires `'static`; clone `Arc<dyn ShardTransport>`
        // and lightweight `Bytes` slices + `Arc<Vec<u8>>`? Even simpler: wrap `PreparedStripeWrite` items
        // or send owned `Bytes`/`Arc` jobs when `peer_batches.len() > 1`.
        let owned_jobs: Vec<_> = items
            .into_iter()
            .map(|(rep, coords)| {
                let payloads: Vec<_> = coords
                    .iter()
                    .map(|&(si, sh)| OwnedAppend {
                        replica: rep,
                        slab_id: prep_ref[si].header.slab_id,
                        shard_index: sh as u8,
                        seg_hdr: prep_ref[si].seg_headers[sh].clone(),
                        stripe_hdr: prep_ref[si].stripe_frame.clone(),
                        data: prep_ref[si].shard_payloads[sh].clone(),
                    })
                    .collect();
                (rep, coords, payloads, Arc::clone(transport))
            })
            .collect();
        let _ = tx_ref;
        global_fanout_pool().map(owned_jobs, |(rep, coords, payloads, tx)| {
            let items: Vec<SlabAppendItem<'_>> = payloads
                .iter()
                .map(|p| SlabAppendItem {
                    replica: p.replica,
                    slab_id: p.slab_id,
                    shard_index: p.shard_index,
                    segment_header: &p.seg_hdr,
                    stripe_header: &p.stripe_hdr,
                    data: &p.data,
                })
                .collect();
            let res = tx.append_batch(&items);
            (rep, coords, res)
        })
    };

    match peer_outcomes {
        Ok(outcomes) => {
            for (replica, coords, res) in outcomes {
                match res {
                    Ok(offsets) if offsets.len() == coords.len() => {
                        for ((si, sh), off) in coords.into_iter().zip(offsets) {
                            stripe_acks[si][sh] = Some(off);
                        }
                    }
                    Ok(_) => {
                        for (si, _) in coords {
                            stripe_errs[si].push((
                                replica,
                                Error::backend_message("append_batch reply count mismatch"),
                            ));
                        }
                    }
                    Err(err) => {
                        for (si, _) in coords {
                            stripe_errs[si].push((replica, err.duplicate()));
                        }
                    }
                }
            }
        }
        Err(err) => {
            for prep in prepared {
                failures.push(rebuild_failure(prep, err.duplicate(), Vec::new()));
            }
            return StripeBatchOutcome {
                committed: Vec::new(),
                failures,
            };
        }
    }

    let mut committed = Vec::with_capacity(prepared.len());
    for ((prep, offsets), errs) in prepared.into_iter().zip(stripe_acks).zip(stripe_errs) {
        let acks = offsets.iter().filter(|o| o.is_some()).count();
        if acks < prep.plan.write_quorum {
            let mut failed_replicas = Vec::with_capacity(errs.len());
            let mut last_err = None;
            for (rep, err) in errs {
                failed_replicas.push(rep);
                last_err = Some(err);
            }
            let error = last_err.unwrap_or_else(|| {
                Error::OutcomeUnknown(
                    format!(
                        "slab stripe write quorum unmet ({acks}/{} required)",
                        prep.plan.write_quorum
                    )
                    .into(),
                )
            });
            failures.push(rebuild_failure(prep, error, failed_replicas));
            continue;
        }
        let record = Arc::new(StripeRecord {
            header: prep.header,
            location: Arc::clone(&prep.plan.location),
            binding: Arc::clone(&prep.plan.binding),
            shard_disk_offsets: offsets,
            shard_digests: prep.shard_digests,
        });
        committed.push(StagedStripe {
            record,
            plan: prep.plan,
            extents: prep.extents,
            meta: prep.meta,
        });
    }

    StripeBatchOutcome {
        committed,
        failures,
    }
}

struct OwnedAppend {
    replica: ReplicaId,
    slab_id: SlabRef,
    shard_index: u8,
    seg_hdr: Vec<u8>,
    stripe_hdr: Vec<u8>,
    data: Bytes,
}

fn run_peer_append_batch(
    transport: &dyn ShardTransport,
    prepared: &[PreparedStripeWrite],
    coords: &[(usize, usize)],
) -> Result<Vec<u64>> {
    let items: Vec<SlabAppendItem<'_>> = coords
        .iter()
        .map(|&(si, sh)| {
            let prep = &prepared[si];
            SlabAppendItem {
                replica: prep.plan.targets[sh].replica,
                slab_id: prep.header.slab_id,
                shard_index: sh as u8,
                segment_header: &prep.seg_headers[sh],
                stripe_header: &prep.stripe_frame,
                data: &prep.shard_payloads[sh],
            }
        })
        .collect();
    transport.append_batch(&items)
}

fn prepare_stripe(
    packed: PackedStripe,
    plan: Arc<PlacementPlan>,
    epoch: u64,
    now_ms: u64,
) -> std::result::Result<PreparedStripeWrite, StripeWriteFailure> {
    let profile = packed.header.profile;
    let k = profile.data_shards();
    let m = profile.parity_shards();
    let total = profile.total_shards();
    let shard_len = packed.header.shard_bytes as usize;

    if plan.targets.len() != total || plan.binding != packed.binding {
        return Err(StripeWriteFailure {
            error: Error::InvalidArgument(
                "PlacementPlan disagrees with erasure profile or slab binding".into(),
            ),
            failed_replicas: Vec::new(),
            location: None,
            packed: Box::new(packed),
        });
    }

    let data_slices: Vec<&[u8]> = (0..k)
        .map(|idx| &packed.stripe_bytes[idx * shard_len..(idx + 1) * shard_len])
        .collect();
    let mut parity_bufs: Vec<Vec<u8>> = (0..m).map(|_| vec![0u8; shard_len]).collect();
    if let Err(error) = encode_parity(profile, &data_slices, &mut parity_bufs) {
        return Err(StripeWriteFailure {
            error,
            failed_replicas: Vec::new(),
            location: None,
            packed: Box::new(packed),
        });
    }

    let mut shard_digests = Vec::with_capacity(total);
    let mut raw_digests = Vec::with_capacity(total);
    for slice in &data_slices {
        let cid = ChunkId::from_bytes(slice);
        raw_digests.push(cid.0);
        shard_digests.push(cid);
    }
    for p in &parity_bufs {
        let cid = ChunkId::from_bytes(p);
        raw_digests.push(cid.0);
        shard_digests.push(cid);
    }

    let stripe_frame = match (SlabShardStripeFrame {
        header: packed.header,
        shard_digests: raw_digests,
    }
    .encode())
    {
        Ok(encoded) => encoded,
        Err(error) => {
            return Err(StripeWriteFailure {
                error,
                failed_replicas: Vec::new(),
                location: None,
                packed: Box::new(packed),
            });
        }
    };

    let PackedStripe {
        header,
        stripe_bytes,
        extents,
        meta,
        binding,
    } = packed;
    let shared_stripe = Bytes::from(stripe_bytes);
    let mut shard_payloads = Vec::with_capacity(total);
    for idx in 0..k {
        shard_payloads.push(shared_stripe.slice(idx * shard_len..(idx + 1) * shard_len));
    }
    for p in parity_bufs {
        shard_payloads.push(Bytes::from(p));
    }

    let mut seg_headers = Vec::with_capacity(total);
    for idx in 0..total {
        match (SegmentHeader {
            version: SegmentHeader::VERSION,
            slab_id: header.slab_id,
            shard_index: idx as u8,
            profile,
            epoch,
            created_at_ms: now_ms,
            location: (*plan.location).clone(),
            binding: (*plan.binding).clone(),
        }
        .encode())
        {
            Ok(encoded) => seg_headers.push(encoded),
            Err(error) => {
                let mut rebuilt = Vec::with_capacity(k * shard_len);
                for d in shard_payloads.iter().take(k) {
                    rebuilt.extend_from_slice(d);
                }
                return Err(StripeWriteFailure {
                    error,
                    failed_replicas: Vec::new(),
                    location: None,
                    packed: Box::new(PackedStripe {
                        header,
                        stripe_bytes: rebuilt,
                        extents,
                        meta,
                        binding,
                    }),
                });
            }
        }
    }

    Ok(PreparedStripeWrite {
        header,
        extents,
        meta,
        stripe_frame,
        shard_digests,
        shard_payloads,
        seg_headers,
        plan,
    })
}

fn rebuild_failure(
    prep: PreparedStripeWrite,
    error: Error,
    failed_replicas: Vec<ReplicaId>,
) -> StripeWriteFailure {
    let k = prep.header.profile.data_shards();
    let shard_len = prep.header.shard_bytes as usize;
    let mut stripe_bytes = Vec::with_capacity(k * shard_len);
    for shard in prep.shard_payloads.iter().take(k) {
        stripe_bytes.extend_from_slice(shard);
    }
    let location = Some(Arc::clone(&prep.plan.location));
    StripeWriteFailure {
        error,
        failed_replicas,
        location,
        packed: Box::new(PackedStripe {
            header: prep.header,
            stripe_bytes,
            extents: prep.extents,
            meta: prep.meta,
            binding: Arc::clone(&prep.plan.binding),
        }),
    }
}

static RS_1_1_CODEC: OnceLock<Arc<ReedSolomon>> = OnceLock::new();
static RS_2_1_CODEC: OnceLock<Arc<ReedSolomon>> = OnceLock::new();
static RS_4_2_CODEC: OnceLock<Arc<ReedSolomon>> = OnceLock::new();
static RS_8_2_CODEC: OnceLock<Arc<ReedSolomon>> = OnceLock::new();
static LRC_12_2_2_CODEC: OnceLock<Arc<LocalReconstructionCode>> = OnceLock::new();

pub(super) fn get_rs_codec(data_shards: u8, parity_shards: u8) -> Result<Arc<ReedSolomon>> {
    let slot = match (data_shards, parity_shards) {
        (1, 1) => Some(&RS_1_1_CODEC),
        (2, 1) => Some(&RS_2_1_CODEC),
        (4, 2) => Some(&RS_4_2_CODEC),
        (8, 2) => Some(&RS_8_2_CODEC),
        _ => None,
    };
    if let Some(cell) = slot {
        if let Some(existing) = cell.get() {
            return Ok(Arc::clone(existing));
        }
        let built = Arc::new(ReedSolomon::new(
            usize::from(data_shards),
            usize::from(parity_shards),
        )?);
        let _ = cell.set(Arc::clone(&built));
        return Ok(built);
    }
    Ok(Arc::new(ReedSolomon::new(
        usize::from(data_shards),
        usize::from(parity_shards),
    )?))
}

pub(super) fn get_lrc_codec(
    data_shards: u8,
    local_parities: u8,
    global_parities: u8,
) -> Result<Arc<LocalReconstructionCode>> {
    if (data_shards, local_parities, global_parities) == (12, 2, 2) {
        if let Some(existing) = LRC_12_2_2_CODEC.get() {
            return Ok(Arc::clone(existing));
        }
        let built = Arc::new(LocalReconstructionCode::new(12, 2, 2)?);
        let _ = LRC_12_2_2_CODEC.set(Arc::clone(&built));
        return Ok(built);
    }
    Ok(Arc::new(LocalReconstructionCode::new(
        usize::from(data_shards),
        usize::from(local_parities),
        usize::from(global_parities),
    )?))
}

fn encode_parity(profile: ErasureProfile, data: &[&[u8]], parity: &mut [Vec<u8>]) -> Result<()> {
    match profile {
        ErasureProfile::Single => Ok(()),
        ErasureProfile::Rs {
            data_shards,
            parity_shards,
        } => {
            let rs = get_rs_codec(data_shards, parity_shards)?;
            rs.encode(data, parity)
        }
        ErasureProfile::Lrc {
            data_shards,
            local_parities,
            global_parities,
        } => {
            let lrc = get_lrc_codec(data_shards, local_parities, global_parities)?;
            lrc.encode(data, parity)
        }
    }
}
