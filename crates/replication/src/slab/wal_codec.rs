//! Binary frame encoding and decoding for embedded `RingLane::MetaWal` (`Magic::SlabMetaWal`).
#![forbid(unsafe_code)]

use super::{
    format::{StripeHeader, decode_slab_loc, encode_slab_loc_into},
    writer::StripeRecord,
};
use contracts::{
    ops::{ColdRf1RiskAcknowledgement, StorageProfile, StorageProtectionPolicy, StorageTier},
    replication::ErasureScheme,
    slab::{ContentId, ExtentPtr, Generation, ShardLoc, SlabId, SlabLoc, SlabRef, StoreId},
};
use model::{
    ChunkId, Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic},
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

pub(super) const MAX_WAL_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_PTR_BYTES: usize = 256;
pub(super) const WAL_HEADER_BYTES: usize = 12; // 8-byte Magic::SlabMetaWal + 4-byte BE payload_len

const STRIPE_REC_FULL: u8 = 1;
const STRIPE_REC_COMPACT: u8 = 2;

pub(super) const OP_STRIPE: u8 = 1;
pub(super) const OP_CHECKPOINT_STRIPE: u8 = 2;
const OP_COMMIT_LIVE: u8 = 3;
const OP_COMMIT_LIVE_REFS: u8 = 4;
const OP_ACQUISITION: u8 = 19;
const OP_SETTLEMENT: u8 = 20;
const OP_PIN: u8 = 5;
const OP_PIN_N: u8 = 6;
pub(super) const OP_RELEASE: u8 = 7;
pub(super) const OP_RETIRE_SLAB: u8 = 8;
pub(super) const OP_RELOCATED: u8 = 9;
pub(super) const OP_RESTORE_LIVE: u8 = 10;
pub(super) const OP_REGISTER_SLAB_TOTAL: u8 = 11;
pub(super) const OP_RELEASE_IDEMPOTENT: u8 = 12;
pub(super) const OP_RELEASE_TOKEN: u8 = 13;
pub(super) const OP_PENDING_DELETE_SLAB: u8 = 14;
pub(super) const OP_COMPLETE_DELETE_SLAB: u8 = 15;
pub(super) const OP_CHECKPOINT_BEGIN: u8 = 16;
pub(super) const OP_RESERVE_SLAB: u8 = 17;
pub(super) const OP_ALLOCATION_FENCE: u8 = 18;
pub(super) const OP_BIND_SLAB_PROFILE: u8 = 21;
pub(super) const OP_PIN_PROFILE_EXTENT: u8 = 22;
const OP_ORIGIN: u8 = 23;
pub(super) const OP_FORGET: u8 = 24;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum WalOp {
    Stripe(StripeRecord),
    CheckpointStripe(StripeRecord),
    CommitLive(ExtentPtr, u64),
    Pin(ContentId, u64),
    PinProfileExtent(ExtentPtr, u64),
    Release(ExtentPtr),
    RetireSlab(SlabRef),
    Relocated(ExtentPtr, ExtentPtr),
    RestoreLive(ExtentPtr, u64),
    RegisterSlabTotal(SlabRef, u64),
    ReleaseIdempotent([u8; 32], ExtentPtr),
    Settlement([u8; 32], [u8; 32]),
    Forget([u8; 32]),
    ReleaseToken([u8; 32]),
    Acquisition([u8; 32], ExtentPtr),
    PendingDeleteSlab(SlabLoc),
    CompleteDeleteSlab(SlabRef),
    CheckpointBegin,
    ReserveSlab(SlabLoc),
    AllocationFence(SlabId),
    BindSlabProfile(SlabRef, Box<StorageProfile>),
    Origin(StoreId, Generation),
}

/// The store that writes this log and the generation of one of its opens.
pub(super) fn encode_origin(w: &mut BinaryWriter, store: StoreId, generation: Generation) {
    w.write_u8(OP_ORIGIN);
    w.write_bytes(&store.0);
    w.write_u64_be(generation.get());
}

pub(super) fn checked_op_count(count: usize) -> Result<u32> {
    u32::try_from(count)
        .map_err(|_| Error::InvalidArgument("WAL batch op count exceeds u32".into()))
}

pub(super) fn encode_frame_with(
    w: &mut BinaryWriter,
    seen: &mut HashSet<SlabRef>,
    write_body: impl FnOnce(&mut BinaryWriter, &mut HashSet<SlabRef>) -> Result<()>,
) -> Result<()> {
    let frame_start = w.len();
    w.write_bytes(&Magic::SlabMetaWal.as_8());
    let len_pos = w.len();
    w.write_u32_be(0);
    let body_start = w.len();
    write_body(w, seen)?;
    let payload_len = w.len() - body_start;
    if payload_len == 0 || payload_len > MAX_WAL_FRAME_BYTES {
        return Err(Error::InvalidArgument(
            "WAL frame payload length outside permitted bound".into(),
        ));
    }
    let len_u32 = u32::try_from(payload_len)
        .map_err(|_| Error::InvalidArgument("WAL frame payload exceeds u32".into()))?;
    w.as_mut_vec()[len_pos..len_pos + 4].copy_from_slice(&len_u32.to_be_bytes());
    let sum = ChunkId::from_bytes(&w.as_bytes()[frame_start..]);
    w.write_bytes(&sum.0);
    Ok(())
}

pub(super) fn encode_pending_delete_slab(w: &mut BinaryWriter, loc: &SlabLoc) -> Result<()> {
    encode_slab_loc_op(w, OP_PENDING_DELETE_SLAB, loc)
}

/// Encode a complete slab layout op (`OP_PENDING_DELETE_SLAB` or `OP_RESERVE_SLAB`).
pub(super) fn encode_slab_loc_op(w: &mut BinaryWriter, tag: u8, loc: &SlabLoc) -> Result<()> {
    if loc.shards.is_empty() {
        return Err(Error::InvalidArgument(
            "slab layout op requires non-empty SlabLoc".into(),
        ));
    }
    w.write_u8(tag);
    encode_slab_loc_into(w, loc)
}

pub(super) fn encode_allocation_fence(w: &mut BinaryWriter, id: SlabId) {
    w.write_u8(OP_ALLOCATION_FENCE);
    w.write_u64_be(id.0);
}

pub(super) fn encode_complete_delete_slab(w: &mut BinaryWriter, slab_id: SlabRef) {
    w.write_u8(OP_COMPLETE_DELETE_SLAB);
    w.write_bytes(&slab_id.to_bytes());
}

pub(super) fn encode_release_token(w: &mut BinaryWriter, token: &[u8; 32]) {
    w.write_u8(OP_RELEASE_TOKEN);
    w.write_bytes(token);
}

pub(super) fn encode_acquisition(
    w: &mut BinaryWriter,
    token: &[u8; 32],
    ptr: &ExtentPtr,
) -> Result<()> {
    w.write_u8(OP_ACQUISITION);
    w.write_bytes(token);
    encode_len_ptr(w, ptr)
}

pub(super) fn encode_len_ptr(w: &mut BinaryWriter, ptr: &ExtentPtr) -> Result<()> {
    let encoded_len = ptr.encoded_len();
    let len_u16 = model::binary::checked_u16_len(encoded_len, "wal_ptr")?;
    w.write_u16_be(len_u16);
    let written = ptr.encode_into(w.as_mut_vec())?;
    debug_assert_eq!(written, encoded_len);
    Ok(())
}

pub(super) fn encode_ptr_op(w: &mut BinaryWriter, tag: u8, ptr: &ExtentPtr) -> Result<()> {
    w.write_u8(tag);
    encode_len_ptr(w, ptr)
}

pub(super) fn encode_settlement(w: &mut BinaryWriter, token: &[u8; 32], item: &[u8; 32]) {
    w.write_u8(OP_SETTLEMENT);
    w.write_bytes(token);
    w.write_bytes(item);
}

pub(super) fn encode_idempotent_releases_frame(
    items: &[([u8; 32], ExtentPtr)],
    item: Option<[u8; 32]>,
) -> Result<Vec<u8>> {
    let mut w = BinaryWriter::with_capacity(WAL_HEADER_BYTES + 4 + items.len() * 100 + 32);
    let mut dummy_seen = HashSet::new();
    encode_frame_with(&mut w, &mut dummy_seen, |w, _| {
        w.write_u32_be(checked_op_count(items.len() + usize::from(item.is_some()))?);
        if let Some(item) = item {
            let [(token, _)] = items else {
                return Err(Error::conflict("one release item requires one acquisition"));
            };
            encode_settlement(w, token, &item);
        }
        for (token, ptr) in items {
            w.write_u8(OP_RELEASE_IDEMPOTENT);
            w.write_bytes(token);
            encode_len_ptr(w, ptr)?;
        }
        Ok(())
    })?;
    Ok(w.into_bytes())
}

pub(super) fn encode_commit_live(w: &mut BinaryWriter, ptr: &ExtentPtr, refs: u64) -> Result<()> {
    if refs <= 1 {
        encode_ptr_op(w, OP_COMMIT_LIVE, ptr)
    } else {
        encode_ptr_op(w, OP_COMMIT_LIVE_REFS, ptr)?;
        w.write_u64_be(refs);
        Ok(())
    }
}

pub(super) fn encode_pin(w: &mut BinaryWriter, cid: ContentId, count: u64) {
    if count <= 1 {
        w.write_u8(OP_PIN);
        w.write_bytes(&cid.0);
    } else {
        w.write_u8(OP_PIN_N);
        w.write_bytes(&cid.0);
        w.write_u64_be(count);
    }
}

pub(super) fn encode_pin_profile_extent(
    w: &mut BinaryWriter,
    ptr: &ExtentPtr,
    count: u64,
) -> Result<()> {
    w.write_u8(OP_PIN_PROFILE_EXTENT);
    encode_len_ptr(w, ptr)?;
    w.write_u64_be(count.max(1));
    Ok(())
}

pub(super) fn encode_bind_slab_profile(
    w: &mut BinaryWriter,
    slab_id: SlabRef,
    profile: &StorageProfile,
) -> Result<()> {
    profile.validate()?;
    w.write_u8(OP_BIND_SLAB_PROFILE);
    w.write_bytes(&slab_id.to_bytes());
    w.write_str_u16(&profile.profile_id, 256, "profile_id", Endian::Big)?;
    w.write_u64_be(profile.revision);
    w.write_str_u16(&profile.disk_class, 256, "disk_class", Endian::Big)?;
    let tag_count = u16::try_from(profile.required_tags.len())
        .map_err(|_| Error::InvalidArgument("profile required_tags count exceeds u16".into()))?;
    w.write_u16_be(tag_count);
    for (k, v) in &profile.required_tags {
        w.write_str_u16(k, 256, "tag_key", Endian::Big)?;
        w.write_str_u16(v, 256, "tag_val", Endian::Big)?;
    }
    w.write_u8(u8::from(profile.strict_tier));
    w.write_u8(match profile.tier_role {
        StorageTier::Hot => 0,
        StorageTier::Hybrid => 1,
        StorageTier::Cold => 2,
    });
    match profile.protection {
        StorageProtectionPolicy::Adaptive => w.write_u8(0),
        StorageProtectionPolicy::Replicated {
            factor,
            write_quorum,
        } => {
            w.write_u8(1);
            w.write_u8(factor);
            w.write_u8(write_quorum);
        }
        StorageProtectionPolicy::Erasure {
            scheme:
                ErasureScheme::Rs {
                    data_shards,
                    parity_shards,
                },
            write_quorum,
        } => {
            w.write_u8(2);
            w.write_u8(data_shards);
            w.write_u8(parity_shards);
            w.write_u8(write_quorum);
        }
        StorageProtectionPolicy::Erasure {
            scheme:
                ErasureScheme::Lrc {
                    data_shards,
                    local_parities,
                    global_parities,
                },
            write_quorum,
        } => {
            w.write_u8(3);
            w.write_u8(data_shards);
            w.write_u8(local_parities);
            w.write_u8(global_parities);
            w.write_u8(write_quorum);
        }
    }
    match &profile.rf1_risk_ack {
        None => w.write_u8(0),
        Some(ack) => {
            w.write_u8(1);
            w.write_u8(u8::from(ack.acknowledged));
            w.write_str_u16(&ack.accepted_by, 256, "accepted_by", Endian::Big)?;
            match ack.accepted_at_ms {
                None => w.write_u8(0),
                Some(ts) => {
                    w.write_u8(1);
                    w.write_u64_be(ts);
                }
            }
        }
    }
    match profile.min_distinct_nodes {
        None => w.write_u8(0),
        Some(n) => {
            w.write_u8(1);
            w.write_u8(n);
        }
    }
    w.write_u64_be(profile.updated_at_ms);
    Ok(())
}

fn decode_storage_profile(r: &mut BinaryReader<'_>) -> Result<StorageProfile> {
    let profile_id = r.read_str_u16(256, "profile_id", Endian::Big)?.to_owned();
    let revision = r.read_u64_be()?;
    let disk_class = r.read_str_u16(256, "disk_class", Endian::Big)?.to_owned();
    let tag_count = usize::from(r.read_u16_be()?);
    if tag_count > contracts::ops::MAX_PROFILE_REQUIRED_TAGS {
        return Err(Error::Corruption(
            "MetaWal storage profile required_tags exceeds bound".into(),
        ));
    }
    let mut required_tags = BTreeMap::new();
    for _ in 0..tag_count {
        let k = r.read_str_u16(256, "tag_key", Endian::Big)?.to_owned();
        let v = r.read_str_u16(256, "tag_val", Endian::Big)?.to_owned();
        required_tags.insert(k, v);
    }
    let strict_tier = match r.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(Error::Corruption("invalid profile strict_tier flag".into())),
    };
    let tier_role = match r.read_u8()? {
        0 => StorageTier::Hot,
        1 => StorageTier::Hybrid,
        2 => StorageTier::Cold,
        _ => return Err(Error::Corruption("invalid profile tier_role tag".into())),
    };
    let protection = match r.read_u8()? {
        0 => StorageProtectionPolicy::Adaptive,
        1 => StorageProtectionPolicy::Replicated {
            factor: r.read_u8()?,
            write_quorum: r.read_u8()?,
        },
        2 => StorageProtectionPolicy::Erasure {
            scheme: ErasureScheme::Rs {
                data_shards: r.read_u8()?,
                parity_shards: r.read_u8()?,
            },
            write_quorum: r.read_u8()?,
        },
        3 => StorageProtectionPolicy::Erasure {
            scheme: ErasureScheme::Lrc {
                data_shards: r.read_u8()?,
                local_parities: r.read_u8()?,
                global_parities: r.read_u8()?,
            },
            write_quorum: r.read_u8()?,
        },
        _ => return Err(Error::Corruption("invalid profile protection tag".into())),
    };
    let rf1_risk_ack = match r.read_u8()? {
        0 => None,
        1 => {
            let acknowledged = match r.read_u8()? {
                0 => false,
                1 => true,
                _ => {
                    return Err(Error::Corruption(
                        "invalid profile rf1 acknowledged flag".into(),
                    ));
                }
            };
            let accepted_by = r.read_str_u16(256, "accepted_by", Endian::Big)?.to_owned();
            let accepted_at_ms = match r.read_u8()? {
                0 => None,
                1 => Some(r.read_u64_be()?),
                _ => {
                    return Err(Error::Corruption(
                        "invalid profile rf1 timestamp flag".into(),
                    ));
                }
            };
            Some(ColdRf1RiskAcknowledgement {
                acknowledged,
                accepted_by,
                accepted_at_ms,
            })
        }
        _ => return Err(Error::Corruption("invalid profile rf1 flag".into())),
    };
    let min_distinct_nodes = match r.read_u8()? {
        0 => None,
        1 => Some(r.read_u8()?),
        _ => {
            return Err(Error::Corruption(
                "invalid profile min_distinct_nodes flag".into(),
            ));
        }
    };
    let updated_at_ms = r.read_u64_be()?;
    let profile = StorageProfile {
        profile_id,
        revision,
        disk_class,
        required_tags,
        strict_tier,
        tier_role,
        protection,
        rf1_risk_ack,
        min_distinct_nodes,
        updated_at_ms,
    };
    profile.validate()?;
    Ok(profile)
}

impl StripeRecord {
    /// Check parallel shard metadata before exposing it in physical shard order.
    pub fn validated_shards(
        &self,
    ) -> Result<impl ExactSizeIterator<Item = (&ShardLoc, Option<u64>, ChunkId)> + Clone> {
        self.header.validate()?;
        let total = self.header.profile.total_shards();
        if self.location.slab_id != self.header.slab_id || self.location.primary_node.is_empty() {
            return Err(Error::Corruption(
                "StripeRecord location disagrees with header or lacks primary".into(),
            ));
        }
        if self.location.shards.len() != total
            || self.shard_disk_offsets.len() != total
            || self.shard_digests.len() != total
        {
            return Err(Error::Corruption(
                "StripeRecord shard counts disagree with profile".into(),
            ));
        }
        if self
            .location
            .shards
            .iter()
            .enumerate()
            .any(|(slot, shard)| slot != usize::from(shard.index))
        {
            return Err(Error::Corruption(
                "StripeRecord shard index disagrees with slot".into(),
            ));
        }
        Ok(self
            .location
            .shards
            .iter()
            .zip(self.shard_disk_offsets.iter().copied())
            .zip(self.shard_digests.iter().copied())
            .map(|((loc, offset), digest)| (loc, offset, digest)))
    }
}

pub(super) fn encode_stripe_record(
    w: &mut BinaryWriter,
    rec: &StripeRecord,
    include_location: bool,
) -> Result<()> {
    let shards = rec.validated_shards()?;
    w.write_u8(if include_location {
        STRIPE_REC_FULL
    } else {
        STRIPE_REC_COMPACT
    });
    rec.header.encode_fields(w);

    if include_location {
        w.write_str_u16(&rec.location.primary_node, 256, "primary_node", Endian::Big)?;
        w.write_bytes(&rec.location.primary_replica);
    }
    let shard_count = u8::try_from(rec.location.shards.len())
        .map_err(|_| Error::InvalidArgument("shard count exceeds u8".into()))?;
    w.write_u8(shard_count);
    for (shard, offset, digest) in shards {
        if include_location {
            w.write_u8(shard.index);
            w.write_bytes(&shard.replica);
            w.write_str_u16(&shard.node, 256, "shard_node", Endian::Big)?;
        }
        match offset {
            Some(off) => {
                w.write_u8(1);
                w.write_u64_be(off);
            }
            None => w.write_u8(0),
        }
        w.write_bytes(&digest.0);
    }
    Ok(())
}

fn decode_stripe_record(
    r: &mut BinaryReader<'_>,
    locations: &mut HashMap<SlabRef, Arc<SlabLoc>>,
) -> Result<StripeRecord> {
    let include_location = match r.read_u8()? {
        STRIPE_REC_FULL => true,
        STRIPE_REC_COMPACT => false,
        _ => {
            return Err(Error::Corruption(
                "unknown StripeRecord encoding kind".into(),
            ));
        }
    };
    let header = StripeHeader::decode_fields(r)?;

    let existing_loc = if !include_location {
        Some(Arc::clone(locations.get(&header.slab_id).ok_or_else(
            || Error::Corruption("compact StripeRecord missing prior SlabLoc".into()),
        )?))
    } else {
        None
    };

    let (primary_node, primary_replica) = if include_location {
        let node = r.read_str_u16(256, "primary_node", Endian::Big)?.to_owned();
        let rep = r.read_bytes::<16>()?;
        (node, rep)
    } else {
        (String::new(), [0u8; 16])
    };
    let shard_count = usize::from(r.read_u8()?);
    let mut shards = Vec::with_capacity(if include_location { shard_count } else { 0 });
    let mut shard_disk_offsets = Vec::with_capacity(shard_count);
    let mut shard_digests = Vec::with_capacity(shard_count);
    for _ in 0..shard_count {
        if include_location {
            let index = r.read_u8()?;
            let replica = r.read_bytes::<16>()?;
            let node = r.read_str_u16(256, "shard_node", Endian::Big)?.to_owned();
            shards.push(ShardLoc {
                index,
                replica,
                node,
            });
        }
        let disk_off = match r.read_u8()? {
            0 => None,
            1 => Some(r.read_u64_be()?),
            _ => {
                return Err(Error::Corruption(
                    "invalid shard offset presence flag".into(),
                ));
            }
        };
        shard_disk_offsets.push(disk_off);
        shard_digests.push(ChunkId(r.read_bytes::<32>()?));
    }

    let location = match existing_loc {
        Some(loc) => loc,
        None => Arc::new(SlabLoc {
            slab_id: header.slab_id,
            primary_node,
            primary_replica,
            shards,
        }),
    };
    let record = StripeRecord {
        header,
        location,
        shard_disk_offsets,
        shard_digests,
    };
    let _ = record.validated_shards()?;
    if include_location {
        locations.insert(header.slab_id, Arc::clone(&record.location));
    }
    Ok(record)
}

fn read_ptr(r: &mut BinaryReader<'_>, label: &'static str) -> Result<ExtentPtr> {
    ExtentPtr::decode(r.read_bytes_u16(MAX_PTR_BYTES, label, Endian::Big)?)
}

/// Decode one frame or checkpoint payload record by record. The declared count is checked
/// against the bytes present, and the last record fails unless it ends the payload.
pub(super) fn decode_wal_ops<'a>(
    payload: &'a [u8],
    locations: &'a mut HashMap<SlabRef, Arc<SlabLoc>>,
) -> Result<impl Iterator<Item = Result<WalOp>> + 'a> {
    let mut r = BinaryReader::new(payload, "MetaWalFrame");
    let count = r.read_u32_be()? as usize;
    if count == 0 || count > r.len() {
        return Err(Error::Corruption("invalid MetaWal op count".into()));
    }
    Ok((1..=count).map(move |index| {
        let op = decode_wal_op(&mut r, locations)?;
        if index == count && !r.is_empty() {
            return Err(Error::Corruption("trailing MetaWal bytes".into()));
        }
        Ok(op)
    }))
}

fn decode_wal_op(
    r: &mut BinaryReader<'_>,
    locations: &mut HashMap<SlabRef, Arc<SlabLoc>>,
) -> Result<WalOp> {
    Ok(match r.read_u8()? {
        OP_STRIPE => WalOp::Stripe(decode_stripe_record(r, locations)?),
        OP_CHECKPOINT_STRIPE => WalOp::CheckpointStripe(decode_stripe_record(r, locations)?),
        OP_COMMIT_LIVE => WalOp::CommitLive(read_ptr(r, "wal_ptr")?, 1),
        OP_COMMIT_LIVE_REFS => WalOp::CommitLive(read_ptr(r, "wal_ptr")?, r.read_u64_be()?),
        OP_PIN => WalOp::Pin(ContentId(r.read_bytes::<32>()?), 1),
        OP_PIN_N => WalOp::Pin(ContentId(r.read_bytes::<32>()?), r.read_u64_be()?),
        OP_RELEASE => WalOp::Release(read_ptr(r, "wal_ptr")?),
        OP_RETIRE_SLAB => WalOp::RetireSlab(SlabRef::read(r)?),
        OP_RELOCATED => WalOp::Relocated(read_ptr(r, "old_ptr")?, read_ptr(r, "new_ptr")?),
        OP_RESTORE_LIVE => WalOp::RestoreLive(read_ptr(r, "wal_ptr")?, r.read_u64_be()?),
        OP_REGISTER_SLAB_TOTAL => WalOp::RegisterSlabTotal(SlabRef::read(r)?, r.read_u64_be()?),
        OP_RELEASE_IDEMPOTENT => {
            let token = r.read_bytes::<32>()?;
            let ptr = read_ptr(r, "wal_ptr")?;
            WalOp::ReleaseIdempotent(token, ptr)
        }
        OP_ACQUISITION => WalOp::Acquisition(r.read_bytes::<32>()?, read_ptr(r, "acquisition")?),
        OP_FORGET => WalOp::Forget(r.read_bytes()?),
        OP_SETTLEMENT => WalOp::Settlement(r.read_bytes()?, r.read_bytes()?),
        OP_RELEASE_TOKEN => WalOp::ReleaseToken(r.read_bytes::<32>()?),
        OP_PENDING_DELETE_SLAB => WalOp::PendingDeleteSlab(decode_slab_loc(r, "primary_node")?),
        OP_COMPLETE_DELETE_SLAB => WalOp::CompleteDeleteSlab(SlabRef::read(r)?),
        OP_CHECKPOINT_BEGIN => WalOp::CheckpointBegin,
        OP_RESERVE_SLAB => WalOp::ReserveSlab(decode_slab_loc(r, "primary_node")?),
        OP_ALLOCATION_FENCE => WalOp::AllocationFence(SlabId(r.read_u64_be()?)),
        OP_ORIGIN => WalOp::Origin(StoreId(r.read_bytes()?), Generation::new(r.read_u64_be()?)?),
        OP_BIND_SLAB_PROFILE => {
            let slab_id = SlabRef::read(r)?;
            let profile = decode_storage_profile(r)?;
            WalOp::BindSlabProfile(slab_id, Box::new(profile))
        }
        OP_PIN_PROFILE_EXTENT => {
            let ptr = read_ptr(r, "wal_profile_ptr")?;
            let count = r.read_u64_be()?;
            if count == 0 {
                return Err(Error::Corruption(
                    "MetaWal profile pin count must be >= 1".into(),
                ));
            }
            WalOp::PinProfileExtent(ptr, count)
        }
        _ => return Err(Error::Corruption("unknown MetaWal op tag".into())),
    })
}
