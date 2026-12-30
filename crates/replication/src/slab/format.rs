//! Binary on-disk headers, stripe geometry, and adaptive erasure profile definitions for `SlabFabric`.
#![forbid(unsafe_code)]

use contracts::{
    ops::{
        ColdRf1RiskAcknowledgement, MAX_PROFILE_REQUIRED_TAGS, StorageProfile,
        StorageProtectionPolicy, StorageTier,
    },
    replication::ErasureScheme,
    slab::{SLAB_BYTES, ShardLoc, SlabLoc, SlabRef},
};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic, seal_blake3_frame, verify_blake3_frame},
};
use std::collections::BTreeMap;

/// Target log-packed stripe size (`64 KiB`).
pub const SLAB_STRIPE_ALIGN_BYTES: usize = 64 * 1024;

/// Physical NVMe shard alignment (`4 KiB`).
pub const SLAB_SHARD_ALIGN_BYTES: usize = 4096;

/// Adaptive erasure coding profile used by a `SlabFabric` stripe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErasureProfile {
    /// `N == 1`: `1x` local slab (`k=1, m=0, q=1`).
    Single,
    /// Systematic `RS(k, m)` over `GF(2^8)` (`RS(1,1)`, `RS(2,1)`, `RS(4,2)`, `RS(8,2)`).
    Rs { data_shards: u8, parity_shards: u8 },
    /// Local Reconstruction Code `LRC(k, l, r)` (`LRC(12,2,2)`).
    Lrc {
        data_shards: u8,
        local_parities: u8,
        global_parities: u8,
    },
}

impl ErasureProfile {
    pub const RS_1_1: Self = Self::Rs {
        data_shards: 1,
        parity_shards: 1,
    };
    pub const RS_2_1: Self = Self::Rs {
        data_shards: 2,
        parity_shards: 1,
    };
    pub const RS_4_2: Self = Self::Rs {
        data_shards: 4,
        parity_shards: 2,
    };
    pub const RS_8_2: Self = Self::Rs {
        data_shards: 8,
        parity_shards: 2,
    };
    pub const LRC_12_2_2: Self = Self::Lrc {
        data_shards: 12,
        local_parities: 2,
        global_parities: 2,
    };

    pub const fn data_shards(self) -> usize {
        match self {
            Self::Single => 1,
            Self::Rs { data_shards, .. } | Self::Lrc { data_shards, .. } => data_shards as usize,
        }
    }

    pub const fn parity_shards(self) -> usize {
        match self {
            Self::Single => 0,
            Self::Rs { parity_shards, .. } => parity_shards as usize,
            Self::Lrc {
                local_parities,
                global_parities,
                ..
            } => local_parities as usize + global_parities as usize,
        }
    }

    pub const fn total_shards(self) -> usize {
        self.data_shards() + self.parity_shards()
    }

    /// Straggler-tolerant write quorum `q = k + f` (`f = 1` or `2`, clamped to `total_shards`).
    pub const fn write_quorum(self, fault_tolerance: usize) -> usize {
        match self {
            Self::Single => 1,
            _ => {
                let k = self.data_shards();
                let m = self.parity_shards();
                let f = if fault_tolerance == 0 {
                    1
                } else if fault_tolerance > m {
                    m
                } else {
                    fault_tolerance
                };
                let q = k + f;
                let total = self.total_shards();
                if q > total { total } else { q }
            }
        }
    }

    pub fn validate(self) -> Result<()> {
        match self {
            Self::Single => Ok(()),
            Self::Rs {
                data_shards,
                parity_shards,
            } => {
                if data_shards == 0 || parity_shards == 0 {
                    return Err(Error::InvalidArgument(
                        "ErasureProfile RS shards must be >= 1".into(),
                    ));
                }
                Ok(())
            }
            Self::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => {
                if data_shards == 0
                    || local_parities == 0
                    || global_parities == 0
                    || !data_shards.is_multiple_of(local_parities)
                {
                    return Err(Error::InvalidArgument(
                        "ErasureProfile LRC dimensions invalid".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    pub(super) fn encode_fields(self, writer: &mut BinaryWriter) {
        let bytes = match self {
            Self::Single => [0, 1, 0, 0],
            Self::Rs {
                data_shards,
                parity_shards,
            } => [1, data_shards, parity_shards, 0],
            Self::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => [2, data_shards, local_parities, global_parities],
        };
        writer.write_bytes(&bytes);
    }

    pub(super) fn decode_fields(reader: &mut BinaryReader<'_>) -> Result<Self> {
        let [tag, a, b, c] = reader.read_bytes::<4>()?;
        let profile = match tag {
            0 if a == 1 && b == 0 && c == 0 => Self::Single,
            1 => Self::Rs {
                data_shards: a,
                parity_shards: b,
            },
            2 => Self::Lrc {
                data_shards: a,
                local_parities: b,
                global_parities: c,
            },
            _ => {
                return Err(Error::Corruption(
                    "unknown ErasureProfile tag in header".into(),
                ));
            }
        };
        profile
            .validate()
            .map_err(|_| Error::Corruption("invalid ErasureProfile dimensions".into()))?;
        Ok(profile)
    }
}

/// What a slab was opened for. Fixed before its first frame and never looked up
/// again: a later revision of the profile does not change a written slab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlabBinding {
    General,
    Profile(StorageProfile),
}

impl SlabBinding {
    pub(super) fn encode_into(&self, w: &mut BinaryWriter) -> Result<()> {
        let Self::Profile(profile) = self else {
            w.write_u8(0);
            return Ok(());
        };
        profile.validate()?;
        w.write_u8(1);
        w.write_str_u16(&profile.profile_id, 256, "profile_id", Endian::Big)?;
        w.write_u64_be(profile.revision);
        w.write_str_u16(&profile.disk_class, 256, "disk_class", Endian::Big)?;
        let tag_count = u16::try_from(profile.required_tags.len()).map_err(|_| {
            Error::InvalidArgument("profile required_tags count exceeds u16".into())
        })?;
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

    pub(super) fn decode(r: &mut BinaryReader<'_>) -> Result<Self> {
        match r.read_u8()? {
            0 => Ok(Self::General),
            1 => decode_storage_profile(r).map(Self::Profile),
            _ => Err(Error::Corruption("unknown slab binding tag".into())),
        }
    }
}

fn decode_storage_profile(r: &mut BinaryReader<'_>) -> Result<StorageProfile> {
    let profile_id = r.read_str_u16(256, "profile_id", Endian::Big)?.to_owned();
    let revision = r.read_u64_be()?;
    let disk_class = r.read_str_u16(256, "disk_class", Endian::Big)?.to_owned();
    let tag_count = usize::from(r.read_u16_be()?);
    if tag_count > MAX_PROFILE_REQUIRED_TAGS {
        return Err(Error::Corruption(
            "storage profile required_tags exceeds bound".into(),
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

pub fn encode_slab_loc_into(w: &mut BinaryWriter, loc: &SlabLoc) -> Result<()> {
    if loc.slab_id.is_zero() || loc.primary_node.is_empty() {
        return Err(Error::InvalidArgument(
            "SlabLoc requires nonzero slab_id and primary_node".into(),
        ));
    }
    w.write_bytes(&loc.slab_id.to_bytes());
    w.write_str_u16(&loc.primary_node, 256, "primary_node", Endian::Big)?;
    w.write_bytes(&loc.primary_replica);
    let count = u8::try_from(loc.shards.len())
        .map_err(|_| Error::InvalidArgument("SlabLoc shard count exceeds u8".into()))?;
    w.write_u8(count);
    for shard in &loc.shards {
        w.write_u8(shard.index);
        w.write_bytes(&shard.replica);
        w.write_str_u16(&shard.node, 256, "shard_node", Endian::Big)?;
    }
    Ok(())
}

pub fn decode_slab_loc(r: &mut BinaryReader<'_>, label: &'static str) -> Result<SlabLoc> {
    let slab_id = SlabRef::read(r)?;
    let primary_node = r.read_str_u16(256, label, Endian::Big)?.to_owned();
    let primary_replica = r.read_bytes::<16>()?;
    let count = usize::from(r.read_u8()?);
    let mut shards = Vec::with_capacity(count);
    for _ in 0..count {
        let index = r.read_u8()?;
        let replica = r.read_bytes::<16>()?;
        let node = r.read_str_u16(256, "shard_node", Endian::Big)?.to_owned();
        shards.push(ShardLoc {
            index,
            replica,
            node,
        });
    }
    if slab_id.is_zero() || primary_node.is_empty() || shards.is_empty() {
        return Err(Error::Corruption("invalid decoded SlabLoc".into()));
    }
    Ok(SlabLoc {
        slab_id,
        primary_node,
        primary_replica,
        shards,
    })
}

/// BLAKE3-sealed header stored at the head of each `64 MiB` slab shard file (`Magic::SlabSegmentHeader`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentHeader {
    pub version: u16,
    pub slab_id: SlabRef,
    pub shard_index: u8,
    pub profile: ErasureProfile,
    pub epoch: u64,
    pub created_at_ms: u64,
    pub location: SlabLoc,
    pub binding: SlabBinding,
}

impl SegmentHeader {
    pub const VERSION: u16 = 1;

    pub fn validate(&self) -> Result<()> {
        if self.version != Self::VERSION {
            return Err(Error::Corruption(
                "unsupported SegmentHeader version".into(),
            ));
        }
        if self.slab_id.is_zero() {
            return Err(Error::Corruption(
                "SegmentHeader slab_id must be nonzero".into(),
            ));
        }
        self.profile
            .validate()
            .map_err(|_| Error::Corruption("invalid SegmentHeader profile".into()))?;
        if usize::from(self.shard_index) >= self.profile.total_shards() {
            return Err(Error::Corruption(
                "SegmentHeader shard_index out of bounds".into(),
            ));
        }
        if self.epoch == 0 {
            return Err(Error::Corruption(
                "SegmentHeader epoch must be nonzero".into(),
            ));
        }
        if self.location.slab_id != self.slab_id
            || self.location.primary_node.is_empty()
            || self.location.shards.len() != self.profile.total_shards()
            || self
                .location
                .shards
                .iter()
                .enumerate()
                .any(|(i, s)| usize::from(s.index) != i || s.node.is_empty())
        {
            return Err(Error::Corruption(
                "SegmentHeader embedded SlabLoc failed validation".into(),
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut writer = BinaryWriter::with_capacity(128);
        writer.write_u16_be(self.version);
        writer.write_bytes(&self.slab_id.to_bytes());
        writer.write_u8(self.shard_index);
        self.profile.encode_fields(&mut writer);
        writer.write_u64_be(self.epoch);
        writer.write_u64_be(self.created_at_ms);
        encode_slab_loc_into(&mut writer, &self.location)?;
        self.binding.encode_into(&mut writer)?;
        Ok(seal_blake3_frame(
            &Magic::SlabSegmentHeader.as_8(),
            writer.as_bytes(),
        ))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let body = verify_blake3_frame(bytes, &Magic::SlabSegmentHeader.as_8(), 60)?;
        let mut reader = BinaryReader::new(body, "SegmentHeader");
        let version = reader.read_u16_be()?;
        let slab_id = SlabRef::read(&mut reader)?;
        let shard_index = reader.read_u8()?;
        let profile = ErasureProfile::decode_fields(&mut reader)?;
        let epoch = reader.read_u64_be()?;
        let created_at_ms = reader.read_u64_be()?;
        let location = decode_slab_loc(&mut reader, "seg_primary_node")?;
        let binding = SlabBinding::decode(&mut reader)?;
        reader.finish()?;
        let hdr = Self {
            version,
            slab_id,
            shard_index,
            profile,
            epoch,
            created_at_ms,
            location,
            binding,
        };
        hdr.validate()?;
        Ok(hdr)
    }
}

/// BLAKE3-sealed metadata frame describing one packed `64 KiB`+ EC stripe (`Magic::SlabStripeHeader`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StripeHeader {
    pub version: u16,
    pub slab_id: SlabRef,
    pub stripe_index: u32,
    pub logical_offset: u32,
    pub payload_bytes: u32,
    pub padded_stripe_bytes: u32,
    pub shard_bytes: u32,
    pub profile: ErasureProfile,
}

impl StripeHeader {
    pub const VERSION: u16 = 1;

    pub fn validate(&self) -> Result<()> {
        if self.version != Self::VERSION {
            return Err(Error::Corruption("unsupported StripeHeader version".into()));
        }
        if self.slab_id.is_zero() {
            return Err(Error::Corruption(
                "StripeHeader slab_id must be nonzero".into(),
            ));
        }
        self.profile
            .validate()
            .map_err(|_| Error::Corruption("invalid StripeHeader profile".into()))?;
        if self.payload_bytes == 0 || self.payload_bytes > self.padded_stripe_bytes {
            return Err(Error::Corruption(
                "StripeHeader payload_bytes out of bounds".into(),
            ));
        }
        if self.shard_bytes == 0
            || !usize::try_from(self.shard_bytes)
                .is_ok_and(|n| n.is_multiple_of(SLAB_SHARD_ALIGN_BYTES))
        {
            return Err(Error::Corruption(
                "StripeHeader shard_bytes must be nonzero 4 KiB-aligned".into(),
            ));
        }
        let expected_padded = self
            .shard_bytes
            .checked_mul(self.profile.data_shards() as u32)
            .ok_or_else(|| Error::Corruption("StripeHeader padded_stripe_bytes overflow".into()))?;
        if self.padded_stripe_bytes != expected_padded {
            return Err(Error::Corruption(
                "StripeHeader padded_stripe_bytes disagrees with shard_bytes * k".into(),
            ));
        }
        if self
            .logical_offset
            .checked_add(self.padded_stripe_bytes)
            .is_none_or(|end| end > SLAB_BYTES)
        {
            return Err(Error::Corruption(
                "StripeHeader range exceeds 64 MiB slab capacity".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn encode_fields(&self, writer: &mut BinaryWriter) {
        writer.write_u16_be(self.version);
        writer.write_bytes(&self.slab_id.to_bytes());
        writer.write_u32_be(self.stripe_index);
        writer.write_u32_be(self.logical_offset);
        writer.write_u32_be(self.payload_bytes);
        writer.write_u32_be(self.padded_stripe_bytes);
        writer.write_u32_be(self.shard_bytes);
        self.profile.encode_fields(writer);
    }

    pub(super) fn decode_fields(reader: &mut BinaryReader<'_>) -> Result<Self> {
        Ok(Self {
            version: reader.read_u16_be()?,
            slab_id: SlabRef::read(reader)?,
            stripe_index: reader.read_u32_be()?,
            logical_offset: reader.read_u32_be()?,
            payload_bytes: reader.read_u32_be()?,
            padded_stripe_bytes: reader.read_u32_be()?,
            shard_bytes: reader.read_u32_be()?,
            profile: ErasureProfile::decode_fields(reader)?,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut writer = BinaryWriter::with_capacity(34);
        self.encode_fields(&mut writer);
        Ok(seal_blake3_frame(
            &Magic::SlabStripeHeader.as_8(),
            writer.as_bytes(),
        ))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let body = verify_blake3_frame(bytes, &Magic::SlabStripeHeader.as_8(), 34)?;
        let mut reader = BinaryReader::new(body, "StripeHeader");
        let hdr = Self::decode_fields(&mut reader)?;
        reader.finish()?;
        hdr.validate()?;
        Ok(hdr)
    }
}

/// Self-describing per-stripe frame stored immediately before each shard payload slice on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlabShardStripeFrame {
    pub header: StripeHeader,
    pub shard_digests: Vec<[u8; 32]>,
}

impl SlabShardStripeFrame {
    pub fn validate(&self) -> Result<()> {
        self.header.validate()?;
        if self.shard_digests.len() != self.header.profile.total_shards() {
            return Err(Error::Corruption(
                "SlabShardStripeFrame shard_digests count disagrees with profile".into(),
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let hdr_bytes = self.header.encode()?;
        let mut w =
            BinaryWriter::with_capacity(4 + hdr_bytes.len() + self.shard_digests.len() * 32);
        w.write_bytes_u16(&hdr_bytes, 1024, "slab_stripe_hdr", Endian::Big)?;
        w.write_u8(self.shard_digests.len() as u8);
        for d in &self.shard_digests {
            w.write_bytes(d);
        }
        Ok(seal_blake3_frame(&[], w.as_bytes()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let body = verify_blake3_frame(bytes, &[], 3)?;
        let mut r = BinaryReader::new(body, "SlabShardStripeFrame");
        let hdr_bytes = r.read_bytes_u16(1024, "slab_stripe_hdr", Endian::Big)?;
        let header = StripeHeader::decode(hdr_bytes)?;
        let count = usize::from(r.read_u8()?);
        let mut shard_digests = Vec::with_capacity(count);
        for _ in 0..count {
            shard_digests.push(r.read_bytes::<32>()?);
        }
        r.finish()?;
        let frame = Self {
            header,
            shard_digests,
        };
        frame.validate()?;
        Ok(frame)
    }
}

/// Discovered location of a single stripe slice stored on a peer `.slab` shard file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlabShardStripeLocation {
    pub shard_index: u8,
    pub disk_offset: u64,
    pub frame: SlabShardStripeFrame,
}

/// Cold `StripeDir` metadata reconstructed directly from on-disk `.slab` shard headers (`SF-27`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlabDescribePayload {
    pub location: SlabLoc,
    pub binding: SlabBinding,
    pub stripes: Vec<SlabShardStripeLocation>,
}

impl SlabDescribePayload {
    pub fn validate(&self) -> Result<()> {
        if self.location.slab_id.is_zero() || self.location.shards.is_empty() {
            return Err(Error::Corruption(
                "SlabDescribePayload invalid SlabLoc".into(),
            ));
        }
        for s in &self.stripes {
            s.frame.validate()?;
            if s.frame.header.slab_id != self.location.slab_id
                || usize::from(s.shard_index) >= self.location.shards.len()
            {
                return Err(Error::Corruption(
                    "SlabDescribePayload stripe disagrees with SlabLoc".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut w = BinaryWriter::with_capacity(128 + self.stripes.len() * 192 + 32);
        encode_slab_loc_into(&mut w, &self.location)?;
        self.binding.encode_into(&mut w)?;
        let count = u32::try_from(self.stripes.len())
            .map_err(|_| Error::InvalidArgument("describe stripe count exceeds u32".into()))?;
        w.write_u32_be(count);
        for s in &self.stripes {
            w.write_u8(s.shard_index);
            w.write_u64_be(s.disk_offset);
            let encoded_frame = s.frame.encode()?;
            w.write_bytes_u16(&encoded_frame, 4096, "slab_stripe_frame", Endian::Big)?;
        }
        Ok(seal_blake3_frame(&[], w.as_bytes()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let body = verify_blake3_frame(bytes, &[], 0)?;
        let mut r = BinaryReader::new(body, "SlabDescribePayload");
        let location = decode_slab_loc(&mut r, "describe_primary_node")?;
        let binding = SlabBinding::decode(&mut r)?;
        let count = r.read_u32_be()? as usize;
        if count > r.len() {
            return Err(Error::Corruption(
                "SlabDescribePayload stripe count exceeds limit".into(),
            ));
        }
        let mut stripes = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            let shard_index = r.read_u8()?;
            let disk_offset = r.read_u64_be()?;
            let frame_bytes = r.read_bytes_u16(4096, "slab_stripe_frame", Endian::Big)?;
            let frame = SlabShardStripeFrame::decode(frame_bytes)?;
            stripes.push(SlabShardStripeLocation {
                shard_index,
                disk_offset,
                frame,
            });
        }
        r.finish()?;
        let payload = Self {
            location,
            binding,
            stripes,
        };
        payload.validate()?;
        Ok(payload)
    }
}
