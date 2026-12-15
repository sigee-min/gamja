#![forbid(unsafe_code)]
//! Single Source of Truth (SSOT) for `GJBR01`/`GJBR02` BLAKE3-sealed [`BranchRef`] binary
//! frames and [`State`] persistence encoding.

use contracts::branch::{
    BranchFrameFormat, BranchId, BranchOwner, BranchRef, BranchScope, BranchStatus,
    MAX_BRANCH_ID_BYTES, MAX_BRANCH_OWNER_BYTES, MAX_BRANCH_SCOPE_BYTES, MAX_MERGE_ID_BYTES,
    MAX_QUALIFIED_OWNER_BYTES, MergeStrategy, validate_merge_id,
};
use model::{
    Error, Result,
    binary::{
        BinaryReader, BinaryWriter, Endian, Magic, seal_blake3_frame_with, verify_blake3_frame,
    },
};

/// Canonical magic header for legacy `GJBR01` BLAKE3-sealed [`BranchRef`] catalog entries.
pub const REF_MAGIC: &[u8; 6] = &Magic::BranchRef.as_6();
/// Canonical magic header for BLAKE3-sealed [`MergeProgress`] checkpoint entries.
pub const MERGE_PROGRESS_MAGIC: &[u8; 6] = &Magic::BranchMergeProgress.as_6();
/// Canonical magic header for `GJBR02` BLAKE3-sealed [`BranchRef`] entries carrying optional owner.
pub const REF_MAGIC_V2: &[u8; 6] = &Magic::BranchRefV2.as_6();
/// Binary wire format version for `GJBR01` frames.
pub const REF_VERSION: u16 = 1;
/// Binary wire format version for `GJBR02` frames.
pub const REF_VERSION_V2: u16 = 2;
const BRANCH_REF_MIN_BODY_BYTES: usize = 2 + 2 + 1 + 1 + 2 + 8 * 4 + 1;
const BRANCH_REF_V2_MIN_BODY_BYTES: usize = BRANCH_REF_MIN_BODY_BYTES + 1;
const MERGE_PROGRESS_MIN_BODY_BYTES: usize = 2 + 2 + 2 + 2 + 1 + 1 + 8 + 8 + 1 + 1 + 8;

fn write_common_fields(w: &mut BinaryWriter, version: u16, meta: &BranchRef) -> Result<()> {
    w.write_u16_be(version);
    w.write_str_u16(
        meta.branch_id.as_str(),
        MAX_BRANCH_ID_BYTES,
        "branch_id",
        Endian::Big,
    )?;
    w.write_opt_str_u16(
        meta.parent_branch.as_ref().map(BranchId::as_str),
        MAX_BRANCH_ID_BYTES,
        "parent_branch",
        Endian::Big,
    )?;
    let scope_tag = match &meta.scope {
        BranchScope::Bucket(_) => 0u8,
        BranchScope::Table(_) => 1u8,
        BranchScope::Volume(_) => 2u8,
        BranchScope::Namespace(_) => 3u8,
        BranchScope::Database(_) => 4u8,
    };
    w.write_u8(scope_tag);
    w.write_str_u16(
        meta.scope.target(),
        MAX_BRANCH_SCOPE_BYTES,
        "branch_scope",
        Endian::Big,
    )?;
    w.write_u64_be(meta.base_generation);
    w.write_u64_be(meta.base_timestamp_ms);
    w.write_u64_be(meta.created_at_ms);
    w.write_u64_be(meta.overlay_key_count);
    w.write_u8(match meta.status {
        BranchStatus::Active => 0,
        BranchStatus::Merged => 1,
        BranchStatus::Deleted => 2,
        BranchStatus::Merging => 3,
    });
    Ok(())
}

/// Encodes a [`BranchRef`] using the active [`BranchFrameFormat`] read from the process's
/// [`contracts::branch::BranchFrameFormatSource`].
///
/// Fails closed with [`Error::FeatureNotActive`] if asked to encode an owned branch in `GJBR01`.
pub fn encode_branch_ref(meta: &BranchRef, format: BranchFrameFormat) -> Result<Vec<u8>> {
    meta.scope.validate()?;
    match format {
        BranchFrameFormat::Gjbr01 => {
            if meta.owner.is_some() {
                return Err(Error::FeatureNotActive);
            }
            seal_blake3_frame_with(REF_MAGIC, 96, |out| {
                let mut w = BinaryWriter::from_vec(std::mem::take(out));
                let res = write_common_fields(&mut w, REF_VERSION, meta);
                *out = w.into_bytes();
                res
            })
        }
        BranchFrameFormat::Gjbr02 => seal_blake3_frame_with(REF_MAGIC_V2, 128, |out| {
            let mut w = BinaryWriter::from_vec(std::mem::take(out));
            let res = (|| -> Result<()> {
                write_common_fields(&mut w, REF_VERSION_V2, meta)?;
                match &meta.owner {
                    None => w.write_u8(0),
                    Some(owner) if owner.is_qualified() => {
                        w.write_u8(2);
                        w.write_str_u16(
                            &owner.encode(),
                            MAX_QUALIFIED_OWNER_BYTES,
                            "owner",
                            Endian::Big,
                        )?;
                    }
                    Some(owner) => {
                        w.write_u8(1);
                        w.write_str_u16(
                            owner.subject_id(),
                            MAX_BRANCH_OWNER_BYTES,
                            "owner",
                            Endian::Big,
                        )?;
                    }
                }
                Ok(())
            })();
            *out = w.into_bytes();
            res
        }),
    }
}

fn read_common_fields(r: &mut BinaryReader<'_>, expected_version: u16) -> Result<BranchRef> {
    let version = r.read_u16_be()?;
    if version != expected_version {
        return Err(Error::Corruption(
            format!("corrupt BranchRef: unsupported version {version}").into(),
        ));
    }
    let branch_id_str = r.read_str_u16(MAX_BRANCH_ID_BYTES, "branch_id", Endian::Big)?;
    let branch_id = BranchId::parse(branch_id_str)
        .map_err(|_| Error::Corruption("invalid branch_id in BranchRef frame".into()))?;
    let parent_branch = r
        .read_opt_str_u16(MAX_BRANCH_ID_BYTES, "parent_branch", Endian::Big)?
        .map(|s| {
            BranchId::parse(s)
                .map_err(|_| Error::Corruption("invalid parent_branch in BranchRef frame".into()))
        })
        .transpose()?;
    let scope_tag = r.read_u8()?;
    let target = r
        .read_str_u16(MAX_BRANCH_SCOPE_BYTES, "branch_scope", Endian::Big)?
        .to_owned();
    let scope = match scope_tag {
        0 => BranchScope::Bucket(target),
        1 => BranchScope::Table(target),
        2 => BranchScope::Volume(target),
        3 => BranchScope::Namespace(target),
        4 => BranchScope::Database(target),
        other => {
            return Err(Error::Corruption(
                format!("corrupt BranchRef: unknown scope tag {other}").into(),
            ));
        }
    };
    scope
        .validate()
        .map_err(|_| Error::Corruption("invalid scope in BranchRef frame".into()))?;
    let base_generation = r.read_u64_be()?;
    let base_timestamp_ms = r.read_u64_be()?;
    let created_at_ms = r.read_u64_be()?;
    let overlay_key_count = r.read_u64_be()?;
    let status = match r.read_u8()? {
        0 => BranchStatus::Active,
        1 => BranchStatus::Merged,
        2 => BranchStatus::Deleted,
        3 => BranchStatus::Merging,
        other => {
            return Err(Error::Corruption(
                format!("corrupt BranchRef: unknown status tag {other}").into(),
            ));
        }
    };
    Ok(BranchRef {
        branch_id,
        parent_branch,
        scope,
        base_generation,
        base_timestamp_ms,
        created_at_ms,
        overlay_key_count,
        status,
        owner: None,
    })
}

/// Strictly decodes and BLAKE3-verifies a legacy `GJBR01` [`BranchRef`] frame (`owner: None`).
pub fn decode_ref_v1(bytes: &[u8]) -> Result<BranchRef> {
    let body = verify_blake3_frame(bytes, REF_MAGIC, BRANCH_REF_MIN_BODY_BYTES)?;
    let mut r = BinaryReader::new(body, "BranchRef");
    let meta = read_common_fields(&mut r, REF_VERSION)?;
    r.finish()?;
    Ok(meta)
}

fn decode_ref_v2(bytes: &[u8]) -> Result<BranchRef> {
    let body = verify_blake3_frame(bytes, REF_MAGIC_V2, BRANCH_REF_V2_MIN_BODY_BYTES)?;
    let mut r = BinaryReader::new(body, "BranchRefV2");
    let mut meta = read_common_fields(&mut r, REF_VERSION_V2)?;
    meta.owner = match r.read_u8()? {
        0 => None,
        1 => {
            let raw = r.read_str_u16(MAX_BRANCH_OWNER_BYTES, "owner", Endian::Big)?;
            Some(
                BranchOwner::legacy(raw)
                    .map_err(|_| Error::Corruption("invalid legacy branch owner".into()))?,
            )
        }
        2 => {
            let raw = r.read_str_u16(MAX_QUALIFIED_OWNER_BYTES, "owner", Endian::Big)?;
            let owner = BranchOwner::parse(raw)
                .map_err(|_| Error::Corruption("invalid owner in BranchRef frame".into()))?;
            Some(owner)
        }
        other => {
            return Err(Error::Corruption(
                format!("corrupt BranchRef: unknown owner presence tag {other}").into(),
            ));
        }
    };
    r.finish()?;
    Ok(meta)
}

/// Preserve eligibility for legacy owner adoption until the owner is recorded.
pub fn encode_branch_rewrite(
    meta: &BranchRef,
    stored: BranchFrameFormat,
    current: BranchFrameFormat,
) -> Result<Vec<u8>> {
    let format = if stored == BranchFrameFormat::Gjbr01 && meta.owner.is_none() {
        stored
    } else {
        current
    };
    encode_branch_ref(meta, format)
}

/// Decodes and BLAKE3-verifies a `GJBR01` (`owner: None`) or `GJBR02` [`BranchRef`] frame.
pub fn decode_ref(bytes: &[u8]) -> Result<BranchRef> {
    decode_ref_with_format(bytes).map(|(meta, _)| meta)
}

/// Return the verified record and the format of the same frame.
pub fn decode_ref_with_format(bytes: &[u8]) -> Result<(BranchRef, BranchFrameFormat)> {
    if bytes.starts_with(REF_MAGIC_V2) {
        Ok((decode_ref_v2(bytes)?, BranchFrameFormat::Gjbr02))
    } else if bytes.starts_with(REF_MAGIC) {
        Ok((decode_ref_v1(bytes)?, BranchFrameFormat::Gjbr01))
    } else {
        Err(Error::Corruption("corrupt BranchRef: invalid magic".into()))
    }
}

/// Fingerprint the encoded durable table row for three-way validation under the table writer.
pub fn row_etag(raw: &[u8]) -> String {
    model::hex::encode(blake3::hash(raw).as_bytes())
}

/// Durable service checkpoint record for resumable, idempotent branch merges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeProgress {
    pub merge_id: String,
    pub source_branch: BranchId,
    pub target_branch: BranchId,
    pub strategy: MergeStrategy,
    pub next_cursor: Option<Vec<u8>>,
    pub applied: u64,
    pub skipped: u64,
    pub completed: bool,
    pub committed_generation: Option<u64>,
    pub merged_at_ms: u64,
}

impl MergeProgress {
    /// Advance only on a strictly ordered service result with matching merge identity.
    pub fn advance(
        &mut self,
        ctx: &contracts::branch::MergeCtx,
        report: contracts::branch::ApplyReport,
    ) -> Result<()> {
        if self.completed
            || self.merge_id != ctx.merge_id
            || self.source_branch != ctx.source_branch
            || self.target_branch != ctx.target_branch
            || self.strategy != ctx.strategy
            || self
                .next_cursor
                .as_ref()
                .is_some_and(|prior| prior >= &ctx.cursor)
        {
            return Err(Error::Conflict(
                "merge checkpoint does not admit service result".into(),
            ));
        }
        self.next_cursor = Some(ctx.cursor.clone());
        match report {
            contracts::branch::ApplyReport::Applied => {
                self.applied = self.applied.saturating_add(1)
            }
            contracts::branch::ApplyReport::Skipped => {
                self.skipped = self.skipped.saturating_add(1)
            }
        }
        Ok(())
    }
}

/// Encodes [`MergeProgress`] into a `GJBM01` BLAKE3-sealed binary frame.
pub fn encode_merge_progress(progress: &MergeProgress) -> Result<Vec<u8>> {
    validate_merge_id(&progress.merge_id)?;
    seal_blake3_frame_with(MERGE_PROGRESS_MAGIC, 128, |out| {
        let mut w = BinaryWriter::from_vec(std::mem::take(out));
        let res = (|| -> Result<()> {
            w.write_u16_be(REF_VERSION);
            w.write_str_u16(
                &progress.merge_id,
                MAX_MERGE_ID_BYTES,
                "merge_id",
                Endian::Big,
            )?;
            w.write_str_u16(
                progress.source_branch.as_str(),
                MAX_BRANCH_ID_BYTES,
                "source_branch",
                Endian::Big,
            )?;
            w.write_str_u16(
                progress.target_branch.as_str(),
                MAX_BRANCH_ID_BYTES,
                "target_branch",
                Endian::Big,
            )?;
            w.write_u8(match progress.strategy {
                MergeStrategy::FailOnConflict => 0,
                MergeStrategy::PreferBranch => 1,
                MergeStrategy::PreferMain => 2,
            });
            match &progress.next_cursor {
                Some(cursor) => {
                    w.write_u8(1);
                    w.write_bytes_u32(
                        cursor,
                        volume::tree::MAX_KEY_BYTES,
                        "merge_next_cursor",
                        Endian::Big,
                    )?;
                }
                None => w.write_u8(0),
            }
            w.write_u64_be(progress.applied);
            w.write_u64_be(progress.skipped);
            w.write_u8(u8::from(progress.completed));
            match progress.committed_generation {
                Some(g) => {
                    w.write_u8(1);
                    w.write_u64_be(g);
                }
                None => w.write_u8(0),
            }
            w.write_u64_be(progress.merged_at_ms);
            Ok(())
        })();
        *out = w.into_bytes();
        res
    })
}

/// Decodes and BLAKE3-verifies a `GJBM01` [`MergeProgress`] frame.
pub fn decode_merge_progress(bytes: &[u8]) -> Result<MergeProgress> {
    let body = verify_blake3_frame(bytes, MERGE_PROGRESS_MAGIC, MERGE_PROGRESS_MIN_BODY_BYTES)?;
    let mut r = BinaryReader::new(body, "MergeProgress");
    let version = r.read_u16_be()?;
    if version != REF_VERSION {
        return Err(Error::Corruption(
            format!("corrupt MergeProgress: unsupported version {version}").into(),
        ));
    }
    let merge_id = r
        .read_str_u16(MAX_MERGE_ID_BYTES, "merge_id", Endian::Big)?
        .to_owned();
    validate_merge_id(&merge_id)
        .map_err(|_| Error::Corruption("invalid merge_id in MergeProgress frame".into()))?;
    let source_branch =
        BranchId::parse(r.read_str_u16(MAX_BRANCH_ID_BYTES, "source_branch", Endian::Big)?)
            .map_err(|_| {
                Error::Corruption("invalid source_branch in MergeProgress frame".into())
            })?;
    let target_branch =
        BranchId::parse(r.read_str_u16(MAX_BRANCH_ID_BYTES, "target_branch", Endian::Big)?)
            .map_err(|_| {
                Error::Corruption("invalid target_branch in MergeProgress frame".into())
            })?;
    let strategy = match r.read_u8()? {
        0 => MergeStrategy::FailOnConflict,
        1 => MergeStrategy::PreferBranch,
        2 => MergeStrategy::PreferMain,
        other => {
            return Err(Error::Corruption(
                format!("corrupt MergeProgress: unknown strategy tag {other}").into(),
            ));
        }
    };
    let next_cursor = match r.read_u8()? {
        0 => None,
        1 => Some(
            r.read_bytes_u32(
                volume::tree::MAX_KEY_BYTES,
                "merge_next_cursor",
                Endian::Big,
            )?
            .to_vec(),
        ),
        other => {
            return Err(Error::Corruption(
                format!("corrupt MergeProgress: unknown cursor flag {other}").into(),
            ));
        }
    };
    let applied = r.read_u64_be()?;
    let skipped = r.read_u64_be()?;
    let completed = match r.read_u8()? {
        0 => false,
        1 => true,
        other => {
            return Err(Error::Corruption(
                format!("corrupt MergeProgress: unknown completed flag {other}").into(),
            ));
        }
    };
    let committed_generation = match r.read_u8()? {
        0 => None,
        1 => Some(r.read_u64_be()?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt MergeProgress: unknown generation flag {other}").into(),
            ));
        }
    };
    let merged_at_ms = r.read_u64_be()?;
    r.finish()?;
    Ok(MergeProgress {
        merge_id,
        source_branch,
        target_branch,
        strategy,
        next_cursor,
        applied,
        skipped,
        completed,
        committed_generation,
        merged_at_ms,
    })
}

/// Fixed-width 24-byte per-branch lineage/mutation generation counters stored at `\x82branch_state/<id>`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub base_main_write_gen: u64,
    pub base_target_overlay_gen: u64,
    pub last_overlay_gen: u64,
}

impl State {
    /// Fixed serialized byte width of [`State`].
    pub const ENCODED_BYTES: usize = 24;

    /// Encode into 24 big-endian bytes.
    pub fn encode(self) -> [u8; Self::ENCODED_BYTES] {
        let mut buf = [0u8; Self::ENCODED_BYTES];
        buf[..8].copy_from_slice(&self.base_main_write_gen.to_be_bytes());
        buf[8..16].copy_from_slice(&self.base_target_overlay_gen.to_be_bytes());
        buf[16..].copy_from_slice(&self.last_overlay_gen.to_be_bytes());
        buf
    }

    /// Decode from 24 big-endian bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::ENCODED_BYTES {
            return Err(Error::Corruption("invalid branch internal state".into()));
        }
        Ok(Self {
            base_main_write_gen: model::binary::read_u64_be(&bytes[..8])?,
            base_target_overlay_gen: model::binary::read_u64_be(&bytes[8..16])?,
            last_overlay_gen: model::binary::read_u64_be(&bytes[16..])?,
        })
    }

    /// Decode an optional [`State`] stored on a `\x82branch_pin/` record.
    ///
    /// Callers storing only an 8-byte `base_generation` pin marker decode as `Ok(None)`.
    pub fn decode_pin(bytes: &[u8]) -> Result<Option<Self>> {
        if bytes.len() == size_of::<u64>() {
            let _ = model::binary::read_u64_be(bytes)?;
            return Ok(None);
        }
        Self::decode(bytes).map(Some)
    }
}

/// Test-only raw `GJBR01` encoder kept private to this crate; production paths MUST call
/// [`encode_branch_ref`] with the format read from their `BranchFrameFormatSource`.
#[cfg(test)]
pub(crate) fn encode_ref(meta: &BranchRef) -> Result<Vec<u8>> {
    encode_branch_ref(meta, BranchFrameFormat::Gjbr01)
}
