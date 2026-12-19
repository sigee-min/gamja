#![forbid(unsafe_code)]
//! Keyspace prefixes and compact binary codecs for `\x82proj/` and `\x82proj_inode/`.

use contracts::{
    binary_serde::{LenWidth, WireConfig, decode_sealed, encode_sealed},
    branch::BranchId,
    table::decision::{BranchPhase, BranchReservation, ProjectionClaim},
    unified_view::{
        MAX_PROJECTION_PATH_BYTES, MAX_PROJECTION_RBAC_ENTRIES, ProjectedChunkSpan, ProjectedInode,
        ProjectedInodeKind, ProjectionId, ProjectionMode, ProjectionRbacScope, ProjectionRef,
        ProjectionSource, validate_entry_name, validate_export_path,
    },
};
use model::{
    Error, PreparedReceipt, Result,
    binary::{Endian, Magic},
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

pub use contracts::storage::{PROJ_INODE_PREFIX, PROJ_PREFIX};

const PROJ_REF_MAGIC: &[u8; 8] = &Magic::PoolProjectionRef.as_8();
const PROJ_REF_VERSION: u16 = 2;
const INCARNATION_BYTES: usize = std::mem::size_of::<u128>();

const INODE_MAGIC: &[u8; 5] = &Magic::PoolProjectionInode.as_5();
const KIND_DIR: u8 = 0;
const KIND_FILE: u8 = 1;

const CATALOG_WIRE: WireConfig = WireConfig {
    endian: Endian::Big,
    str_len: LenWidth::U16,
    seq_len: LenWidth::U16,
    max_str_bytes: MAX_PROJECTION_PATH_BYTES,
    max_bytes: MAX_PROJECTION_PATH_BYTES,
    max_seq_len: MAX_PROJECTION_RBAC_ENTRIES,
    max_depth: 4,
    reject_non_finite_floats: false,
    label: "projection catalog record",
};

#[derive(Serialize, Deserialize)]
enum WireSource<'a> {
    S3(Cow<'a, str>, Cow<'a, str>),
    Oci(Cow<'a, str>, Cow<'a, str>),
}

#[derive(Serialize, Deserialize)]
enum WireMode<'a> {
    ReadOnly,
    CowBranch(Cow<'a, str>),
}

/// Durable catalog entry pairing the public [`ProjectionRef`] with the mount-unique
/// incarnation that isolates each mount's inode and COW overlay namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProjectionCatalogRecord {
    pub record: ProjectionRef,
    pub incarnation: u128,
}

/// `\x82proj/<projection_id>`
pub fn proj_meta_key(id: &ProjectionId) -> Vec<u8> {
    let mut key = Vec::with_capacity(PROJ_PREFIX.len() + id.as_bytes().len());
    key.extend_from_slice(PROJ_PREFIX);
    key.extend_from_slice(id.as_bytes());
    key
}

/// `\x82proj_inode/<projection_id>\0` from raw projection ID bytes.
pub(crate) fn proj_inode_prefix_bytes(id_bytes: &[u8]) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(PROJ_INODE_PREFIX.len() + id_bytes.len() + 1);
    prefix.extend_from_slice(PROJ_INODE_PREFIX);
    prefix.extend_from_slice(id_bytes);
    prefix.push(0);
    prefix
}

/// `\x82proj_inode/<projection_id>\0`
pub fn proj_inode_prefix(id: &ProjectionId) -> Vec<u8> {
    proj_inode_prefix_bytes(id.as_bytes())
}

fn mount_key(id: &ProjectionId, incarnation: u128, tag: u8, extra: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(
        PROJ_INODE_PREFIX.len() + id.as_bytes().len() + 1 + INCARNATION_BYTES + 1 + extra,
    );
    key.extend_from_slice(PROJ_INODE_PREFIX);
    key.extend_from_slice(id.as_bytes());
    key.push(0);
    key.extend_from_slice(&incarnation.to_be_bytes());
    key.push(tag);
    key
}

/// `\x82proj_inode/<projection_id>\0<incarnation_u128_be>i<inode_u64_be>`
pub fn proj_inode_key(id: &ProjectionId, incarnation: u128, inode: u64) -> Vec<u8> {
    let mut key = mount_key(id, incarnation, b'i', 8);
    key.extend_from_slice(&inode.to_be_bytes());
    key
}

/// `\x82proj_inode/<projection_id>\0<incarnation_u128_be>d<parent_inode_u64_be>\0`
pub fn proj_dentry_prefix(id: &ProjectionId, incarnation: u128, parent_inode: u64) -> Vec<u8> {
    let mut key = mount_key(id, incarnation, b'd', 9);
    key.extend_from_slice(&parent_inode.to_be_bytes());
    key.push(0);
    key
}

/// `\x82proj_inode/<projection_id>\0<incarnation_u128_be>d<parent_inode_u64_be>\0<name>`
pub fn proj_dentry_key(
    id: &ProjectionId,
    incarnation: u128,
    parent_inode: u64,
    name: &str,
) -> Result<Vec<u8>> {
    validate_entry_name(name)?;
    let prefix = proj_dentry_prefix(id, incarnation, parent_inode);
    let total = prefix
        .len()
        .checked_add(name.len())
        .filter(|&len| len <= volume::tree::MAX_KEY_BYTES)
        .ok_or(Error::InvalidArgument(
            "projected dentry key exceeds tree key limit".into(),
        ))?;
    let mut key = Vec::with_capacity(total);
    key.extend_from_slice(&prefix);
    key.extend_from_slice(name.as_bytes());
    Ok(key)
}

/// `\x82proj_inode/<projection_id>\0<incarnation_u128_be>n`
pub fn proj_next_inode_key(id: &ProjectionId, incarnation: u128) -> Vec<u8> {
    mount_key(id, incarnation, b'n', 0)
}

/// `\x82proj_inode/<projection_id>\0<incarnation_u128_be>r<inode_u64_be>\0`
pub fn proj_overlay_receipt_prefix(id: &ProjectionId, incarnation: u128, inode: u64) -> Vec<u8> {
    let mut key = mount_key(id, incarnation, b'r', 9);
    key.extend_from_slice(&inode.to_be_bytes());
    key.push(0);
    key
}

/// `\x82proj_inode/<projection_id>\0<incarnation_u128_be>r<inode_u64_be>\0<operation_id_u128_be>`
pub fn proj_overlay_receipt_key(
    id: &ProjectionId,
    incarnation: u128,
    inode: u64,
    op_id: u128,
) -> Vec<u8> {
    let mut key = mount_key(id, incarnation, b'r', 25);
    key.extend_from_slice(&inode.to_be_bytes());
    key.push(0);
    key.extend_from_slice(&op_id.to_be_bytes());
    key
}

/// Projection-owned durable receipt retirement intents, keyed by inode (including deleted inodes).
/// `\x82proj_inode/<projection_id>\0<incarnation_u128_be>c`
pub(crate) fn proj_retirement_prefix(id: &ProjectionId, incarnation: u128) -> Vec<u8> {
    mount_key(id, incarnation, b'c', 0)
}

/// `\x82proj_inode/<projection_id>\0<incarnation_u128_be>c<inode_u64_be>`: an empty value denotes pending retirement.
pub(crate) fn proj_retirement_key(id: &ProjectionId, incarnation: u128, inode: u64) -> Vec<u8> {
    let mut key = mount_key(id, incarnation, b'c', 8);
    key.extend_from_slice(&inode.to_be_bytes());
    key
}

pub(crate) fn decode_retirement_inode(key: &[u8], prefix: &[u8]) -> Result<u64> {
    let suffix = key
        .strip_prefix(prefix)
        .ok_or_else(|| Error::Corruption("invalid projection retirement key".into()))?;
    model::binary::read_u64_be(suffix)
}

pub(crate) fn decode_overlay_receipt_operation(key: &[u8], prefix: &[u8]) -> Result<u128> {
    let suffix = key
        .strip_prefix(prefix)
        .ok_or_else(|| Error::Corruption("invalid projection receipt key".into()))?;
    model::binary::read_u128_be(suffix)
}

/// Role of a persisted `\x82proj_inode/` record, derived from its mount-incarnation key layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProjectionRecordKey {
    /// `<incarnation>i<inode>`: the receipt-reachability authority for GC.
    Inode,
    /// `<incarnation>r<inode>\0<operation>`: a receipt index row, never an independent root.
    OverlayReceipt,
    /// Dentry, inode allocator, or retirement intent rows; they carry no receipts.
    Namespace,
}

/// Classify a key for GC and history reachability.
///
/// Returns `Ok(None)` for keys outside `\x82proj_inode/`. Every key inside that keyspace must
/// match the mount-incarnation layout exactly; anything else (including pre-incarnation
/// records) is incompatible persisted storage and fails closed so GC can never silently omit
/// projection roots and reclaim their data.
pub(crate) fn classify_projection_record_key(key: &[u8]) -> Result<Option<ProjectionRecordKey>> {
    let Some(rest) = key.strip_prefix(PROJ_INODE_PREFIX) else {
        return Ok(None);
    };
    let incompatible =
        || Error::Corruption("incompatible projection record key layout; refusing GC".into());
    let sep = rest.iter().position(|&b| b == 0).ok_or_else(incompatible)?;
    let suffix = rest[sep + 1..]
        .get(INCARNATION_BYTES..)
        .ok_or_else(incompatible)?;
    let (&tag, body) = suffix.split_first().ok_or_else(incompatible)?;
    let kind = match (tag, body.len()) {
        (b'i', 8) => ProjectionRecordKey::Inode,
        (b'r', 25) if body[8] == 0 => ProjectionRecordKey::OverlayReceipt,
        (b'd', len) if len > 9 && body[8] == 0 => ProjectionRecordKey::Namespace,
        (b'n', 0) | (b'c', 8) => ProjectionRecordKey::Namespace,
        _ => return Err(incompatible()),
    };
    Ok(Some(kind))
}

/// The inode span list is the reachability authority for projection overlay receipts.
/// Both cleanup replay and GC (including branch history) derive roots from this iterator.
pub(crate) fn inode_receipts(
    inode: &ProjectedInode,
) -> impl Iterator<Item = Result<PreparedReceipt>> + '_ {
    inode
        .spans
        .iter()
        .map(|span| span.decode_receipt().map(|(receipt, _)| receipt))
}

/// Decode `<name>` from a `\x82proj_inode/<id>\0d<parent_be>\0<name>` key.
/// Persisted invalid names fail closed instead of being listed as unreachable entries.
pub fn decode_dentry_name<'a>(key: &'a [u8], prefix: &[u8]) -> Result<&'a str> {
    let raw = key
        .strip_prefix(prefix)
        .ok_or_else(|| Error::Corruption("invalid projected dentry key prefix".into()))?;
    let name = std::str::from_utf8(raw)
        .map_err(|_| Error::Corruption("non-UTF8 projected dentry name".into()))?;
    validate_entry_name(name)
        .map_err(|_| Error::Corruption("invalid persisted projected dentry name".into()))?;
    Ok(name)
}

pub(crate) fn encode_catalog_record(entry: &ProjectionCatalogRecord) -> Result<Vec<u8>> {
    if entry.incarnation == 0 {
        return Err(Error::InvalidArgument(
            "projection mount incarnation must be non-zero".into(),
        ));
    }
    let r = &entry.record;
    r.source.validate()?;
    r.mode.validate()?;
    r.rbac.validate()?;
    let source = match &r.source {
        ProjectionSource::S3Bucket { bucket, prefix } => {
            WireSource::S3(Cow::Borrowed(bucket), Cow::Borrowed(prefix))
        }
        ProjectionSource::OciRepositoryTag {
            repository,
            reference,
        } => WireSource::Oci(Cow::Borrowed(repository), Cow::Borrowed(reference)),
    };
    let mode = match &r.mode {
        ProjectionMode::ReadOnly => WireMode::ReadOnly,
        ProjectionMode::CowBranchOverlay { branch_id } => {
            WireMode::CowBranch(Cow::Borrowed(branch_id.as_str()))
        }
    };
    let encoded = encode_sealed(
        PROJ_REF_MAGIC,
        PROJ_REF_VERSION,
        256,
        &(
            r.projection_id.as_str(),
            &r.export_path,
            &source,
            &mode,
            &r.rbac,
            r.file_count,
            r.dir_count,
            r.total_bytes,
            r.copied_bytes,
            r.created_at_ms,
            entry.incarnation,
        ),
        CATALOG_WIRE,
    )?;
    if encoded.len() > volume::tree::MAX_VALUE_BYTES {
        return Err(Error::InvalidArgument(
            "projection catalog record exceeds value limit".into(),
        ));
    }
    Ok(encoded)
}

pub(crate) fn decode_catalog_record(bytes: &[u8]) -> Result<ProjectionCatalogRecord> {
    let (
        id_str,
        export_path,
        source,
        mode,
        rbac,
        file_count,
        dir_count,
        total_bytes,
        copied_bytes,
        created_at_ms,
        incarnation,
    ): (
        String,
        String,
        WireSource<'_>,
        WireMode<'_>,
        ProjectionRbacScope,
        _,
        _,
        _,
        _,
        _,
        _,
    ) = decode_sealed(bytes, PROJ_REF_MAGIC, PROJ_REF_VERSION, CATALOG_WIRE)?;
    let corrupt = |msg: &'static str| Error::Corruption(msg.into());
    let projection_id = ProjectionId::parse(&id_str)
        .map_err(|_| corrupt("corrupt projection catalog record: invalid projection_id"))?;
    validate_export_path(&export_path)
        .map_err(|_| corrupt("corrupt projection catalog record: invalid export_path"))?;
    let source = match source {
        WireSource::S3(b, p) => ProjectionSource::S3Bucket {
            bucket: b.into_owned(),
            prefix: p.into_owned(),
        },
        WireSource::Oci(repo, r) => ProjectionSource::OciRepositoryTag {
            repository: repo.into_owned(),
            reference: r.into_owned(),
        },
    };
    let mode = match mode {
        WireMode::ReadOnly => ProjectionMode::ReadOnly,
        WireMode::CowBranch(b) => ProjectionMode::CowBranchOverlay {
            branch_id: BranchId::parse(&b)
                .map_err(|_| corrupt("corrupt projection catalog record: invalid branch_id"))?,
        },
    };
    source
        .validate()
        .and_then(|()| mode.validate())
        .and_then(|()| rbac.validate())
        .map_err(|_| corrupt("corrupt projection catalog record: invalid fields"))?;
    if incarnation == 0 {
        return Err(corrupt(
            "corrupt projection catalog record: zero mount incarnation",
        ));
    }
    Ok(ProjectionCatalogRecord {
        record: ProjectionRef {
            projection_id,
            export_path,
            source,
            mode,
            rbac,
            file_count,
            dir_count,
            total_bytes,
            copied_bytes,
            created_at_ms,
        },
        incarnation,
    })
}

/// Borrowed view of a [`ProjectedInode`] for zero-allocation lazy-path binary encoding.
pub struct ProjectedInodeRef<'a> {
    pub inode: u64,
    pub parent_inode: u64,
    pub name: &'a str,
    /// Non-authoritative materialized path; parent/name links own namespace resolution.
    pub full_path: &'a str,
    pub kind: ProjectedInodeKind,
    pub size_bytes: u64,
    pub mode: u32,
    pub mtime_secs: u64,
    pub spans: &'a [ProjectedChunkSpan],
}

pub fn encode_inode(inode: &ProjectedInode) -> Result<Vec<u8>> {
    encode_inode_ref(&ProjectedInodeRef {
        inode: inode.inode,
        parent_inode: inode.parent_inode,
        name: &inode.name,
        full_path: &inode.full_path,
        kind: inode.kind,
        size_bytes: inode.size_bytes,
        mode: inode.mode,
        mtime_secs: inode.mtime_secs,
        spans: &inode.spans,
    })
}

pub fn encode_inode_ref(inode: &ProjectedInodeRef<'_>) -> Result<Vec<u8>> {
    let name_bytes = inode.name.as_bytes();
    let path_bytes = inode.full_path.as_bytes();
    let name_len = u16::try_from(name_bytes.len())
        .map_err(|_| Error::InvalidArgument("projected inode name exceeds u16".into()))?;
    let path_len = u32::try_from(path_bytes.len())
        .map_err(|_| Error::InvalidArgument("projected inode full_path exceeds u32".into()))?;
    let span_count = u32::try_from(inode.spans.len())
        .map_err(|_| Error::InvalidArgument("projected inode span count exceeds u32".into()))?;

    let mut out =
        Vec::with_capacity(64 + name_bytes.len() + path_bytes.len() + inode.spans.len() * 114);
    out.extend_from_slice(INODE_MAGIC);
    out.extend_from_slice(&inode.inode.to_be_bytes());
    out.extend_from_slice(&inode.parent_inode.to_be_bytes());
    out.push(match inode.kind {
        ProjectedInodeKind::Directory => KIND_DIR,
        ProjectedInodeKind::File => KIND_FILE,
    });
    out.extend_from_slice(&inode.mode.to_be_bytes());
    out.extend_from_slice(&inode.size_bytes.to_be_bytes());
    out.extend_from_slice(&inode.mtime_secs.to_be_bytes());
    out.extend_from_slice(&name_len.to_be_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(&path_len.to_be_bytes());
    out.extend_from_slice(path_bytes);
    out.extend_from_slice(&span_count.to_be_bytes());
    for span in inode.spans {
        let rcpt_len = u16::try_from(span.receipt_bytes.len()).map_err(|_| {
            Error::InvalidArgument("projected span receipt_bytes exceeds u16".into())
        })?;
        out.extend_from_slice(&span.logical_offset.to_be_bytes());
        out.extend_from_slice(&span.length.to_be_bytes());
        out.extend_from_slice(&span.chunk_id);
        out.extend_from_slice(&rcpt_len.to_be_bytes());
        out.extend_from_slice(&span.receipt_bytes);
    }
    if out.len() > volume::tree::MAX_VALUE_BYTES {
        return Err(Error::InvalidArgument(
            "encoded projected inode exceeds volume value limit".into(),
        ));
    }
    Ok(out)
}

/// Decode the persisted inode payload. Namespace callers must resolve the path from parent/name
/// links, since an ancestor may have moved since these bytes were written.
pub fn decode_inode(bytes: &[u8]) -> Result<ProjectedInode> {
    let mut cursor = model::binary::ByteCursor::new(bytes);
    if cursor.read_slice(5)? != INODE_MAGIC {
        return Err(Error::Corruption("invalid projected inode magic".into()));
    }
    let inode = cursor.read_u64_be()?;
    let parent_inode = cursor.read_u64_be()?;
    let kind = match cursor.read_u8()? {
        KIND_DIR => ProjectedInodeKind::Directory,
        KIND_FILE => ProjectedInodeKind::File,
        _ => return Err(Error::Corruption("unknown projected inode kind".into())),
    };
    let mode = cursor.read_u32_be()?;
    let size_bytes = cursor.read_u64_be()?;
    let mtime_secs = cursor.read_u64_be()?;
    let name_len = usize::from(cursor.read_u16_be()?);
    let name = cursor.read_str(name_len)?.to_owned();
    let path_len = cursor.read_u32_be()? as usize;
    let full_path = cursor.read_str(path_len)?.to_owned();
    let span_count = cursor.read_u32_be()? as usize;
    let mut spans = Vec::with_capacity(span_count.min(1024));
    for _ in 0..span_count {
        let logical_offset = cursor.read_u64_be()?;
        let length = cursor.read_u64_be()?;
        let chunk_id = cursor.read_bytes::<32>()?;
        let rcpt_len = usize::from(cursor.read_u16_be()?);
        let receipt_bytes = cursor.read_slice(rcpt_len)?.to_vec();
        spans.push(ProjectedChunkSpan {
            logical_offset,
            length,
            chunk_id,
            receipt_bytes,
        });
    }
    cursor.finish()?;
    Ok(ProjectedInode {
        inode,
        parent_inode,
        name,
        full_path,
        kind,
        size_bytes,
        mode,
        mtime_secs,
        spans,
    })
}

/// Kept out of the mount tree so reclamation cannot erase the high-water mark.
pub(super) fn claim_key(id: &ProjectionId) -> Vec<u8> {
    [
        contracts::branch_cow::BRANCH_STATE_PREFIX,
        b"\0projection/",
        id.as_bytes(),
    ]
    .concat()
}

pub(super) fn claim(
    snapshot: &volume::Snapshot,
    id: &ProjectionId,
) -> Result<Option<ProjectionClaim>> {
    let row = snapshot.get_with(&claim_key(id), ProjectionClaim::decode)?;
    if row.as_ref().is_some_and(|p| {
        p.id != *id || !matches!(p.phase, BranchPhase::Creating | BranchPhase::Deleting)
    }) {
        return Err(Error::corruption("wrong projection stamp"));
    }
    Ok(row)
}

pub(super) fn check_origin(
    snapshot: &volume::Snapshot,
    mode: &ProjectionMode,
    pin: Option<&ProjectionClaim>,
) -> Result<()> {
    let origin = pin.and_then(|p| p.origin.as_deref());
    let ProjectionMode::CowBranchOverlay { branch_id } = mode else {
        return if origin.is_none() {
            Ok(())
        } else {
            Err(Error::conflict("unexpected projection origin"))
        };
    };
    let stamp = snapshot.get_with(
        &BranchReservation::stamp_key(branch_id),
        BranchReservation::decode,
    )?;
    match (stamp, origin) {
        (Some(s), Some(expected))
            if s.phase == BranchPhase::Creating
                && s.branch == branch_id.as_str()
                && s.successor(BranchPhase::Live)? == *expected =>
        {
            Ok(())
        }
        (None, None) if pin.is_none() => Ok(()),
        _ => Err(Error::conflict("projection branch incarnation changed")),
    }
}

pub(super) fn check_mount(snapshot: &volume::Snapshot, record: &ProjectionRef) -> Result<()> {
    let pin = claim(snapshot, &record.projection_id)?;
    if pin
        .as_ref()
        .is_some_and(|p| p.phase != BranchPhase::Creating)
    {
        return Err(Error::conflict("projection removed"));
    }
    check_origin(snapshot, &record.mode, pin.as_ref())
}
