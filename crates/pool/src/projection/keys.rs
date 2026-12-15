#![forbid(unsafe_code)]
//! Keyspace prefixes and compact binary codecs for `\x82proj/` and `\x82proj_inode/`.

use contracts::{
    branch::BranchId,
    table::decision::{BranchPhase, BranchReservation, ProjectionClaim},
    unified_view::{
        MAX_PROJECTION_ID_BYTES, MAX_PROJECTION_PATH_BYTES, MAX_PROJECTION_RBAC_ENTRIES,
        ProjectedChunkSpan, ProjectedInode, ProjectedInodeKind, ProjectionId, ProjectionMode,
        ProjectionRbacScope, ProjectionRef, ProjectionSource, validate_entry_name,
        validate_export_path,
    },
};
use model::{
    Error, PreparedReceipt, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic, open_sealed_frame, seal_versioned_frame},
};

pub use contracts::storage::{PROJ_INODE_PREFIX, PROJ_PREFIX};

const PROJ_REF_MAGIC: &[u8; 8] = &Magic::PoolProjectionRef.as_8();
const PROJ_REF_VERSION: u16 = 2;
const INCARNATION_BYTES: usize = std::mem::size_of::<u128>();
const SOURCE_S3_BUCKET: u8 = 0;
const SOURCE_OCI_REPO_TAG: u8 = 1;
const MODE_READ_ONLY: u8 = 0;
const MODE_COW_BRANCH: u8 = 1;
const MAX_PROJECTION_TOKEN_BYTES: usize = 256;

const INODE_MAGIC: &[u8; 5] = &Magic::PoolProjectionInode.as_5();
const KIND_DIR: u8 = 0;
const KIND_FILE: u8 = 1;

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

fn write_str_list(w: &mut BinaryWriter, list: &[String], field: &'static str) -> Result<()> {
    w.write_len_u16(list.len(), MAX_PROJECTION_RBAC_ENTRIES, field, Endian::Big)?;
    for item in list {
        w.write_str_u16(item, MAX_PROJECTION_TOKEN_BYTES, field, Endian::Big)?;
    }
    Ok(())
}

fn read_str_list(r: &mut BinaryReader<'_>, field: &'static str) -> Result<Vec<String>> {
    let count = r.read_len_u16(MAX_PROJECTION_RBAC_ENTRIES, field, Endian::Big)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(
            r.read_str_u16(MAX_PROJECTION_TOKEN_BYTES, field, Endian::Big)?
                .to_owned(),
        );
    }
    Ok(out)
}

pub(crate) fn encode_catalog_record(entry: &ProjectionCatalogRecord) -> Result<Vec<u8>> {
    if entry.incarnation == 0 {
        return Err(Error::InvalidArgument(
            "projection mount incarnation must be non-zero".into(),
        ));
    }
    let record = &entry.record;
    let encoded = seal_versioned_frame(PROJ_REF_MAGIC, PROJ_REF_VERSION, Endian::Big, 256, |w| {
        w.write_str_u16(
            record.projection_id.as_str(),
            MAX_PROJECTION_ID_BYTES,
            "projection_id",
            Endian::Big,
        )?;
        w.write_str_u16(
            &record.export_path,
            MAX_PROJECTION_PATH_BYTES,
            "export_path",
            Endian::Big,
        )?;
        match &record.source {
            ProjectionSource::S3Bucket { bucket, prefix } => {
                w.write_u8(SOURCE_S3_BUCKET);
                w.write_str_u16(bucket, MAX_PROJECTION_TOKEN_BYTES, "s3_bucket", Endian::Big)?;
                w.write_str_u16(prefix, MAX_PROJECTION_PATH_BYTES, "s3_prefix", Endian::Big)?;
            }
            ProjectionSource::OciRepositoryTag {
                repository,
                reference,
            } => {
                w.write_u8(SOURCE_OCI_REPO_TAG);
                w.write_str_u16(
                    repository,
                    MAX_PROJECTION_TOKEN_BYTES,
                    "oci_repository",
                    Endian::Big,
                )?;
                w.write_str_u16(
                    reference,
                    MAX_PROJECTION_TOKEN_BYTES,
                    "oci_reference",
                    Endian::Big,
                )?;
            }
        }
        match &record.mode {
            ProjectionMode::ReadOnly => w.write_u8(MODE_READ_ONLY),
            ProjectionMode::CowBranchOverlay { branch_id } => {
                w.write_u8(MODE_COW_BRANCH);
                w.write_str_u16(
                    branch_id.as_str(),
                    MAX_PROJECTION_TOKEN_BYTES,
                    "branch_id",
                    Endian::Big,
                )?;
            }
        }
        w.write_str_u16(
            &record.rbac.owner_principal,
            MAX_PROJECTION_TOKEN_BYTES,
            "owner_principal",
            Endian::Big,
        )?;
        write_str_list(w, &record.rbac.allowed_principals, "allowed_principals")?;
        write_str_list(w, &record.rbac.allow_read_roles, "allow_read_roles")?;
        write_str_list(w, &record.rbac.allow_write_roles, "allow_write_roles")?;
        w.write_bool(record.rbac.read_only_for_non_owners);
        w.write_u64_be(record.file_count);
        w.write_u64_be(record.dir_count);
        w.write_u64_be(record.total_bytes);
        w.write_u64_be(record.copied_bytes);
        w.write_u64_be(record.created_at_ms);
        w.write_u128_be(entry.incarnation);
        Ok(())
    })?;
    if encoded.len() > volume::tree::MAX_VALUE_BYTES {
        return Err(Error::InvalidArgument(
            "projection catalog record exceeds value limit".into(),
        ));
    }
    Ok(encoded)
}

pub(crate) fn decode_catalog_record(bytes: &[u8]) -> Result<ProjectionCatalogRecord> {
    let mut r = open_sealed_frame(
        bytes,
        PROJ_REF_MAGIC,
        PROJ_REF_VERSION,
        Endian::Big,
        "projection catalog record",
    )?;
    let projection_id = ProjectionId::parse(r.read_str_u16(
        MAX_PROJECTION_ID_BYTES,
        "projection_id",
        Endian::Big,
    )?)
    .map_err(|_| {
        Error::Corruption("corrupt projection catalog record: invalid projection_id".into())
    })?;
    let export_path = r
        .read_str_u16(MAX_PROJECTION_PATH_BYTES, "export_path", Endian::Big)?
        .to_owned();
    validate_export_path(&export_path).map_err(|_| {
        Error::Corruption("corrupt projection catalog record: invalid export_path".into())
    })?;
    let source = match r.read_u8()? {
        SOURCE_S3_BUCKET => ProjectionSource::S3Bucket {
            bucket: r
                .read_str_u16(MAX_PROJECTION_TOKEN_BYTES, "s3_bucket", Endian::Big)?
                .to_owned(),
            prefix: r
                .read_str_u16(MAX_PROJECTION_PATH_BYTES, "s3_prefix", Endian::Big)?
                .to_owned(),
        },
        SOURCE_OCI_REPO_TAG => ProjectionSource::OciRepositoryTag {
            repository: r
                .read_str_u16(MAX_PROJECTION_TOKEN_BYTES, "oci_repository", Endian::Big)?
                .to_owned(),
            reference: r
                .read_str_u16(MAX_PROJECTION_TOKEN_BYTES, "oci_reference", Endian::Big)?
                .to_owned(),
        },
        other => {
            return Err(Error::Corruption(
                format!("corrupt projection catalog record: unknown source tag {other}").into(),
            ));
        }
    };
    source.validate().map_err(|_| {
        Error::Corruption("corrupt projection catalog record: invalid source".into())
    })?;
    let mode = match r.read_u8()? {
        MODE_READ_ONLY => ProjectionMode::ReadOnly,
        MODE_COW_BRANCH => {
            let branch_id = BranchId::parse(r.read_str_u16(
                MAX_PROJECTION_TOKEN_BYTES,
                "branch_id",
                Endian::Big,
            )?)
            .map_err(|_| {
                Error::Corruption("corrupt projection catalog record: invalid branch_id".into())
            })?;
            ProjectionMode::CowBranchOverlay { branch_id }
        }
        other => {
            return Err(Error::Corruption(
                format!("corrupt projection catalog record: unknown mode tag {other}").into(),
            ));
        }
    };
    mode.validate()
        .map_err(|_| Error::Corruption("corrupt projection catalog record: invalid mode".into()))?;
    let rbac = ProjectionRbacScope {
        owner_principal: r
            .read_str_u16(MAX_PROJECTION_TOKEN_BYTES, "owner_principal", Endian::Big)?
            .to_owned(),
        allowed_principals: read_str_list(&mut r, "allowed_principals")?,
        allow_read_roles: read_str_list(&mut r, "allow_read_roles")?,
        allow_write_roles: read_str_list(&mut r, "allow_write_roles")?,
        read_only_for_non_owners: r.read_bool()?,
    };
    rbac.validate()
        .map_err(|_| Error::Corruption("corrupt projection catalog record: invalid rbac".into()))?;
    let file_count = r.read_u64_be()?;
    let dir_count = r.read_u64_be()?;
    let total_bytes = r.read_u64_be()?;
    let copied_bytes = r.read_u64_be()?;
    let created_at_ms = r.read_u64_be()?;
    let incarnation = r.read_u128_be()?;
    if incarnation == 0 {
        return Err(Error::Corruption(
            "corrupt projection catalog record: zero mount incarnation".into(),
        ));
    }
    r.finish()?;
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

#[cfg(test)]
mod tests {
    use contracts::storage::{
        KvBatchOp, Tkv1Limits, decode_tkv1_ops, encode_tkv1_ops, is_authoritative_kv_key,
    };

    use super::*;

    #[test]
    fn projection_keys_keep_persisted_bytes_and_replicated_admission() -> Result<()> {
        let id = ProjectionId::parse("p1")?;
        let inc = 0x1112_1314_1516_1718_191a_1b1c_1d1e_1f20;
        let inode = 0x0102_0304_0506_0708;
        let op_id = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10;
        let persisted: [(Vec<u8>, &[u8]); 5] = [
            (proj_meta_key(&id), b"\x82proj/p1"),
            (
                proj_inode_key(&id, inc, inode),
                b"\x82proj_inode/p1\0\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20i\x01\x02\x03\x04\x05\x06\x07\x08",
            ),
            (
                proj_dentry_key(&id, inc, inode, "file")?,
                b"\x82proj_inode/p1\0\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20d\x01\x02\x03\x04\x05\x06\x07\x08\0file",
            ),
            (
                proj_next_inode_key(&id, inc),
                b"\x82proj_inode/p1\0\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20n",
            ),
            (
                proj_overlay_receipt_key(&id, inc, inode, op_id),
                b"\x82proj_inode/p1\0\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20r\x01\x02\x03\x04\x05\x06\x07\x08\0\
                  \x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10",
            ),
        ];
        for (key, expected) in &persisted {
            assert_eq!(key.as_slice(), *expected);
        }

        let kinds = persisted
            .iter()
            .map(|(key, _)| classify_projection_record_key(key))
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(kinds[0], None);
        assert_eq!(kinds[1], Some(ProjectionRecordKey::Inode));
        assert_eq!(kinds[2], Some(ProjectionRecordKey::Namespace));
        assert_eq!(kinds[3], Some(ProjectionRecordKey::Namespace));
        assert_eq!(kinds[4], Some(ProjectionRecordKey::OverlayReceipt));
        assert_eq!(
            classify_projection_record_key(&proj_retirement_key(&id, inc, inode))?,
            Some(ProjectionRecordKey::Namespace)
        );

        assert_eq!(proj_inode_prefix(&id), b"\x82proj_inode/p1\0");
        assert_eq!(
            proj_dentry_prefix(&id, inc, inode),
            b"\x82proj_inode/p1\0\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20d\x01\x02\x03\x04\x05\x06\x07\x08\0",
        );
        assert_eq!(
            proj_overlay_receipt_prefix(&id, inc, inode),
            b"\x82proj_inode/p1\0\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20r\x01\x02\x03\x04\x05\x06\x07\x08\0",
        );

        let ops = persisted
            .each_ref()
            .map(|(key, _)| KvBatchOp::Put(key, b"value"));
        let batch = encode_tkv1_ops(ops, 0)?;
        let limits = Tkv1Limits::default();
        assert_eq!(
            decode_tkv1_ops(&batch, &limits, is_authoritative_kv_key)?,
            ops
        );

        for key in [b"\x82proj".as_slice(), b"\x82proj_inode".as_slice()] {
            let batch = encode_tkv1_ops([KvBatchOp::Delete(key)], 0)?;
            assert!(matches!(
                decode_tkv1_ops(&batch, &limits, is_authoritative_kv_key),
                Err(Error::InvalidArgument(_))
            ));
        }

        Ok(())
    }

    #[test]
    fn pre_incarnation_projection_keys_fail_closed() {
        // Pre-incarnation layouts: `<id>\0i<inode>`, `<id>\0n`, `<id>\0r<inode>\0<op>`.
        let legacy: [&[u8]; 4] = [
            b"\x82proj_inode/p1\0i\x01\x02\x03\x04\x05\x06\x07\x08",
            b"\x82proj_inode/p1\0n",
            b"\x82proj_inode/p1\0r\x01\x02\x03\x04\x05\x06\x07\x08\0\
              \x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10",
            b"\x82proj_inode/p1",
        ];
        for key in legacy {
            assert!(
                matches!(
                    classify_projection_record_key(key),
                    Err(Error::Corruption(_))
                ),
                "{key:?}"
            );
        }
    }
}
