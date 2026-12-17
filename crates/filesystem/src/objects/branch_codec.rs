//! Codec, key envelopes, and Send+Sync trait adapters for object branches.

use ::model::{
    DatasetId, Error, MAX_META_BYTES, ObjectInfo, ObjectReference, PreparedReceipt, Result,
};
use contracts::{
    BlobPort, NamespacePort,
    branch::BranchSelector,
    branch_cow::{
        BRANCH_OBJ_PREFIX, BRANCH_OBJ_RECORD_MAGIC, BRANCH_OBJ_TAG_DELETED, branch_obj_key,
        branch_obj_prefix, encode_deleted_object_entry, encode_object_preimage_bytes,
    },
};

const TAG_DELETED: u8 = BRANCH_OBJ_TAG_DELETED;

/// `BlobPort` adapter with `Send + Sync` bounds required by `ReadBody` and `ObjectService`.
pub trait SyncBlobPort: BlobPort + Send + Sync {}
impl<T: BlobPort + Send + Sync + ?Sized> SyncBlobPort for T {}

/// `NamespacePort` adapter with `Send + Sync` bounds required by `ObjectService`.
pub trait SyncNamespacePort: NamespacePort + Send + Sync {}
impl<T: NamespacePort + Send + Sync + ?Sized> SyncNamespacePort for T {}

/// Encode `(selector, key)` via [`BranchSelector::encode_envelope`].
pub fn encode_branch_object_key(selector: &BranchSelector, key: &str) -> Result<String> {
    selector.encode_envelope(key)
}

/// Decode a branch-prefixed key envelope via [`BranchSelector::decode_envelope`].
pub fn decode_branch_object_key(raw_key: &str) -> Result<Option<(BranchSelector, &str)>> {
    BranchSelector::decode_envelope(raw_key)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BranchObjectEntry {
    Deleted,
    LiveReceipt {
        modified_secs: Option<u64>,
        application_metadata: Vec<u8>,
        receipt: PreparedReceipt,
    },
}

pub(crate) fn dataset_obj_prefix(dataset: DatasetId) -> Vec<u8> {
    branch_obj_prefix(dataset)
}

pub(crate) fn dataset_obj_key(dataset: DatasetId, key: &str) -> Result<Vec<u8>> {
    branch_obj_key(dataset, key)
}

/// Parse `\x82obj/<dataset_id_be>/<key>` into `(DatasetId, &str)`.
pub fn parse_dataset_obj_key(raw: &[u8]) -> Option<(DatasetId, &str)> {
    let rest = raw.strip_prefix(BRANCH_OBJ_PREFIX)?;
    if rest.len() < 10 || rest[8] != b'/' {
        return None;
    }
    let ds = DatasetId(::model::binary::read_u64_be(&rest[..8]).ok()?);
    let key = std::str::from_utf8(&rest[9..]).ok()?;
    if key.is_empty() {
        return None;
    }
    Some((ds, key))
}

pub(crate) fn encode_deleted_entry() -> Vec<u8> {
    encode_deleted_object_entry()
}

/// Encode the internal KV branch key (`\x82obj/<dataset_be8>/<key>`) for an object.
pub fn encode_branch_object_key_bytes(dataset: DatasetId, key: &str) -> Result<Vec<u8>> {
    branch_obj_key(dataset, key)
}

/// Encode an object's pre-mutation state for `\x82branch_hist/` COW history:
/// - `None` (object did not exist before the `main` write) -> [`BranchObjectEntry::Deleted`]
/// - `Some(info)` (existing blob object overwritten/deleted on `main`) -> receipt + metadata header
pub fn encode_object_preimage(info: Option<&ObjectInfo>) -> Result<Vec<u8>> {
    let Some(info) = info else {
        return encode_object_preimage_bytes(None);
    };
    let ObjectReference::Blob(receipt) = &info.reference else {
        return Err(Error::InvalidArgument(
            "COW branch pre-image requires a native blob object".into(),
        ));
    };
    encode_object_preimage_bytes(Some((receipt, &info.application_metadata)))
}

pub(crate) fn encode_receipt_entry_meta(
    modified_secs: Option<u64>,
    application_metadata: &[u8],
) -> Result<Vec<u8>> {
    contracts::branch_cow::encode_receipt_entry_meta(modified_secs, application_metadata)
}

pub fn decode_branch_entry(raw: &[u8]) -> Result<BranchObjectEntry> {
    Ok(match decode_branch_record(raw)? {
        None => BranchObjectEntry::Deleted,
        Some(record) => BranchObjectEntry::LiveReceipt {
            modified_secs: record.modified_secs,
            application_metadata: record.metadata.to_vec(),
            receipt: record.receipt,
        },
    })
}

/// Validate the complete object record without copying metadata during GC.
pub fn decode_branch_receipt(raw: &[u8]) -> Result<Option<PreparedReceipt>> {
    Ok(decode_branch_record(raw)?.map(|record| record.receipt))
}

struct BranchRecord<'a> {
    receipt: PreparedReceipt,
    modified_secs: Option<u64>,
    metadata: &'a [u8],
}

fn decode_branch_record(raw: &[u8]) -> Result<Option<BranchRecord<'_>>> {
    if let Some((receipt, meta_bytes)) = contracts::branch_cow::decode_receipt_payload(raw)? {
        if meta_bytes.len() < 13 {
            return Err(Error::Corruption("truncated branch receipt meta".into()));
        }
        let modified_secs = match meta_bytes[0] {
            0 => None,
            1 => Some(::model::binary::read_u64_be(&meta_bytes[1..9])?),
            _ => return Err(Error::Corruption("invalid modified flag".into())),
        };
        let meta_len =
            u32::from_be_bytes(::model::binary::read_bytes::<4>(&meta_bytes[9..13])?) as usize;
        if meta_len > MAX_META_BYTES || meta_bytes.len() != 13 + meta_len {
            return Err(Error::Corruption("invalid branch receipt meta len".into()));
        }
        return Ok(Some(BranchRecord {
            modified_secs,
            metadata: &meta_bytes[13..],
            receipt,
        }));
    }

    let Some(rest) = raw.strip_prefix(BRANCH_OBJ_RECORD_MAGIC) else {
        return Err(Error::Corruption(
            "invalid branch object record magic".into(),
        ));
    };
    let Some((&tag, body)) = rest.split_first() else {
        return Err(Error::Corruption("truncated branch object tag".into()));
    };
    match tag {
        TAG_DELETED => {
            if !body.is_empty() {
                return Err(Error::Corruption("invalid branch object delete tag".into()));
            }
            Ok(None)
        }
        _ => Err(Error::Corruption("unknown branch object tag".into())),
    }
}

pub(crate) fn entry_to_object_info(
    dataset: DatasetId,
    key: &str,
    as_of_gen: u64,
    entry: &BranchObjectEntry,
) -> Result<Option<ObjectInfo>> {
    match entry {
        BranchObjectEntry::Deleted => Ok(None),
        BranchObjectEntry::LiveReceipt {
            modified_secs: _,
            application_metadata,
            receipt,
        } => {
            let info = ObjectInfo::from_blob(
                ::model::CommittedObject {
                    dataset_id: dataset,
                    key: key.to_owned(),
                    generation: as_of_gen.max(1),
                    receipt: receipt.clone(),
                },
                application_metadata.clone(),
            )?;
            Ok(Some(info))
        }
    }
}
