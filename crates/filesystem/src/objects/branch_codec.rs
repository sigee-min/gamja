//! Codec and key parsing for object branches.

use ::model::{DatasetId, Error, MAX_META_BYTES, ObjectInfo, PreparedReceipt, Result};
use contracts::branch_cow::{BRANCH_OBJ_PREFIX, BRANCH_OBJ_RECORD_MAGIC, BRANCH_OBJ_TAG_DELETED};

const TAG_DELETED: u8 = BRANCH_OBJ_TAG_DELETED;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BranchObjectEntry {
    Deleted,
    LiveReceipt {
        modified_secs: Option<u64>,
        application_metadata: Vec<u8>,
        receipt: PreparedReceipt,
    },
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
