//! Codec, key envelopes, and Send+Sync trait adapters for object branches.

use contracts::{
    BlobPort, NamespacePort,
    branch::{BRANCH_RECEIPT_MAGIC, BranchSelector},
    branch_cow::{
        BRANCH_OBJ_PREFIX, BRANCH_OBJ_RECORD_MAGIC, BRANCH_OBJ_TAG_DELETED, branch_obj_key,
        branch_obj_prefix, encode_deleted_object_entry, encode_object_preimage_bytes,
    },
};
use model::{
    ChunkId, DatasetId, Error, MAX_META_BYTES, ObjectInfo, ObjectReference, PreparedReceipt, Result,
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
    let ds = DatasetId(model::binary::read_u64_be(&rest[..8]).ok()?);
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

fn decode_receipt_payload_bytes(raw: &[u8]) -> Result<Option<(PreparedReceipt, &[u8])>> {
    const HEADER: usize = BRANCH_RECEIPT_MAGIC.len() + 8 + 16 + 32 + 8;
    let Some(rest) = raw.strip_prefix(BRANCH_RECEIPT_MAGIC) else {
        return Ok(None);
    };
    if rest.len() < HEADER - BRANCH_RECEIPT_MAGIC.len() {
        return Err(Error::Corruption("truncated branch receipt payload".into()));
    }
    let dataset_id = DatasetId(model::binary::read_u64_be(&rest[..8])?);
    let operation_id = model::OperationId(model::binary::read_u128_be(&rest[8..24])?);
    let content_hash = ChunkId(model::binary::read_bytes::<32>(&rest[24..56])?);
    let logical_bytes = model::binary::read_u64_be(&rest[56..64])?;
    Ok(Some((
        PreparedReceipt {
            dataset_id,
            operation_id,
            content_hash,
            logical_bytes,
        },
        &rest[64..],
    )))
}

pub fn decode_branch_entry(raw: &[u8]) -> Result<BranchObjectEntry> {
    if let Some((receipt, meta_bytes)) = decode_receipt_payload_bytes(raw)? {
        if meta_bytes.len() < 13 {
            return Err(Error::Corruption("truncated branch receipt meta".into()));
        }
        let modified_secs = match meta_bytes[0] {
            0 => None,
            1 => Some(model::binary::read_u64_be(&meta_bytes[1..9])?),
            _ => return Err(Error::Corruption("invalid modified flag".into())),
        };
        let meta_len =
            u32::from_be_bytes(model::binary::read_bytes::<4>(&meta_bytes[9..13])?) as usize;
        if meta_len > MAX_META_BYTES || meta_bytes.len() != 13 + meta_len {
            return Err(Error::Corruption("invalid branch receipt meta len".into()));
        }
        return Ok(BranchObjectEntry::LiveReceipt {
            modified_secs,
            application_metadata: meta_bytes[13..].to_vec(),
            receipt,
        });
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
            Ok(BranchObjectEntry::Deleted)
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
                model::CommittedObject {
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

#[cfg(test)]
mod tests {
    use super::*;
    use model::{OperationDecision, OperationId};
    use std::{
        io::{Read, Write},
        sync::Arc,
    };

    struct MemoryBlob(Vec<u8>);

    impl BlobPort for MemoryBlob {
        fn prepare_with_size(
            &self,
            dataset_id: DatasetId,
            operation_id: OperationId,
            input: &mut dyn Read,
        ) -> Result<contracts::PreparedBlob> {
            let mut buf = Vec::new();
            input.read_to_end(&mut buf)?;
            Ok(contracts::PreparedBlob {
                receipt: PreparedReceipt {
                    dataset_id,
                    operation_id,
                    content_hash: ChunkId::from_bytes(&buf),
                    logical_bytes: buf.len() as u64,
                },
                stored_bytes: buf.len() as u64,
            })
        }

        fn read_range(
            &self,
            _receipt: &PreparedReceipt,
            offset: u64,
            length: u64,
            output: &mut dyn Write,
        ) -> Result<()> {
            let end = offset
                .checked_add(length)
                .filter(|&e| e <= self.0.len() as u64)
                .ok_or_else(|| Error::InvalidArgument("range out of bounds".into()))?;
            output.write_all(&self.0[offset as usize..end as usize])?;
            Ok(())
        }

        fn apply_decision(&self, _decision: &OperationDecision) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn rejects_removed_inline_tag_and_round_trips_receipt_entry() {
        let mut inline_record = Vec::from(BRANCH_OBJ_RECORD_MAGIC.as_slice());
        inline_record.push(1);
        inline_record.extend_from_slice(&[0u8; 64]);
        assert!(matches!(
            decode_branch_entry(&inline_record),
            Err(Error::Corruption(_))
        ));

        assert_eq!(
            decode_branch_entry(&encode_deleted_entry()).unwrap(),
            BranchObjectEntry::Deleted
        );

        let payload = b"receipt-backed-branch-payload";
        let blob: Arc<dyn SyncBlobPort> = Arc::new(MemoryBlob(payload.to_vec()));
        let receipt = blob
            .prepare(
                DatasetId(7),
                OperationId(42),
                &mut std::io::Cursor::new(payload),
            )
            .unwrap();
        let meta_bytes = encode_receipt_entry_meta(Some(1_700_000_000), b"meta-v1").unwrap();
        let mut encoded = Vec::from(BRANCH_RECEIPT_MAGIC);
        encoded.extend_from_slice(&receipt.dataset_id.0.to_be_bytes());
        encoded.extend_from_slice(&receipt.operation_id.0.to_be_bytes());
        encoded.extend_from_slice(&receipt.content_hash.0);
        encoded.extend_from_slice(&receipt.logical_bytes.to_be_bytes());
        encoded.extend_from_slice(&meta_bytes);

        let decoded = decode_branch_entry(&encoded).unwrap();
        assert_eq!(
            decoded,
            BranchObjectEntry::LiveReceipt {
                modified_secs: Some(1_700_000_000),
                application_metadata: b"meta-v1".to_vec(),
                receipt: receipt.clone(),
            }
        );

        let info = entry_to_object_info(DatasetId(7), "obj/key", 5, &decoded)
            .unwrap()
            .unwrap();
        assert_eq!(info.size, payload.len() as u64);
        assert_eq!(info.application_metadata, b"meta-v1");

        let ObjectReference::Blob(decoded_receipt) = info.reference else {
            panic!("decoded branch entry must preserve the Blob receipt");
        };
        assert_eq!(decoded_receipt, receipt);
        let mut out = Vec::new();
        blob.read_range(&decoded_receipt, 8, 6, &mut out).unwrap();
        assert_eq!(out, &payload[8..14]);
    }
}
