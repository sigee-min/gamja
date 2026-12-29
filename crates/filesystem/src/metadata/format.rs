use ::model::*;
use volume::kv::TableDefinition;

pub(super) const SYSTEM: TableDefinition<&str, u64> = TableDefinition::new("system");
pub(super) const OP_COUNTERS: TableDefinition<u64, &[u8]> = TableDefinition::new("op_counters");
pub(super) const OPERATIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("operations");
pub(super) const OBJECTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("objects");
pub const SCHEMA_VERSION: u64 = 2;
const RECORD_VERSION: u8 = 3;
const MAX_RECORD_BYTES: usize =
    2 + 8 + 16 + 8 + 8 + 2 + MAX_OBJECT_KEY_BYTES + 8 + 32 + 8 + 4 + MAX_META_BYTES;

pub(super) fn operation_key(dataset: DatasetId, operation: OperationId) -> [u8; 24] {
    let mut key = [0u8; 24];
    key[..8].copy_from_slice(&dataset.0.to_be_bytes());
    key[8..].copy_from_slice(&operation.0.to_be_bytes());
    key
}

pub(super) fn object_key(dataset: DatasetId, key: &str) -> Result<Vec<u8>> {
    validate_object_key_len(key)?;
    let mut bytes = Vec::with_capacity(8 + key.len());
    bytes.extend_from_slice(&dataset.0.to_be_bytes());
    bytes.extend_from_slice(key.as_bytes());
    Ok(bytes)
}

pub(super) fn decode_operation(
    bytes: &[u8],
    dataset: DatasetId,
    operation: OperationId,
) -> Result<OperationRecord> {
    let record = OperationRecord::decode(bytes)?;
    if record.request.dataset_id != dataset || record.request.operation_id != operation {
        return Err(Error::corruption(
            "operation key and record identity differ",
        ));
    }
    Ok(record)
}

pub(super) fn decode_object(
    bytes: &[u8],
    dataset: DatasetId,
    key: &str,
) -> Result<CommittedObject> {
    decode_description(bytes, dataset, key).map(|(obj, _)| obj)
}

pub(super) fn decode_description(
    bytes: &[u8],
    dataset: DatasetId,
    key: &str,
) -> Result<(CommittedObject, Vec<u8>)> {
    let record = OperationRecord::decode(bytes)?;
    if record.request.dataset_id != dataset || record.request.key != key {
        return Err(Error::corruption(
            "namespace key and record identity differ",
        ));
    }
    let Outcome::Committed {
        generation,
        receipt,
    } = record.outcome
    else {
        return Err(Error::corruption(
            "namespace refers to an uncommitted operation",
        ));
    };
    Ok((
        CommittedObject {
            dataset_id: dataset,
            key: record.request.key,
            generation,
            receipt,
        },
        record.application_metadata,
    ))
}

#[derive(Debug)]
pub(super) struct OperationRecord {
    pub(super) deleted: u64,
    pub(super) request: UploadRequest,
    pub(super) outcome: Outcome,
    pub(super) application_metadata: Vec<u8>,
}

#[derive(Debug)]
pub(super) enum Outcome {
    Pending,
    Committed {
        generation: u64,
        receipt: PreparedReceipt,
    },
    Aborted,
}

impl OperationRecord {
    const HEADER_BYTES: usize = 1 + 1 + 8 + 16 + 8 + 8 + 2 + 4;
    const COMMITTED_BYTES: usize = 8 + 32 + 8;

    pub(super) fn committed_len(key_bytes: usize, metadata_bytes: usize) -> usize {
        Self::HEADER_BYTES + Self::COMMITTED_BYTES + key_bytes + metadata_bytes
    }

    pub(super) fn pending(
        request: UploadRequest,
        tx: &volume::kv::WriteTransaction<'_>,
    ) -> Result<Self> {
        let deleted = deleted_in(tx, &object_key(request.dataset_id, &request.key)?)?;
        Ok(Self {
            deleted,
            request,
            outcome: Outcome::Pending,
            application_metadata: Vec::new(),
        })
    }

    pub(super) fn check_request(&self, request: &UploadRequest) -> Result<()> {
        if &self.request != request {
            return Err(Error::conflict(
                "operation ID was used with a different request",
            ));
        }
        Ok(())
    }

    pub(super) fn committed_object(&self) -> Result<CommittedObject> {
        let Outcome::Committed {
            generation,
            receipt,
        } = &self.outcome
        else {
            return Err(Error::corruption(
                "namespace refers to an uncommitted operation",
            ));
        };
        Ok(CommittedObject {
            dataset_id: self.request.dataset_id,
            key: self.request.key.clone(),
            generation: *generation,
            receipt: receipt.clone(),
        })
    }

    pub(super) fn decision(&self) -> Result<OperationDecision> {
        Ok(match &self.outcome {
            Outcome::Pending => OperationDecision::Pending(self.request.clone()),
            Outcome::Committed { .. } => OperationDecision::Committed(self.committed_object()?),
            Outcome::Aborted => OperationDecision::Aborted(self.request.clone()),
        })
    }

    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        self.request.validate()?;
        let key_len = binary::checked_u16_len(self.request.key.len(), "metadata key")?;
        let meta_len = binary::checked_u32_len(
            self.application_metadata.len(),
            "metadata application_metadata",
        )?;
        let length = if matches!(self.outcome, Outcome::Committed { .. }) {
            Self::committed_len(self.request.key.len(), self.application_metadata.len())
        } else {
            Self::HEADER_BYTES + self.request.key.len() + self.application_metadata.len()
        };
        let mut bytes = Vec::with_capacity(length);
        bytes.push(RECORD_VERSION);
        bytes.push(match self.outcome {
            Outcome::Pending => 0,
            Outcome::Committed { .. } => 1,
            Outcome::Aborted => 2,
        });
        bytes.extend_from_slice(&self.request.dataset_id.0.to_be_bytes());
        bytes.extend_from_slice(&self.request.operation_id.0.to_be_bytes());
        bytes.extend_from_slice(&self.request.expected_generation.to_be_bytes());
        bytes.extend_from_slice(&self.deleted.to_be_bytes());
        bytes.extend_from_slice(&key_len.to_be_bytes());
        bytes.extend_from_slice(self.request.key.as_bytes());
        if let Outcome::Committed {
            generation,
            receipt,
        } = &self.outcome
        {
            bytes.extend_from_slice(&generation.to_be_bytes());
            bytes.extend_from_slice(&receipt.content_hash.0);
            bytes.extend_from_slice(&receipt.logical_bytes.to_be_bytes());
        }
        bytes.extend_from_slice(&meta_len.to_be_bytes());
        bytes.extend_from_slice(&self.application_metadata);
        Ok(bytes)
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(Error::corruption("metadata record exceeds size limit"));
        }
        let mut cursor = binary::ByteCursor::new(bytes);
        if cursor.read_u8()? != RECORD_VERSION {
            return Err(Error::corruption("unsupported metadata record version"));
        }
        let state = cursor.read_u8()?;
        let dataset_id = DatasetId(cursor.read_u64_be()?);
        let operation_id = OperationId(cursor.read_u128_be()?);
        let expected_generation = cursor.read_u64_be()?;
        let deleted = cursor.read_u64_be()?;
        let key_len = cursor.read_u16_be()? as usize;
        if !is_valid_object_key_len(key_len) {
            return Err(Error::corruption("invalid metadata key length"));
        }
        let key = std::str::from_utf8(cursor.read_slice(key_len)?)
            .map_err(|_| Error::corruption("invalid UTF-8 metadata key"))?
            .to_owned();
        let request = UploadRequest {
            dataset_id,
            operation_id,
            key,
            expected_generation,
        };
        let outcome = match state {
            0 => Outcome::Pending,
            1 => {
                let generation = cursor.read_u64_be()?;
                if expected_generation.max(deleted).checked_add(1) != Some(generation) {
                    return Err(Error::corruption("invalid committed generation"));
                }
                let content_hash = ChunkId(cursor.read_bytes::<32>()?);
                let logical_bytes = cursor.read_u64_be()?;
                Outcome::Committed {
                    generation,
                    receipt: PreparedReceipt {
                        dataset_id,
                        operation_id,
                        content_hash,
                        logical_bytes,
                    },
                }
            }
            2 => Outcome::Aborted,
            _ => return Err(Error::corruption("unknown metadata decision state")),
        };
        let meta_len = cursor.read_u32_be()? as usize;
        if meta_len > MAX_META_BYTES {
            return Err(Error::corruption("oversized application metadata"));
        }
        let application_metadata = cursor.read_slice(meta_len)?.to_vec();
        if !cursor.is_empty() {
            return Err(Error::corruption("trailing metadata record bytes"));
        }
        Ok(Self {
            deleted,
            request,
            outcome,
            application_metadata,
        })
    }
}

pub(super) fn deletion_key(encoded: &[u8]) -> Vec<u8> {
    [b"\x80pool/object-fence/".as_slice(), encoded].concat()
}

pub(super) fn removal(generation: u64, deleted: Option<ObjectVersion>) -> [u8; 41] {
    let mut out = [0; 41];
    out[..8].copy_from_slice(&generation.to_be_bytes());
    if let Some(version) = deleted {
        out[8] = 1;
        out[9..].copy_from_slice(&version.0);
    }
    out
}

pub(super) fn decode_removal(raw: &[u8]) -> Result<(u64, Option<ObjectVersion>)> {
    let Some((header, version)) = raw.split_last_chunk::<32>() else {
        return Err(Error::corruption("short removal fence"));
    };
    let [generation @ .., kind] = header else {
        return Err(Error::corruption("missing removal kind"));
    };
    let generation = binary::read_u64_be(generation)?;
    if header.len() != 9 || generation == 0 {
        return Err(Error::corruption("invalid removal generation"));
    }
    match kind {
        0 if version == &[0; 32] => Ok((generation, None)),
        1 => Ok((generation, Some(ObjectVersion(*version)))),
        _ => Err(Error::corruption("invalid removal kind")),
    }
}

pub(super) fn deleted_in(tx: &volume::kv::WriteTransaction<'_>, encoded: &[u8]) -> Result<u64> {
    use contracts::storage::Transaction as _;
    Ok(tx
        .read_guarded(&deletion_key(encoded))?
        .as_deref()
        .map(decode_removal)
        .transpose()?
        .unwrap_or_default()
        .0)
}

impl super::MetadataStore {
    pub fn removal_fence(
        &self,
        dataset: DatasetId,
        key: &str,
    ) -> Result<(u64, Option<ObjectVersion>)> {
        Ok(self
            .database
            .raw_store()
            .snapshot()?
            .get_with(&deletion_key(&object_key(dataset, key)?), decode_removal)?
            .unwrap_or_default())
    }
}
