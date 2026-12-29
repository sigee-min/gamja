//! Immutable request-ID mapping points to the existing authoritative operation decision.
use super::{MetadataStore, format::*};
use ::model::*;
use contracts::{NamespacePort, NamespacePublication};
use volume::kv::WriteTransaction;

pub(crate) const PUBLICATIONS: volume::kv::TableDefinition<&[u8], &[u8]> =
    volume::kv::TableDefinition::new("object_publications");
pub(crate) fn key(request: &PublicationRequest) -> [u8; 40] {
    mapping_key(request.dataset_id, request.request_id)
}
pub(super) fn mapping_key(dataset: DatasetId, id: ChunkId) -> [u8; 40] {
    let mut key = [0; 40];
    key[..8].copy_from_slice(&dataset.0.to_be_bytes());
    key[8..].copy_from_slice(&id.0);
    key
}
pub(crate) fn encode_mapping(fingerprint: ChunkId, operation: OperationId) -> [u8; 49] {
    let mut mapping = [0; 49];
    mapping[0] = 1;
    mapping[1..33].copy_from_slice(&fingerprint.0);
    mapping[33..].copy_from_slice(&operation.0.to_be_bytes());
    mapping
}
pub(crate) fn decode(bytes: &[u8], fingerprint: ChunkId) -> Result<OperationId> {
    if bytes.len() != 49 || bytes[0] != 1 {
        return Err(Error::corruption("invalid publication mapping"));
    }
    if bytes[1..33] != fingerprint.0 {
        return Err(Error::conflict(
            "publication request ID reused with a different request",
        ));
    }
    Ok(OperationId(binary::read_u128_be(&bytes[33..])?))
}
pub(crate) fn validate_record(
    record: &OperationRecord,
    request: &PublicationRequest,
) -> Result<()> {
    if record.request.key != request.key {
        return Err(Error::corruption("publication key mismatch"));
    }
    Ok(())
}
pub(crate) fn pending_in(
    tx: &WriteTransaction<'_>,
    request: &PublicationRequest,
    fingerprint: ChunkId,
) -> Result<Option<OperationRecord>> {
    let table = tx.open_table(PUBLICATIONS)?;
    let Some(value) = table.get(key(request).as_slice())? else {
        return Ok(None);
    };
    let operation = decode(value.value(), fingerprint)?;
    let operations = tx.open_table(OPERATIONS)?;
    let value = operations
        .get(operation_key(request.dataset_id, operation).as_slice())?
        .ok_or_else(|| Error::corruption("publication points to missing operation"))?;
    Ok(Some(decode_operation(
        value.value(),
        request.dataset_id,
        operation,
    )?))
}
pub(crate) fn verify_schema(tx: &volume::kv::ReadTransaction) -> Result<()> {
    let version = tx
        .open_table(SYSTEM)?
        .get("object_publication_version")?
        .map(|v| v.value());
    if version != Some(1) {
        return Err(Error::corruption(
            "missing or unsupported publication schema",
        ));
    }
    tx.open_table(PUBLICATIONS)?;
    Ok(())
}
impl MetadataStore {
    pub fn check_unpublished(&self, dataset: DatasetId, id: ChunkId) -> Result<()> {
        let tx = self.database.begin_read()?;
        if tx
            .open_table(PUBLICATIONS)?
            .get(mapping_key(dataset, id).as_slice())?
            .is_some()
        {
            return Err(Error::conflict("publication already decided"));
        }
        Ok(())
    }
}
impl NamespacePublication for MetadataStore {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let fingerprint = request.fingerprint()?;
        let tx = self.database.begin_read()?;
        let table = tx.open_table(PUBLICATIONS)?;
        let Some(value) = table.get(key(request).as_slice())? else {
            return Ok(None);
        };
        let operation = decode(value.value(), fingerprint)?;
        let operations = tx.open_table(OPERATIONS)?;
        let value = operations
            .get(operation_key(request.dataset_id, operation).as_slice())?
            .ok_or_else(|| Error::corruption("publication points to missing operation"))?;
        let record = decode_operation(value.value(), request.dataset_id, operation)?;
        validate_record(&record, request)?;
        match record.outcome {
            Outcome::Pending => Ok(None),
            Outcome::Aborted => Err(Error::conflict("publication operation was aborted")),
            Outcome::Committed { .. } => Ok(Some(ObjectInfo::from_blob(
                record.committed_object()?,
                record.application_metadata,
            )?)),
        }
    }
    fn reserve_publication(&self, request: &PublicationRequest) -> Result<UploadRequest> {
        let fingerprint = request.fingerprint()?;
        let operation = self.allocate_operation(request.dataset_id)?;
        let tx = self.database.begin_write_for(request.dataset_id.0)?;
        if let Some(existing) = pending_in(&tx, request, fingerprint)? {
            validate_record(&existing, request)?;
            if matches!(existing.outcome, Outcome::Aborted) {
                return Err(Error::conflict("publication operation was aborted"));
            }
            return Ok(existing.request);
        }
        let objects = tx.open_table(OBJECTS)?;
        let current = objects
            .get(object_key(request.dataset_id, &request.key)?.as_slice())?
            .map(|v| decode_object(v.value(), request.dataset_id, &request.key))
            .transpose()?;
        match request.condition {
            ObjectCondition::Any => {}
            ObjectCondition::Missing => {
                if current.is_some() {
                    return Err(Error::conflict("object exists"));
                }
            }
            ObjectCondition::Version(version) => {
                if current
                    .as_ref()
                    .map(|object| ObjectInfo::from_blob(object.clone(), vec![]))
                    .transpose()?
                    .is_none_or(|object| object.version != version)
                {
                    return Err(Error::conflict("object version changed"));
                }
            }
        }
        let upload = UploadRequest {
            dataset_id: request.dataset_id,
            key: request.key.clone(),
            operation_id: operation,
            expected_generation: current.map_or(0, |object| object.generation),
        };
        upload
            .expected_generation
            .checked_add(1)
            .ok_or_else(|| Error::conflict("namespace generation exhausted"))?;
        let mapping = encode_mapping(fingerprint, operation);
        tx.open_table(PUBLICATIONS)?
            .insert(key(request).as_slice(), mapping.as_slice())?;
        let encoded = OperationRecord::pending(upload.clone(), &tx)?.encode()?;
        tx.open_table(OPERATIONS)?.insert(
            operation_key(request.dataset_id, operation).as_slice(),
            encoded.as_slice(),
        )?;
        drop(objects);
        tx.commit()?;
        Ok(upload)
    }
    fn commit_publication(
        &self,
        request: &PublicationRequest,
        upload: &UploadRequest,
        receipt: &PreparedReceipt,
    ) -> Result<ObjectCommit> {
        let fingerprint = request.fingerprint()?;
        let mut finalized_metadata: Option<Vec<u8>> = None;
        for _ in 0..super::database::COUNTER_CAS_RETRIES {
            let (tx, capture_cow) = self.begin_object_mutation_tx(request.dataset_id)?;
            let record = pending_in(&tx, request, fingerprint)?.ok_or(Error::NotFound)?;
            record.check_request(upload)?;
            if let Outcome::Committed {
                receipt: existing, ..
            } = &record.outcome
            {
                if existing != receipt {
                    return Err(Error::conflict(
                        "operation was committed with different content",
                    ));
                }
                return Ok(ObjectCommit::replayed(record.committed_object()?));
            }
            let metadata = match &finalized_metadata {
                Some(bytes) => bytes.as_slice(),
                None => {
                    let bytes = contracts::object_meta::finalize_metadata(
                        &request.application_metadata,
                        receipt.logical_bytes,
                        receipt.content_hash,
                    )?;
                    finalized_metadata.insert(bytes).as_slice()
                }
            };
            match self.commit_object_record_in(
                &tx,
                super::operation::CommitRecordParams {
                    request: upload,
                    receipt,
                    condition: request.condition,
                    metadata,
                    policy: super::operation::PreconditionRejectionPolicy::AbortPending,
                    capture_cow,
                },
            )? {
                super::operation::CommitRecordOutcome::Committed(committed) => {
                    let _s3_event_guard = if committed.mutation != ObjectMutation::Replayed {
                        self.stage_s3_created_event_in(
                            &tx,
                            &committed.object,
                            metadata,
                            contracts::s3_events::publication_kind()
                                .unwrap_or(contracts::s3_events::ObjectCreatedKind::Put),
                        )?
                    } else {
                        None
                    };
                    if tx.commit_checked()? {
                        return Ok(committed);
                    }
                }
                super::operation::CommitRecordOutcome::Rejected(rejection) => {
                    if tx.commit_checked()? {
                        return Err(rejection);
                    }
                }
            }
        }
        Err(Error::conflict(
            "dataset quota counter contention exhausted retries",
        ))
    }
}
