use super::Storage;
use contracts::{BlobPort, NamespacePort, NamespacePublication, ObjectPublication, ObjectService};
use model::*;
use std::io::{Read, Write};

pub struct ObjectCommitParams<'a> {
    pub dataset: DatasetId,
    pub key: &'a str,
    pub condition: ObjectCondition,
    pub metadata: &'a [u8],
    pub current: Option<&'a ObjectInfo>,
}

impl<M: NamespacePort, B: BlobPort> Storage<M, B> {
    /// Put an object using caller-supplied visibility for precondition checks
    /// and a caller-supplied commit hook around the final metadata publication.
    ///
    /// `begin_upload` and streaming `blob.prepare` execute before `commit`, while
    /// preserving private-upload abort and `OutcomeUnknown` recovery semantics.
    pub fn put_object_committing(
        &self,
        params: ObjectCommitParams<'_>,
        input: &mut dyn Read,
        commit: impl FnOnce(&M, &UploadRequest, &PreparedReceipt) -> Result<ObjectCommit>,
    ) -> Result<model::PutOutcome> {
        contracts::object_meta::validate_application_metadata(params.metadata)?;
        self.put_object_committing_validated(params, input, commit)
    }

    fn put_object_committing_validated(
        &self,
        params: ObjectCommitParams<'_>,
        input: &mut dyn Read,
        commit: impl FnOnce(&M, &UploadRequest, &PreparedReceipt) -> Result<ObjectCommit>,
    ) -> Result<model::PutOutcome> {
        let ObjectCommitParams {
            dataset,
            key,
            condition,
            metadata,
            current,
        } = params;
        super::check_condition(condition, current)?;
        let request = UploadRequest {
            dataset_id: dataset,
            operation_id: self.metadata.allocate_operation(dataset)?,
            key: key.to_owned(),
            expected_generation: current.map_or(0, |object| object.generation),
        };
        let outcome = self.upload_committing(&request, input, |receipt| {
            commit(&self.metadata, &request, receipt)
        });
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                // This operation ID is private to this call, unlike explicit upload().
                // Never abort an uncertain publication or reverse a terminal decision.
                if !matches!(error, Error::OutcomeUnknown(_)) {
                    match self.decision(dataset, request.operation_id) {
                        Ok(OperationDecision::Pending(ref pending)) if pending == &request => {
                            self.abort(dataset, request.operation_id)?;
                        }
                        Ok(_) | Err(Error::NotFound) => {}
                        Err(_) => {
                            return Err(Error::OutcomeUnknown(
                                "private upload cleanup decision unavailable; recovery required"
                                    .into(),
                            ));
                        }
                    }
                }
                return Err(error);
            }
        };
        let out_meta = if contracts::object_meta::active_metadata_finalizer() {
            self.metadata
                .object_metadata(dataset, outcome.object.receipt.operation_id)?
        } else {
            metadata.to_vec()
        };
        outcome.describe(out_meta)
    }

    /// Idempotently publish an object with caller-supplied hooks around
    /// reservation and final publication commit, keeping streaming `blob.prepare`
    /// outside both hooks.
    ///
    /// The returned object carries this call's [`ObjectMutation`]: an identity already published
    /// before this call is [`ObjectMutation::Replayed`]; otherwise the outcome is the one the
    /// transactional `commit` owner reports, so a concurrent idempotent caller that loses the
    /// publication race also observes a replay rather than a second replacement.
    pub fn put_object_once_committing(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
        reserve: impl FnOnce(&dyn NamespacePublication) -> Result<UploadRequest>,
        commit: impl FnOnce(
            &dyn NamespacePublication,
            &UploadRequest,
            &PreparedReceipt,
        ) -> Result<ObjectCommit>,
    ) -> Result<model::PutOutcome> {
        let publication = self.metadata.publication_metadata();
        if let Some(object) = publication.lookup_publication(request)? {
            return Ok(PutOutcome::Replayed {
                info: object.replayed(),
            });
        }
        contracts::object_meta::validate_application_metadata(&request.application_metadata)?;
        let upload = reserve(publication)?;
        // Check again after reservation: another writer may already have completed this identity.
        if let Some(object) = publication.lookup_publication(request)? {
            return Ok(PutOutcome::Replayed {
                info: object.replayed(),
            });
        }
        let outcome = match self.upload_committing(&upload, input, |receipt| {
            commit(publication, &upload, receipt)
        }) {
            Ok(outcome) => outcome,
            Err(error) => {
                // Reclaim prepared staging when metadata authoritatively persisted a
                // terminal ABORTED decision (e.g. stale generation/precondition rejection).
                // Never abort a still-Pending publication: uncertain or transient failures
                // must remain resumable under the same request identity.
                if let Ok(decision @ OperationDecision::Aborted(_)) =
                    self.decision(upload.dataset_id, upload.operation_id)
                {
                    let _ = self.notify(&decision);
                    if matches!(error, Error::OutcomeUnknown(_)) {
                        return Err(Error::conflict("publication operation was aborted"));
                    }
                }
                return Err(error);
            }
        };
        if (outcome.mutation == Some(ObjectMutation::Replayed)
            || contracts::object_meta::active_metadata_finalizer())
            && let Some(object) = publication.lookup_publication(request)?
        {
            return Ok(match outcome.mutation {
                Some(ObjectMutation::Replayed) => PutOutcome::Replayed {
                    info: object.replayed(),
                },
                Some(mutation) => PutOutcome::Committed {
                    info: object.with_mutation(mutation),
                    stored_bytes: outcome.stored_bytes,
                },
                None => PutOutcome::Committed {
                    info: object,
                    stored_bytes: outcome.stored_bytes,
                },
            });
        }
        outcome.describe(request.application_metadata.clone())
    }
}

fn checked_range_receipt(
    object: &ObjectInfo,
    offset: u64,
    length: u64,
) -> Result<&PreparedReceipt> {
    let ObjectReference::Blob(receipt) = &object.reference else {
        return Err(Error::InvalidArgument(
            "object reference belongs to another backend".into(),
        ));
    };
    if object.dataset_id != receipt.dataset_id
        || object.size != receipt.logical_bytes
        || object.content_hash != Some(receipt.content_hash)
    {
        return Err(Error::Corruption("invalid object reference".into()));
    }
    if offset
        .checked_add(length)
        .is_none_or(|end| end > object.size)
    {
        return Err(Error::InvalidArgument("read range exceeds object".into()));
    }
    Ok(receipt)
}

impl<M, B> ObjectService for Storage<M, B>
where
    M: NamespacePort + Send + Sync,
    B: BlobPort + Send + Sync,
{
    fn verified_frames(
        &self,
        object: &ObjectInfo,
    ) -> Option<&dyn contracts::frames::VerifiedFrameSource> {
        if !matches!(object.reference, ObjectReference::Blob(_)) {
            return None;
        }
        self.blob
            .verified_frames()
            .map(|_| self as &dyn contracts::frames::VerifiedFrameSource)
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let (object, metadata) = self.metadata.describe_object(dataset, key)?;
        ObjectInfo::from_blob(object, metadata)
    }
    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        contracts::object_meta::validate_application_metadata(metadata)?;
        let current = match self.head_object(dataset, key) {
            Ok(object) => Some(object),
            Err(Error::NotFound) => None,
            Err(error) => return Err(error),
        };
        self.put_object_committing_validated(
            ObjectCommitParams {
                dataset,
                key,
                condition,
                metadata,
                current: current.as_ref(),
            },
            input,
            |namespace, request, receipt| {
                let effective = contracts::object_meta::finalize_metadata(
                    metadata,
                    receipt.logical_bytes,
                    receipt.content_hash,
                )?;
                namespace.commit_object(request, receipt, condition, &effective)
            },
        )
    }
    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let receipt = checked_range_receipt(object, offset, length)?;
        self.blob.read_range(receipt, offset, length, output)
    }
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.metadata.delete_object(dataset, key, condition)
    }
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.metadata.list_objects(dataset, prefix, after, limit)
    }
    fn rename_object(&self, dataset: DatasetId, source: &str, target: &str) -> Result<()> {
        self.metadata.rename_object(dataset, source, target)
    }
}

impl<M, B> contracts::frames::VerifiedFrameSource for Storage<M, B>
where
    M: NamespacePort + Send + Sync,
    B: BlobPort + Send + Sync,
{
    fn get_range_frames(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        let receipt = checked_range_receipt(object, offset, length)?;
        self.blob
            .verified_frames()
            .ok_or(Error::InvalidArgument(
                "verified Blob source unavailable".into(),
            ))?
            .read_range_frames(receipt, offset, length, sink)
    }
}

impl<M, B> ObjectPublication for Storage<M, B>
where
    M: NamespacePort + Send + Sync,
    B: BlobPort + Send + Sync,
{
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.metadata
            .publication_metadata()
            .lookup_publication(request)
    }
    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        self.put_object_once_committing(
            request,
            input,
            |publication| publication.reserve_publication(request),
            |publication, upload, receipt| publication.commit_publication(request, upload, receipt),
        )
    }
}
