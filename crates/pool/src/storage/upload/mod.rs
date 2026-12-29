use super::{
    Storage, UploadOutcome,
    validation::{validate_committed, validate_receipt},
};
use contracts::{BlobPort, MetadataPort};
use model::{Error, ObjectCommit, OperationDecision, PreparedReceipt, Result, UploadRequest};
use std::io::Read;

impl<M: MetadataPort, B: BlobPort> Storage<M, B> {
    /// Publish a stream only after durable Blob preparation and Metadata commit.
    ///
    /// A retry always prepares/verifies the supplied content, including when Metadata has
    /// already committed this operation. An error never implicitly aborts prepared data.
    pub fn upload(&self, request: &UploadRequest, input: &mut dyn Read) -> Result<UploadOutcome> {
        self.upload_committing(request, input, |receipt| {
            self.metadata.commit_upload(request, receipt)
        })
    }

    pub(crate) fn upload_committing(
        &self,
        request: &UploadRequest,
        input: &mut dyn Read,
        commit: impl FnOnce(&PreparedReceipt) -> Result<ObjectCommit>,
    ) -> Result<UploadOutcome> {
        request.validate()?;
        if request.expected_generation == u64::MAX {
            return Err(Error::InvalidArgument(
                "generation cannot be incremented".into(),
            ));
        }
        self.metadata.begin_upload(request)?;
        let prepared =
            self.blob
                .prepare_with_size(request.dataset_id, request.operation_id, input)?;
        let receipt = prepared.receipt;
        validate_receipt(request.dataset_id, request.operation_id, &receipt)?;

        let (object, mutation) = match commit(&receipt) {
            Ok(ObjectCommit { object, mutation }) => (object, Some(mutation)),
            Err(error @ Error::OutcomeUnknown(_)) => {
                // A lost commit reply does not authorize an abort. Resolve a durable
                // COMMITTED result if possible; otherwise leave the operation protected.
                // The decision cannot tell whether this call or another committed it.
                match self
                    .metadata
                    .decision(request.dataset_id, request.operation_id)
                {
                    Ok(OperationDecision::Committed(object)) => (object, None),
                    _ => return Err(error),
                }
            }
            Err(error) => return Err(error),
        };
        validate_committed(request, &receipt, &object)?;
        Ok(UploadOutcome {
            object,
            mutation,
            stored_bytes: prepared.stored_bytes,
        })
    }
}
