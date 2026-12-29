use super::{Storage, validation::decision_cursor};
use contracts::{BlobPort, MetadataPort};
use model::{DatasetId, Error, OperationDecision, OperationId, Result};

impl<M: MetadataPort, B: BlobPort> Storage<M, B> {
    pub fn decision(
        &self,
        dataset: DatasetId,
        operation: OperationId,
    ) -> Result<OperationDecision> {
        let decision = self.metadata.decision(dataset, operation)?;
        if decision_cursor(&decision)? != (dataset, operation) {
            return Err(Error::Corruption(
                "metadata returned another operation".into(),
            ));
        }
        Ok(decision)
    }

    /// Persist ABORTED before reclamation, or return the existing receipt if already COMMITTED.
    pub fn abort(&self, dataset: DatasetId, operation: OperationId) -> Result<OperationDecision> {
        let decision = self.metadata.abort_upload(dataset, operation)?;
        if decision_cursor(&decision)? != (dataset, operation) {
            return Err(Error::Corruption(
                "metadata returned another operation".into(),
            ));
        }
        if matches!(decision, OperationDecision::Pending(_)) {
            return Err(Error::Corruption(
                "abort did not persist a terminal decision".into(),
            ));
        }
        Ok(decision)
    }
}
