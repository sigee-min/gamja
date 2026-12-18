use super::{Storage, validation::validate_object};
use contracts::{BlobPort, MetadataPort};
use model::{CommittedObject, DatasetId, Error, Result};
use std::io::Write;

impl<M: MetadataPort, B: BlobPort> Storage<M, B> {
    pub fn head(&self, dataset: DatasetId, key: &str) -> Result<CommittedObject> {
        contracts::validation::validate_object_key_len(key)?;
        let object = self.metadata.head(dataset, key)?;
        validate_object(&object)?;
        if object.dataset_id != dataset || object.key != key {
            return Err(Error::Corruption("metadata returned another object".into()));
        }
        Ok(object)
    }

    /// Read a single committed generation; the receipt remains readable before finalization.
    pub fn read_range(
        &self,
        dataset: DatasetId,
        key: &str,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<CommittedObject> {
        let end = offset
            .checked_add(length)
            .ok_or(Error::InvalidArgument("read range overflow".into()))?;
        let object = self.head(dataset, key)?;
        if end > object.receipt.logical_bytes {
            return Err(Error::InvalidArgument(
                "read range exceeds object size".into(),
            ));
        }
        self.blob
            .read_range(&object.receipt, offset, length, output)?;
        Ok(object)
    }
}
