use crate::{FileSystem, format::*, model::*};
use ::model::{OperationDecision, UploadRequest};
use contracts::{BlobPort, NamespacePort};
use std::io::Cursor;

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub(crate) fn admit_intent(tx: &volume::kv::WriteTransaction<'_>) -> Result<()> {
        let pending = tx
            .open_table(PREPARING)
            .map_err(backend)?
            .len()
            .map_err(backend)?;
        let decisions = tx
            .open_table(DECISIONS)
            .map_err(backend)?
            .len()
            .map_err(backend)?;
        if pending
            .checked_add(decisions)
            .is_none_or(|count| count >= 4096)
        {
            return Err(Error::Resource);
        }
        Ok(())
    }
    pub(crate) fn prepare_block(
        &self,
        inode: u64,
        block: u64,
        bytes: &[u8],
    ) -> Result<contracts::PreparedBlob> {
        let operation = self.allocator.allocate_operation(self.dataset)?;
        let key = operation_key(self.dataset, operation);
        let tx = self.begin_write()?;
        Self::admit_intent(&tx)?;
        tx.open_table(PREPARING)
            .map_err(backend)?
            .insert(key.as_slice(), block_key(inode, block).as_slice())
            .map_err(backend)?;
        tx.commit().map_err(uncertain)?;
        match self
            .blob
            .prepare_with_size(self.dataset, operation, &mut Cursor::new(bytes))
        {
            Ok(prepared) => {
                let receipt = &prepared.receipt;
                if receipt.dataset_id != self.dataset
                    || receipt.operation_id != operation
                    || receipt.logical_bytes != bytes.len() as u64
                    || receipt.content_hash != ::model::ChunkId::from_bytes(bytes)
                {
                    let _ = self.abort_intent(&key);
                    return Err(corrupt("Blob prepared a mismatched filesystem block"));
                }
                Ok(prepared)
            }
            Err(error) => {
                let _ = self.abort_intent(&key);
                Err(error.into())
            }
        }
    }

    pub(crate) fn abort_intent(&self, key: &[u8]) -> Result<()> {
        if key.len() != 24 {
            return Err(corrupt("invalid pending filesystem operation"));
        }
        let mut cursor = ::model::binary::ByteCursor::new(key);
        let dataset = ::model::DatasetId(cursor.read_u64_be()?);
        let operation = ::model::OperationId(cursor.read_u128_be()?);
        self.blob
            .apply_decision(&OperationDecision::Aborted(UploadRequest {
                dataset_id: dataset,
                operation_id: operation,
                key: format!("filesystem/{}", operation.0),
                expected_generation: 0,
            }))?;
        let tx = self.begin_write()?;
        tx.open_table(PREPARING)
            .map_err(backend)?
            .remove(key)
            .map_err(backend)?;
        tx.commit().map_err(uncertain)
    }

    pub(crate) fn recover_intents(&self) -> Result<()> {
        loop {
            let keys = {
                let tx = self.database.begin_read().map_err(backend)?;
                let table = tx.open_table(PREPARING).map_err(backend)?;
                let mut keys = Vec::new();
                for row in table.iter().map_err(backend)?.take(128) {
                    let (k, _) = row.map_err(backend)?;
                    if k.value().len() != 24 {
                        return Err(corrupt("invalid pending filesystem operation"));
                    }
                    keys.push(k.value().to_vec());
                }
                keys
            };
            if keys.is_empty() {
                break;
            }
            for key in keys {
                self.abort_intent(&key)?;
            }
        }
        Ok(())
    }
}
