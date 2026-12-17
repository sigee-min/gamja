mod port;

use crate::blob::{EncodedBlob, NativeBlob};
use filesystem::{
    AtomicBlockPlan, AtomicBlockWriter,
    model::{Error, Result},
};
use model::{DatasetId, PreparedReceipt};
use std::sync::Arc;

pub(crate) const CATALOGUE: &[u8] = b"\x80pool/filesystem/";
pub(crate) const REGISTRATION: &[u8] = b"v1";

pub(crate) fn read_registration(value: Option<&[u8]>) -> model::Result<bool> {
    match value {
        Some(REGISTRATION) => Ok(true),
        None => Ok(false),
        Some(_) => Err(model::Error::Corruption(
            "invalid filesystem catalogue record".into(),
        )),
    }
}

pub(crate) fn catalogue_key(dataset: DatasetId) -> [u8; CATALOGUE.len() + 8] {
    let mut key = [0; CATALOGUE.len() + 8];
    key[..CATALOGUE.len()].copy_from_slice(CATALOGUE);
    key[CATALOGUE.len()..].copy_from_slice(&dataset.0.to_be_bytes());
    key
}

pub(crate) fn namespace(dataset: DatasetId) -> [u8; 19] {
    let mut key = [0; 19];
    key[..11].copy_from_slice(b"filesystem/");
    key[11..].copy_from_slice(&dataset.0.to_be_bytes());
    key
}

pub(crate) struct Blocks(pub Arc<NativeBlob>);
struct Plan {
    blob: Arc<NativeBlob>,
    encoded: Vec<EncodedBlob>,
    pin: Option<volume::Snapshot>,
}
impl AtomicBlockWriter for Blocks {
    fn prepare_encode(
        &self,
        dataset: DatasetId,
        blocks: &[&[u8]],
    ) -> Result<Option<Box<dyn AtomicBlockPlan>>> {
        // One owner pin plus each block's ordinary fresh snapshot must fit without changing limits.
        if self.0.store().limits().max_read_views < 2 {
            return Ok(None);
        }
        let pin = self.0.store().snapshot().map_err(Error::Storage)?;
        let encoded = self
            .0
            .encode_many_small(dataset, blocks)
            .map_err(Error::Storage)?;
        Ok(Some(Box::new(Plan {
            blob: self.0.clone(),
            encoded,
            pin: Some(pin),
        })))
    }
    fn max_batch_blocks(&self) -> usize {
        let limits = self.0.store().limits();
        let defaults = volume::Limits::default();
        if limits.memory_bytes >= defaults.memory_bytes
            && limits.max_write_operations >= defaults.max_write_operations
            && limits.max_write_bytes >= defaults.max_write_bytes
            && limits.max_transfer_bytes >= defaults.max_transfer_bytes
        {
            4
        } else {
            2
        }
    }
    fn prepare_stream(
        &self,
        dataset: DatasetId,
        operation: model::OperationId,
        input: &mut dyn std::io::Read,
    ) -> Result<contracts::PreparedBlob> {
        contracts::BlobPort::prepare_with_size(self.0.as_ref(), dataset, operation, input)
            .map_err(Error::Storage)
    }
    fn encode(&self, dataset: DatasetId, blocks: &[&[u8]]) -> Result<Box<dyn AtomicBlockPlan>> {
        let encoded = self
            .0
            .encode_many_small(dataset, blocks)
            .map_err(Error::Storage)?;
        Ok(Box::new(Plan {
            blob: self.0.clone(),
            encoded,
            pin: None,
        }))
    }
}
impl AtomicBlockPlan for Plan {
    fn refresh(&mut self) -> Result<()> {
        if let Some(pin) = &self.pin {
            // The pin predates every encoded block. Equal monotonically increasing generations
            // prove their committed index view is still current; the writer rechecks after this.
            if pin.generation() == self.blob.store().generation().map_err(Error::Storage)? {
                return Ok(());
            }
        }
        self.blob
            .refresh_encoded(&mut self.encoded)
            .map_err(Error::Storage)
    }
    fn publish(
        &self,
        transaction: &volume::kv::WriteTransaction<'_>,
    ) -> Result<Vec<PreparedReceipt>> {
        transaction
            .with_native(|tx| {
                let encoded: Vec<_> = self.encoded.iter().collect();
                self.blob.prepare_many_encoded_in(tx, &encoded)
            })
            .map_err(Error::Storage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_refresh_skips_unchanged_generation_but_rechecks_new_roots_and_unpinned_plans() {
        let dir = tempfile::tempdir().unwrap();
        let pool = crate::Pool::create_image(
            dir.path().join("refresh.img"),
            128 * 1024 * 1024,
            volume::Limits::default(),
        )
        .unwrap();
        let writer = Blocks(pool.blob());
        let bytes = [7; 65536];
        let blocks = [&bytes[..], &bytes[..]];
        let mut prepared = writer
            .prepare_encode(DatasetId(7), &blocks)
            .unwrap()
            .unwrap();
        let store = pool.raw_store();
        let generation = store.generation().unwrap();
        let reads = store.telemetry().reads;
        prepared.refresh().unwrap();
        assert_eq!(store.telemetry().reads, reads);
        assert_eq!(store.generation().unwrap(), generation);

        store
            .transaction(|tx| tx.put(b"test/advance-generation", b"1"))
            .unwrap();
        assert!(store.generation().unwrap() > generation);
        let reads = store.telemetry().reads;
        prepared.refresh().unwrap();
        assert!(store.telemetry().reads > reads);

        let mut unpinned = writer.encode(DatasetId(7), &blocks).unwrap();
        let reads = store.telemetry().reads;
        unpinned.refresh().unwrap();
        assert!(store.telemetry().reads > reads);
    }
}
