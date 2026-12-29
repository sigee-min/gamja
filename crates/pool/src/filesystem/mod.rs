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

pub(crate) fn publication_key(key: &[u8]) -> bool {
    let name = namespace(DatasetId(0));
    key.strip_prefix(model::binary::Magic::KvNamespace.as_bytes())
        .and_then(|rest| rest.strip_prefix(&(name.len() as u16).to_be_bytes()))
        .is_some_and(|rest| rest.len() > name.len() && rest.starts_with(&name[..name.len() - 8]))
        || (key.starts_with(CATALOGUE) && key.len() == CATALOGUE.len() + 8)
        || contracts::ops::decode_quota_dataset_bytes_key(key).is_some()
        || (key.len() == crate::blob::keys::MANIFEST_PREFIX_BYTES
            && key.starts_with(&crate::blob::keys::kind_prefix(
                crate::blob::keys::SHARED_MANIFEST,
            )))
        || crate::blob::journal::manifest_key(key)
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
            .with_raw_kv(|tx| {
                let encoded: Vec<_> = self.encoded.iter().collect();
                self.blob.prepare_encoded_batch(tx, &encoded, None)
            })
            .map_err(Error::Storage)
    }
}
