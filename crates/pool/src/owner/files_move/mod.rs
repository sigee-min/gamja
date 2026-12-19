//! Fail-closed fence checks for single-dataset COW Files transfer markers.
use super::{DatasetId, Error, Pool, Result};

const IN: &[u8] = b"\x80pool/files-move/in/";
const OUT: &[u8] = b"\x80pool/files-move/out/";
const READY: &[u8] = b"\x80pool/files-move/ready/";

impl Pool {
    pub(super) fn check_files_move(&self, dataset: DatasetId) -> Result<()> {
        Self::check_files_move_with(dataset, |key| self.store.get(key))
    }

    pub(super) fn check_files_move_with(
        dataset: DatasetId,
        mut get: impl FnMut(&[u8]) -> Result<Option<volume::Value>>,
    ) -> Result<()> {
        if get(&key(OUT, dataset))?.is_some() {
            return Err(Error::conflict("Files dataset is fenced for transfer"));
        }
        if get(&key(IN, dataset))?.is_some() && get(&key(READY, dataset))?.is_none() {
            return Err(Error::conflict("Files destination has not been verified"));
        }
        Ok(())
    }
}

fn key(prefix: &[u8], dataset: DatasetId) -> Vec<u8> {
    [prefix, &dataset.0.to_be_bytes()].concat()
}
