//! In-memory entry seals derived only from newly encoded or fully verified frames.
//! Never persisted. Each seal covers the original frame header (including its checksum)
//! and one disjoint run of bytes, so building all seals is linear in the body length.
use super::{FRAME_HEADER_BYTES, log::read_sealed};
use contracts::replication::{
    ReplicatedBatch,
    codec::{decode_batch_prefix, entry_ends},
};
use model::{Error, Result, binary::frame};
use std::{fs::File, sync::Arc};
use volume::Store;

#[derive(Clone)]
pub(super) struct Prefixes(Arc<[(usize, [u8; 32])]>);

impl Prefixes {
    pub(super) fn new(
        batch: &ReplicatedBatch,
        header: &[u8; FRAME_HEADER_BYTES],
        body: &[u8],
    ) -> Self {
        if batch.entries.len() == 1 {
            return Self(Arc::default());
        }
        let mut start = 0;
        // The complete frame already has its own seal.
        Self(
            entry_ends(batch)
                .take(batch.entries.len() - 1)
                .map(|end| {
                    let hash = frame::checksum(header, &body[start..end]);
                    start = end;
                    (end, hash)
                })
                .collect(),
        )
    }
    pub(super) fn read(
        &self,
        file: &mut File,
        store: &Store,
        header: &[u8; FRAME_HEADER_BYTES],
        first: u64,
        through: u64,
    ) -> Result<ReplicatedBatch> {
        let index = (through - first) as usize;
        let &(size, _) = self
            .0
            .get(index)
            .ok_or(Error::Corruption("archive prefix outside frame".into()))?;
        let body = read_sealed(file, store, size, |body| {
            let mut start = 0;
            self.0[..=index].iter().all(|&(end, hash)| {
                let ok = frame::verify(header, &body[start..end], &hash);
                start = end;
                ok
            })
        })?
        .ok_or(Error::Corruption("archive prefix checksum mismatch".into()))?;
        decode_batch_prefix(body, through)
    }
}
