//! Stable identity for one logical reference of a persisted KV operation.
use super::{ContentId, ExtentPtr};
use model::ChunkId;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Acquisition {
    pub operation: [u8; 32],
    pub ordinal: u32,
    pub owner: ChunkId,
    pub content: ContentId,
}

impl Acquisition {
    pub fn new(operation: [u8; 32], ordinal: u32, owner_key: &[u8], raw: &[u8]) -> Self {
        Self {
            operation,
            ordinal,
            owner: ChunkId::from_bytes(owner_key),
            content: ContentId::from_bytes(raw),
        }
    }

    /// Content and owner are deliberately excluded so conflicting reuse
    /// collides with the original binding and fails the ledger check.
    pub fn token(&self) -> [u8; 32] {
        ChunkId::from_bytes(
            &[
                b"slab/acquisition/v1".as_slice(),
                &self.operation,
                &self.ordinal.to_be_bytes(),
            ]
            .concat(),
        )
        .0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcquisitionState {
    Prepared,
    Acquired(ExtentPtr),
    Committed(ExtentPtr, ChunkId),
    Abandoned(Option<ExtentPtr>),
}
