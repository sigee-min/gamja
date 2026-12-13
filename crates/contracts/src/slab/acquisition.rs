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
    /// Form the stable operation id once, using the lane that owns the KV
    /// mutation. Persist all 32 bytes for retries and every ordinal.
    pub fn operation_id(owner_shard: u32, nonce: [u8; 28]) -> [u8; 32] {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&owner_shard.to_be_bytes());
        id[4..].copy_from_slice(&nonce);
        id
    }

    pub fn new(operation: [u8; 32], ordinal: u32, owner_key: &[u8], raw: &[u8]) -> Self {
        Self {
            operation,
            ordinal,
            owner: ChunkId::from_bytes(owner_key),
            content: ContentId::from_bytes(raw),
        }
    }

    /// Persist the owner lane in the operation id itself. The prefix is
    /// independent of the supplied owner and survives topology changes.
    pub fn owner_shard(&self) -> u32 {
        let [a, b, c, d, ..] = self.operation;
        u32::from_be_bytes([a, b, c, d])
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
