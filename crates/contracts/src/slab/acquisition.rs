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

pub mod row;

impl Acquisition {
    pub fn table(operation: [u8; 32], ordinal: u32, ptr: ExtentPtr) -> Self {
        Self {
            operation,
            ordinal,
            content: ptr.content_id,
            owner: Self::table_owner(&operation),
        }
    }

    pub fn table_owner(operation: &[u8; 32]) -> ChunkId {
        ChunkId::from_bytes(&[b"table/write/v1/".as_slice(), operation].concat())
    }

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
    Retired(ExtentPtr, [u8; 32], ChunkId),
}

/// A specific occurrence, including the original pointer before any relocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AcquiredExtent {
    pub id: Acquisition,
    pub ptr: ExtentPtr,
}

/// Item identity belongs to the retirement operation. The acquisition survives
/// history moves and must be consumed at most once across all such operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AcquisitionRelease {
    pub extent: AcquiredExtent,
    pub item: [u8; 32],
}

/// Local settlement of a replicated release. Missing evidence is an error
/// and must leave the durable obligation pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinSettlement {
    Released,
    AlreadyReleased,
    ProvenAbsent,
}

/// Shard-local endpoint of the approved ledger. The epoch is captured before
/// staging, and checked again at approval even if the shard changes roles.
pub trait AcquisitionPort: Send + Sync {
    fn authority(&self) -> model::Result<(u32, u64)>;
    fn acquire(&self, epoch: u64, id: Acquisition, raw: &[u8]) -> model::Result<ExtentPtr>;
    /// Reserve an independent occurrence of an existing extent. Only the
    /// approved acquisition may increment the local reference count.
    fn pin(&self, epoch: u64, id: Acquisition, source: ExtentPtr) -> model::Result<ExtentPtr>;
    fn cancel(&self, epoch: u64, id: Acquisition) -> model::Result<()>;
    fn commit_references(
        &self,
        epoch: u64,
        publish: &[AcquiredExtent],
        retire: &[AcquisitionRelease],
        ops: &[crate::storage::KvBatchOp<'_>],
    ) -> model::Result<()>;
}

/// A shard-owned group of table references. Prepared and acquired receipts
/// outlive this handle. Dropping it never decides the publication outcome.
#[cfg(feature = "control")]
pub trait TableAcquisitions: Send + Sync {
    fn put(&mut self, raw: &[u8]) -> model::Result<ExtentPtr>;
    fn pin(&mut self, ptr: ExtentPtr) -> model::Result<()>;
    fn references(&self) -> &[(Acquisition, ExtentPtr)];
    fn truncate(&mut self, keep: usize);
    /// Preserve individual tokens from durable migration records.
    fn retire(&mut self, items: &[([u8; 32], ExtentPtr)]) -> model::Result<()>;
    /// Hand off a canonical release intent intact, preserving its batch token,
    /// operation identity and ordinals in a single approval edit.
    fn retire_intent(&mut self, key: &[u8], value: &[u8]) -> model::Result<()>;
    /// Commit all groups (including preflight split pins) with one owner batch.
    /// None means a failed predicate, Some carries the projection generation.
    fn publish(
        &mut self,
        scope: u64,
        encoded: &[u8],
        deadline: Option<model::KvCommitDeadline>,
        releases: &[ExtentPtr],
        imports: &mut [Box<dyn TableAcquisitions>],
    ) -> model::Result<Option<u64>>;
    fn term(&self) -> crate::replication::AuthorityTerm;
    fn mark_published(&mut self);
}
