//! Stable identity for one logical reference of a persisted KV operation.
use super::{ContentId, ExtentPtr};
use AcquisitionState as State;
use model::{
    ChunkId, Error, Result,
    binary::{BinaryReader, BinaryWriter, seal_blake3_frame, verify_blake3_frame},
};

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
        id[4] = 0; // Disjoint from issued operations on stores without an issuer.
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
        let mut token = ChunkId::from_bytes(
            &[
                b"slab/acquisition/v1".as_slice(),
                &self.operation,
                &self.ordinal.to_be_bytes(),
            ]
            .concat(),
        )
        .0;
        if self.operation[4..8] == *b"ORD1" {
            token[..8].copy_from_slice(&self.operation[..8]);
            token[8..16].copy_from_slice(&self.operation[16..24]);
        }
        token
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcquisitionState {
    Acquired(ExtentPtr),
    Committed(ExtentPtr, ChunkId),
    Abandoned(ExtentPtr),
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

impl AcquisitionRelease {
    /// Keep the retirement nonce and bind it to the exact occurrence. A
    /// retry can validate its item even after the sealed row is gone.
    pub fn new(extent: AcquiredExtent, nonce: [u8; 16]) -> Self {
        let mut item = [0; 32];
        item[..16].copy_from_slice(&nonce);
        let id = extent.id;
        let digest = ChunkId::from_bytes(
            &[
                b"release/occurrence/".as_slice(),
                &nonce,
                &id.token(),
                &id.owner.0,
                &id.content.0,
                &extent.ptr.slab_id.to_bytes(),
                &extent.ptr.byte_offset.to_be_bytes(),
                &extent.ptr.raw_len.to_be_bytes(),
            ]
            .concat(),
        );
        item[16..].copy_from_slice(&digest.0[..16]);
        Self { extent, item }
    }
    pub fn valid(self) -> bool {
        let mut nonce = [0; 16];
        nonce.copy_from_slice(&self.item[..16]);
        Self::new(self.extent, nonce) == self
    }
}

/// Local settlement of a replicated release. Missing evidence is an error
/// and must leave the durable obligation pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinSettlement {
    Released,
    AlreadyReleased,
}

pub type Operation = std::sync::Arc<[u8; 32]>;

/// Shard-local endpoint of the approved ledger. The epoch is captured before
/// staging, and checked again at approval even if the shard changes roles.
pub trait AcquisitionPort: Send + Sync {
    fn authority(&self) -> model::Result<(u32, u64)>;
    /// The last handle dropping closes the operation to further staging.
    fn issue(&self, epoch: u64) -> Result<Operation>;
    fn resume(&self, epoch: u64, operation: [u8; 32]) -> Result<Option<Operation>>;
    fn finish(&self, operation: [u8; 32]);
    /// Bind an owner-indexed reservation to the same current admission row.
    fn admission(&self, epoch: u64, operation: [u8; 32]) -> Result<std::sync::Arc<[u8]>>;
    fn acquire(&self, epoch: u64, id: Acquisition, raw: &[u8]) -> model::Result<ExtentPtr>;
    /// Reserve an independent occurrence of an existing extent. Only the
    /// approved acquisition may increment the local reference count.
    fn pin(&self, epoch: u64, id: Acquisition, source: ExtentPtr) -> model::Result<ExtentPtr>;
    fn commit_references(
        &self,
        epoch: u64,
        publish: &[AcquiredExtent],
        retire: &[AcquisitionRelease],
        ops: &[crate::storage::KvBatchOp<'_>],
    ) -> model::Result<()> {
        self.commit_references_before(epoch, publish, retire, ops, None)
    }
    /// The writer decides the deadline with the reference transitions and KV edits.
    fn commit_references_before(
        &self,
        epoch: u64,
        publish: &[AcquiredExtent],
        retire: &[AcquisitionRelease],
        ops: &[crate::storage::KvBatchOp<'_>],
        deadline: Option<model::KvCommitDeadline>,
    ) -> model::Result<()>;
}

pub const FLOOR: &[u8] = b"\x80repl/slab/issuance";
pub const PREFIX: &[u8] = b"\x80repl/slab/acquisition/v1/";

pub fn ledger_key(key: &[u8]) -> bool {
    key.len() == PREFIX.len() + 32 && key.starts_with(PREFIX)
}

pub fn key(id: Acquisition) -> Vec<u8> {
    [PREFIX, &id.token()].concat()
}

#[derive(Debug, PartialEq)]
pub struct Receipt(pub Acquisition, pub State);

impl Receipt {
    /// The original binding, including the publication digest, survives retirement.
    pub fn retire(&self, ptr: ExtentPtr) -> Result<Option<Self>> {
        let item = row::release(self.0, ptr).item;
        match self.1 {
            State::Committed(p, digest) if p == ptr => {
                Ok(Some(Self(self.0, State::Retired(ptr, item, digest))))
            }
            State::Retired(p, done, _) if p == ptr && done == item => Ok(None),
            _ => Err(Error::corruption("release disagrees with acquisition")),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut w = BinaryWriter::with_capacity(256);
        w.write_bytes(&self.0.operation);
        w.write_u32_be(self.0.ordinal);
        w.write_bytes(&self.0.owner.0);
        w.write_bytes(&self.0.content.0);
        let ptr = match self.1 {
            State::Acquired(ptr) => {
                w.write_u8(1);
                ptr
            }
            State::Committed(ptr, digest) => {
                w.write_u8(2);
                w.write_bytes(&digest.0);
                ptr
            }
            State::Retired(ptr, item, digest) => {
                w.write_u8(5);
                w.write_bytes(&item);
                w.write_bytes(&digest.0);
                ptr
            }
            State::Abandoned(ptr) => {
                w.write_u8(3);
                ptr
            }
        };
        ptr.encode_into(w.as_mut_vec())?;
        Ok(seal_blake3_frame(&key(self.0), w.as_bytes()))
    }

    pub fn decode(k: &[u8], bytes: &[u8]) -> Result<Self> {
        let body = verify_blake3_frame(bytes, k, 101)?;
        let mut r = BinaryReader::new(body, "slab acquisition");
        let id = Acquisition {
            operation: r.read_bytes()?,
            ordinal: r.read_u32_be()?,
            owner: ChunkId(r.read_bytes()?),
            content: ContentId(r.read_bytes()?),
        };
        let read_ptr = |r: &mut BinaryReader<'_>| -> Result<ExtentPtr> {
            let ptr = ExtentPtr::decode(r.read_slice(r.len())?)?;
            if ptr.content_id != id.content {
                return Err(Error::corruption("acquisition content mismatch"));
            }
            Ok(ptr)
        };
        let state = match r.read_u8()? {
            1 => State::Acquired(read_ptr(&mut r)?),
            2 => {
                let digest = ChunkId(r.read_bytes()?);
                State::Committed(read_ptr(&mut r)?, digest)
            }
            3 => State::Abandoned(read_ptr(&mut r)?),
            5 => {
                let item = r.read_bytes()?;
                let digest = ChunkId(r.read_bytes()?);
                State::Retired(read_ptr(&mut r)?, item, digest)
            }
            _ => return Err(Error::corruption("unknown acquisition phase")),
        };
        r.finish()?;
        if key(id) != k {
            return Err(Error::corruption("slab acquisition key mismatch"));
        }
        Ok(Self(id, state))
    }
}

/// Only a sealed publication decision can carry private receipt edits.
pub enum TableBatch<'a> {
    Owner(&'a [u8]),
    Manifest(&'a super::publication::Decision<'a>),
}

/// A shard-owned group of table references. Staged pins become live receipts
/// only in the decision that publishes the owner.
#[cfg(feature = "control")]
pub trait TableAcquisitions: Send + Sync {
    fn put(&mut self, raw: &[u8]) -> model::Result<ExtentPtr>;
    fn pin(&mut self, ptr: ExtentPtr) -> model::Result<()>;
    fn references(&self) -> &[(Acquisition, ExtentPtr)];
    fn truncate(&mut self, keep: usize);
    /// Preserve individual tokens from durable migration records.
    fn retire(&mut self, items: &[([u8; 32], ExtentPtr)]) -> model::Result<()>;
    /// Commit all groups (including preflight split pins) with one owner batch.
    /// None means a failed predicate, Some carries the projection generation.
    fn publish(
        &mut self,
        scope: u64,
        batch: TableBatch<'_>,
        deadline: Option<model::KvCommitDeadline>,
        imports: &mut [Box<dyn TableAcquisitions>],
    ) -> model::Result<Option<u64>>;
    fn term(&self) -> crate::replication::AuthorityTerm;
    fn finish(&mut self);
}
