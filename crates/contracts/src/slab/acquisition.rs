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
    /// Every logical put, including a retried manifest ordinal, stages through
    /// this token. Only the guarded approval may select the winning pointer.
    pub fn acquire(
        &self,
        slab: &dyn super::SlabPort,
        raw: &[u8],
        mut approve: impl FnMut(ExtentPtr) -> Result<ExtentPtr>,
    ) -> Result<ExtentPtr> {
        let Self(id, state) = *self;
        if id.content != ContentId::from_bytes(raw) {
            return Err(Error::Conflict("acquisition content changed".into()));
        }
        match state {
            State::Prepared => slab.put_idempotent(id, raw, &mut |candidate| {
                let winner = approve(candidate)?;
                slab.apply_acquisition(id.token(), winner)?;
                Ok(winner)
            }),
            State::Acquired(ptr) => {
                slab.apply_acquisition(id.token(), ptr)?;
                Ok(ptr)
            }
            State::Committed(ptr, _) => Ok(ptr),
            State::Abandoned(_) | State::Retired(..) => {
                Err(Error::Conflict("closed slab acquisition".into()))
            }
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut w = BinaryWriter::with_capacity(256);
        w.write_bytes(&self.0.operation);
        w.write_u32_be(self.0.ordinal);
        w.write_bytes(&self.0.owner.0);
        w.write_bytes(&self.0.content.0);
        let ptr = match self.1 {
            State::Prepared => {
                w.write_u8(0);
                None
            }
            State::Acquired(ptr) => {
                w.write_u8(1);
                Some(ptr)
            }
            State::Committed(ptr, digest) => {
                w.write_u8(2);
                w.write_bytes(&digest.0);
                Some(ptr)
            }
            State::Retired(ptr, item, digest) => {
                w.write_u8(5);
                w.write_bytes(&item);
                w.write_bytes(&digest.0);
                Some(ptr)
            }
            State::Abandoned(ptr) => {
                w.write_u8(if ptr.is_some() { 3 } else { 4 });
                ptr
            }
        };
        if let Some(ptr) = ptr {
            ptr.encode_into(w.as_mut_vec())?;
        }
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
            0 => State::Prepared,
            1 => State::Acquired(read_ptr(&mut r)?),
            2 => {
                let digest = ChunkId(r.read_bytes()?);
                State::Committed(read_ptr(&mut r)?, digest)
            }
            3 => State::Abandoned(Some(read_ptr(&mut r)?)),
            4 => State::Abandoned(None),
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
        batch: TableBatch<'_>,
        deadline: Option<model::KvCommitDeadline>,
        releases: &[ExtentPtr],
        imports: &mut [Box<dyn TableAcquisitions>],
    ) -> model::Result<Option<u64>>;
    fn term(&self) -> crate::replication::AuthorityTerm;
    fn mark_published(&mut self);
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_codec_contract, assert_rejects_legacy_json};
    #[test]
    fn receipt_codec() {
        let id = Acquisition::new([1; 32], 7, b"owner", &[0; 3]);
        let ptr = ExtentPtr::zero(3);
        for state in [
            State::Prepared,
            State::Acquired(ptr),
            State::Committed(ptr, id.owner),
            State::Abandoned(Some(ptr)),
            State::Abandoned(None),
            State::Retired(ptr, [5; 32], id.owner),
        ] {
            assert_codec_contract(&Receipt(id, state), Receipt::encode, |bytes| {
                Receipt::decode(&key(id), bytes)
            });
        }
        assert_rejects_legacy_json(|bytes| Receipt::decode(&key(id), bytes));
    }
}
