//! `SlabPort` hexagonal storage trait and location/compaction descriptors.

use super::{
    ExtentPtr, SlabId,
    acquisition::{Acquisition, AcquisitionRelease, PinSettlement},
};
use bytes::Bytes;
use model::{Error, Result, cdc::Sketch};
use serde::{Deserialize, Serialize};
use std::io::Read;

/// One shard's placement inside a [`SlabLoc`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShardLoc {
    pub index: u8,
    pub replica: [u8; 16],
    pub node: String,
}

/// Shard placement descriptor for a slab segment, including `Shard-0` primary hint for `1-hop` reads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlabLoc {
    pub slab_id: SlabId,
    pub primary_node: String,
    pub primary_replica: [u8; 16],
    pub shards: Vec<ShardLoc>,
}

/// Summary returned by [`SlabPort::compact`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactReport {
    pub scanned_slabs: usize,
    pub eligible_slabs: Vec<SlabId>,
    pub compacted_slabs: usize,
    pub reclaimed_bytes: u64,
    pub relocated_extents: usize,
}

/// Hexagonal port for universal KV-separated content-addressed `SlabFabric` storage.
///
/// Implemented by `replication::SlabFabric` and consumed by `table`, `filesystem`,
/// and `pool` with zero upward or sibling DAG dependencies.
pub trait SlabPort: Send + Sync {
    /// Return only after the journal callback has decided the staged pointer.
    /// The callback must approve the pin before the data can be reclaimed.
    fn stage_references(
        &self,
        _raw: &[&[u8]],
        _approve: &mut dyn FnMut(&[ExtentPtr]) -> Result<Vec<ExtentPtr>>,
    ) -> Result<Vec<ExtentPtr>> {
        Err(Error::FeatureNotActive)
    }

    /// Project the approved receipt into the local MetaWal exactly once.
    fn apply_acquisition(&self, _token: [u8; 32], _ptr: ExtentPtr) -> Result<()> {
        Err(Error::FeatureNotActive)
    }

    fn lookup_acquisition(&self, _token: &[u8; 32]) -> Result<Option<ExtentPtr>> {
        Err(Error::FeatureNotActive)
    }

    /// Stage a prepared logical reference, reusing a pin after a lost reply.
    /// Only the owning journal may authorize the transition to Acquired.
    fn put_idempotent(
        &self,
        id: Acquisition,
        raw: &[u8],
        approve: &mut dyn FnMut(ExtentPtr) -> Result<ExtentPtr>,
    ) -> Result<ExtentPtr> {
        if super::ContentId::from_bytes(raw) != id.content {
            return Err(Error::Conflict("acquisition content changed".into()));
        }
        if let Some(ptr) = self.lookup_acquisition(&id.token())? {
            if ptr.content_id != id.content {
                return Err(Error::Conflict("conflicting acquisition marker".into()));
            }
            return approve(ptr);
        }
        let mut winners = self.stage_references(&[raw], &mut |ptrs| {
            let [ptr] = ptrs else {
                return Err(Error::corruption("invalid staged reference count"));
            };
            Ok(vec![approve(*ptr)?])
        })?;
        winners
            .pop()
            .ok_or_else(|| Error::corruption("missing staged reference"))
    }

    /// Local MetaWal token and pin are one decision. Replicated owners use TableAcquisitions.
    fn acquire_local(&self, _token: [u8; 32], _raw: &[u8]) -> Result<ExtentPtr> {
        Err(Error::FeatureNotActive)
    }
    /// Return an existing receipt or durably prevent any later acquisition
    /// of this token. A missing receipt alone cannot authorize cleanup.
    fn fence_local_acquisition(&self, _token: &[u8; 32]) -> Result<Option<ExtentPtr>> {
        Err(Error::FeatureNotActive)
    }

    /// Store one raw chunk through `CAS -> Entropy/Delta/Zstd -> StripePacker -> EC`.
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr>;

    /// Store a batch of `(raw_chunk, Sketch)` slices into packed `64 KiB` stripes.
    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>>;

    /// Slice `input` via single-pass `FastCDC` (`16/64/256 KiB`) + `Sketch` and store.
    fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>>;

    /// Slice `raw` into aligned `frame_bytes` (`4 KiB` or `64 KiB`) frames and store.
    fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>>;

    /// Pin an existing live CAS extent without reading or decompressing its payload.
    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr>;

    /// Pin multiple existing live CAS extents in one atomic batch.
    fn pin_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<ExtentPtr>> {
        let mut out = Vec::with_capacity(ptrs.len());
        for ptr in ptrs {
            match self.pin(ptr) {
                Ok(pinned) => out.push(pinned),
                Err(err) => {
                    if !out.is_empty() {
                        let _ = self.release_batch(&out);
                    }
                    return Err(err);
                }
            }
        }
        Ok(out)
    }

    /// Read and BLAKE3-verify one extent (`S3-FIFO` cache -> `1-hop` systematic -> hedged EC repair).
    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes>;

    /// Read and BLAKE3-verify multiple extents in parallel via bounded `FanoutPool`.
    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>>;

    /// Release one logical reference to `ptr` (decrementing live bytes & CAS refcounts).
    fn release(&self, ptr: &ExtentPtr) -> Result<()>;

    /// Release logical references to multiple extents in one coalesced batch.
    fn release_batch(&self, ptrs: &[ExtentPtr]) -> Result<()> {
        for ptr in ptrs {
            self.release(ptr)?;
        }
        Ok(())
    }

    /// Release logical references idempotently under caller-supplied deterministic
    /// `(release_token, ptr)` pairs.
    ///
    /// Durable implementations (such as `SlabFabric`) record each `release_token` atomically
    /// with the refcount decrement so replaying the same token after a crash or retry is a
    /// guaranteed no-op that never double-releases a shared extent. Adapters that do not
    /// implement replay-safe token deduplication fail closed without decrementing any extent.
    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        let _ = items;
        Err(Error::InvalidArgument(
            "SlabPort adapter does not support replay-safe idempotent release".into(),
        ))
    }

    /// Settle one approved obligation against its original local marker.
    fn release_acquisition(&self, _release: AcquisitionRelease) -> Result<PinSettlement> {
        Err(Error::conflict("slab adapter has no acquisition ledger"))
    }

    /// Stable namespace of the CAS acquiring a reference, including pins
    /// on slabs allocated elsewhere. Single-owner adapters need no routing.
    fn pin_owner(&self) -> Option<u32> {
        None
    }

    /// Compact slabs with `< 50%` live bytes using non-cache-polluting reads.
    fn compact(&self) -> Result<CompactReport>;

    /// Optional shard placement hint (including `Shard-0` primary affinity) for `1-hop` reads.
    fn locate(&self, slab_id: SlabId) -> Option<SlabLoc> {
        let _ = slab_id;
        None
    }
}

macro_rules! delegate_slab_port {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl<T: SlabPort + ?Sized> SlabPort for $ty {
                fn stage_references(&self, raw:&[&[u8]], approve:&mut dyn FnMut(&[ExtentPtr])->Result<Vec<ExtentPtr>>)->Result<Vec<ExtentPtr>>{
                    (**self).stage_references(raw,approve)
                }
                fn apply_acquisition(&self, token:[u8;32], ptr:ExtentPtr)->Result<()> {
                    (**self).apply_acquisition(token,ptr)
                }
                fn lookup_acquisition(&self, token:&[u8;32])->Result<Option<ExtentPtr>> {
                    (**self).lookup_acquisition(token)
                }
                fn put_idempotent(&self,id:Acquisition,raw:&[u8],approve:&mut dyn FnMut(ExtentPtr)->Result<ExtentPtr>)->Result<ExtentPtr>{
                    (**self).put_idempotent(id,raw,approve)
                }
                fn acquire_local(&self,token:[u8;32],raw:&[u8])->Result<ExtentPtr>{(**self).acquire_local(token,raw)}
                fn fence_local_acquisition(&self,token:&[u8;32])->Result<Option<ExtentPtr>>{(**self).fence_local_acquisition(token)}
                fn put(&self, raw: &[u8]) -> Result<ExtentPtr> { (**self).put(raw) }
                fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
                    (**self).put_batch(chunks)
                }
                fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
                    (**self).put_stream(input)
                }
                fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
                    (**self).put_aligned(raw, frame_bytes)
                }
                fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> { (**self).pin(ptr) }
                fn pin_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<ExtentPtr>> {
                    (**self).pin_batch(ptrs)
                }
                fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> { (**self).get(ptr) }
                fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
                    (**self).get_batch(ptrs)
                }
                fn release(&self, ptr: &ExtentPtr) -> Result<()> { (**self).release(ptr) }
                fn release_batch(&self, ptrs: &[ExtentPtr]) -> Result<()> {
                    (**self).release_batch(ptrs)
                }
                fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
                    (**self).release_idempotent_batch(items)
                }
                fn release_acquisition(&self, release: AcquisitionRelease) -> Result<PinSettlement> {
                    (**self).release_acquisition(release)
                }
                fn pin_owner(&self) -> Option<u32> {
                    (**self).pin_owner()
                }
                fn compact(&self) -> Result<CompactReport> { (**self).compact() }
                fn locate(&self, slab_id: SlabId) -> Option<SlabLoc> { (**self).locate(slab_id) }
            }
        )+
    };
}

delegate_slab_port!(std::sync::Arc<T>, &T);

impl dyn SlabPort + '_ {
    /// Store one raw chunk through `SlabPort::put` wrapped in a [`super::ScopedSlabWrite`]
    /// RAII rollback guard that automatically releases the extent on `Drop` unless
    /// `disarm_after_kv_commit()` is called.
    pub fn put_staged(&self, raw: &[u8]) -> Result<(ExtentPtr, super::ScopedSlabWrite<'_>)> {
        super::ScopedSlabWrite::put_staged(self, raw)
    }

    /// Open a new [`super::ScopedSlabWrite`] RAII rollback guard over this [`SlabPort`].
    pub fn scoped_write(&self) -> super::ScopedSlabWrite<'_> {
        super::ScopedSlabWrite::new(self)
    }
}
