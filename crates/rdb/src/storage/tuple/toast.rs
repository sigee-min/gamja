//! The sealed incarnation and the position in the pointer array identify one
//! acquisition even when an update stores identical bytes at the same key.
use super::*;
use contracts::{
    slab::acquisition::{AcquiredExtent, Acquisition},
    storage::KvDurabilityPort,
};
use model::ChunkId;
use std::sync::Arc;

pub(super) const BOUND: u16 = 2;
pub(super) const EMBEDDED: u16 = 3;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Incarnation {
    pub operation: [u8; 32],
    pub owner: ChunkId,
    pub epoch: u64,
}

impl Incarnation {
    fn id(self, ordinal: u32, content: contracts::slab::ContentId) -> Acquisition {
        Acquisition {
            operation: self.operation,
            owner: self.owner,
            ordinal,
            content,
        }
    }
    pub(super) fn encode(self, w: &mut BinaryWriter) {
        w.write_bytes(&self.operation);
        w.write_bytes(&self.owner.0);
        w.write_u64_be(self.epoch);
    }
}

/// Cancellation is guarded against a winning publication, including when
/// the caller lost the result. Keep unresolved receipts for fenced recovery.
pub(crate) struct Pending {
    durability: Arc<dyn KvDurabilityPort>,
    incarnation: Incarnation,
    ids: Vec<Acquisition>,
}

impl Pending {
    fn get_or_create<'a>(
        slot: &'a mut Option<Self>,
        durability: &Arc<dyn KvDurabilityPort>,
        key: &[u8],
    ) -> Result<&'a mut Self> {
        if slot.is_none() {
            let port = durability
                .acquisitions()
                .ok_or_else(|| Error::conflict("TOAST requires shard acquisition ledger"))?;
            let (shard, epoch) = port.authority()?;
            let mut nonce = [0; 28];
            getrandom::fill(&mut nonce).map_err(Error::backend)?;
            *slot = Some(Self {
                durability: Arc::clone(durability),
                incarnation: Incarnation {
                    operation: Acquisition::operation_id(shard, nonce),
                    owner: ChunkId::from_bytes(key),
                    epoch,
                },
                ids: Vec::new(),
            });
        }
        slot.as_mut()
            .ok_or_else(|| Error::corruption("missing TOAST incarnation"))
    }

    fn next(&mut self, content: contracts::slab::ContentId) -> Acquisition {
        let id = self.incarnation.id(self.ids.len() as u32, content);
        self.ids.push(id);
        id
    }

    pub(crate) fn published(&mut self, live: &std::collections::HashSet<[u8; 32]>) {
        self.ids.retain(|id| !live.contains(&id.token()));
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.ids.is_empty() {
            return;
        }
        let durability = Arc::clone(&self.durability);
        let epoch = self.incarnation.epoch;
        let ids = std::mem::take(&mut self.ids);
        let cancel = move || {
            if let Some(port) = durability.acquisitions() {
                for id in ids {
                    // The pending index survives a failed cancellation.
                    let _ = port.cancel(epoch, id);
                }
            }
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn_blocking(cancel);
        } else {
            cancel();
        }
    }
}

pub(super) struct Writer<'a> {
    pub local: ScopedSlabWrite<'a>,
    pub pending: Option<Pending>,
    pub ptrs: Vec<ExtentPtr>,
    pub context: Option<(Arc<dyn KvDurabilityPort>, &'a [u8])>,
    pub slab: &'a dyn SlabPort,
}

impl Writer<'_> {
    pub fn put(&mut self, raw: &[u8]) -> Result<()> {
        if self.ptrs.len() >= MAX_ROW_TOAST_PTRS {
            return Err(Error::InvalidArgument("too many TOAST occurrences".into()));
        }
        let ptr = if let Some((durability, key)) = &self.context
            && let Some(port) = durability.acquisitions()
        {
            let pending = Pending::get_or_create(&mut self.pending, durability, key)?;
            let id = pending.next(contracts::slab::ContentId::from_bytes(raw));
            port.acquire(pending.incarnation.epoch, id, raw)?
        } else {
            // In-memory single-owner adapters have no replica namespace.
            if self.context.is_some() && self.slab.pin_owner().is_some() {
                return Err(Error::conflict("TOAST requires shard acquisition ledger"));
            }
            self.local.put(raw)?
        };
        self.ptrs.push(ptr);
        Ok(())
    }
    pub fn incarnation(&self) -> Option<Incarnation> {
        self.pending.as_ref().map(|p| p.incarnation)
    }
}

pub(super) fn open(bytes: &[u8]) -> Result<(BinaryReader<'_>, u16)> {
    let body = model::binary::verify_blake3_frame(bytes, RDB_TUPLE_MAGIC, 2)?;
    let mut r = BinaryReader::new(body, "rdb_tuple");
    let version = r.read_u16_be()?;
    if !matches!(version, RDB_TUPLE_VERSION | BOUND | EMBEDDED) {
        return Err(Error::corruption("unsupported RDB tuple version"));
    }
    Ok((r, version))
}

pub(super) fn read(r: &mut BinaryReader<'_>, version: u16) -> Result<Option<Incarnation>> {
    if version != BOUND {
        return Ok(None);
    }
    Ok(Some(Incarnation {
        operation: r.read_bytes()?,
        owner: ChunkId(r.read_bytes()?),
        epoch: r.read_u64_be()?,
    }))
}

/// Bare pointer release is safe only for a row written by an embedded,
/// single-owner adapter. Preserve unknown and ledger-owned rows in old DDL.
pub(crate) fn embedded_ptrs(bytes: &[u8]) -> Result<Vec<ExtentPtr>> {
    let refs = references(bytes)?;
    if refs.incarnation.is_some() {
        return Err(Error::conflict(
            "bound TOAST requires acquisition-aware reclamation; preserve row and ledger",
        ));
    }
    Ok(refs.ptrs)
}

pub(crate) struct References {
    pub incarnation: Option<Incarnation>,
    pub ptrs: Vec<ExtentPtr>,
}
impl References {
    pub fn bound(&self) -> impl Iterator<Item = AcquiredExtent> + '_ {
        self.incarnation.into_iter().flat_map(|inc| {
            self.ptrs
                .iter()
                .enumerate()
                .map(move |(n, &ptr)| AcquiredExtent {
                    id: inc.id(n as u32, ptr.content_id),
                    ptr,
                })
        })
    }
}

pub(crate) fn references(bytes: &[u8]) -> Result<References> {
    let (mut r, version) = open(bytes)?;
    r.read_u64_be()?;
    r.read_u16_be()?;
    let incarnation = read(&mut r, version)?;
    let ptrs = read_toast_table(&mut r)?;
    if version == RDB_TUPLE_VERSION && !ptrs.is_empty() {
        return Err(Error::conflict(
            "legacy TOAST has no provable acquisition; preserve row and pins and restore a verified binding from backup",
        ));
    }
    Ok(References { incarnation, ptrs })
}

/// Copy positional fields verbatim but acquire independent pins. History
/// moves instead preserve the whole frame, including its incarnation.
pub(crate) fn copy_row(
    source: &[u8],
    durability: Arc<dyn KvDurabilityPort>,
    key: &[u8],
) -> Result<(EncodedTuple, Option<Pending>)> {
    let (mut r, version) = open(source)?;
    let schema = r.read_u64_be()?;
    let cols = r.read_u16_be()?;
    read(&mut r, version)?;
    let mut ptrs = read_toast_table(&mut r)?;
    let mut pending = None;
    let bytes = if ptrs.is_empty() {
        source.to_vec()
    } else {
        let guard = Pending::get_or_create(&mut pending, &durability, key)?;
        let port = durability
            .acquisitions()
            .ok_or_else(|| Error::conflict("missing TOAST authority"))?;
        for ptr in &mut ptrs {
            let id = guard.next(ptr.content_id);
            *ptr = port.pin(guard.incarnation.epoch, id, *ptr)?;
        }
        seal_versioned_frame(RDB_TUPLE_MAGIC, BOUND, Endian::Big, source.len(), |w| {
            w.write_u64_be(schema);
            w.write_u16_be(cols);
            guard.incarnation.encode(w);
            write_toast_table(w, &ptrs)?;
            w.write_bytes(r.read_slice(r.len())?);
            Ok(())
        })?
    };
    Ok((
        EncodedTuple {
            bytes,
            allocated_toast_ptrs: Vec::new(),
        },
        pending,
    ))
}
