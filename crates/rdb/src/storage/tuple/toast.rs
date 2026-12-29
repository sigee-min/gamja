//! The sealed incarnation and the position in the pointer array identify one
//! acquisition even when an update stores identical bytes at the same key.
use super::*;
use contracts::slab::acquisition::Operation;
use contracts::{
    slab::acquisition::{AcquiredExtent, Acquisition},
    storage::KvDurabilityPort,
};
use model::ChunkId;

pub(super) const BOUND: u16 = 2;
pub(super) const EMBEDDED: u16 = 3;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Incarnation {
    pub operation: [u8; 32],
    pub owner: ChunkId,
    pub epoch: u64,
    first: u32,
}

impl Incarnation {
    fn id(self, ordinal: u32, content: contracts::slab::ContentId) -> Acquisition {
        Acquisition {
            operation: self.operation,
            owner: self.owner,
            ordinal: self.first + ordinal,
            content,
        }
    }
    pub(super) fn encode(self, w: &mut BinaryWriter) {
        w.write_bytes(&self.operation);
        w.write_bytes(&self.owner.0);
        w.write_u64_be(self.epoch);
        w.write_u32_be(self.first);
    }
}

/// A transaction or rebuild batch owns a single reservation. Rollback
/// discards row bytes without rewinding the ordinal cursor.
#[derive(Default)]
pub(crate) struct Pending {
    operation: Option<(Operation, u64)>,
    next: u32,
}
impl Pending {
    fn row(&mut self, durability: &dyn KvDurabilityPort, key: &[u8]) -> Result<Incarnation> {
        let (operation, epoch) = match &self.operation {
            Some(entry) => entry,
            None => {
                let port = durability
                    .acquisitions()
                    .ok_or_else(|| Error::conflict("missing TOAST authority"))?;
                let (_, epoch) = port.authority()?;
                self.operation.insert((port.issue(epoch)?, epoch))
            }
        };
        Ok(Incarnation {
            operation: **operation,
            epoch: *epoch,
            owner: ChunkId::from_bytes(key),
            first: self.next,
        })
    }
    fn next(
        &mut self,
        inc: Incarnation,
        content: contracts::slab::ContentId,
    ) -> Result<Acquisition> {
        let id = inc.id(self.next - inc.first, content);
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| Error::resource_exhausted("TOAST ordinal exhausted"))?;
        Ok(id)
    }
}

pub(super) struct Writer<'a> {
    pub local: ScopedSlabWrite<'a>,
    pub incarnation: Option<Incarnation>,
    pub ptrs: Vec<ExtentPtr>,
    pub context: Option<(&'a dyn KvDurabilityPort, &'a [u8], &'a mut Pending)>,
    pub slab: &'a dyn SlabPort,
}

impl Writer<'_> {
    pub fn put(&mut self, raw: &[u8]) -> Result<()> {
        if self.ptrs.len() >= MAX_ROW_TOAST_PTRS {
            return Err(Error::InvalidArgument("too many TOAST occurrences".into()));
        }
        let ptr = if let Some((durability, key, pending)) = &mut self.context
            && let Some(port) = durability.acquisitions()
        {
            let inc = match self.incarnation {
                Some(inc) => inc,
                None => *self.incarnation.insert(pending.row(*durability, key)?),
            };
            let id = pending.next(inc, contracts::slab::ContentId::from_bytes(raw))?;
            port.acquire(inc.epoch, id, raw)?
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
        first: r.read_u32_be()?,
    }))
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
    if incarnation.is_some_and(|inc| inc.first.checked_add(ptrs.len() as u32).is_none()) {
        return Err(Error::corruption("invalid TOAST ordinal range"));
    }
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
    durability: &dyn KvDurabilityPort,
    pending: &mut Pending,
    key: &[u8],
) -> Result<EncodedTuple> {
    let (mut r, version) = open(source)?;
    let schema = r.read_u64_be()?;
    let cols = r.read_u16_be()?;
    read(&mut r, version)?;
    let mut ptrs = read_toast_table(&mut r)?;

    let bytes = if ptrs.is_empty() {
        source.to_vec()
    } else {
        let inc = pending.row(durability, key)?;
        let port = durability
            .acquisitions()
            .ok_or_else(|| Error::conflict("missing TOAST authority"))?;
        for ptr in &mut ptrs {
            let id = pending.next(inc, ptr.content_id)?;
            *ptr = port.pin(inc.epoch, id, *ptr)?;
        }
        seal_versioned_frame(RDB_TUPLE_MAGIC, BOUND, Endian::Big, source.len(), |w| {
            w.write_u64_be(schema);
            w.write_u16_be(cols);
            inc.encode(w);
            write_toast_table(w, &ptrs)?;
            w.write_bytes(r.read_slice(r.len())?);
            Ok(())
        })?
    };
    Ok(EncodedTuple {
        bytes,
        allocated_toast_ptrs: Vec::new(),
    })
}
