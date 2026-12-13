//! One pending operation per manifest. The owner index only locates the
//! operation. The acquisition receipts are the sole authority for its pins.
use super::{
    ExtentPtr, SlabPort,
    acquisition::{Acquisition, AcquisitionState as State, Receipt, key},
};
use crate::storage::{KvBatchOp as Op, KvDurabilityPort, encode_tkv1_ops, is_authoritative_kv_key};
use model::{ChunkId, Error, Result};

const OWNER_PREFIX: &[u8] = b"\x80repl/slab/owner/v1/";
pub fn owner_index_key(k: &[u8]) -> bool {
    k.starts_with(OWNER_PREFIX) && k.len() == OWNER_PREFIX.len() + 32
}

pub trait AcquisitionStore: Send + Sync {
    fn read_receipt(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;
    fn project_local(&self, decision: &Decision<'_>) -> Result<u64>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Epoch {
    pub shard: u32,
    pub term: Option<u64>,
}

/// Only this module constructs guarded receipt transitions. Ordinary TKV1
/// writers never get permission to mutate the private ledger namespace.
pub struct Decision<'a> {
    epoch: Epoch,
    scope: u64,
    store: &'a dyn AcquisitionStore,
    ops: &'a [Op<'a>],
    publishing: bool,
}
impl Decision<'_> {
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }
    pub fn scope(&self) -> u64 {
        self.scope
    }
    pub fn publishing(&self) -> bool {
        self.publishing
    }
    pub fn encoded(&self) -> Result<Vec<u8>> {
        encode_tkv1_ops(self.ops.iter().copied(), 512)
    }
    pub fn local_ops(&self) -> Result<&[Op<'_>]> {
        if self.epoch.term.is_some() {
            return Err(conflict());
        }
        Ok(self.ops)
    }
    pub fn apply_local(&self) -> Result<u64> {
        if self.epoch.term.is_some() {
            return Err(conflict());
        }
        self.store.project_local(self)
    }
}

fn new_operation(epoch: Epoch) -> Result<[u8; 32]> {
    let mut nonce = [0; 28];
    getrandom::fill(&mut nonce).map_err(Error::backend)?;
    Ok(Acquisition::operation_id(epoch.shard, nonce))
}

fn conflict() -> Error {
    Error::Conflict("stale or conflicting slab publication".into())
}

pub struct Journal<'a> {
    pub store: &'a dyn AcquisitionStore,
    pub durability: &'a dyn KvDurabilityPort,
    pub slab: &'a dyn SlabPort,
    pub scope: u64,
}

pub struct Publication {
    epoch: Epoch,
    index: Vec<u8>,
    operation: [u8; 32],
    owner: ChunkId,
    acquired: Vec<(Acquisition, ExtentPtr)>,
}

impl Journal<'_> {
    /// A definitive owner deletion also fences any interrupted publication
    /// that did not install a visible manifest.
    pub fn abandon_pending(&self, owner_key: &[u8]) -> Result<()> {
        let owner = ChunkId::from_bytes(owner_key);
        if self
            .store
            .read_receipt(&[OWNER_PREFIX, &owner.0].concat())?
            .is_some()
        {
            self.begin(owner_key)?.abandon(self)?;
        }
        Ok(())
    }

    pub fn begin(&self, owner_key: &[u8]) -> Result<Publication> {
        let epoch = self.durability.acquisition_epoch()?;
        let owner = ChunkId::from_bytes(owner_key);
        let index = [OWNER_PREFIX, &owner.0].concat();
        let operation = match self.store.read_receipt(&index)? {
            Some(bytes) => bytes
                .try_into()
                .map_err(|_| Error::corruption("bad pending operation"))?,
            None => new_operation(epoch)?,
        };
        if !operation.starts_with(&epoch.shard.to_be_bytes()) {
            return Err(conflict());
        }
        let write = Publication {
            epoch,
            index,
            operation,
            owner,
            acquired: Vec::new(),
        };
        // Keep the owner index until a terminal release is durably replayed.
        if matches!(
            self.load(&key(write.reference(0, &[])?))?,
            Some(Receipt(_, State::Abandoned(_)))
        ) {
            write.abandon(self)?;
            return Ok(Publication {
                operation: new_operation(epoch)?,
                ..write
            });
        }
        Ok(write)
    }

    fn submit(&self, epoch: Epoch, ops: &[Op<'_>], publishing: bool) -> Result<u64> {
        self.durability.approve_acquisition(&Decision {
            epoch,
            scope: self.scope,
            store: self.store,
            ops,
            publishing,
        })
    }
    fn load(&self, k: &[u8]) -> Result<Option<Receipt>> {
        self.store
            .read_receipt(k)?
            .map(|v| Receipt::decode(k, &v))
            .transpose()
    }
}

impl Publication {
    fn reference(&self, ordinal: usize, raw: &[u8]) -> Result<Acquisition> {
        Ok(Acquisition {
            operation: self.operation,
            ordinal: u32::try_from(ordinal).map_err(Error::backend)?,
            owner: self.owner,
            content: super::ContentId::from_bytes(raw),
        })
    }
    pub fn is_empty(&self) -> bool {
        self.acquired.is_empty()
    }

    /// Bind each manifest reference to the receipt that will retire its pin.
    pub fn pins(&self) -> impl Iterator<Item = (ChunkId, ExtentPtr, [u8; 32])> + '_ {
        self.acquired
            .iter()
            .map(|(id, ptr)| (id.owner, *ptr, id.token()))
    }

    pub fn first_token(&self) -> Result<[u8; 32]> {
        self.acquired
            .first()
            .map(|(id, _)| id.token())
            .ok_or_else(conflict)
    }

    /// A new payload supersedes an interrupted owner operation. Only a
    /// successful guarded abandonment permits a fresh identity. A changed
    /// suffix requires rebuilding the caller's already encoded prefix too.
    pub fn put_for_owner(&mut self, journal: &Journal<'_>, raw: &[u8]) -> Result<ExtentPtr> {
        let id = self.reference(self.acquired.len(), raw)?;
        if let Some(Receipt(previous, _)) = journal.load(&key(id))?
            && previous.content != id.content
        {
            self.abandon(journal)?;
            if !self.is_empty() {
                return Err(conflict());
            }
            self.operation = new_operation(self.epoch)?;
        }
        self.put(journal, raw)
    }

    /// Coalesce fresh ordinal reservations and acquisitions. If a previous
    /// attempt reached the ledger, resolve each receipt through the ordinary
    /// retry path, including changed content and partially staged suffixes.
    pub fn put_batch_for_owner(
        &mut self,
        journal: &Journal<'_>,
        chunks: &[&[u8]],
    ) -> Result<Vec<ExtentPtr>> {
        const WINDOW: usize = 16;
        let mut result = Vec::with_capacity(chunks.len());
        for window in chunks.chunks(WINDOW) {
            if window.len() == 1
                || journal
                    .load(&key(self.reference(self.acquired.len(), &[])?))?
                    .is_some()
            {
                for raw in window {
                    result.push(self.put_for_owner(journal, raw)?);
                }
                continue;
            }
            let rows = window
                .iter()
                .enumerate()
                .map(|(i, raw)| {
                    let id = self.reference(self.acquired.len() + i, raw)?;
                    Ok((id, key(id), Receipt(id, State::Prepared).encode()?))
                })
                .collect::<Result<Vec<_>>>()?;
            let guard = Op::AssertEq(&self.index, &self.operation);
            let mut ops = if self.is_empty() {
                vec![
                    Op::AssertAbsent(&self.index),
                    Op::Put(&self.index, &self.operation),
                ]
            } else {
                vec![guard]
            };
            for (_, k, prepared) in &rows {
                ops.extend([Op::AssertAbsent(k), Op::Put(k, prepared)]);
            }
            journal.submit(self.epoch, &ops, false)?;
            let ptrs = journal.slab.stage_references(window, &mut |ptrs| {
                if ptrs.len() != rows.len() {
                    return Err(Error::corruption("invalid acquisition batch size"));
                }
                let acquired = rows
                    .iter()
                    .zip(ptrs)
                    .map(|((id, _, _), ptr)| Receipt(*id, State::Acquired(*ptr)).encode())
                    .collect::<Result<Vec<_>>>()?;
                let mut ops = vec![guard];
                for ((_, k, prepared), after) in rows.iter().zip(&acquired) {
                    ops.extend([Op::AssertEq(k, prepared), Op::Put(k, after)]);
                }
                journal.submit(self.epoch, &ops, false)?;
                for ((id, _, _), ptr) in rows.iter().zip(ptrs) {
                    journal.slab.apply_acquisition(id.token(), *ptr)?;
                }
                Ok(ptrs.to_vec())
            })?;
            self.acquired
                .extend(rows.iter().map(|row| row.0).zip(ptrs.iter().copied()));
            result.extend(ptrs);
        }
        Ok(result)
    }

    pub fn put(&mut self, journal: &Journal<'_>, raw: &[u8]) -> Result<ExtentPtr> {
        let id = self.reference(self.acquired.len(), raw)?;
        let k = key(id);
        let prepared = Receipt(id, State::Prepared).encode()?;
        let guard = Op::AssertEq(&self.index, &self.operation);
        let mut row = journal.load(&k)?;
        if row.is_none() {
            let mut ops = vec![Op::AssertAbsent(&k), Op::Put(&k, &prepared)];
            if id.ordinal == 0 {
                ops.extend([
                    Op::AssertAbsent(&self.index),
                    Op::Put(&self.index, &self.operation),
                ]);
            } else {
                ops.push(guard);
            }
            match journal.submit(self.epoch, &ops, false) {
                Ok(_) => row = Some(Receipt(id, State::Prepared)),
                Err(Error::Conflict(_)) => row = journal.load(&k)?,
                Err(e) => return Err(e),
            }
        }
        let Receipt(bound, state) = row.ok_or_else(conflict)?;
        if bound != id {
            return Err(conflict());
        }
        if matches!(state, State::Committed(..)) {
            return Err(conflict());
        }
        let ptr = Receipt(id, state).acquire(journal.slab, raw, |candidate| {
            let acquired = Receipt(id, State::Acquired(candidate)).encode()?;
            let ops = [guard, Op::AssertEq(&k, &prepared), Op::Put(&k, &acquired)];
            match journal.submit(self.epoch, &ops, false) {
                Ok(_) => Ok(candidate),
                Err(Error::Conflict(_)) => match journal.load(&k)? {
                    Some(Receipt(other, State::Acquired(ptr))) if other == id => Ok(ptr),
                    _ => Err(conflict()),
                },
                Err(e) => Err(e),
            }
        })?;
        self.acquired.push((id, ptr));
        Ok(ptr)
    }

    /// The next ordinal must be absent. A shorter retry cannot silently orphan
    /// the tail of an earlier interrupted publication.
    pub fn publish(&self, journal: &Journal<'_>, ops: &[Op<'_>]) -> Result<u64> {
        self.publish_with(journal, ops, |decision| {
            journal.durability.approve_acquisition(decision)
        })
    }

    /// A table transaction can attach its other pins and retirement intents
    /// before submitting the same sealed decision to the shard.
    pub fn publish_with<T>(
        &self,
        journal: &Journal<'_>,
        ops: &[Op<'_>],
        submit: impl FnOnce(&Decision<'_>) -> Result<T>,
    ) -> Result<T> {
        if self.is_empty()
            || !ops
                .iter()
                .any(|op| matches!(op,Op::Put(k,_) if ChunkId::from_bytes(k)==self.owner))
            || !ops.iter().all(|op| match op {
                Op::Put(k, _) | Op::Delete(k) | Op::AssertAbsent(k) | Op::AssertEq(k, _) => {
                    is_authoritative_kv_key(k)
                }
            })
        {
            return Err(conflict());
        }
        let digest = ChunkId::from_bytes(&encode_tkv1_ops(ops.iter().copied(), 256)?);
        let rows = self
            .acquired
            .iter()
            .map(|&(id, ptr)| {
                Ok((
                    key(id),
                    Receipt(id, State::Acquired(ptr)).encode()?,
                    Receipt(id, State::Committed(ptr, digest)).encode()?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let next = key(self.reference(rows.len(), &[])?);
        if journal.load(&next)?.is_some() {
            self.abandon(journal)?;
            return Err(conflict());
        }
        let mut batch = vec![
            Op::AssertEq(&self.index, &self.operation),
            Op::AssertAbsent(&next),
            Op::Delete(&self.index),
        ];
        for (k, before, after) in &rows {
            batch.extend([Op::AssertEq(k, before), Op::Put(k, after)]);
        }
        batch.extend_from_slice(ops);
        submit(&Decision {
            epoch: self.epoch,
            scope: journal.scope,
            store: journal.store,
            ops: &batch,
            publishing: true,
        })
    }

    /// A CAS against every receipt and the owner index is the definitive
    /// decision. Never infer non-application from an absent manifest.
    pub fn abandon(&self, journal: &Journal<'_>) -> Result<()> {
        let mut rows = Vec::new();
        let next = loop {
            let k = key(self.reference(rows.len(), &[])?);
            let Some(row) = journal.load(&k)? else {
                break k;
            };
            if row.0.owner != self.owner || row.0.operation != self.operation {
                return Err(conflict());
            }
            let ptr = match row.1 {
                State::Prepared => None,
                State::Acquired(ptr) => {
                    journal.slab.apply_acquisition(row.0.token(), ptr)?;
                    Some(ptr)
                }
                State::Abandoned(ptr) => ptr,
                _ => return Err(conflict()),
            };
            rows.push((
                k,
                row.encode()?,
                Receipt(row.0, State::Abandoned(ptr)).encode()?,
                ptr.map(|ptr| (row.0.token(), ptr)),
            ));
        };
        if rows.is_empty() {
            return Ok(());
        }
        let mut ops = vec![
            Op::AssertEq(&self.index, &self.operation),
            Op::AssertAbsent(&next),
        ];
        for (k, before, after, _) in &rows {
            ops.extend([Op::AssertEq(k, before), Op::Put(k, after)]);
        }
        journal.submit(self.epoch, &ops, false)?;
        let releases = rows.iter().filter_map(|r| r.3).collect::<Vec<_>>();
        if !releases.is_empty() {
            journal.slab.release_idempotent_batch(&releases)?;
        }
        journal.submit(
            self.epoch,
            &[
                Op::AssertEq(&self.index, &self.operation),
                Op::Delete(&self.index),
            ],
            false,
        )?;
        Ok(())
    }
}
