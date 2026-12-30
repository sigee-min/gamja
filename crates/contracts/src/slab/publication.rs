//! One pending operation per manifest. The owner index only locates the
//! operation. The acquisition receipts are the sole authority for its pins.
#[cfg(feature = "control")]
use super::forward::{Plan, Write};
use super::{
    ExtentPtr, SlabPort,
    acquisition::{Acquisition, AcquisitionState as State, FLOOR, Operation, Receipt, key},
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

fn new_operation(epoch: Epoch, durability: &dyn KvDurabilityPort) -> Result<Operation> {
    if let Some(port) = durability.acquisitions() {
        return port.issue(epoch.term.unwrap_or(0));
    }
    if epoch.term.is_some() {
        return Err(conflict());
    }
    let mut nonce = [0; 28];
    getrandom::fill(&mut nonce).map_err(Error::backend)?;
    Ok(Acquisition::operation_id(epoch.shard, nonce).into())
}

fn conflict() -> Error {
    Error::Conflict("stale or conflicting slab publication".into())
}

/// Move rows and the retired list, in the one order of the ledger. A row or a
/// configuration the planner no longer finds refuses the decision. Rows past
/// what one decision holds go in further ones, in order: every prefix is a
/// state the resolver reads, so a later pass takes a move up where it ended.
#[cfg(feature = "control")]
pub fn decide_moves(
    durability: &dyn KvDurabilityPort,
    store: &dyn AcquisitionStore,
    scope: u64,
    plan: &Plan,
    mut rows: &[Write],
) -> Result<()> {
    let mut take = rows.len();
    loop {
        take = take.min(rows.len());
        let mut ops = Vec::with_capacity(take * 2 + 1);
        if let Some(configuration) = &plan.configuration {
            let key = crate::replication::Configuration::KEY;
            ops.push(Op::AssertEq(key, configuration));
        }
        for row in &rows[..take] {
            ops.push(match &row.before {
                Some(before) => Op::AssertEq(&row.key, before),
                None => Op::AssertAbsent(&row.key),
            });
            ops.push(match &row.after {
                Some(after) => Op::Put(&row.key, after),
                None => Op::Delete(&row.key),
            });
        }
        let decision = Decision {
            epoch: plan.epoch,
            scope,
            store,
            ops: &ops,
            publishing: false,
        };
        if take > 1 && !durability.holds_decision(&decision)? {
            take /= 2;
            continue;
        }
        durability.approve_acquisition(&decision)?;
        rows = &rows[take..];
        if rows.is_empty() {
            return Ok(());
        }
    }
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
    operation: Operation,
    owner: ChunkId,
    acquired: Vec<(Acquisition, ExtentPtr)>,
}

impl Journal<'_> {
    /// An intent carries one acquisition. Guard both the source and its receipt.
    pub fn retire_intent(&self, intent: &[u8], value: &[u8]) -> Result<()> {
        use super::release_intent::{directory_release_items, directory_release_suffix};
        let epoch = self.durability.acquisition_epoch()?;
        let suffix = directory_release_suffix(intent)
            .or_else(|| super::release_intent::manifest_release_suffix(intent))
            .or_else(|| {
                if epoch.term.is_some() {
                    return None;
                }
                intent
                    .strip_prefix(crate::storage::SQS_CELL_PREFIX)?
                    .strip_prefix(b"r\0")?
                    .strip_prefix(&self.scope.to_be_bytes())
            })
            .ok_or_else(conflict)?;
        let items = directory_release_items(suffix, value)?;
        let [(token, ptr)] = items.as_slice() else {
            return Err(conflict());
        };
        let ledger = [super::acquisition::PREFIX, token].concat();
        let receipt = self.load(&ledger)?.ok_or_else(conflict)?;
        if receipt.0.owner_shard() != epoch.shard {
            return Err(conflict());
        }
        let Some(retired) = receipt.retire(*ptr)? else {
            return Ok(());
        };
        // A local store has no projector. Its durable intent stays until the
        // idempotent debit succeeds, including after an interrupted drain.
        if self.durability.acquisitions().is_none() {
            if self.slab.lookup_acquisition(token)? != Some(*ptr) {
                return Err(conflict());
            }
            self.slab.release_idempotent_batch(&items)?;
        }
        self.submit(
            epoch,
            &[
                Op::AssertEq(intent, value),
                Op::Delete(intent),
                Op::AssertEq(&ledger, &receipt.encode()?),
                Op::Put(&ledger, &retired.encode()?),
            ],
            false,
        )?;
        Ok(())
    }

    /// A definitive owner deletion also fences any interrupted publication
    /// that did not install a visible manifest.
    pub fn abandon_pending(&self, owner_key: &[u8]) -> Result<()> {
        let owner = ChunkId::from_bytes(owner_key);
        let epoch = self.durability.acquisition_epoch()?;
        if let Some(write) = self.pending(epoch, owner)? {
            write.abandon(self)?;
        }
        Ok(())
    }
    fn pending(&self, epoch: Epoch, owner: ChunkId) -> Result<Option<Publication>> {
        let index = [OWNER_PREFIX, &owner.0].concat();
        let Some(bytes) = self.store.read_receipt(&index)? else {
            return Ok(None);
        };
        let operation: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::corruption("bad pending operation"))?;
        if !operation.starts_with(&epoch.shard.to_be_bytes()) {
            return Err(conflict());
        }
        Ok(Some(Publication {
            epoch,
            index,
            owner,
            operation: operation.into(),
            acquired: Vec::new(),
        }))
    }
    pub fn begin(&self, owner_key: &[u8]) -> Result<Publication> {
        let epoch = self.durability.acquisition_epoch()?;
        let owner = ChunkId::from_bytes(owner_key);
        if let Some(mut write) = self.pending(epoch, owner)? {
            if let Some(port) = self.durability.acquisitions() {
                if let Some(active) = port.resume(epoch.term.unwrap_or(0), *write.operation)? {
                    write.operation = active;
                    return Ok(write);
                }
            } else if !matches!(
                self.load(&key(write.reference(0, &[])?))?,
                Some(Receipt(_, State::Abandoned(_)))
            ) {
                return Ok(write);
            }
            write.abandon(self)?;
        }
        Ok(Publication {
            epoch,
            index: [OWNER_PREFIX, &owner.0].concat(),
            owner,
            operation: new_operation(epoch, self.durability)?,
            acquired: Vec::new(),
        })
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
    fn admission(&self, journal: &Journal<'_>) -> Result<Option<std::sync::Arc<[u8]>>> {
        journal
            .durability
            .acquisitions()
            .map(|port| port.admission(self.epoch.term.unwrap_or(0), *self.operation))
            .transpose()
    }
    fn finish(&self, journal: &Journal<'_>) {
        if let Some(port) = journal.durability.acquisitions() {
            port.finish(*self.operation);
        }
    }
    fn reference(&self, ordinal: usize, raw: &[u8]) -> Result<Acquisition> {
        Ok(Acquisition {
            operation: *self.operation,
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
            self.operation = new_operation(self.epoch, journal.durability)?;
        }
        self.put(journal, raw)
    }

    /// A manifest is itself a durable owner of its unfinished prefix.
    /// Reserve that prefix with its pointers in one conditional decision.
    pub fn put_batch_for_owner(
        &mut self,
        journal: &Journal<'_>,
        chunks: &[&[u8]],
    ) -> Result<Vec<ExtentPtr>> {
        let mut result = Vec::with_capacity(chunks.len());
        for window in chunks.chunks(16) {
            if journal
                .load(&key(self.reference(self.acquired.len(), &[])?))?
                .is_some()
            {
                for raw in window {
                    result.push(self.put_for_owner(journal, raw)?);
                }
            } else {
                result.extend(self.stage(journal, window)?);
            }
        }
        Ok(result)
    }
    fn stage(&mut self, journal: &Journal<'_>, chunks: &[&[u8]]) -> Result<Vec<ExtentPtr>> {
        let rows = chunks
            .iter()
            .enumerate()
            .map(|(i, raw)| {
                let id = self.reference(self.acquired.len() + i, raw)?;
                Ok((id, key(id)))
            })
            .collect::<Result<Vec<_>>>()?;
        let ptrs = journal.slab.stage_references(chunks, &mut |ptrs| {
            if ptrs.len() != rows.len() {
                return Err(Error::corruption("invalid acquisition batch size"));
            }
            let values = rows
                .iter()
                .zip(ptrs)
                .map(|((id, _), ptr)| Receipt(*id, State::Acquired(*ptr)).encode())
                .collect::<Result<Vec<_>>>()?;
            let mut ops = if self.is_empty() {
                vec![
                    Op::AssertAbsent(&self.index),
                    Op::Put(&self.index, self.operation.as_ref()),
                ]
            } else {
                vec![Op::AssertEq(&self.index, self.operation.as_ref())]
            };
            let admission = self.admission(journal)?;
            if let Some(guard) = &admission {
                ops.push(Op::AssertEq(FLOOR, guard));
            }
            for ((_, k), value) in rows.iter().zip(&values) {
                ops.extend([Op::AssertAbsent(k), Op::Put(k, value)]);
            }
            let winners = match journal.submit(self.epoch, &ops, false) {
                Ok(_) => ptrs.to_vec(),
                Err(Error::Conflict(_)) => rows
                    .iter()
                    .map(|(id, k)| match journal.load(k)? {
                        Some(Receipt(bound, State::Acquired(ptr))) if bound == *id => Ok(ptr),
                        _ => Err(conflict()),
                    })
                    .collect::<Result<Vec<_>>>()?,
                Err(e) => return Err(e),
            };
            if journal.durability.acquisitions().is_none() {
                for ((id, _), ptr) in rows.iter().zip(&winners) {
                    journal.slab.apply_acquisition(id.token(), *ptr)?;
                }
            }
            Ok(winners)
        })?;
        self.acquired
            .extend(rows.iter().map(|row| row.0).zip(ptrs.iter().copied()));
        Ok(ptrs)
    }
    pub fn put(&mut self, journal: &Journal<'_>, raw: &[u8]) -> Result<ExtentPtr> {
        let id = self.reference(self.acquired.len(), raw)?;
        match journal.load(&key(id))? {
            None => self.stage(journal, &[raw])?.pop().ok_or_else(conflict),
            Some(Receipt(bound, State::Acquired(ptr))) if bound == id => {
                if journal.durability.acquisitions().is_none() {
                    journal.slab.apply_acquisition(id.token(), ptr)?;
                }
                self.acquired.push((id, ptr));
                Ok(ptr)
            }
            _ => Err(conflict()),
        }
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
            Op::AssertEq(&self.index, self.operation.as_ref()),
            Op::AssertAbsent(&next),
            Op::Delete(&self.index),
        ];
        let admission = self.admission(journal)?;
        if let Some(guard) = &admission {
            batch.push(Op::AssertEq(FLOOR, guard));
        }
        for (k, before, after) in &rows {
            batch.extend([Op::AssertEq(k, before), Op::Put(k, after)]);
        }
        batch.extend_from_slice(ops);
        let result = submit(&Decision {
            epoch: self.epoch,
            scope: journal.scope,
            store: journal.store,
            ops: &batch,
            publishing: true,
        });
        self.finish(journal);
        result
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
            if row.0.owner != self.owner || row.0.operation != *self.operation {
                return Err(conflict());
            }
            let ptr = match row.1 {
                State::Acquired(ptr) => {
                    if journal.durability.acquisitions().is_none() {
                        journal.slab.apply_acquisition(row.0.token(), ptr)?;
                    }
                    ptr
                }
                State::Abandoned(ptr) => ptr,
                _ => return Err(conflict()),
            };
            rows.push((
                k,
                row.encode()?,
                Receipt(row.0, State::Abandoned(ptr)).encode()?,
                (row.0.token(), ptr),
            ));
        };
        if rows.is_empty() {
            self.finish(journal);
            return Ok(());
        }
        let mut ops = vec![
            Op::AssertEq(&self.index, self.operation.as_ref()),
            Op::AssertAbsent(&next),
        ];
        for (k, before, after, _) in &rows {
            ops.extend([Op::AssertEq(k, before), Op::Put(k, after)]);
        }
        if journal.durability.acquisitions().is_some() {
            ops.push(Op::Delete(&self.index));
            journal.submit(self.epoch, &ops, false)?;
            self.finish(journal);
            return Ok(());
        }
        journal.submit(self.epoch, &ops, false)?;
        let releases = rows.iter().map(|r| r.3).collect::<Vec<_>>();
        if !releases.is_empty() {
            journal.slab.release_idempotent_batch(&releases)?;
        }
        journal.submit(
            self.epoch,
            &[
                Op::AssertEq(&self.index, self.operation.as_ref()),
                Op::Delete(&self.index),
            ],
            false,
        )?;
        Ok(())
    }
}
