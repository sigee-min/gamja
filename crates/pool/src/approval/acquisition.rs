//! A reference is decided in the same conditional Tier 1 batch as its
//! owning KV mutation. Only the approval projector may materialize a pin.
use super::{Runtime, table_kv};
use contracts::{
    replication::AuthorityTerm,
    slab::{
        ContentId, ExtentPtr, SlabPort,
        acquisition::{
            AcquiredExtent, Acquisition, AcquisitionPort, AcquisitionRelease,
            AcquisitionState as State, Receipt, key,
        },
    },
    storage::{KvBatchOp as Op, encode_tkv1_ops},
};
use model::{ChunkId, Error, Result};
use replication::slab::SlabFabric;
use volume::Store;

use contracts::slab::acquisition::PREFIX;
pub(super) use contracts::slab::acquisition::ledger_key;
mod retirement;
pub(super) use retirement::{release_key, release_on_ack};
mod table;
pub(super) use table::TableRecovery;

pub(super) fn projection_key(key: &[u8]) -> bool {
    ledger_key(key)
        || release_key(key)
        || batch::pending_key(key)
        || contracts::slab::publication::owner_index_key(key)
        || table_kv::is_allowed_tkv1_kv_key(key)
}

pub(super) fn project(store: &Store, fabric: Option<&SlabFabric>, k: &[u8]) -> Result<()> {
    let Receipt(id, state) = store
        .read_projection_value(k, |raw| Receipt::decode(k, raw))?
        .ok_or_else(|| Error::corruption("missing acquisition receipt"))?;
    let fabric = fabric.ok_or_else(|| Error::corruption("missing approval slab fabric"))?;
    let token = id.token();
    match state {
        State::Abandoned(None) => fabric.fence_unacquired(token)?,
        State::Prepared => {
            if fabric.acquisition_marker(&token).is_some() {
                return Err(Error::corruption("pin without acquisition"));
            }
        }
        State::Acquired(ptr) => fabric.apply_acquisition(token, ptr)?,
        State::Retired(ptr, item, _) => {
            fabric.release_acquisition(AcquisitionRelease {
                extent: AcquiredExtent { id, ptr },
                item,
            })?;
        }
        State::Committed(ptr, _) | State::Abandoned(Some(ptr)) => {
            if fabric.acquisition_marker(&token) != Some(ptr) {
                return Err(Error::corruption("terminal decision without local pin"));
            }
            // Pre-publication cancellation has no retirement item. Keep
            // the original ledger token for replay of existing aborts.
            if matches!(state, State::Abandoned(_)) {
                fabric.release_idempotent_batch(&[(token, ptr)])?;
            }
        }
    }
    Ok(())
}

fn conflict() -> Error {
    Error::Conflict("conflicting slab acquisition or stale authority".into())
}

impl Runtime {
    fn fence_acquisition(&self, term: AuthorityTerm, id: Acquisition) -> Result<&SlabFabric> {
        if id.owner_shard() != self.shard_id() {
            return Err(conflict());
        }
        self.require_writable()?;
        if let Some(quorum) = self.quorum() {
            if term.0 == 0 || term != quorum.term() || quorum.quorum_size() < 2 {
                return Err(conflict());
            }
            self.read_fence()?;
            if quorum.current_term() != term || quorum.is_stepped_down() {
                return Err(conflict());
            }
        } else if term.0 != 0 {
            return Err(conflict());
        }
        self.pool()
            .blob
            .fabric()
            .map(std::sync::Arc::as_ref)
            .ok_or_else(conflict)
    }

    /// An absent receipt never authorizes reclaim or publication.
    pub fn acquisition_state(&self, term: AuthorityTerm, id: Acquisition) -> Result<Option<State>> {
        let fabric = self.fence_acquisition(term, id)?;
        self.projected_state(fabric, id)
    }

    fn projected_state(&self, fabric: &SlabFabric, id: Acquisition) -> Result<Option<State>> {
        if id.owner_shard() != self.shard_id() {
            return Err(conflict());
        }
        let k = key(id);
        let Some(Receipt(bound, state)) = self
            .pool()
            .store
            .snapshot()?
            .get_with(&k, |raw| Receipt::decode(&k, raw))?
        else {
            if fabric.acquisition_marker(&id.token()).is_some() {
                return Err(Error::corruption("missing ledger for local pin"));
            }
            return Ok(None);
        };
        if bound != id {
            return Err(conflict());
        }
        project(&self.pool().store, Some(fabric), &k)?;
        Ok(Some(state))
    }

    fn transition(
        &self,
        term: AuthorityTerm,
        id: Acquisition,
        from: Option<State>,
        to: State,
        ops: &[Op<'_>],
    ) -> Result<State> {
        self.fence_acquisition(term, id)?;
        let k = key(id);
        let before = from.map(|s| Receipt(id, s).encode()).transpose()?;
        let after = Receipt(id, to).encode()?;
        let guard = match &before {
            Some(bytes) => Op::AssertEq(&k, bytes),
            None => Op::AssertAbsent(&k),
        };
        let mut batch = Vec::with_capacity(ops.len() + 2);
        batch.extend([guard, Op::Put(&k, &after)]);
        let pending = batch::pending(id);
        if matches!(to, State::Abandoned(_) | State::Committed(_, _)) {
            batch.push(Op::Delete(&pending));
        }
        batch.extend_from_slice(ops);
        let encoded = encode_tkv1_ops(batch, 512)?;
        let batch =
            table_kv::ValidatedTableKvBatch::acquisition(&self.pool().store, encoded.into(), term)?;
        self.submit_kv_batch(0, batch)?;
        self.acquisition_state(term, id)?.ok_or_else(conflict)
    }

    pub fn prepare_acquisition(&self, term: AuthorityTerm, id: Acquisition) -> Result<State> {
        if let Some(state) = self.acquisition_state(term, id)? {
            return Ok(state);
        }
        self.transition(term, id, None, State::Prepared, &[])
    }

    /// Data is durable before proposing the pointer. The caller receives
    /// it only after the approved acquisition and local WAL projection.
    pub fn acquire_slab(
        &self,
        term: AuthorityTerm,
        id: Acquisition,
        raw: &[u8],
    ) -> Result<ExtentPtr> {
        if ContentId::from_bytes(raw) != id.content {
            return Err(conflict());
        }
        let fabric = self.fence_acquisition(term, id)?;
        let state = self.prepare_acquisition(term, id)?;
        self.acquire_prepared(fabric, term, id, state, raw)
    }

    fn acquire_prepared(
        &self,
        fabric: &SlabFabric,
        term: AuthorityTerm,
        id: Acquisition,
        state: State,
        raw: &[u8],
    ) -> Result<ExtentPtr> {
        Receipt(id, state).acquire(fabric, raw, |ptr| {
            match self.transition(term, id, Some(state), State::Acquired(ptr), &[])? {
                State::Acquired(p) | State::Committed(p, _) => Ok(p),
                _ => Err(conflict()),
            }
        })
    }

    /// The receipt guard and the owner mutation share one approval. A failed
    /// condition or lost reply leaves the reference protected for resolution.
    pub fn publish_acquisition(
        &self,
        term: AuthorityTerm,
        id: Acquisition,
        ops: &[Op<'_>],
    ) -> Result<()> {
        if !ops
            .iter()
            .any(|op| matches!(op,Op::Put(k,_) if ChunkId::from_bytes(k)==id.owner))
            || ops.iter().any(|op| match op {
                Op::Put(k, _) | Op::Delete(k) | Op::AssertEq(k, _) | Op::AssertAbsent(k) => {
                    !table_kv::is_allowed_tkv1_kv_key(k)
                }
            })
        {
            return Err(conflict());
        }
        let digest = ChunkId::from_bytes(&encode_tkv1_ops(ops.iter().copied(), 256)?);
        let current = self.acquisition_state(term, id)?;
        match current {
            Some(State::Committed(_, old)) if digest == old => Ok(()),
            Some(State::Acquired(ptr)) => {
                let next = State::Committed(ptr, digest);
                if self.transition(term, id, current, next, ops)? == next {
                    Ok(())
                } else {
                    Err(conflict())
                }
            }
            _ => Err(conflict()),
        }
    }

    /// A guarded cancellation is itself the definitive KV outcome. It
    /// fences every later publication, including an in-flight stale retry.
    pub fn abandon_acquisition(&self, term: AuthorityTerm, id: Acquisition) -> Result<()> {
        let current = self.acquisition_state(term, id)?;
        let ptr = match current {
            Some(State::Prepared) => None,
            Some(State::Acquired(ptr)) => Some(ptr),
            Some(State::Abandoned(_)) => return Ok(()),
            _ => return Err(conflict()),
        };
        if matches!(
            self.transition(term, id, current, State::Abandoned(ptr), &[])?,
            State::Abandoned(_)
        ) {
            Ok(())
        } else {
            Err(conflict())
        }
    }
}

pub(super) mod batch;
