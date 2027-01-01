//! A reference is decided in the same conditional Tier 1 batch as its
//! owning KV mutation. A durable member pin precedes the guarded publication.
use super::{Runtime, table_kv};
use contracts::{
    replication::{AuthorityTerm, Configuration},
    slab::{
        ContentId, ExtentPtr, SlabPort,
        acquisition::{
            AcquiredExtent, Acquisition, AcquisitionPort, AcquisitionRelease,
            AcquisitionState as State, Receipt, key,
        },
        forward::{self, MoveLedger, Plan, Write},
        publication,
    },
    storage::{KvBatchOp as Op, KvDurabilityPort, encode_tkv1_ops},
};
use model::{ChunkId, Error, Result};
use replication::slab::SlabFabric;
use volume::Store;

use contracts::slab::acquisition::PREFIX;
pub(super) use contracts::slab::acquisition::ledger_key;
mod issuance;
pub(super) use issuance::{FLOOR, reconcile};
mod retirement;
pub(super) use retirement::release_key;
mod table;
pub(super) use table::TableRecovery;

pub(super) fn move_key(key: &[u8]) -> bool {
    forward::row_forward_key(key)
        || forward::open_page(key).is_some()
        || forward::sealed_page(key).is_some()
        || key == forward::RETIRED_KEY
        || key == forward::CLOSED_KEY
}

pub(super) fn projection_key(key: &[u8]) -> bool {
    // A move decision only asserts the configuration it was planned against.
    ledger_key(key)
        || move_key(key)
        || key == Configuration::KEY
        || release_key(key)
        || key == FLOOR
        || contracts::slab::publication::owner_index_key(key)
        || table_kv::is_allowed_tkv1_kv_key(key)
}

pub(super) fn project(store: &Store, fabric: Option<&SlabFabric>, k: &[u8]) -> Result<()> {
    let Receipt(id, state) = store
        .read_projection_value(k, |raw| Receipt::decode(k, raw))?
        .ok_or_else(|| Error::corruption("missing acquisition receipt"))?;
    let fabric = fabric.ok_or_else(|| Error::corruption("missing approval slab fabric"))?;
    let token = id.token();
    fabric.observe_receipt(
        token,
        matches!(state, State::Retired(..) | State::Abandoned(_)),
    );
    // Checkpoint installation does not acquire terminal pins. The decided
    // receipt itself settles a duplicate release or cancellation there.
    if matches!(state, State::Retired(..) | State::Abandoned(_))
        && fabric.acquisition_marker(&token).is_none()
    {
        return Ok(());
    }
    match state {
        State::Acquired(ptr) | State::Committed(ptr, _) => fabric.apply_acquisition(token, ptr)?,
        State::Retired(ptr, item, _) => {
            fabric.release_acquisition(AcquisitionRelease {
                extent: AcquiredExtent { id, ptr },
                item,
            })?;
        }
        State::Abandoned(ptr) => fabric.release_idempotent_batch(&[(token, ptr)])?,
    }
    Ok(())
}

impl MoveLedger for Runtime {
    fn visit_owners(&self, emit: &mut dyn FnMut(ExtentPtr) -> Result<()>) -> Result<()> {
        use crate::{backup::worm::roots, blob::keys, scan_prefix_paged};
        // OBJ2 materializes a manifest only at checkpoint, which would drop the
        // log that lagging members catch up from. Read the pending bodies.
        let cut = self.pin_publication()?;
        cut.visit_pending(|_, _, _, ptrs| ptrs.iter().try_for_each(|&ptr| emit(ptr)))?;
        let snapshot = cut.snapshot();
        // A shared manifest has one pin per stored occurrence regardless of
        // how many named receipts (branch, snapshot or WORM) point to it.
        scan_prefix_paged(snapshot, &keys::kind_prefix(keys::MANIFEST)).visit(|_, raw| {
            for ptr in crate::gc::manifest_row_extents(raw)? {
                emit(ptr)?;
            }
            Ok(())
        })?;
        for lock in roots::list_worm_locks_from_snapshot(snapshot)? {
            roots::visit_inline_extents(snapshot, &lock.lock_id, emit)?;
        }
        crate::gc::visit_block_owners(snapshot, &mut |root: contracts::slab::TracedExtentRoot| {
            emit(root.ptr)
        })?;
        scan_prefix_paged(snapshot, PREFIX).visit(|k, v| {
            if let Some(ptr) = table_kv::receipt_body(k, v)? {
                emit(ptr)?;
            }
            Ok(())
        })
    }

    fn closed(&self) -> Result<Option<Vec<u8>>> {
        let held = self.pool().store.get(forward::CLOSED_KEY)?;
        Ok(held.map(|held| held.to_vec()))
    }

    fn plan(&self) -> Result<Option<Plan>> {
        // Only the writer of this order decides a move.
        let Ok(epoch) = self.acquisition_epoch() else {
            return Ok(None);
        };
        let configuration = self.pool().store.get(Configuration::KEY)?;
        Ok(Some(Plan {
            epoch,
            configuration: configuration.map(|held| held.to_vec()),
        }))
    }

    fn decide(&self, plan: &Plan, rows: &[Write]) -> Result<()> {
        let store = self.pool().store.as_ref();
        publication::decide_moves(self, store, 0, plan, rows)?;
        Ok(())
    }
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
            if term.0 == 0 || term != quorum.term() {
                return Err(conflict());
            }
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
}
pub(super) mod batch;
