//! Authoritative body roots from one immutable owner snapshot. No new Store admission or recovery.
use crate::owner::format::{self, FORMAT_KEY};
use model::{DatasetId, Error, PreparedReceipt, Result};

use crate::filesystem::{CATALOGUE, namespace, read_registration};
pub use crate::projection::visit_projection_live_receipts;

mod pinned;
pub(crate) use pinned::visit_pinned_committed_stages;
pub use pinned::{PinBounds, PinDomains, visit_pinned_stage_receipts};

/// Decode and validate a single filesystem catalogue `(key, value)` entry.
///
/// Rejects the bare prefix key (missing dataset identity), malformed key lengths,
/// unknown registration values, and the reserved [`crate::SYSTEM_DATASET`].
fn decode_filesystem_catalogue_entry(key: &[u8], value: &[u8]) -> Result<DatasetId> {
    if key == CATALOGUE {
        return Err(Error::Corruption(
            "filesystem catalogue key lacks dataset identity".into(),
        ));
    }
    if !key.starts_with(CATALOGUE) || key.len() != CATALOGUE.len() + 8 {
        return Err(Error::Corruption(
            "invalid filesystem catalogue record".into(),
        ));
    }
    read_registration(Some(value))?;
    let dataset = DatasetId(model::binary::read_u64_be(&key[CATALOGUE.len()..])?);
    if dataset == crate::SYSTEM_DATASET {
        return Err(Error::Corruption(
            "filesystem catalogue uses reserved protocol dataset".into(),
        ));
    }
    Ok(dataset)
}

/// Visit every registered filesystem dataset on `source` using a bounded prefix scan,
/// failing closed on any malformed or reserved catalogue record without reading
/// unrelated keys outside [`CATALOGUE`].
pub(crate) fn visit_filesystem_catalogue(
    source: &volume::Snapshot,
    visit: &mut dyn FnMut(DatasetId) -> Result<()>,
) -> Result<()> {
    crate::scan_prefix_paged(source, CATALOGUE).visit(|key, value| {
        let dataset = decode_filesystem_catalogue_entry(key, value)?;
        visit(dataset)
    })
}

/// Stream all live and decision-replay filesystem receipts from `source`, sharing the
/// canonical catalogue validation authority across GC root tracing and extent auditing.
pub fn visit_filesystem_live_receipts(
    source: &volume::Snapshot,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    visit_filesystem_catalogue(source, &mut |dataset| {
        let transaction =
            volume::kv::Database::read_from_snapshot(source.try_clone()?, &namespace(dataset))?;
        filesystem::roots::visit_snapshot_receipts(&transaction, dataset, &mut |root| {
            emit(RootReference {
                receipt: root.receipt,
                reason: match root.reason {
                    filesystem::roots::ReceiptReason::Live => RootReason::Live,
                    filesystem::roots::ReceiptReason::DecisionReplay => RootReason::DecisionReplay,
                },
            })
        })
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootReason {
    Live,
    DecisionReplay,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootReference {
    pub receipt: PreparedReceipt,
    pub reason: RootReason,
}

/// Stream only current namespace objects, all persisted inode bases/dirty blocks, and replay
/// notifications. Historical operation/publication result pointers do not retain object bodies.
/// Committed base stages retained by branch and WORM pins are classified in one stage scan.
/// Pending Blob manifests are a separate collector responsibility. `source` must stay admitted
/// for this call; bounded clones share its fixed generation, even after ordinary admission closes.
pub fn visit_live_receipts(
    source: &volume::Snapshot,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    if source
        .get_with(FORMAT_KEY, |raw| format::check(Some(raw)))?
        .is_none()
    {
        format::check(None)?;
    }
    let pins = PinBounds::read(source)?;
    crate::branch::visit_branch_owned_receipts(source, pins.branch.is_some(), emit)?;
    crate::backup::worm::roots::visit_worm_lock_receipts(source, emit)?;
    visit_pinned_stage_receipts(source, pins, emit)?;
    visit_projection_live_receipts(source, emit)?;
    for namespace in [b"metadata".as_slice(), b"system_metadata".as_slice()] {
        let transaction = volume::kv::Database::read_from_snapshot(source.try_clone()?, namespace)?;
        filesystem::metadata::visit_snapshot_receipts(&transaction, &mut |receipt| {
            emit(RootReference {
                receipt,
                reason: RootReason::Live,
            })
        })?;
        filesystem::metadata::visit_snapshot_outbox_receipts(&transaction, &mut |receipt| {
            emit(RootReference {
                receipt,
                reason: RootReason::DecisionReplay,
            })
        })?;
    }
    visit_filesystem_live_receipts(source, emit)?;
    Ok(())
}

#[cfg(test)]
mod tests;
