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

/// Stream all live filesystem receipts from `source`, sharing the
/// canonical catalogue validation authority across GC root tracing and extent auditing.
pub fn visit_filesystem_live_receipts(
    source: &volume::Snapshot,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    visit_filesystem_catalogue(source, &mut |dataset| visit_dataset(source, dataset, emit))
}

fn visit_dataset(
    source: &volume::Snapshot,
    dataset: DatasetId,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    let transaction =
        volume::kv::Database::read_from_snapshot(source.try_clone()?, &namespace(dataset))?;
    filesystem::roots::visit_snapshot_receipts(&transaction, dataset, &mut |root| {
        emit(RootReference {
            receipt: root.receipt,
        })
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootReference {
    pub receipt: PreparedReceipt,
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
    let mut cursor = ReceiptCursor::default();
    while !cursor.step(source, &mut |_, root| emit(root))? {}
    Ok(())
}

/// Advance a single root domain, then one filesystem registration per step.
#[derive(Default)]
pub(crate) struct ReceiptCursor {
    domain: usize,
    pins: PinBounds,
    objects: filesystem::metadata::ReceiptCursor,
    after: Option<Vec<u8>>,
}
impl ReceiptCursor {
    pub(crate) fn step(
        &mut self,
        source: &volume::Snapshot,
        emit: &mut dyn FnMut(&'static str, RootReference) -> Result<()>,
    ) -> Result<bool> {
        match self.domain {
            0 => {
                if source
                    .get_with(FORMAT_KEY, |raw| format::check(Some(raw)))?
                    .is_none()
                {
                    format::check(None)?;
                }
                self.pins = PinBounds::read(source)?;
                crate::branch::visit_branch_owned_receipts(
                    source,
                    self.pins.branch.is_some(),
                    &mut |r| emit("branch", r),
                )?;
            }
            1 => crate::backup::worm::roots::visit_worm_lock_receipts(source, &mut |r| {
                emit("worm", r)
            })?,
            2 => pinned::visit_pinned_committed_stages(source, self.pins, &mut |p| {
                emit(
                    p.domains.reason(),
                    RootReference {
                        receipt: p.stage.receipt(p.dataset, p.operation)?,
                    },
                )
            })?,
            3 => visit_projection_live_receipts(source, &mut |r| emit("projection", r))?,
            4 | 5 => {
                let namespace =
                    [b"metadata".as_slice(), b"system_metadata".as_slice()][self.domain - 4];
                let transaction =
                    volume::kv::Database::read_from_snapshot(source.try_clone()?, namespace)?;
                if !self.objects.step(&transaction, &mut |receipt| {
                    emit("metadata", RootReference { receipt })
                })? {
                    return Ok(false);
                }
                self.objects = Default::default();
            }
            _ => {
                let page = source.scan_prefix(CATALOGUE, self.after.as_deref(), 1)?;
                for (key, value) in &page.entries {
                    visit_dataset(
                        source,
                        decode_filesystem_catalogue_entry(key, value)?,
                        &mut |r| emit("filesystem", r),
                    )?;
                }
                self.after = page.next_cursor.clone();
                return Ok(self.after.is_none());
            }
        }
        self.domain += 1;
        Ok(false)
    }
}
