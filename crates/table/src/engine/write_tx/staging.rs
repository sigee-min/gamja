//! Shared staging for transaction chunks and cold tiering.
use super::{ExtentPtr, StagedExtents, TableWriteTx};
use crate::engine::BridgeSlot;
use contracts::slab::acquisition::TableAcquisitions;
use model::{Error, Result, cdc::Sketch};

pub(in crate::engine) struct Staging {
    pub(super) local: StagedExtents,
    pub(super) bridge: BridgeSlot,
    pub(super) groups: Vec<Box<dyn TableAcquisitions>>,
}

impl Staging {
    pub(super) fn open(&mut self) -> Result<()> {
        if self.groups.is_empty()
            && self.local.is_empty()
            && let Some(group) = self.bridge.table_acquisitions()?
        {
            self.groups.push(group);
        }
        Ok(())
    }
    pub(in crate::engine) fn pin_batch(&mut self, ptrs: &[ExtentPtr]) -> Result<()> {
        self.open()?;
        if let Some(group) = self.groups.first_mut() {
            for &ptr in ptrs {
                group.pin(ptr)?;
            }
        } else {
            self.local.pin_batch(ptrs)?;
        }
        Ok(())
    }
    pub(in crate::engine) fn put_batch(
        &mut self,
        batch: &[(&[u8], Sketch)],
    ) -> Result<Vec<ExtentPtr>> {
        self.open()?;
        match self.groups.first_mut() {
            Some(group) => batch.iter().map(|(raw, _)| group.put(raw)).collect(),
            None => self.local.put_batch(batch),
        }
    }
    pub(super) fn len(&self) -> usize {
        self.local.len()
            + self
                .groups
                .iter()
                .map(|g| g.references().len())
                .sum::<usize>()
    }
    pub(super) fn truncate_and_release(&mut self, mut keep: usize) {
        self.local.truncate_and_release(keep);
        keep = keep.saturating_sub(self.local.len());
        for group in &mut self.groups {
            let count = group.references().len();
            group.truncate(keep.min(count));
            keep = keep.saturating_sub(count);
        }
    }
}

impl TableWriteTx {
    pub(in crate::engine) fn has_replicated_acquisitions(&self) -> bool {
        !self.staged_extents.groups.is_empty()
    }

    pub(super) fn retire_descriptors(&mut self) -> Result<()> {
        if self.bound_releases.is_empty() {
            return Ok(());
        }
        self.staged_extents.open()?;
        self.staged_extents
            .groups
            .first_mut()
            .ok_or_else(|| Error::conflict("missing descriptor acquisition authority"))?
            .retire(&self.bound_releases)
    }

    // A full drop intent can contain as many pointers as the entire store
    // operation budget. Keep it grouped even when resuming an older drop.
    pub(in crate::engine) fn drain_release_intent(
        &mut self,
        key: &[u8],
        value: &[u8],
    ) -> Result<()> {
        self.staged_extents.open()?;
        if !self.staged_extents.groups.is_empty() {
            Err(Error::conflict("unbound replicated release"))
        } else {
            let items = contracts::slab::release_intent::decode_release_intent_items(key, value)?;
            self.slab_port().release_idempotent_batch(&items)
        }
    }
}
