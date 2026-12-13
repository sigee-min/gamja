//! Shared staging for transaction chunks, split preflight and cold tiering.
use super::{ExtentPtr, StagedExtents, TableWriteTx};
use crate::engine::{BridgeSlot, TableEngine};
use contracts::slab::acquisition::TableAcquisitions;
use model::{Error, Result, cdc::Sketch};

pub(in crate::engine) struct Staging {
    pub(super) local: StagedExtents,
    pub(super) bridge: BridgeSlot,
    pub(super) groups: Vec<Box<dyn TableAcquisitions>>,
}

impl TableEngine {
    pub(in crate::engine) fn slab_staging(&self) -> Staging {
        Staging {
            local: StagedExtents::new(self.cold_runtime.slab_port_cloned()),
            bridge: self.bridge.clone(),
            groups: Vec::new(),
        }
    }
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
    pub(in crate::engine) fn put(&mut self, raw: &[u8]) -> Result<ExtentPtr> {
        self.open()?;
        match self.groups.first_mut() {
            Some(group) => group.put(raw),
            None => self.local.put(raw),
        }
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

    /// Hand off durable cleanup intents to the same replicated batch that
    /// removes them. Standalone owners drain with their existing tokens.
    pub(in crate::engine) fn drain_intents(
        &mut self,
        items: &[([u8; 32], ExtentPtr)],
    ) -> Result<()> {
        self.staged_extents.open()?;
        if let Some(group) = self.staged_extents.groups.first_mut() {
            group.retire(items)?;
        } else {
            self.slab_port().release_idempotent_batch(items)?;
        }
        Ok(())
    }

    // A full drop intent can contain as many pointers as the entire store
    // operation budget. Keep it grouped even when resuming an older drop.
    pub(in crate::engine) fn drain_release_intent(
        &mut self,
        key: &[u8],
        value: &[u8],
    ) -> Result<()> {
        self.staged_extents.open()?;
        if let Some(group) = self.staged_extents.groups.first_mut() {
            group.retire_intent(key, value)
        } else {
            let items = contracts::slab::release_intent::decode_release_intent_items(key, value)?;
            self.slab_port().release_idempotent_batch(&items)
        }
    }

    pub(in crate::engine) fn adopt(&mut self, mut staged: Staging) -> Result<()> {
        let target = &mut self.staged_extents;
        if (!target.groups.is_empty() && !staged.local.is_empty())
            || (!staged.groups.is_empty() && !target.local.is_empty())
        {
            return Err(Error::Conflict("table slab authority changed".into()));
        }
        target.groups.append(&mut staged.groups);
        target
            .local
            .track_batch(&staged.local.disarm_after_kv_commit());
        Ok(())
    }
}
