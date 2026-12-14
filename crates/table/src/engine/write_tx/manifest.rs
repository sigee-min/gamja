//! Slab-backed vector metadata is published by the same conditional batch
//! as its receipts. These references never enter the transaction rollback list.
use super::TableWriteTx;
use crate::{
    engine::{TableEngine, ddl::lifecycle::Retirement},
    keys,
};
use contracts::slab::release_intent::{
    MANIFEST_RELEASE_TAG, build_release_intent_entry, directory_release_items,
};
use contracts::{
    slab::{
        ExtentPtr, SlabPort,
        publication::{Journal, Publication},
    },
    storage::{KvDurabilityPort, Tkv1Limits, decode_tkv1_ops, is_authoritative_kv_key},
    table::TableId,
};
use model::{ChunkId, Error, Result};
use std::sync::Arc;
use volume::Store;

pub(in crate::engine) struct ManifestWrite {
    store: Arc<Store>,
    slab: Arc<dyn SlabPort>,
    durability: Arc<dyn KvDurabilityPort>,
    scope: u64,
    publication: Publication,
}

impl TableEngine {
    pub(in crate::engine) fn abandon_pending_manifest(
        &self,
        table: TableId,
        owner: &[u8],
    ) -> Result<()> {
        Journal {
            store: self.store.as_ref(),
            slab: self.slab_port().as_ref(),
            durability: self.bridge.durability().as_ref(),
            scope: table.0,
        }
        .abandon_pending(owner)
    }

    pub(in crate::engine) fn manifest_write(
        &self,
        table: TableId,
        owner: &[u8],
    ) -> Result<Box<ManifestWrite>> {
        let durability = self.bridge.durability();
        let publication = Journal {
            store: self.store.as_ref(),
            slab: self.slab_port().as_ref(),
            durability: durability.as_ref(),
            scope: table.0,
        }
        .begin(owner)?;
        Ok(Box::new(ManifestWrite {
            store: self.store.clone(),
            slab: self.slab_port().clone(),
            durability,
            scope: table.0,
            publication,
        }))
    }
}

impl ManifestWrite {
    fn journal(&self) -> Journal<'_> {
        Journal {
            store: self.store.as_ref(),
            slab: self.slab.as_ref(),
            durability: self.durability.as_ref(),
            scope: self.scope,
        }
    }

    pub(in crate::engine) fn put_batch(&mut self, raw: &[&[u8]]) -> Result<Vec<ExtentPtr>> {
        self.publication.put_batch_for_owner(
            &Journal {
                store: self.store.as_ref(),
                slab: self.slab.as_ref(),
                durability: self.durability.as_ref(),
                scope: self.scope,
            },
            raw,
        )
    }
    pub(in crate::engine) fn put(&mut self, raw: &[u8]) -> Result<ExtentPtr> {
        self.put_batch(&[raw])?
            .pop()
            .ok_or_else(|| Error::corruption("empty manifest batch"))
    }

    pub(in crate::engine) fn abandon(&self) -> Result<()> {
        self.publication.abandon(&self.journal())
    }
    pub(super) fn has_references(&self) -> bool {
        !self.publication.is_empty()
    }
    pub(super) fn publish(
        &self,
        encoded: &[u8],
        groups: &mut [Box<dyn contracts::slab::acquisition::TableAcquisitions>],
        releases: &mut Vec<ExtentPtr>,
    ) -> Result<u64> {
        let ops = decode_tkv1_ops(encoded, &Tkv1Limits::default(), is_authoritative_kv_key)?;
        self.publication
            .publish_with(&self.journal(), &ops, |decision| {
                if let Some((first, imports)) = groups.split_first_mut() {
                    let generation = first
                        .publish(
                            self.scope,
                            contracts::slab::acquisition::TableBatch::Manifest(decision),
                            None,
                            releases,
                            imports,
                        )?
                        .ok_or_else(|| Error::Conflict("manifest lost publication guard".into()))?;
                    releases.clear();
                    Ok(generation)
                } else {
                    self.durability.approve_acquisition(decision)
                }
            })
    }
}

// A leading tag keeps opaque token bytes distinct from slab row tags.
const PIN_TAG: u8 = b'P';

// Sort after every vector owner so a paged drop cannot erase a binding
// before it visits the corresponding manifest or posting.
fn binding(table: TableId, owner: ChunkId, ptr: ExtentPtr) -> Result<Vec<u8>> {
    let mut k = keys::table_prefix(table)?;
    k.extend_from_slice(b"/vector_pins/");
    k.extend_from_slice(&owner.0);
    ptr.encode_into(&mut k)?;
    Ok(k)
}

impl TableWriteTx {
    /// LIRE can redirect an incomplete batch to staging keys. Transfer the
    /// release only when the *live* posting is actually being overwritten.
    pub(super) fn retire_migrated_postings(&mut self, table: TableId) -> Result<()> {
        if self.pending_slab_releases.is_empty() || table.0 == 0 {
            return Ok(());
        }
        let lists = keys::vec_list_extent_table_prefix(table)?;
        let owners: Vec<_> = self
            .staged
            .keys()
            .filter(|k| k.starts_with(&lists))
            .cloned()
            .collect();
        for owner in owners {
            let Some(raw) = self
                .snapshot_ref()
                .ok_or_else(|| Error::corruption("missing posting snapshot"))?
                .get(&owner)?
            else {
                continue;
            };
            let prefix = keys::meta_key(table, MANIFEST_RELEASE_TAG)?;
            for ptr in crate::engine::codec::decode_slab_row_ptrs(&raw)? {
                if let Some(i) = self.pending_slab_releases.iter().position(|p| *p == ptr)
                    && self.retire_pin(table, &owner, ptr, &prefix)?
                {
                    self.pending_slab_releases.swap_remove(i);
                }
            }
        }
        Ok(())
    }

    /// Equal pointers within one owner are interchangeable, but each pin
    /// must retain a distinct receipt. Add new pins only after removing old
    /// ones so replacement with identical bytes retires the old lifetime.
    pub(super) fn bind_manifest_pins(&mut self) -> Result<()> {
        let Some(write) = self.manifest.take() else {
            return Ok(());
        };
        let table = TableId(write.scope);
        for (owner, ptr, token) in write.publication.pins() {
            let k = binding(table, owner, ptr)?;
            let mut tokens = self.get(&k)?.unwrap_or_else(|| vec![PIN_TAG]);
            tokens.extend_from_slice(&token);
            self.put_owned(k, tokens)?;
        }
        self.manifest = Some(write);
        Ok(())
    }

    pub(in crate::engine) fn retire_pin(
        &mut self,
        table: TableId,
        owner: &[u8],
        ptr: ExtentPtr,
        prefix: &[u8],
    ) -> Result<bool> {
        let k = binding(table, ChunkId::from_bytes(owner), ptr)?;
        let Some(mut tokens) = self.get(&k)? else {
            return Ok(false);
        };
        let Some((rest, token)) = tokens.split_last_chunk::<32>() else {
            return Err(Error::corruption("missing manifest pin"));
        };
        if rest.first() != Some(&PIN_TAG) || !(rest.len() - 1).is_multiple_of(32) {
            return Err(Error::corruption("invalid manifest pin binding"));
        }
        let (intent, value) = build_release_intent_entry(b"table-manifest", owner, &[ptr])?
            .ok_or_else(|| Error::corruption("invalid manifest extent"))?;
        self.put_owned([prefix, &intent, token].concat(), value)?;
        if rest.len() == 1 {
            self.delete_owned(k)?;
        } else {
            tokens.truncate(rest.len());
            self.put_owned(k, tokens)?;
        }
        Ok(true)
    }

    pub(crate) fn retire_manifest(
        &mut self,
        table: TableId,
        owner: &[u8],
        ptrs: Vec<ExtentPtr>,
    ) -> Result<()> {
        if ptrs.is_empty() {
            return Ok(());
        }
        let prefix = keys::meta_key(table, MANIFEST_RELEASE_TAG)?;
        for ptr in ptrs {
            if !self.retire_pin(table, owner, ptr, &prefix)? {
                self.schedule_slab_release(ptr);
            }
        }
        Ok(())
    }

    pub(crate) fn retire_blob(&mut self, table: TableId, owner: &[u8], raw: &[u8]) -> Result<()> {
        self.retire_manifest(
            table,
            owner,
            crate::engine::codec::decode_slab_row_ptrs(raw)?,
        )
    }
}

impl TableEngine {
    /// The owner releases before acknowledging. Pool replays that same
    /// token on each follower before deleting the durable intent.
    pub(in crate::engine) fn drain_manifest_releases(
        &self,
        retirement: Retirement<'_>,
    ) -> Result<()> {
        let ctx = retirement.context();
        let prefix = keys::meta_key(ctx.table_id, MANIFEST_RELEASE_TAG)?;
        loop {
            let snap = self.store.snapshot()?;
            let page = snap.scan_prefix(&prefix, None, volume::tree::MAX_SCAN)?;
            if page.entries.is_empty() {
                return Ok(());
            }
            self.bridge.before_write(ctx)?;
            let mut items = Vec::with_capacity(page.entries.len());
            retirement.verify(&snap)?;
            let mut tx = self.write_tx_from_snapshot(snap);
            for (key, raw) in &page.entries {
                items.extend(directory_release_items(
                    self.slab_port().as_ref(),
                    &key[prefix.len()..],
                    raw,
                )?);
                tx.delete(key)?;
            }
            tx.drain_intents(&items)?;
            self.commit_write_tx_locked_deferred(ctx.table_id, ctx, tx)?
                .flush();
        }
    }
}
