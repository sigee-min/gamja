//! Replay-safe draining of durable KV-persisted slab release intents (`\x80slab/release-intent/v1/`).

use crate::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Store};
use contracts::slab::{
    SlabPort,
    acquisition::{self, AcquisitionState, Receipt},
    release_intent::{
        RELEASE_INTENT_PREFIX, decode_acquisition_intent, decode_release_intent_items,
        is_acquisition_intent,
    },
};
use model::Result;

const INTENT_DRAIN_BATCH: usize = 64;

/// Replay and delete all durable slab release intents persisted in `store`.
///
/// Settle each bound acquisition or embedded batch idempotently before
/// deleting their intent keys so a crash or transient slab failure never leaks orphan CAS
/// references or double-releases shared extents.
pub fn drain_slab_release_intents(store: &Store, slab: &dyn SlabPort) -> Result<usize> {
    let mut released_total = 0usize;
    loop {
        let snap = store.snapshot()?;
        if !snap.may_contain_prefix(RELEASE_INTENT_PREFIX) {
            break;
        }
        let page = snap.scan_prefix(RELEASE_INTENT_PREFIX, None, INTENT_DRAIN_BATCH)?;
        if page.entries.is_empty() {
            break;
        }
        let mut items = Vec::new();
        let mut bound = Vec::new();
        let mut intent_keys = Vec::with_capacity(page.entries.len());
        for (key, value) in &page.entries {
            if is_acquisition_intent(value) {
                for release in decode_acquisition_intent(key, value)? {
                    let extent = release.extent;
                    let k = acquisition::key(extent.id);
                    let receipt = snap.get_with(&k, |raw| Receipt::decode(&k, raw))?;
                    if !matches!(receipt,
                        Some(Receipt(id, AcquisitionState::Retired(ptr, item, _)))
                        if id == extent.id && ptr == extent.ptr && item == release.item
                    ) {
                        return Err(model::Error::corruption(
                            "unverified release intent; restore retired acquisition receipt",
                        ));
                    }
                    bound.push(release);
                }
            } else {
                items.extend(decode_release_intent_items(key, value)?);
            }
            intent_keys.push(key.clone());
        }
        drop(page);
        drop(snap);

        for release in bound {
            slab.release_acquisition(release)?;
            released_total = released_total.saturating_add(1);
        }
        if !items.is_empty() {
            slab.release_idempotent_batch(&items)?;
            released_total = released_total.saturating_add(items.len());
        }
        let del_ops: Vec<KvOp<'_>> = intent_keys
            .iter()
            .map(|k| KvOp::Delete(k.as_slice()))
            .collect();
        // Each replica owns its projection. Replicating this acknowledgement
        // would discard pending work on a replica that has not settled yet.
        store.commit_kv_ops(&del_ops, DEFAULT_KV_COMMIT_TIMEOUT)?;
    }
    Ok(released_total)
}
