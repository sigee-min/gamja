//! Replay-safe draining of durable KV-persisted slab release intents (`\x80slab/release-intent/v1/`).

use crate::{DEFAULT_KV_COMMIT_TIMEOUT, Store};
use contracts::slab::{
    SlabPort,
    release_intent::{RELEASE_INTENT_PREFIX, decode_release_intent_items},
};
use model::Result;

const INTENT_DRAIN_BATCH: usize = 64;

/// Position within the replica-local durable release queue.
#[derive(Default)]
pub struct ReleaseCursor(Option<Vec<u8>>);

impl ReleaseCursor {
    /// Return whether another page is ready and the reference bytes on this
    /// page that an older reader kept from settlement.
    pub fn settle(&mut self, store: &Store, slab: &dyn SlabPort) -> Result<(bool, u64)> {
        let snap = store.snapshot()?;
        let held = store
            .min_active_reader_gen()
            .is_some_and(|g| g < snap.generation());
        let page =
            snap.scan_prefix(RELEASE_INTENT_PREFIX, self.0.as_deref(), INTENT_DRAIN_BATCH)?;
        drop(snap);
        let mut bytes = 0u64;
        let mut error = None;
        for (key, value) in &page.entries {
            let result = (|| {
                let items = decode_release_intent_items(key, value)?;
                if held {
                    for (_, ptr) in items {
                        bytes = bytes.saturating_add(u64::from(ptr.stored_len));
                    }
                    return Ok(());
                }
                slab.release_idempotent_batch(&items)?;
                // The acknowledgement belongs to this projection only.
                let mut tx = store.begin_write_wait(DEFAULT_KV_COMMIT_TIMEOUT)?;
                if tx.get(key)?.as_deref() == Some(value.as_slice()) {
                    tx.delete(key)?;
                    tx.commit()?;
                } else {
                    tx.abort()?;
                }
                Ok(())
            })();
            if let Err(e) = result {
                error.get_or_insert(e);
            }
        }
        if !held {
            self.0 = page.next_cursor.clone();
        }
        error.map_or(Ok((!held && self.0.is_some(), bytes)), Err)
    }
}
