use model::{Error, Result};
use volume::{KvGuard, KvOp, Store};

/// The current primary releases its own pins before submitting the ack.
/// Followers (including a former primary) and recovery must do the same
/// before projecting an approved ack. A crash here replays the same token.
pub(super) fn release_replayed_intents(
    store: &Store,
    slab: &dyn contracts::slab::SlabPort,
    ops: &[KvOp<'_>],
    guards: &[KvGuard<'_>],
) -> Result<()> {
    use contracts::slab::release_intent::{directory_release_items, directory_release_suffix};
    use contracts::table::kv_retirement::{local_release_items, release_suffix};
    let mut items = Vec::new();
    for op in ops {
        if let KvOp::Delete(key) = op
            && let Some(intent) = release_suffix(key).or_else(|| directory_release_suffix(key))
        {
            if !guards.is_empty() {
                return Err(Error::corruption("conditional retirement acknowledgement"));
            }
            if let Some(batch) = store.read_projection_value(key, |raw| {
                if release_suffix(key).is_none() {
                    directory_release_items(slab, intent, raw)
                } else {
                    local_release_items(slab, intent, raw)
                }
            })? {
                items.extend(batch);
            }
        }
    }
    if !items.is_empty() {
        slab.release_idempotent_batch(&items)?;
    }
    Ok(())
}
