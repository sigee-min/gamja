//! Replaced table references leave a canonical release intent in the owner
//! approval. Each replica drains its own pins before projecting the ack.
use super::*;
use contracts::slab::release_intent::{
    RELEASE_INTENT_KEY_LEN, build_release_intent_entry, decode_release_intent_items,
};

use contracts::slab::acquisition::row::{self, RELEASE};

pub(super) fn row_key(k: &[u8]) -> bool {
    k.len() == row::RELEASE_KEY_BYTES && k.starts_with(RELEASE)
}

fn decode_row(k: &[u8], value: &[u8]) -> Result<Vec<(Acquisition, ExtentPtr)>> {
    let refs = row::references(value)?;
    if k != row::release_key(refs[0].0) {
        return Err(Error::corruption("row release identity mismatch"));
    }
    Ok(refs)
}

/// Internal release edits are accepted only alongside the guarded removal
/// of the exact descriptor or compensation for pins from this publication.
pub(super) fn row_intents<'a>(
    ops: &[Op<'a>],
    updates: &[(Vec<u8>, Vec<u8>, Vec<u8>)],
    runtime: &Runtime,
) -> Result<Vec<&'a [u8]>> {
    use std::collections::{BTreeMap, BTreeSet};
    if !ops.iter().any(|op| matches!(op,Op::Put(k,_) | Op::Delete(k) | Op::AssertEq(k,_) | Op::AssertAbsent(k) if row_key(k))) {
        return Ok(Vec::new());
    }
    let mut keys = Vec::new();
    let mut edited = BTreeSet::new();
    let mut guards = BTreeMap::new();
    let mut retained = BTreeSet::new();
    let new: BTreeMap<_, _> = updates
        .iter()
        .map(|(k, old, _)| (k.as_slice(), old))
        .collect();
    let snapshot = runtime.pool().store.snapshot()?;
    for &op in ops {
        let k = match op {
            Op::Put(k, _) | Op::Delete(k) | Op::AssertEq(k, _) | Op::AssertAbsent(k) => k,
        };
        if row_key(k) {
            if !matches!(op, Op::Put(..)) {
                return Err(conflict());
            }
            continue;
        }
        let nested = branch::keys::versioned_user_key(k)?;
        if !contracts::table::is_stored_row(nested.as_deref().unwrap_or(k)) {
            continue;
        }
        if matches!(op, Op::Put(..) | Op::Delete(_)) && !edited.insert(k) {
            return Err(conflict());
        }
        let (Op::Put(_, v) | Op::AssertEq(_, v)) = op else {
            continue;
        };
        let raw = if nested.is_some() {
            let branch::keys::OverlayHistoryEntry::Live(raw) =
                branch::keys::decode_overlay_history_value(v)?
            else {
                continue;
            };
            raw
        } else {
            v
        };
        if row::owned(raw) {
            if matches!(op, Op::AssertEq(..)) {
                guards.insert(raw, k);
            } else {
                for (id, _) in row::references(raw)? {
                    retained.insert(id.token());
                }
            }
        }
    }
    for &op in ops {
        let Op::Put(k, value) = op else {
            continue;
        };
        if !row_key(k) {
            continue;
        }
        let guarded = guards.get(value).is_some_and(|k| edited.contains(k));
        for (id, ptr) in decode_row(k, value)? {
            if id.owner_shard() != runtime.shard_id() || retained.contains(&id.token()) {
                return Err(conflict());
            }
            let ledger = key(id);
            if let Some(old) = new.get(ledger.as_slice()) {
                if Receipt::decode(&ledger, old)? != Receipt(id, State::Acquired(ptr)) {
                    return Err(conflict());
                }
            } else if !guarded
                || !matches!(snapshot.get_with(&ledger, |v| Receipt::decode(&ledger,v))?,
                Some(Receipt(bound,State::Committed(p,_))) if bound==id && ptr==p)
            {
                return Err(conflict());
            }
        }
        keys.push(k);
    }
    Ok(keys)
}

pub(in crate::approval) fn release_key(k: &[u8]) -> bool {
    row_key(k)
        || k.strip_prefix(RELEASE)
            .is_some_and(|suffix| matches!(suffix.len(), 32 | RELEASE_INTENT_KEY_LEN))
}

pub(super) fn existing(token: &[u8; 32], ptr: ExtentPtr) -> Result<(Vec<u8>, Vec<u8>)> {
    Ok(([RELEASE, token].concat(), ptr.encode()?))
}

pub(super) fn persisted(key: &[u8], value: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    // Validate before the same approval deletes the table's recovery record.
    decode_release_intent_items(key, value)?;
    Ok(([RELEASE, key].concat(), value.to_vec()))
}

pub(super) fn intent(
    operation: &[u8; 32],
    ptrs: &[ExtentPtr],
) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    if ptrs.is_empty() {
        return Ok(None);
    }
    Ok(build_release_intent_entry(b"table/write", operation, ptrs)?
        .map(|(k, v)| ([RELEASE, &k].concat(), v)))
}

pub(in crate::approval) fn release_on_ack(
    store: &Store,
    fabric: Option<&SlabFabric>,
    key: &[u8],
) -> Result<()> {
    if row_key(key) {
        if let Some(items) = store.read_projection_value(key, |value| decode_row(key, value))? {
            let fabric = fabric.ok_or_else(conflict)?;
            for (id, ptr) in items {
                fabric.release_acquisition(row::release(id, ptr))?;
            }
        }
        return Ok(());
    }
    let suffix = &key[RELEASE.len()..];
    let items = store.read_projection_value(key, |value| {
        if let Ok(token) = suffix.try_into() {
            Ok(vec![(token, ExtentPtr::decode(value)?)])
        } else {
            decode_release_intent_items(suffix, value)
        }
    })?;
    if let Some(items) = items {
        fabric
            .ok_or_else(conflict)?
            .release_idempotent_batch(&items)?;
    }
    Ok(())
}

impl Runtime {
    pub(super) fn ack_table_releases(&self, term: AuthorityTerm, keys: &[&[u8]]) -> Result<()> {
        let store = &self.pool().store;
        for chunk in keys.chunks(store.limits().write_limit().operations.clamp(1, 32)) {
            let payload = encode_tkv1_ops(chunk.iter().map(|key| Op::Delete(key)), 128)?;
            let batch = table_kv::ValidatedTableKvBatch::acquisition(store, payload.into(), term)?;
            self.submit_kv_batch(0, batch)?;
        }
        Ok(())
    }

    pub(super) fn recover_table_releases(&self, term: AuthorityTerm) -> Result<()> {
        let mut pages =
            crate::PageCursorIter::from_fetcher(RELEASE, 32, |after: Option<&[u8]>, limit| {
                self.pool().store.scan_prefix(RELEASE, after, limit)
            });
        while let Some(page) = pages.next_page()? {
            let keys: Vec<_> = page.entries.iter().map(|(key, _)| key.as_slice()).collect();
            self.ack_table_releases(term, &keys)?;
        }
        Ok(())
    }
}
