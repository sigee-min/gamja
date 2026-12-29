//! Replaced table references leave a canonical release intent in the owner
//! approval. Each replica drains its own pins before projecting the ack.
use super::*;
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
    updates: &[(Vec<u8>, ExtentPtr, Vec<u8>)],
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
        if !contracts::slab::acquisition::row::descriptor_key(nested.as_deref().unwrap_or(k)) {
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
                if **old != ptr {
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
            .is_some_and(|suffix| suffix.len() == 32)
}

pub(super) fn existing(token: &[u8; 32], ptr: ExtentPtr) -> Result<(Vec<u8>, Vec<u8>)> {
    Ok(([RELEASE, token].concat(), ptr.encode()?))
}

fn references(
    snapshot: &volume::Snapshot,
    k: &[u8],
    value: &[u8],
) -> Result<Vec<(Acquisition, ExtentPtr)>> {
    if row_key(k) {
        return decode_row(k, value);
    }
    let token = k
        .strip_prefix(RELEASE)
        .filter(|t| t.len() == 32)
        .ok_or_else(conflict)?;
    let ledger = [PREFIX, token].concat();
    let Receipt(id, _) = snapshot
        .get_with(&ledger, |v| Receipt::decode(&ledger, v))?
        .ok_or_else(conflict)?;
    Ok(vec![(id, ExtentPtr::decode(value)?)])
}

impl Runtime {
    /// A release retires its receipts in the decision that drops the
    /// intent: a member that joins later learns what is held from receipts.
    pub(super) fn ack_table_releases(&self, term: AuthorityTerm, keys: &[&[u8]]) -> Result<()> {
        let store = &self.pool().store;
        let limit = store.limits().write_limit().operations.clamp(1, 32);
        let snapshot = store.snapshot()?;
        let (mut intents, mut retire) = (Vec::new(), Vec::new());
        for (next, key) in keys.iter().enumerate() {
            intents.push(*key);
            if let Some(items) =
                snapshot.get_with(key, |value| references(&snapshot, key, value))?
            {
                for (id, ptr) in items {
                    let ledger = super::key(id);
                    let held = snapshot.get_with(&ledger, |v| Receipt::decode(&ledger, v))?;
                    let receipt = held.filter(|r| r.0 == id).ok_or_else(conflict)?;
                    if let Some(retired) = receipt.retire(ptr)? {
                        retire.push((ledger, receipt.encode()?, retired.encode()?));
                    }
                }
            }
            if intents.len() + retire.len() < limit && next + 1 < keys.len() {
                continue;
            }
            let mut ops: Vec<_> = intents.iter().map(|key| Op::Delete(key)).collect();
            for (ledger, before, after) in &retire {
                ops.extend([Op::AssertEq(ledger, before), Op::Put(ledger, after)]);
            }
            let payload = encode_tkv1_ops(ops, 128)?;
            let batch = table_kv::ValidatedTableKvBatch::acquisition(store, payload.into(), term)?;
            self.submit_kv_batch(0, batch)?;
            intents.clear();
            retire.clear();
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
