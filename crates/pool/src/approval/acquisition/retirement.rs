//! Replaced table references leave a canonical release intent in the owner
//! approval. Each replica drains its own pins before projecting the ack.
use super::*;
use contracts::slab::release_intent::{
    RELEASE_INTENT_KEY_LEN, build_release_intent_entry, decode_release_intent_items,
};

const RELEASE: &[u8] = b"\x80repl/slab/table-release/v1/";

pub(in crate::approval) fn release_key(k: &[u8]) -> bool {
    k.strip_prefix(RELEASE)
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
    pub(super) fn ack_table_release(&self, term: AuthorityTerm, key: &[u8]) -> Result<()> {
        let payload = encode_tkv1_ops([Op::Delete(key)], 128)?;
        let batch =
            table_kv::ValidatedTableKvBatch::acquisition(&self.pool().store, payload.into(), term)?;
        self.submit_kv_batch(0, batch)?;
        Ok(())
    }

    pub(super) fn recover_table_releases(&self, term: AuthorityTerm) -> Result<()> {
        let mut pages =
            crate::PageCursorIter::from_fetcher(RELEASE, 32, |after: Option<&[u8]>, limit| {
                self.pool().store.scan_prefix(RELEASE, after, limit)
            });
        while let Some(page) = pages.next_page()? {
            for (key, _) in &page.entries {
                self.ack_table_release(term, key)?;
            }
        }
        Ok(())
    }
}
