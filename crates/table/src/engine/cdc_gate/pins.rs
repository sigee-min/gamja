//! CDC owns journaled images until retention or table drop removes the
//! stream entry. Transfer ownership to an immutable intent in that same
//! commit. Retrying the acknowledgement uses the original release tokens.
use crate::{
    engine::{TableEngine, WriteContext, codec::decode_slab_row_ptrs, write_tx::TableWriteTx},
    keys,
};
use contracts::{
    slab::release_intent::{
        decode_release_intent_items, decode_release_intent_value, encode_release_intent_value,
        new_release_intent_op_id, release_intent_batch_token, release_intent_key,
    },
    table::TableId,
};
use model::{Error, Result};

fn pin_key(table: TableId, seq: u64) -> Result<Vec<u8>> {
    let mut key = keys::cdc_pin_prefix(table)?;
    key.extend_from_slice(&seq.to_be_bytes());
    Ok(key)
}

pub(super) fn record(tx: &mut TableWriteTx, table: TableId, seq: u64, raw: &[u8]) -> Result<()> {
    let ptrs = decode_slab_row_ptrs(raw)?;
    if !ptrs.is_empty()
        && let Some(binding) = encode_release_intent_value(new_release_intent_op_id()?, &ptrs)?
    {
        tx.put_owned(pin_key(table, seq)?, binding)?;
    }
    Ok(())
}

pub(crate) fn retire(tx: &mut TableWriteTx, table: TableId, seq: u64, raw: &[u8]) -> Result<bool> {
    let ptrs = decode_slab_row_ptrs(raw)?;
    if ptrs.is_empty() {
        return Ok(false);
    }
    let key = pin_key(table, seq)?;
    let Some(binding) = tx.get(&key)? else {
        return Ok(false);
    };
    // Reclaim and drop may independently observe the same image. Derive
    // their common release identity from the original committed binding.
    let (operation, bound) = decode_release_intent_value(&binding)?;
    if bound != ptrs {
        return Err(Error::corruption("CDC pin does not match image"));
    }
    let token = release_intent_batch_token(b"cdc", &key, &operation, &binding);
    let mut intent = keys::cdc_release_prefix(table)?;
    intent.extend_from_slice(&release_intent_key(&token));
    tx.put_owned(intent, binding)?;
    tx.delete_owned(key)?;
    Ok(true)
}

impl TableEngine {
    pub(crate) fn drain_cdc_releases_locked(&self, ctx: &WriteContext) -> Result<bool> {
        let prefix = keys::cdc_release_prefix(ctx.table_id)?;
        let snap = self.store.snapshot()?;
        if !snap.may_contain_prefix(&prefix) {
            return Ok(false);
        }
        let page = snap.scan_prefix(&prefix, None, 32)?;
        drop(snap);
        if page.entries.is_empty() {
            return Ok(false);
        }
        self.bridge.before_write(ctx)?;
        let mut items = Vec::new();
        for (key, raw) in &page.entries {
            items.extend(decode_release_intent_items(&key[prefix.len()..], raw)?);
        }
        self.slab_port().release_idempotent_batch(&items)?;
        let (_, pending) = self.run_write_tx_locked_deferred(ctx.table_id, ctx, |tx| {
            for (key, _) in &page.entries {
                tx.delete(key)?;
            }
            Ok(())
        })?;
        pending.flush();
        Ok(page.next_cursor.is_some())
    }
}
