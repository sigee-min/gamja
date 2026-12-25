//! TKV1 keys requiring a copy-on-write generation and their transactional application.

use super::table_kv::ApplyMode;
use contracts::table::TABLE_KEY_PREFIX;
use model::Result;
use std::time::Duration;
use volume::{CommitGuards, KvGuard, KvOp, Store, Transaction};

const GLOBAL_SCHEMA_TABLES_PREFIX: &[u8] = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x00/meta/tables/";
const LOCAL_SCHEMA_KEY_LEN: usize = TABLE_KEY_PREFIX.len() + 8 + b"/meta/schema".len();

fn is_ddl_schema_key(key: &[u8]) -> bool {
    key.starts_with(GLOBAL_SCHEMA_TABLES_PREFIX)
        || (key.starts_with(TABLE_KEY_PREFIX)
            && key.len() == LOCAL_SCHEMA_KEY_LEN
            && key.ends_with(b"/meta/schema"))
}

pub(super) fn is_cow_gen_key(key: &[u8]) -> bool {
    is_ddl_schema_key(key)
        || key.starts_with(branch::keys::HIST)
        || key.starts_with(branch::keys::HIST_GEN)
        || key.starts_with(contracts::branch_cow::pins::PREFIX)
        || key == branch::keys::MAIN_LAST_GEN
}

pub(super) fn apply_cow_kv_ops_to_store(
    store: &Store,
    guards: &[KvGuard<'_>],
    ops: &[KvOp<'_>],
    mode: ApplyMode,
    held: &mut CommitGuards,
) -> Result<Option<u64>> {
    let puts_pin = ops.iter().any(
        |op| matches!(op, KvOp::Put(k, _) if k.starts_with(contracts::branch_cow::pins::PREFIX)),
    );
    let deletes_pin = ops.iter().any(
        |op| matches!(op, KvOp::Delete(k) if k.starts_with(contracts::branch_cow::pins::PREFIX)),
    );
    if puts_pin {
        crate::branch::pin_cache_for_store(store.id()).note_pin_created();
    }
    let operation = |tx: &mut Transaction<'_>| {
        for &guard in guards {
            let ok = match guard {
                KvGuard::Absent(key) => tx.get(key)?.is_none(),
                KvGuard::Equal(key, expected) => tx.get(key)?.as_deref() == Some(expected),
            };
            if !ok {
                if let ApplyMode::Approved(Some(origin)) = mode {
                    tx.put(&origin.key(), origin.value())?;
                }
                return Ok(false);
            }
        }
        tx.attach_commit_guards(held);
        for op in ops {
            match op {
                // An already projected local history entry can be ahead of a
                // replayed watermark. Never move the shard clock backwards.
                KvOp::Put(k, v) if *k == branch::keys::MAIN_LAST_GEN => {
                    let next = model::binary::read_u64_be(v)?;
                    if tx
                        .get(k)?
                        .map(|raw| model::binary::read_u64_be(&raw))
                        .transpose()?
                        .is_none_or(|current| current < next)
                    {
                        tx.put(k, v)?;
                    }
                }
                KvOp::Put(k, v) => tx.put(k, v)?,
                KvOp::Delete(k) => tx.delete(k)?,
            }
        }
        Ok(true)
    };
    let timeout = Duration::from_secs(10);
    let res = match mode {
        ApplyMode::Local => store.transaction_wait_with_generation(timeout, operation),
        ApplyMode::Approved(_) => {
            store.approved_cow_transaction_wait_with_generation(timeout, operation)
        }
    };
    if ((res.is_err() || matches!(res, Ok((false, _)))) && puts_pin)
        || (matches!(res, Ok((true, _))) && deletes_pin)
    {
        crate::branch::pin_cache_for_store(store.id()).note_pin_deleted();
    }
    res.map(|(applied, generation)| applied.then_some(generation))
}
