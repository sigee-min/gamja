//! Key lifecycle and 16-way striped `SCAN` commands.

use std::collections::{HashMap, hash_map::Entry};

use bytes::Bytes;
use contracts::table::TransactWriteAction;

use super::schema::{self, KeyMeta, Keyspace, MAX_CMD_KEYS, META_SK};
use super::storage::{MAX_TX_CONFLICT_RETRIES, WriteErr, conflict_err};
use super::{KvEngine, arity_err};
use crate::resp::RespValue;

mod pattern;
mod scan;

pub(super) use scan::{cmd_scan, members};

struct PreparedKey<'a> {
    raw: &'a [u8],
    pk: String,
    count: usize,
}

fn prepare_keys<'a>(
    cmd: &str,
    ks: &Keyspace,
    args: &'a [Bytes],
) -> Result<Vec<PreparedKey<'a>>, RespValue> {
    if args.is_empty() {
        return Err(arity_err(cmd));
    }
    if args.len() > MAX_CMD_KEYS {
        return Err(RespValue::error(format!(
            "ERR too many keys (max {MAX_CMD_KEYS})"
        )));
    }
    let mut index = HashMap::<_, usize>::with_capacity(args.len());
    let mut keys: Vec<PreparedKey<'a>> = Vec::with_capacity(args.len());
    for raw in args {
        let raw = raw.as_ref();
        match index.entry(raw) {
            Entry::Occupied(entry) => keys[*entry.get()].count += 1,
            Entry::Vacant(entry) => {
                let pk = schema::data_pk(ks, raw)?;
                entry.insert(keys.len());
                keys.push(PreparedKey { raw, pk, count: 1 });
            }
        }
    }
    Ok(keys)
}

/// `DEL key [key ...]`
pub fn cmd_del(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    prepare_keys("DEL", ks, args)
        .and_then(|keys| del_atomic(engine, ks, &keys))
        .map_or_else(|e| e, RespValue::integer)
}

fn del_atomic(
    engine: &KvEngine,
    ks: &Keyspace,
    operands: &[PreparedKey<'_>],
) -> Result<i64, RespValue> {
    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let mut existing = match engine.generation_slots(operands.iter().map(|k| &k.pk)) {
            Ok(slots) => slots,
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return Err(e),
        };
        let now = engine.now_ms();
        let mut deleted: i64 = 0;
        let mut actions = Vec::with_capacity(operands.len() + existing.len());

        for key in operands {
            let slot = existing.remove(&key.pk).unwrap_or_default();
            let observed = slot.root.as_ref();
            // Even skipped operands must still be absent at commit.
            let Some(meta) = observed else {
                actions.push(TransactWriteAction::ConditionCheck {
                    table_id: engine.table_id(),
                    key: schema::table_key(key.pk.as_str(), META_SK),
                    condition: schema::meta_cas_condition(observed),
                });
                continue;
            };
            if meta.is_live(now) {
                deleted += 1;
            }
            engine
                .publication(&key.pk, Some(meta), false)?
                .retire(engine, &key.pk, &mut actions);
            let idx_key = schema::key_index_key(ks, key.raw)?;
            actions.push(TransactWriteAction::Delete {
                table_id: engine.table_id(),
                key: idx_key,
                condition: None,
            });
        }

        match engine.transact_write_cond(actions) {
            Ok(()) => return Ok(deleted),
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return Err(e),
        }
    }
    Err(conflict_err())
}

/// `EXISTS key [key ...]`
pub fn cmd_exists(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    prepare_keys("EXISTS", ks, args)
        .and_then(|keys| {
            let meta_keys: Vec<_> = keys
                .iter()
                .map(|k| schema::table_key(k.pk.as_str(), META_SK))
                .collect();
            let mut view = super::multi_get::RootView::default();
            view.collect(engine, &meta_keys, None)?;
            let now = engine.now_ms();
            view.validate(engine)?;
            Ok(keys
                .iter()
                .filter(|k| view.roots.get(&k.pk).is_some_and(|meta| meta.is_live(now)))
                .map(|k| k.count as i64)
                .sum())
        })
        .map_or_else(|e| e, RespValue::integer)
}

/// Bound the absolute deadline so even a clock rollback cannot overflow PTTL.
pub(super) fn expiry_deadline_ms(now: u64, ttl: i64, is_ms: bool) -> Option<u64> {
    let delta = if is_ms { ttl } else { ttl.checked_mul(1_000)? };
    let deadline = i64::try_from(now).ok()?.checked_add(delta)?;
    u64::try_from(deadline).ok()
}

/// `EXPIRE key seconds` / `PEXPIRE key milliseconds`
pub fn cmd_expire(engine: &KvEngine, ks: &Keyspace, args: &[Bytes], is_ms: bool) -> RespValue {
    let cmd_name = if is_ms { "PEXPIRE" } else { "EXPIRE" };
    if args.len() != 2 {
        return arity_err(cmd_name);
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let ttl_val = match schema::parse_i64_arg(&args[1]) {
        Ok(v) => v,
        Err(e) => return e,
    };

    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let Some(prev) = (match engine.get_live_meta(&pk) {
            Ok(m) => m,
            Err(e) => return e,
        }) else {
            return RespValue::integer(0);
        };

        let publication = match engine.publication(&pk, Some(&prev), false) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if ttl_val <= 0 {
            let idx_key = match schema::key_index_key(ks, &args[0]) {
                Ok(k) => k,
                Err(e) => return e,
            };

            let mut actions = vec![TransactWriteAction::Delete {
                table_id: engine.table_id(),
                key: idx_key,
                condition: None,
            }];
            publication.retire(engine, &pk, &mut actions);
            match engine.transact_write_cond(actions) {
                Ok(()) => return RespValue::integer(1),
                Err(WriteErr::Conflict) => continue,
                Err(WriteErr::Fatal(e)) => return e,
            }
        }

        let Some(exp_ms) = expiry_deadline_ms(engine.now_ms(), ttl_val, is_ms) else {
            return RespValue::error("ERR invalid expire time");
        };

        let mut next = prev;
        next.exp_ms = Some(exp_ms);
        next.rev = KeyMeta::next_rev(Some(&next));
        let idx_item = match schema::key_index_item(ks, &args[0], next.version, next.exp_ms) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let mut actions = vec![TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: idx_item,
            condition: None,
        }];
        publication.publish(engine, &pk, &mut next, &mut actions);
        match engine.transact_write_cond(actions) {
            Ok(()) => return RespValue::integer(1),
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        }
    }
    conflict_err()
}

/// `TTL key` / `PTTL key`
pub fn cmd_ttl(engine: &KvEngine, ks: &Keyspace, args: &[Bytes], is_ms: bool) -> RespValue {
    let cmd_name = if is_ms { "PTTL" } else { "TTL" };
    if args.len() != 1 {
        return arity_err(cmd_name);
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::integer(-2);
    };
    let Some(exp_ms) = meta.exp_ms else {
        return RespValue::integer(-1);
    };
    let rem_ms = exp_ms.saturating_sub(engine.now_ms());
    let remaining = if is_ms {
        rem_ms
    } else {
        rem_ms.div_ceil(1_000)
    };
    match i64::try_from(remaining) {
        Ok(value) => RespValue::integer(value),
        Err(_) => RespValue::error("ERR invalid expire time"),
    }
}

/// `TYPE key`
pub fn cmd_type(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("TYPE");
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    match engine.get_live_meta(&pk) {
        Ok(Some(meta)) => RespValue::simple_string(meta.kind.type_name()),
        Ok(None) => RespValue::simple_string("none"),
        Err(e) => e,
    }
}
