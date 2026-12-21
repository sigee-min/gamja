//! String commands: `GET`, `SET`, `MGET`, `MSET`, `INCR`, `DECR`, `INCRBY`.

use std::collections::HashMap;

use bytes::Bytes;
use contracts::table::{MAX_TRANSACT_WRITE_ITEMS, TransactWriteAction};

use super::schema::{self, ERR_WRONGTYPE, KeyType, Keyspace, MAX_CMD_KEYS, META_SK};
use super::storage::{MAX_TX_CONFLICT_RETRIES, WriteErr, conflict_err};
use super::{KvEngine, arity_err};
use crate::resp::RespValue;

/// Maximum unique keys accepted by atomic `MSET` (`3` actions per key: watermark, root, index).
pub const MAX_MSET_KEYS: usize = MAX_TRANSACT_WRITE_ITEMS / 3;

/// Require a present binary payload when consuming an existing live string.
pub(super) fn string_payload(val: Option<Vec<u8>>) -> Result<Vec<u8>, RespValue> {
    val.ok_or_else(|| RespValue::error("ERR corrupt key metadata: missing value"))
}

/// `GET key`
pub fn cmd_get(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 1 {
        return arity_err("GET");
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };
    let Some(meta) = (match engine.get_live_meta(&pk) {
        Ok(m) => m,
        Err(e) => return e,
    }) else {
        return RespValue::Null;
    };
    if meta.kind != KeyType::String {
        return RespValue::error(ERR_WRONGTYPE);
    }
    match string_payload(meta.val) {
        Ok(val) => RespValue::BulkString(Bytes::from(val)),
        Err(e) => e,
    }
}

/// `SET key value [EX seconds | PX milliseconds] [NX | XX]`
pub fn cmd_set(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 2 {
        return arity_err("SET");
    }
    let key = &args[0];
    let val = &args[1];
    let pk = match schema::data_pk(ks, key) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    let mut ttl = None;
    let mut only_if_absent = false;
    let mut only_if_present = false;

    let mut idx = 2;
    while idx < args.len() {
        let Ok(opt) = std::str::from_utf8(&args[idx]) else {
            return RespValue::error("ERR syntax error");
        };
        match opt.to_ascii_uppercase().as_str() {
            unit @ ("EX" | "PX") => {
                if ttl.is_some() || idx + 1 >= args.len() {
                    return RespValue::error("ERR syntax error");
                }
                let duration = match schema::parse_i64_arg(&args[idx + 1]) {
                    Ok(v) if v > 0 => v,
                    _ => return RespValue::error("ERR invalid expire time in 'set' command"),
                };
                ttl = Some((duration, unit == "PX"));
                idx += 2;
            }
            "NX" => {
                if only_if_present {
                    return RespValue::error("ERR syntax error");
                }
                only_if_absent = true;
                idx += 1;
            }
            "XX" => {
                if only_if_absent {
                    return RespValue::error("ERR syntax error");
                }
                only_if_present = true;
                idx += 1;
            }
            _ => return RespValue::error("ERR syntax error"),
        }
    }

    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let raw_meta = match engine.get_fence(&pk) {
            Ok(m) => m,
            Err(e) => return e,
        };
        let now = engine.now_ms();
        let exp_ms = match ttl {
            Some((duration, is_ms)) => {
                match super::key_scan::expiry_deadline_ms(now, duration, is_ms) {
                    Some(exp) => Some(exp),
                    None => return RespValue::error("ERR invalid expire time in 'set' command"),
                }
            }
            None => None,
        };
        let live = raw_meta.as_ref().is_some_and(|m| m.is_live(now));
        if (only_if_absent && live) || (only_if_present && !live) {
            return RespValue::Null;
        }

        let publication = match engine.publication(&pk, raw_meta.as_ref(), true) {
            Ok(p) => p,
            Err(e) => return e,
        };

        let mut new_meta = publication.fresh(KeyType::String, raw_meta.as_ref());
        new_meta.exp_ms = exp_ms;
        new_meta.val = Some(val.to_vec());
        let idx_item = match schema::key_index_item(ks, key, new_meta.version, new_meta.exp_ms) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let mut actions = vec![TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: idx_item,
            condition: None,
        }];
        publication.publish(engine, &pk, &mut new_meta, &mut actions);
        match engine.transact_write_cond(actions) {
            Ok(()) => return RespValue::ok(),
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        }
    }
    conflict_err()
}

/// `MGET key [key ...]`
pub(super) fn cmd_mget(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    budget: super::ReplyBudget,
) -> RespValue {
    if args.is_empty() {
        return arity_err("MGET");
    }
    if args.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many keys (max {MAX_CMD_KEYS})"));
    }

    let now = engine.now_ms();
    let mut view = super::multi_get::RootView::default();
    let reply = budget.multi_get(
        |keys| view.collect(engine, keys, Some(now)),
        args,
        |raw| {
            let pk = schema::data_pk(ks, raw)?;
            Ok((pk.clone(), schema::table_key(pk, META_SK)))
        },
    );
    if matches!(reply, RespValue::Array(_)) {
        let cut = engine.now_ms();
        if view
            .roots
            .values()
            .any(|meta| meta.is_live(now) != meta.is_live(cut))
        {
            return conflict_err();
        }
        if let Err(e) = view.validate(engine) {
            return e;
        }
    }
    reply
}

/// `MSET key value [key value ...]` (committed atomically via a single `TransactWriteReq`).
pub fn cmd_mset(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.is_empty() || !args.len().is_multiple_of(2) {
        return arity_err("MSET");
    }
    let pair_count = args.len() / 2;
    if pair_count > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many keys (max {MAX_CMD_KEYS})"));
    }

    // Deduplicate keys preserving last-writer-wins semantics for atomic transaction safety.
    let mut order: Vec<String> = Vec::with_capacity(pair_count);
    let mut dedup: HashMap<String, (&[u8], &[u8])> = HashMap::with_capacity(pair_count);
    for pair in args.as_chunks::<2>().0 {
        let pk = match schema::data_pk(ks, &pair[0]) {
            Ok(pk) => pk,
            Err(e) => return e,
        };
        if !dedup.contains_key(&pk) {
            order.push(pk.clone());
        }
        dedup.insert(pk, (pair[0].as_ref(), pair[1].as_ref()));
    }
    if order.len() > MAX_MSET_KEYS {
        return RespValue::error(format!(
            "ERR MSET exceeds maximum atomic key count ({MAX_MSET_KEYS})"
        ));
    }

    // Size the smallest possible root without copying any winner. The
    // final transaction still checks the actual generation and revision.
    let mut minimum = schema::KeyMeta::fresh(KeyType::String, 1, None);
    minimum.val = Some(Vec::new());
    let root = schema::meta_item(String::new(), &mut minimum);
    let available = contracts::table::validated_item_bytes(&root, contracts::table::MAX_ITEM_BYTES)
        .map_or(0, |size| contracts::table::MAX_ITEM_BYTES - size);
    if dedup
        .iter()
        .any(|(pk, (_, value))| pk.len().saturating_add(value.len()) > available)
    {
        return RespValue::error("ERR value exceeds storage limit");
    }

    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let mut plans = match engine.plan_replacements(&order) {
            Ok(plans) => plans,
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        };
        let mut actions = Vec::with_capacity(order.len() * 3);
        for pk in &order {
            let Some(&(raw_key, raw_val)) = dedup.get(pk) else {
                continue;
            };
            let Some((publication, mut meta)) = plans.remove(pk) else {
                return RespValue::error("ERR missing publication plan");
            };
            let version = meta.version;
            meta.val = Some(raw_val.to_vec());
            publication.publish(engine, pk, &mut meta, &mut actions);
            match schema::key_index_item(ks, raw_key, version, None) {
                Ok(idx) => actions.push(TransactWriteAction::Put {
                    table_id: engine.table_id(),
                    item: idx,
                    condition: None,
                }),
                Err(e) => return e,
            }
        }

        match engine.transact_write_cond(actions) {
            Ok(()) => return RespValue::ok(),
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        }
    }
    conflict_err()
}

/// `INCR key`, `DECR key`, `INCRBY key increment`
pub fn cmd_incr_by(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    fixed_delta: Option<i64>,
) -> RespValue {
    let (key, delta) = match fixed_delta {
        Some(d) => {
            if args.len() != 1 {
                return arity_err(if d == 1 { "INCR" } else { "DECR" });
            }
            (&args[0], d)
        }
        None => {
            if args.len() != 2 {
                return arity_err("INCRBY");
            }
            let d = match schema::parse_i64_arg(&args[1]) {
                Ok(v) => v,
                Err(e) => return e,
            };
            (&args[0], d)
        }
    };

    let pk = match schema::data_pk(ks, key) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let mut raw_meta = match engine.get_raw_meta(&pk) {
            Ok(m) => m,
            Err(e) => return e,
        };
        let payload = raw_meta.as_mut().and_then(|m| m.val.take());
        let (publication, mut new_meta, need_index) =
            match engine.plan_value(&pk, raw_meta.as_ref(), KeyType::String) {
                Ok(p) => p,
                Err(e) => return e,
            };
        let current = if need_index {
            0
        } else {
            match string_payload(payload).and_then(|bytes| schema::parse_i64_arg(&bytes)) {
                Ok(v) => v,
                Err(e) => return e,
            }
        };
        let Some(next_val) = current.checked_add(delta) else {
            return RespValue::error("ERR increment or decrement would overflow");
        };
        new_meta.val = Some(next_val.to_string().into_bytes());
        let mut actions = Vec::new();
        if need_index {
            let item = match schema::key_index_item(ks, key, new_meta.version, new_meta.exp_ms) {
                Ok(i) => i,
                Err(e) => return e,
            };
            actions.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item,
                condition: None,
            });
        }
        publication.publish(engine, &pk, &mut new_meta, &mut actions);
        let write_res = engine.transact_write_cond(actions);
        match write_res {
            Ok(()) => return RespValue::integer(next_val),
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        }
    }
    conflict_err()
}
