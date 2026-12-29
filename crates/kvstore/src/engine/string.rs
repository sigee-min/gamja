//! String commands: `GET`, `SET`, `MGET`, `MSET`, `INCR`, `DECR`, `INCRBY`.

use std::collections::HashMap;

use bytes::Bytes;
use contracts::table::{MAX_TRANSACT_WRITE_ITEMS, TransactWriteAction};

use super::schema::{self, ERR_WRONGTYPE, KeyType, Keyspace, MAX_CMD_KEYS, META_SK};
use super::storage::{TxStep, conflict_err};
use super::{KvEngine, arity_err};
use crate::resp::RespValue;

/// Maximum unique keys accepted by atomic `MSET` (`3` actions per key: watermark, root, index).
pub const MAX_MSET_KEYS: usize = MAX_TRANSACT_WRITE_ITEMS / 3;

/// Require a present binary payload when consuming an existing live string.
pub(super) fn string_payload(val: Option<Vec<u8>>) -> Result<Vec<u8>, RespValue> {
    val.ok_or_else(|| RespValue::error("ERR corrupt key metadata: missing value"))
}

/// `GET key`
pub(super) fn cmd_get(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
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
pub(super) fn cmd_set(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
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

    engine
        .retry_tx(|| {
            let raw_meta = engine.get_fence(&pk)?;
            let now = engine.now_ms();
            let exp_ms = match ttl {
                Some((duration, is_ms)) => {
                    let Some(exp) = super::key_scan::expiry_deadline_ms(now, duration, is_ms)
                    else {
                        return Err(
                            RespValue::error("ERR invalid expire time in 'set' command").into()
                        );
                    };
                    Some(exp)
                }
                None => None,
            };
            let live = raw_meta.as_ref().is_some_and(|m| m.is_live(now));
            if (only_if_absent && live) || (only_if_present && !live) {
                return Ok(TxStep::Done(RespValue::Null));
            }

            let publication = engine.publication(&pk, raw_meta.as_ref(), true)?;
            let mut new_meta = publication.fresh(KeyType::String, raw_meta.as_ref());
            new_meta.exp_ms = exp_ms;
            new_meta.val = Some(val.to_vec());
            let idx_item = schema::key_index_item(ks, key, new_meta.version, new_meta.exp_ms)?;
            let mut actions = vec![TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: idx_item,
                condition: None,
            }];
            publication.publish(engine, &pk, &mut new_meta, &mut actions);
            Ok(TxStep::Commit(actions, RespValue::ok()))
        })
        .unwrap_or_else(std::convert::identity)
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
pub(super) fn cmd_mset(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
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

    engine
        .retry_tx(|| {
            let mut plans = engine.plan_replacements(&order)?;
            let mut actions = Vec::with_capacity(order.len() * 3);
            for pk in &order {
                let Some(&(raw_key, raw_val)) = dedup.get(pk) else {
                    continue;
                };
                let Some((publication, mut meta)) = plans.remove(pk) else {
                    return Err(RespValue::error("ERR missing publication plan").into());
                };
                let version = meta.version;
                meta.val = Some(raw_val.to_vec());
                publication.publish(engine, pk, &mut meta, &mut actions);
                let idx = schema::key_index_item(ks, raw_key, version, None)?;
                actions.push(TransactWriteAction::Put {
                    table_id: engine.table_id(),
                    item: idx,
                    condition: None,
                });
            }
            Ok(TxStep::Commit(actions, RespValue::ok()))
        })
        .unwrap_or_else(std::convert::identity)
}

/// `INCR key`, `DECR key`, `INCRBY key increment`
pub(super) fn cmd_incr_by(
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

    engine
        .retry_tx(|| {
            let mut raw_meta = engine.get_raw_meta(&pk)?;
            let payload = raw_meta.as_mut().and_then(|m| m.val.take());
            let (publication, mut new_meta, need_index) =
                engine.plan_value(&pk, raw_meta.as_ref(), KeyType::String)?;
            let current = if need_index {
                0
            } else {
                schema::parse_i64_arg(&string_payload(payload)?)?
            };
            let Some(next_val) = current.checked_add(delta) else {
                return Err(RespValue::error("ERR increment or decrement would overflow").into());
            };
            new_meta.val = Some(next_val.to_string().into_bytes());
            let mut actions = Vec::new();
            if need_index {
                let item = schema::key_index_item(ks, key, new_meta.version, new_meta.exp_ms)?;
                actions.push(TransactWriteAction::Put {
                    table_id: engine.table_id(),
                    item,
                    condition: None,
                });
            }
            publication.publish(engine, &pk, &mut new_meta, &mut actions);
            Ok(TxStep::Commit(actions, RespValue::integer(next_val)))
        })
        .unwrap_or_else(std::convert::identity)
}
