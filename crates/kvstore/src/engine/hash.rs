//! Hash commands: `HGET`, `HSET`, `HMGET`, `HGETALL`, `HDEL`, `HINCRBY`.

use std::collections::HashMap;

use bytes::Bytes;
use contracts::table::{
    AttributeValue, Item, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS, TableKey, TransactWriteAction,
};

use super::schema::{self, ATTR_SK, ATTR_VAL, KeyType, Keyspace, MAX_CMD_KEYS};
use super::storage::{MAX_TX_CONFLICT_RETRIES, WriteErr, conflict_err};
use super::{KvEngine, QuerySkFilter, arity_err};
use crate::resp::RespValue;

/// `HGET key field`
pub fn cmd_hget(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 2 {
        return arity_err("HGET");
    }
    let (pk, meta) = match engine.read_collection_meta(ks, &args[0], KeyType::Hash) {
        Ok(Some(found)) => found,
        Ok(None) => return RespValue::Null,
        Err(e) => return e,
    };
    let sk = match schema::hash_sk(meta.version, &args[1]) {
        Ok(sk) => sk,
        Err(e) => return e,
    };
    let reply = match engine.get_item(schema::table_key(&pk, sk)) {
        Ok(Some(mut item)) => {
            match schema::take_bytes(&mut item, ATTR_VAL, "ERR corrupt hash value") {
                Ok(b) => RespValue::BulkString(Bytes::from(b)),
                Err(e) => e,
            }
        }
        Ok(None) => RespValue::Null,
        Err(e) => e,
    };
    engine.finish_collection(&pk, &meta, reply)
}

/// `HSET key field value [field value ...]`
pub fn cmd_hset(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() < 3 || !(args.len() - 1).is_multiple_of(2) {
        return arity_err("HSET");
    }
    let pair_count = (args.len() - 1) / 2;
    if pair_count > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many fields (max {MAX_CMD_KEYS})"));
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    let mut order: Vec<&[u8]> = Vec::with_capacity(pair_count);
    let mut dedup: HashMap<&[u8], &[u8]> = HashMap::with_capacity(pair_count);
    for pair in args[1..].as_chunks::<2>().0 {
        let field = pair[0].as_ref();
        if let Err(e) = schema::check_field_len(field) {
            return e;
        }
        if let Some(previous) = dedup.insert(field, pair[1].as_ref()) {
            // Overwritten values never reach transaction preflight. The generation
            // in the sort key has fixed width, so its value cannot affect size.
            let sk = match schema::hash_sk(0, field) {
                Ok(sk) => sk,
                Err(e) => return e,
            };
            let item = schema::binary_item(&pk, sk, previous.to_vec());
            if let Err(e) = super::storage::preflight_item(&item) {
                return e;
            }
        } else {
            order.push(field);
        }
    }
    // Every distinct field requires a put plus one shared root. Bound value
    // materialization before reading old rows or copying large payloads.
    if order.len() >= MAX_TRANSACT_WRITE_ITEMS {
        return RespValue::error("ERR HSET exceeds transaction action limit");
    }

    let pairs: Vec<(&[u8], &[u8])> = order
        .into_iter()
        .filter_map(|f| dedup.get(f).copied().map(|v| (f, v)))
        .collect();

    match hset_atomic(engine, ks, &args[0], &pk, &pairs) {
        Ok(n) => RespValue::integer(n as i64),
        Err(e) => e,
    }
}

fn hset_atomic(
    engine: &KvEngine,
    ks: &Keyspace,
    raw_key: &[u8],
    pk: &str,
    operands: &[(&[u8], &[u8])],
) -> Result<u64, RespValue> {
    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let raw_meta = engine.get_fence(pk)?;
        let (publication, mut meta, is_new) =
            engine.plan_value(pk, raw_meta.as_ref(), KeyType::Hash)?;
        let mut planned = Vec::with_capacity(operands.len());
        for &(field, val) in operands {
            let sk = schema::hash_sk(meta.version, field)?;
            planned.push((sk, val));
        }

        let existing_count = if is_new {
            0usize
        } else {
            let check_keys: Vec<TableKey> = planned
                .iter()
                .map(|(sk, _)| schema::table_key(pk.to_owned(), sk.clone()))
                .collect();
            engine.batch_get_field_keys(&check_keys)?.len()
        };

        let added = planned.len().saturating_sub(existing_count) as u64;
        meta.len = meta.len.saturating_add(added);

        let mut actions = Vec::with_capacity(planned.len() + 2 + publication.extra_actions());
        for (sk, val) in planned {
            actions.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::binary_item(pk, sk, val.to_vec()),
                condition: None,
            });
        }
        let index_key = is_new.then_some((ks, raw_key));
        publication.publish_collection(engine, pk, &mut meta, index_key, &mut actions)?;

        match engine.transact_write_cond(actions) {
            Ok(()) => return Ok(added),
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return Err(e),
        }
    }
    Err(conflict_err())
}

/// `HMGET key field [field ...]`
pub(super) fn cmd_hmget(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    mut budget: super::ReplyBudget,
) -> RespValue {
    if args.len() < 2 {
        return arity_err("HMGET");
    }
    let fields = &args[1..];
    if fields.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many fields (max {MAX_CMD_KEYS})"));
    }
    let (pk, meta) = match engine.read_collection_meta(ks, &args[0], KeyType::Hash) {
        Ok(Some(found)) => found,
        Ok(None) => {
            let mut out = Vec::new();
            for _ in fields {
                if let Err(e) = budget.push(&mut out, RespValue::Null) {
                    return e;
                }
            }
            return RespValue::Array(out);
        }
        Err(e) => return e,
    };

    let reply = budget.multi_get(
        |keys| {
            engine
                .batch_get_chunked(keys)?
                .into_iter()
                .map(|mut item| {
                    let Some(AttributeValue::S(sk)) = item.remove(ATTR_SK) else {
                        return Err(RespValue::error("ERR corrupt hash key"));
                    };
                    let val = schema::take_bytes(&mut item, ATTR_VAL, "ERR corrupt hash value")?;
                    Ok((sk, Bytes::from(val)))
                })
                .collect()
        },
        fields,
        |field| {
            let sk = schema::hash_sk(meta.version, field)?;
            Ok((sk.clone(), schema::table_key(pk.clone(), sk)))
        },
    );
    engine.finish_collection(&pk, &meta, reply)
}

/// `HGETALL key`
pub(super) fn cmd_hgetall(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    mut budget: super::ReplyBudget,
) -> RespValue {
    if args.len() != 1 {
        return arity_err("HGETALL");
    }
    let (pk, meta) = match engine.read_collection_meta(ks, &args[0], KeyType::Hash) {
        Ok(Some(found)) => found,
        Ok(None) => return budget.empty(RespValue::Map(Vec::new())),
        Err(e) => return e,
    };

    let prefix = schema::hash_prefix(meta.version);
    if let Err(e) = budget.charge(super::aggregate_header_len(0), &[]) {
        return e;
    }
    let mut pairs = Vec::new();
    let mut start_key = None;
    loop {
        let resp = match engine.query_pk(
            &pk,
            QuerySkFilter::BeginsWith(&prefix),
            budget.page_limit(MAX_QUERY_LIMIT),
            start_key,
        ) {
            Ok(r) => r,
            Err(e) => return e,
        };
        if let Err(e) = append_hash_page(&mut pairs, resp.items, &prefix, &mut budget) {
            return e;
        }
        match resp.last_evaluated_key {
            Some(lk) => start_key = Some(lk),
            None => break,
        }
    }
    let count = pairs.len();
    engine.finish_collection_count(&pk, &meta, RespValue::Map(pairs), count, meta.len)
}

/// `HDEL key field [field ...]`
pub fn cmd_hdel(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    super::removal::HDEL.remove(engine, ks, args)
}

/// `HINCRBY key field increment`
pub fn cmd_hincrby(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 3 {
        return arity_err("HINCRBY");
    }
    let delta = match schema::parse_i64_arg(&args[2]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let raw_meta = match engine.get_fence(&pk) {
            Ok(m) => m,
            Err(e) => return e,
        };
        let (publication, mut meta, is_new_key) =
            match engine.plan_value(&pk, raw_meta.as_ref(), KeyType::Hash) {
                Ok(p) => p,
                Err(e) => return e,
            };
        let sk = match schema::hash_sk(meta.version, &args[1]) {
            Ok(sk) => sk,
            Err(e) => return e,
        };
        let existing_field = if is_new_key {
            None
        } else {
            match engine.get_item(schema::table_key(pk.clone(), sk.clone())) {
                Ok(item) => item,
                Err(e) => return e,
            }
        };

        let current = match existing_field {
            Some(ref item) => match item.get(ATTR_VAL) {
                Some(AttributeValue::B(b)) => match schema::parse_i64_arg(b) {
                    Ok(v) => v,
                    Err(_) => return RespValue::error("ERR hash value is not an integer"),
                },
                _ => return RespValue::error("ERR hash value is not an integer"),
            },
            None => 0,
        };
        let Some(next_val) = current.checked_add(delta) else {
            return RespValue::error("ERR increment or decrement would overflow");
        };

        if existing_field.is_none() {
            meta.len = meta.len.saturating_add(1);
        }

        let mut actions = vec![TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: schema::binary_item(&pk, sk, next_val.to_string().into_bytes()),
            condition: None,
        }];
        let index_key = is_new_key.then_some((ks, args[0].as_ref()));
        if let Err(e) =
            publication.publish_collection(engine, &pk, &mut meta, index_key, &mut actions)
        {
            return e;
        }
        match engine.transact_write_cond(actions) {
            Ok(()) => return RespValue::integer(next_val),
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        }
    }
    conflict_err()
}

pub(super) fn take_hash_field(item: &mut Item, prefix: &str) -> Result<Vec<u8>, RespValue> {
    let Some(AttributeValue::S(sk)) = item.remove(ATTR_SK) else {
        return Err(RespValue::error("ERR corrupt hash key"));
    };
    let field_enc = sk
        .strip_prefix(prefix)
        .ok_or_else(|| RespValue::error("ERR corrupt hash key"))?;
    let raw_field = schema::decode_key_bytes(field_enc)?;
    if schema::check_field_len(&raw_field).is_err()
        || !field_enc
            .bytes()
            .all(|b| model::hex::nibble_lower(b).is_some())
    {
        return Err(RespValue::error("ERR corrupt hash key"));
    }
    Ok(raw_field)
}

pub(super) fn append_hash_page(
    pairs: &mut Vec<(RespValue, RespValue)>,
    items: Vec<Item>,
    prefix: &str,
    budget: &mut super::ReplyBudget,
) -> Result<(), RespValue> {
    for mut item in items {
        let raw_field = take_hash_field(&mut item, prefix)?;
        let val = schema::take_bytes(&mut item, ATTR_VAL, "ERR corrupt hash value")?;
        let pair = [
            RespValue::BulkString(Bytes::from(raw_field)),
            RespValue::BulkString(Bytes::from(val)),
        ];
        budget.charge(
            super::map_header_len(pairs.len() + 1, budget.version),
            &pair,
        )?;
        let [key, value] = pair;
        pairs.push((key, value));
    }
    Ok(())
}
