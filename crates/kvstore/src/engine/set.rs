//! Set commands: `SADD`, `SREM`, `SMEMBERS`, `SISMEMBER`, `SCARD`.

use std::collections::{BTreeMap, HashSet};

use bytes::Bytes;
use contracts::table::{AttributeValue, Item, MAX_QUERY_LIMIT, TableKey, TransactWriteAction};

use super::schema::{self, ATTR_MEMBER, ATTR_PK, ATTR_SK, KeyType, Keyspace};
use super::storage::{MAX_TX_CONFLICT_RETRIES, WriteErr, conflict_err};
use super::{KvEngine, QuerySkFilter, arity_err};
use crate::resp::RespValue;

fn build_set_item(pk: &str, sk: String, member: Vec<u8>) -> Item {
    let mut item = BTreeMap::new();
    item.insert(ATTR_PK.to_owned(), AttributeValue::S(pk.to_owned()));
    item.insert(ATTR_SK.to_owned(), AttributeValue::S(sk));
    item.insert(ATTR_MEMBER.to_owned(), AttributeValue::B(member));
    item
}

/// `SADD key member [member ...]`
pub fn cmd_sadd(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    super::prepare_operands(ks, args, "SADD", "members", schema::check_field_len)
        .and_then(|(pk, unique)| sadd_atomic(engine, ks, &args[0], &pk, &unique))
        .map_or_else(std::convert::identity, |n| RespValue::integer(n as i64))
}

fn sadd_atomic(
    engine: &KvEngine,
    ks: &Keyspace,
    raw_key: &[u8],
    pk: &str,
    operands: &[&[u8]],
) -> Result<u64, RespValue> {
    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let raw_meta = engine.get_raw_meta(pk)?;
        let (publication, mut meta, is_new) =
            engine.plan_value(pk, raw_meta.as_ref(), KeyType::Set)?;
        let mut planned = Vec::with_capacity(operands.len());
        for &m in operands {
            let sk = schema::set_sk(meta.version, m)?;
            planned.push((sk, m));
        }

        let existing: HashSet<Vec<u8>> = if is_new {
            HashSet::new()
        } else {
            let keys: Vec<TableKey> = planned
                .iter()
                .map(|(sk, _)| schema::table_key(pk.to_owned(), sk.clone()))
                .collect();
            let requested: HashSet<&[u8]> = operands.iter().copied().collect();
            let mut found = HashSet::with_capacity(keys.len());
            for mut item in engine.batch_get_chunked(&keys)? {
                let member = take_set_member(&mut item, meta.version)?;
                if !requested.contains(member.as_slice()) {
                    return Err(RespValue::error("ERR corrupt set key"));
                }
                found.insert(member);
            }
            found
        };

        let mut added = 0u64;
        let mut actions = Vec::with_capacity(planned.len() + 2 + publication.extra_actions());
        for (sk, raw_member) in planned {
            if !existing.contains(raw_member) {
                added += 1;
                actions.push(TransactWriteAction::Put {
                    table_id: engine.table_id(),
                    item: build_set_item(pk, sk, raw_member.to_vec()),
                    condition: None,
                });
            }
        }
        if added == 0 && !is_new {
            if !engine.collection_unchanged(pk, raw_meta.as_ref())? {
                continue;
            }
            return Ok(0);
        }

        meta.len = meta.len.saturating_add(added);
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

/// `SREM key member [member ...]`
pub fn cmd_srem(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    super::removal::SREM.remove(engine, ks, args)
}

pub(super) fn take_set_member(item: &mut Item, version: u64) -> Result<Vec<u8>, RespValue> {
    let Some(AttributeValue::B(member)) = item.remove(ATTR_MEMBER) else {
        return Err(RespValue::error("ERR corrupt set member"));
    };
    let Ok(expected_sk) = schema::set_sk(version, &member) else {
        return Err(RespValue::error("ERR corrupt set key"));
    };
    if !matches!(item.get(ATTR_SK), Some(AttributeValue::S(sk)) if sk == &expected_sk) {
        return Err(RespValue::error("ERR corrupt set key"));
    }
    Ok(member)
}

/// `SMEMBERS key`
pub(super) fn cmd_smembers(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    mut budget: super::ReplyBudget,
) -> RespValue {
    if args.len() != 1 {
        return arity_err("SMEMBERS");
    }
    let (pk, meta) = match engine.read_collection_meta(ks, &args[0], KeyType::Set) {
        Ok(Some(found)) => found,
        Ok(None) => return budget.empty(RespValue::Set(Vec::new())),
        Err(e) => return e,
    };

    let prefix = schema::set_prefix(meta.version);
    if let Err(e) = budget.charge(super::aggregate_header_len(0), &[]) {
        return e;
    }
    let mut out = Vec::new();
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
        for mut item in resp.items {
            let member = match take_set_member(&mut item, meta.version) {
                Ok(member) => member,
                Err(e) => return e,
            };
            if let Err(e) = budget.push(&mut out, RespValue::BulkString(Bytes::from(member))) {
                return e;
            }
        }
        match resp.last_evaluated_key {
            Some(lk) => start_key = Some(lk),
            None => break,
        }
    }
    let count = out.len();
    engine.finish_collection_count(&pk, &meta, RespValue::Set(out), count, meta.len)
}

/// `SISMEMBER key member`
pub fn cmd_sismember(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.len() != 2 {
        return arity_err("SISMEMBER");
    }
    let (pk, meta) = match engine.read_collection_meta(ks, &args[0], KeyType::Set) {
        Ok(Some(found)) => found,
        Ok(None) => return RespValue::integer(0),
        Err(e) => return e,
    };
    let sk = match schema::set_sk(meta.version, &args[1]) {
        Ok(sk) => sk,
        Err(e) => return e,
    };
    let reply = match engine.get_item(schema::table_key(&pk, sk)) {
        Ok(Some(mut item)) => match take_set_member(&mut item, meta.version) {
            Ok(member) if member == args[1].as_ref() => RespValue::integer(1),
            Ok(_) => RespValue::error("ERR corrupt set key"),
            Err(e) => e,
        },
        Ok(None) => RespValue::integer(0),
        Err(e) => e,
    };
    engine.finish_collection(&pk, &meta, reply)
}
