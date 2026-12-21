//! List commands: `LPUSH`, `RPUSH`, `LPOP`, `RPOP`, `LRANGE`, `LLEN`.

use std::collections::BTreeMap;

use bytes::Bytes;
use contracts::table::{
    AttributeValue, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS, TransactWriteAction,
};

use super::schema::{
    self, ATTR_SK, ATTR_VAL, ERR_WRONGTYPE, KeyMeta, KeyType, Keyspace, MAX_CMD_KEYS,
};
use super::storage::{MAX_TX_CONFLICT_RETRIES, WriteErr, conflict_err};
use super::{KvEngine, QuerySkFilter, arity_err};
use crate::resp::RespValue;

const CORRUPT_LIST_ELEMENT: &str = "ERR corrupt list element";

/// `LPUSH key element [element ...]` / `RPUSH key element [element ...]`
pub fn cmd_push(engine: &KvEngine, ks: &Keyspace, args: &[Bytes], left: bool) -> RespValue {
    let cmd_name = if left { "LPUSH" } else { "RPUSH" };
    if args.len() < 2 {
        return arity_err(cmd_name);
    }
    let elements = &args[1..];
    if elements.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many elements (max {MAX_CMD_KEYS})"));
    }
    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let raw_meta = match engine.get_raw_meta(&pk) {
            Ok(m) => m,
            Err(e) => return e,
        };
        let (publication, mut meta, is_new) =
            match engine.plan_value(&pk, raw_meta.as_ref(), KeyType::List) {
                Ok(p) => p,
                Err(e) => return e,
            };
        // A new list also publishes its index and generation. Never stage shared slots
        // outside the transaction fenced by this incarnation and revision.
        let action_count = elements.len() + 1 + usize::from(is_new) + publication.extra_actions();
        if action_count > MAX_TRANSACT_WRITE_ITEMS {
            return RespValue::error("ERR list push exceeds atomic transaction limit");
        }
        let mut actions = Vec::with_capacity(action_count);
        for elem in elements {
            let seq = if left {
                let Some(next_head) = meta.head.checked_sub(1) else {
                    return RespValue::error("ERR list sequence underflow");
                };
                meta.head = next_head;
                next_head
            } else {
                let cur_tail = meta.tail;
                let Some(next_tail) = cur_tail.checked_add(1) else {
                    return RespValue::error("ERR list sequence overflow");
                };
                meta.tail = next_tail;
                cur_tail
            };
            meta.len = meta.len.saturating_add(1);
            let sk = schema::list_sk(meta.version, seq);
            actions.push(TransactWriteAction::Put {
                table_id: engine.table_id(),
                item: schema::binary_item(&pk, sk, elem.to_vec()),
                condition: None,
            });
        }
        let index_key = is_new.then_some((ks, args[0].as_ref()));
        if let Err(e) =
            publication.publish_collection(engine, &pk, &mut meta, index_key, &mut actions)
        {
            return e;
        }

        match engine.transact_write_cond(actions) {
            Ok(()) => return RespValue::integer(meta.len as i64),
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        }
    }
    conflict_err()
}

/// `LPOP key [count]` / `RPOP key [count]`
pub(super) fn cmd_pop(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    left: bool,
    budget: super::ReplyBudget,
) -> RespValue {
    let cmd_name = if left { "LPOP" } else { "RPOP" };
    if args.is_empty() || args.len() > 2 {
        return arity_err(cmd_name);
    }
    let multi_count: Option<usize> = if args.len() == 2 {
        match schema::parse_i64_arg(&args[1]) {
            Ok(n) if n > MAX_CMD_KEYS as i64 => {
                return RespValue::error(format!("ERR too many elements (max {MAX_CMD_KEYS})"));
            }
            Ok(n) if n >= 0 => Some(n as usize),
            _ => return RespValue::error("ERR value is out of range, must be positive"),
        }
    } else {
        None
    };

    let pk = match schema::data_pk(ks, &args[0]) {
        Ok(pk) => pk,
        Err(e) => return e,
    };

    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let Some(prev) = (match engine.get_live_meta(&pk) {
            Ok(m) => m,
            Err(e) => return e,
        }) else {
            return budget.empty(RespValue::Null);
        };
        if prev.kind != KeyType::List {
            return RespValue::error(ERR_WRONGTYPE);
        }
        if prev.len == 0 {
            return budget.empty(RespValue::Null);
        }

        let pop_n = match multi_count {
            Some(0) => return budget.empty(RespValue::Array(Vec::new())),
            Some(n) => (n as u64).min(prev.len) as usize,
            None => 1,
        };

        // Each element needs a delete, plus the root CAS and, on drain, the index.
        let action_count = pop_n + 1 + usize::from(pop_n as u64 == prev.len);
        if action_count > MAX_TRANSACT_WRITE_ITEMS {
            return RespValue::error("ERR list pop exceeds atomic transaction limit");
        }

        let mut meta = prev.clone();
        meta.rev = KeyMeta::next_rev(Some(&prev));
        let mut seqs = Vec::with_capacity(pop_n);
        for _ in 0..pop_n {
            if left {
                seqs.push(meta.head);
                meta.head = meta.head.saturating_add(1);
            } else {
                meta.tail = meta.tail.saturating_sub(1);
                seqs.push(meta.tail);
            }
            meta.len = meta.len.saturating_sub(1);
        }

        let delete_keys: Vec<_> = seqs
            .iter()
            .map(|&seq| schema::table_key(pk.clone(), schema::list_sk(meta.version, seq)))
            .collect();
        let mut attempt = super::ReplyBudget::new(
            budget.remaining.min(crate::resp::MAX_FRAME_BYTES),
            budget.version,
        );
        let header = if multi_count.is_some() {
            super::aggregate_header_len(pop_n)
        } else {
            0
        };
        let mut by_sk = BTreeMap::new();
        let mut rest = delete_keys.as_slice();
        while let Some(chunk) = attempt.next_batch(&mut rest) {
            let items = match engine.batch_get_chunked(chunk) {
                Ok(items) => items,
                Err(e) => return e,
            };
            for mut item in items {
                if let (Some(AttributeValue::S(sk)), Some(AttributeValue::B(val))) =
                    (item.remove(ATTR_SK), item.remove(ATTR_VAL))
                {
                    let value = RespValue::BulkString(Bytes::from(val));
                    if attempt
                        .charge(header, std::slice::from_ref(&value))
                        .is_err()
                    {
                        return RespValue::error("ERR list pop exceeds response frame limit");
                    }
                    by_sk.insert(sk, value);
                }
            }
        }

        let mut values = seqs
            .into_iter()
            .map(|seq| by_sk.remove(&schema::list_sk(meta.version, seq)));
        let response = if multi_count.is_some() {
            values.collect::<Option<Vec<_>>>().map(RespValue::Array)
        } else {
            values.next().flatten()
        };
        let Some(response) = response else {
            // A concurrent pop may have removed a slot after we read the root.
            match engine.get_live_meta(&pk) {
                Ok(current) if current.as_ref() != Some(&prev) => continue,
                Ok(_) => return RespValue::error(CORRUPT_LIST_ELEMENT),
                Err(e) => return e,
            }
        };

        let table_id = engine.table_id();
        let mut actions = Vec::with_capacity(action_count);
        for key in delete_keys {
            actions.push(TransactWriteAction::Delete {
                table_id,
                key,
                condition: None,
            });
        }
        let drained = meta.len == 0;
        if drained {
            let index = match schema::key_index_key(ks, &args[0]) {
                Ok(idx) => idx,
                Err(e) => return e,
            };
            actions.push(TransactWriteAction::Delete {
                table_id,
                key: index,
                condition: None,
            });
        }
        let publication = match engine.publication(&pk, Some(&prev), false) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if drained {
            publication.retire(engine, &pk, &mut actions);
        } else {
            publication.publish(engine, &pk, &mut meta, &mut actions);
        }
        match engine.transact_write_cond(actions) {
            Ok(()) => return response,
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return e,
        }
    }
    conflict_err()
}

/// `LRANGE key start stop`
pub(super) fn cmd_lrange(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    mut budget: super::ReplyBudget,
) -> RespValue {
    if args.len() != 3 {
        return arity_err("LRANGE");
    }
    let start = match schema::parse_i64_arg(&args[1]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let stop = match schema::parse_i64_arg(&args[2]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (pk, meta) = match engine.read_collection_meta(ks, &args[0], KeyType::List) {
        Ok(Some(found)) => found,
        Ok(None) => return budget.empty(RespValue::Array(Vec::new())),
        Err(e) => return e,
    };

    let Some((lo_idx, hi_idx)) = schema::normalize_range(start, stop, meta.len) else {
        return budget.empty(RespValue::Array(Vec::new()));
    };
    let Some(lo_seq) = meta.head.checked_add(lo_idx as i64) else {
        return RespValue::error("ERR list sequence overflow");
    };
    let Some(hi_seq) = meta.head.checked_add(hi_idx as i64) else {
        return RespValue::error("ERR list sequence overflow");
    };
    let lo_sk = schema::list_sk(meta.version, lo_seq);
    let hi_sk = schema::list_sk(meta.version, hi_seq);

    if let Err(e) = budget.charge(super::aggregate_header_len(0), &[]) {
        return e;
    }
    let mut out = Vec::new();
    let mut next_seq = Some(lo_seq);
    let mut start_key = None;
    loop {
        let resp = match engine.query_pk(
            &pk,
            QuerySkFilter::Between(&lo_sk, &hi_sk),
            budget.page_limit(MAX_QUERY_LIMIT),
            start_key,
        ) {
            Ok(r) => r,
            Err(e) => return e,
        };
        for mut item in resp.items {
            let Some(seq) = next_seq.and_then(|expected_seq| {
                let expected_sk = schema::list_sk(meta.version, expected_seq);
                let Some(AttributeValue::S(sk)) = item.get(ATTR_SK) else {
                    return None;
                };
                if sk == &expected_sk {
                    Some(expected_seq)
                } else {
                    // Preserve ERR corrupt list count for deleted slots whose remaining
                    // rows are still canonical list keys in strictly increasing order.
                    canonical_list_seq(sk, &expected_sk, expected_seq, hi_seq)
                }
            }) else {
                return match engine.finish_collection(&pk, &meta, RespValue::Null) {
                    RespValue::Null => RespValue::error(CORRUPT_LIST_ELEMENT),
                    err => err,
                };
            };
            let val = match schema::take_bytes(&mut item, ATTR_VAL, CORRUPT_LIST_ELEMENT) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if let Err(e) = budget.push(&mut out, RespValue::BulkString(Bytes::from(val))) {
                return e;
            }
            next_seq = (seq < hi_seq).then(|| seq.checked_add(1)).flatten();
        }
        match resp.last_evaluated_key {
            Some(lk) => start_key = Some(lk),
            None => break,
        }
    }
    let expected = (hi_idx - lo_idx) as u64 + 1;
    let count = out.len();
    engine.finish_collection_count(&pk, &meta, RespValue::Array(out), count, expected)
}

fn canonical_list_seq(sk: &str, expected_sk: &str, expected_seq: i64, hi_seq: i64) -> Option<i64> {
    let (prefix, expected_hex) = expected_sk.rsplit_once(':')?;
    let hex = sk.strip_prefix(prefix)?.strip_prefix(':')?;
    if hex.len() != 16
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let delta = u64::from_str_radix(hex, 16)
        .ok()?
        .checked_sub(u64::from_str_radix(expected_hex, 16).ok()?)?;
    let seq = expected_seq.checked_add_unsigned(delta)?;
    (seq > expected_seq && seq <= hi_seq).then_some(seq)
}
