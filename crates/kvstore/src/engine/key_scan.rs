//! Key lifecycle and 16-way striped `SCAN` commands.

use std::collections::HashSet;

use bytes::Bytes;
use contracts::table::{AttributeValue, KeyScalar, MAX_QUERY_LIMIT, TransactWriteAction};

use super::schema::{
    self, ATTR_EXP_MS, ATTR_RAW_KEY, ATTR_SK, KEYSPACE_STRIPES, KeyMeta, Keyspace, MAX_CMD_KEYS,
    META_SK,
};
use super::storage::{MAX_TX_CONFLICT_RETRIES, WriteErr, conflict_err};
use super::{KvEngine, QuerySkFilter, ScanCursorState, arity_err};
use crate::resp::RespValue;

mod pattern;

const DEFAULT_SCAN_COUNT: usize = 10;

/// `DEL key [key ...]`
pub fn cmd_del(engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
    if args.is_empty() {
        return arity_err("DEL");
    }
    if args.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many keys (max {MAX_CMD_KEYS})"));
    }

    let mut seen = HashSet::with_capacity(args.len());
    let mut unique: Vec<(&[u8], String)> = Vec::with_capacity(args.len());
    for raw in args {
        if seen.insert(raw.as_ref()) {
            match schema::data_pk(ks, raw) {
                Ok(pk) => unique.push((raw.as_ref(), pk)),
                Err(e) => return e,
            }
        }
    }

    match del_atomic(engine, ks, &unique) {
        Ok(n) => RespValue::integer(n),
        Err(e) => e,
    }
}

fn del_atomic(
    engine: &KvEngine,
    ks: &Keyspace,
    operands: &[(&[u8], String)],
) -> Result<i64, RespValue> {
    for _attempt in 0..MAX_TX_CONFLICT_RETRIES {
        let mut existing = match engine.generation_slots(operands.iter().map(|(_, pk)| pk)) {
            Ok(slots) => slots,
            Err(WriteErr::Conflict) => continue,
            Err(WriteErr::Fatal(e)) => return Err(e),
        };
        let now = engine.now_ms();
        let mut deleted: i64 = 0;
        let mut actions = Vec::with_capacity(operands.len() + existing.len());

        for &(raw_key, ref pk) in operands {
            let slot = existing.remove(pk).unwrap_or_default();
            let observed = slot.root.as_ref();
            // Even skipped operands must still be absent at commit.
            let Some(meta) = observed else {
                actions.push(TransactWriteAction::ConditionCheck {
                    table_id: engine.table_id(),
                    key: schema::table_key(pk.clone(), META_SK),
                    condition: schema::meta_cas_condition(observed),
                });
                continue;
            };
            if meta.is_live(now) {
                deleted += 1;
            }
            engine
                .publication(pk, Some(meta), false)?
                .retire(engine, pk, &mut actions);
            let idx_key = schema::key_index_key(ks, raw_key)?;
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
    if args.is_empty() {
        return arity_err("EXISTS");
    }
    if args.len() > MAX_CMD_KEYS {
        return RespValue::error(format!("ERR too many keys (max {MAX_CMD_KEYS})"));
    }

    let mut pk_by_arg = Vec::with_capacity(args.len());
    let mut seen = HashSet::with_capacity(args.len());
    let mut meta_keys = Vec::with_capacity(args.len());
    for raw in args {
        let pk = match schema::data_pk(ks, raw) {
            Ok(pk) => pk,
            Err(e) => return e,
        };
        if seen.insert(pk.clone()) {
            meta_keys.push(schema::table_key(pk.clone(), META_SK));
        }
        pk_by_arg.push(pk);
    }

    let mut view = super::multi_get::RootView::default();
    if let Err(e) = view.collect(engine, &meta_keys, None) {
        return e;
    }
    let now = engine.now_ms();
    if let Err(e) = view.validate(engine) {
        return e;
    }
    let count = pk_by_arg
        .iter()
        .filter(|pk| {
            view.roots
                .get(pk.as_str())
                .is_some_and(|meta| meta.is_live(now))
        })
        .count();
    RespValue::integer(count as i64)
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

/// `SCAN cursor [MATCH glob] [COUNT n]` across 16 keyspace stripes via bounded `QueryReq`.
///
/// Emits standard numeric (`u64`) wire cursors that distinguish every continuation state
/// (including continuing after an empty key `""` vs starting a stripe) and performs
/// lossless raw-byte glob matching for binary keys.
pub(super) fn cmd_scan(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    mut budget: super::ReplyBudget,
) -> RespValue {
    if args.is_empty() {
        return arity_err("SCAN");
    }
    if let Err(e) = ks.validate() {
        return e;
    }
    let (mut stripe, mut start_sk) = match cursor(engine, ks, &args[0]) {
        Ok(None) => (0, None),
        Ok(Some(ScanCursorState::Keys {
            stripe,
            resume_after_sk,
        })) => (stripe, resume_after_sk),
        _ => return invalid_cursor(),
    };
    let (count, pattern) = match options(&args[1..]) {
        Ok(opts) => opts,
        Err(e) => return e,
    };
    let mut results = Vec::new();
    // Reserve the outer array and shortest cursor. The nested array grows
    // through push(), and a continuation can require extra cursor digits.
    let terminal = RespValue::bulk("0");
    if let Err(e) = budget.reserve_scan_frame(&terminal) {
        return e;
    }
    // The stripe index has no revision fence. Return a single query page,
    // including empty pages after MATCH or expiry.
    if stripe < KEYSPACE_STRIPES {
        let pk = match schema::stripe_pk(ks, stripe) {
            Ok(pk) => pk,
            Err(e) => return e,
        };
        let exclusive_start = start_sk.take().map(|sk| schema::table_key(pk.clone(), sk));
        // Index rows contain a raw key and its hex sort key, never the
        // stored value. Budget four key widths including index metadata.
        // Charging MAX_ITEM_BYTES here reduces a 256 KiB window to one key.
        let page_limit = (budget.remaining / (4 * schema::MAX_KEY_BYTES)).clamp(1, count);

        // The index snapshot falls between these samples. A rounded storage
        // TTL can leave a logically expired row in the same page as a new key.
        let before = engine.now_ms();
        let resp = match engine.query_pk(&pk, QuerySkFilter::All, page_limit, exclusive_start) {
            Ok(r) => r,
            Err(e) => return e,
        };

        let after = engine.now_ms();
        for mut item in resp.items {
            let exp_ms = match schema::get_u64_attr(&item, ATTR_EXP_MS) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let live = schema::is_live(exp_ms, before);
            if live != schema::is_live(exp_ms, after) {
                return conflict_err();
            }
            if !live {
                continue;
            }
            let raw_key = match item.remove(ATTR_RAW_KEY) {
                Some(AttributeValue::B(b)) => b,
                _ => match item.get(ATTR_SK) {
                    Some(AttributeValue::S(sk)) => match schema::decode_key_bytes(sk) {
                        Ok(b) => b,
                        Err(e) => return e,
                    },
                    _ => continue,
                },
            };
            if let Some(pat) = &pattern
                && !pat.matches(&raw_key)
            {
                continue;
            }
            if let Err(e) = budget.push(&mut results, RespValue::BulkString(Bytes::from(raw_key))) {
                return e;
            }
        }

        if let Some(last_key) = resp.last_evaluated_key {
            start_sk = Some(match last_key.sk {
                Some(KeyScalar::String(s)) => s,
                _ => String::new(),
            });
        } else {
            stripe += 1;
        }
    }

    let cursor = if stripe < KEYSPACE_STRIPES {
        let token = engine.next_scan_token();
        let cursor = RespValue::bulk(token.to_string());
        if let Err(e) = budget.replace_scan_cursor(&terminal, &cursor, results.len()) {
            return e;
        }
        engine.scan_cursors.insert(
            (ks.clone(), token),
            ScanCursorState::Keys {
                stripe,
                resume_after_sk: start_sk,
            },
        );
        cursor
    } else {
        terminal
    };
    RespValue::Array(vec![cursor, RespValue::Array(results)])
}

fn invalid_cursor() -> RespValue {
    RespValue::error("ERR invalid cursor")
}

fn cursor(
    engine: &KvEngine,
    ks: &Keyspace,
    raw: &[u8],
) -> Result<Option<ScanCursorState>, RespValue> {
    let token = std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(invalid_cursor)?;
    if token == 0 {
        return Ok(None);
    }
    engine
        .lookup_scan_cursor(ks, token)
        .map(Some)
        .ok_or_else(invalid_cursor)
}

fn options(mut args: &[Bytes]) -> Result<(usize, Option<pattern::ScanPattern>), RespValue> {
    let mut count = DEFAULT_SCAN_COUNT;
    let mut pattern = None;
    while let [opt, arg, rest @ ..] = args {
        if opt.eq_ignore_ascii_case(b"MATCH") {
            pattern = Some(arg)
        } else if opt.eq_ignore_ascii_case(b"COUNT") {
            count = match schema::parse_i64_arg(arg) {
                Ok(v) if v > 0 => (v as usize).min(MAX_QUERY_LIMIT),
                _ => return Err(RespValue::error("ERR syntax error")),
            };
        } else {
            return Err(RespValue::error("ERR syntax error"));
        }
        args = rest;
    }
    if !args.is_empty() {
        return Err(RespValue::error("ERR syntax error"));
    }
    Ok((count, pattern.map(|p| pattern::ScanPattern::compile(p))))
}

/// One storage query per HSCAN/SSCAN, including empty MATCH pages. The
/// versioned prefix binds continuations to both kind and generation.
pub(super) fn members(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    mut budget: super::ReplyBudget,
    name: &str,
) -> Result<RespValue, RespValue> {
    use schema::{ATTR_MEMBER, ATTR_VAL, KeyType};
    let [key, raw, rest @ ..] = args else {
        return Err(arity_err(name));
    };
    let (count, pattern) = options(rest)?;
    let pk = schema::data_pk(ks, key)?;
    let state = cursor(engine, ks, raw)?;
    let mut next = RespValue::bulk("0");
    budget.reserve_scan_frame(&next)?;
    let mut values = Vec::new();
    let Some(meta) = engine.get_live_meta(&pk)? else {
        return Ok(RespValue::Array(vec![next, RespValue::Array(values)]));
    };
    let prefix = match (name, meta.kind) {
        ("HSCAN", KeyType::Hash) => schema::hash_prefix(meta.version),
        ("SSCAN", KeyType::Set) => schema::set_prefix(meta.version),
        _ => return Err(RespValue::error(schema::ERR_WRONGTYPE)),
    };
    let start = match state {
        None => None,
        Some(ScanCursorState::Members {
            pk: p,
            prefix: v,
            sk,
        }) if p == pk && v == prefix => Some(schema::table_key(p, sk)),
        _ => return Err(invalid_cursor()),
    };
    let page = engine.query_pk(
        &pk,
        QuerySkFilter::BeginsWith(&prefix),
        budget.page_limit(count),
        start,
    )?;
    let malformed = || RespValue::error("ERR malformed collection row");
    for mut row in page.items {
        let member = if meta.kind == KeyType::Hash {
            let Some(AttributeValue::S(sk)) = row.remove(ATTR_SK) else {
                return Err(malformed());
            };
            schema::decode_key_bytes(sk.strip_prefix(&prefix).ok_or_else(malformed)?)?
        } else {
            let Some(AttributeValue::B(m)) = row.remove(ATTR_MEMBER) else {
                return Err(malformed());
            };
            m
        };
        if pattern.as_ref().is_some_and(|p| !p.matches(&member)) {
            continue;
        }
        budget.push(&mut values, RespValue::bulk(member))?;
        if meta.kind == KeyType::Hash {
            let Some(AttributeValue::B(value)) = row.remove(ATTR_VAL) else {
                return Err(malformed());
            };
            budget.push(&mut values, RespValue::bulk(value))?;
        }
    }
    if let Some(last) = page.last_evaluated_key {
        let Some(KeyScalar::String(sk)) = last.sk else {
            return Err(malformed());
        };
        let token = engine.next_scan_token();
        let replacement = RespValue::bulk(token.to_string());
        budget.replace_scan_cursor(&next, &replacement, values.len())?;
        engine.scan_cursors.insert(
            (ks.clone(), token),
            ScanCursorState::Members {
                pk: pk.clone(),
                prefix,
                sk,
            },
        );
        next = replacement;
    }
    Ok(engine.finish_collection(
        &pk,
        &meta,
        RespValue::Array(vec![next, RespValue::Array(values)]),
    ))
}
