//! Bounded `SCAN`, `SSCAN`, and `HSCAN` commands and cursor publication.

use bytes::Bytes;
use contracts::table::{AttributeValue, KeyScalar, MAX_QUERY_LIMIT};

use super::super::schema::{
    self, ATTR_EXP_MS, ATTR_PK, ATTR_RAW_KEY, ATTR_SK, ATTR_VAL, KEYSPACE_STRIPES, KeyType,
    Keyspace,
};
use super::super::storage::conflict_err;
use super::super::{KvEngine, QuerySkFilter, ReplyBudget, ScanCursorState, arity_err};
use super::pattern::ScanPattern;
use crate::resp::RespValue;

const DEFAULT_SCAN_COUNT: usize = 10;

/// Single owner for cursor publication: allocate token, charge width, then insert.
fn publish_cursor(
    engine: &KvEngine,
    ks: &Keyspace,
    budget: &mut ReplyBudget,
    reserved: &RespValue,
    count: usize,
    state: ScanCursorState,
) -> Result<RespValue, RespValue> {
    let token = engine.next_scan_token();
    let next = RespValue::bulk(token.to_string());
    budget.replace_scan_cursor(reserved, &next, count)?;
    engine.scan_cursors.insert((ks.clone(), token), state);
    Ok(next)
}

/// `SCAN cursor [MATCH glob] [COUNT n]` across 16 keyspace stripes via bounded `QueryReq`.
///
/// Emits standard numeric (`u64`) wire cursors that distinguish every continuation state
/// (including continuing after an empty key `""` vs starting a stripe) and performs
/// lossless raw-byte glob matching for binary keys.
pub(in crate::engine) fn cmd_scan(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    mut budget: ReplyBudget,
) -> RespValue {
    (|| -> Result<RespValue, RespValue> {
        let [raw, rest @ ..] = args else {
            return Err(arity_err("SCAN"));
        };
        ks.validate()?;
        let (mut stripe, mut start_sk) = match cursor(engine, ks, raw)? {
            None => (0, None),
            Some(ScanCursorState::Keys {
                stripe,
                resume_after_sk,
            }) => (stripe, resume_after_sk),
            Some(_) => return Err(invalid_cursor()),
        };
        let (count, pattern) = options(rest)?;
        let mut results = Vec::new();
        // Reserve the outer array and shortest cursor. The nested array grows
        // through push(), and a continuation can require extra cursor digits.
        let terminal = RespValue::bulk("0");
        budget.reserve_scan_frame(&terminal)?;
        // The stripe index has no revision fence. Return a single query page,
        // including empty pages after MATCH or expiry.
        if stripe < KEYSPACE_STRIPES {
            let pk = schema::stripe_pk(ks, stripe)?;
            let exclusive_start = start_sk.take().map(|sk| schema::table_key(pk.clone(), sk));
            // Index rows contain a raw key and its hex sort key, never the
            // stored value. Budget four key widths including index metadata.
            // Charging MAX_ITEM_BYTES here reduces a 256 KiB window to one key.
            let page_limit = (budget.remaining / (4 * schema::MAX_KEY_BYTES)).clamp(1, count);

            // The index snapshot falls between these samples. A rounded storage
            // TTL can leave a logically expired row in the same page as a new key.
            let before = engine.now_ms();
            let resp = engine.query_pk(&pk, QuerySkFilter::All, page_limit, exclusive_start)?;
            let after = engine.now_ms();
            for mut item in resp.items {
                let exp_ms = schema::get_u64_attr(&item, ATTR_EXP_MS)?;
                let live = schema::is_live(exp_ms, before);
                if live != schema::is_live(exp_ms, after) {
                    return Err(conflict_err());
                }
                if !live {
                    continue;
                }
                let Some(AttributeValue::B(raw_key)) = item.remove(ATTR_RAW_KEY) else {
                    return Err(corrupt_index_key());
                };
                let (Some(AttributeValue::S(row_pk)), Some(AttributeValue::S(row_sk))) =
                    (item.get(ATTR_PK), item.get(ATTR_SK))
                else {
                    return Err(corrupt_index_key());
                };
                check_index_coords(ks, &pk, &raw_key, row_pk, row_sk)?;
                if pattern.as_ref().is_some_and(|pat| !pat.matches(&raw_key)) {
                    continue;
                }
                budget.push(&mut results, RespValue::BulkString(Bytes::from(raw_key)))?;
            }
            if let Some(last_key) = resp.last_evaluated_key {
                let (KeyScalar::String(last_pk), Some(KeyScalar::String(last_sk))) =
                    (last_key.pk, last_key.sk)
                else {
                    return Err(corrupt_index_key());
                };
                let raw_key =
                    schema::decode_key_bytes(&last_sk).map_err(|_| corrupt_index_key())?;
                check_index_coords(ks, &pk, &raw_key, &last_pk, &last_sk)?;
                start_sk = Some(last_sk);
            } else {
                stripe += 1;
            }
        }
        let cursor = if stripe < KEYSPACE_STRIPES {
            let state = ScanCursorState::Keys {
                stripe,
                resume_after_sk: start_sk,
            };
            publish_cursor(engine, ks, &mut budget, &terminal, results.len(), state)?
        } else {
            terminal
        };
        Ok(RespValue::Array(vec![cursor, RespValue::Array(results)]))
    })()
    .unwrap_or_else(|e| e)
}

fn corrupt_index_key() -> RespValue {
    RespValue::error("ERR corrupt keyspace index key")
}

/// Validate `(row_pk, row_sk)` against `schema::key_index_key` for `raw_key` in stripe `pk`.
fn check_index_coords(
    ks: &Keyspace,
    pk: &str,
    raw_key: &[u8],
    row_pk: &str,
    row_sk: &str,
) -> Result<(), RespValue> {
    let expected = schema::key_index_key(ks, raw_key).map_err(|_| corrupt_index_key())?;
    match (expected.pk, expected.sk) {
        (KeyScalar::String(epk), Some(KeyScalar::String(esk)))
            if epk == pk && row_pk == pk && row_sk == esk =>
        {
            Ok(())
        }
        _ => Err(corrupt_index_key()),
    }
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

fn options(mut args: &[Bytes]) -> Result<(usize, Option<ScanPattern>), RespValue> {
    let mut count = DEFAULT_SCAN_COUNT;
    let mut pattern = None;
    while let [opt, arg, rest @ ..] = args {
        if opt.eq_ignore_ascii_case(b"MATCH") {
            pattern = Some(arg);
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
    Ok((count, pattern.map(|p| ScanPattern::compile(p))))
}

/// One storage query per HSCAN/SSCAN, including empty MATCH pages. The
/// versioned prefix binds continuations to both kind and generation.
pub(in crate::engine) fn members(
    engine: &KvEngine,
    ks: &Keyspace,
    args: &[Bytes],
    mut budget: ReplyBudget,
    name: &str,
) -> Result<RespValue, RespValue> {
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
            super::super::hash::take_hash_field(&mut row, &prefix)?
        } else {
            super::super::set::take_set_member(&mut row, meta.version)?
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
        let state = ScanCursorState::Members {
            pk: pk.clone(),
            prefix,
            sk,
        };
        next = publish_cursor(engine, ks, &mut budget, &next, values.len(), state)?;
    }
    Ok(engine.finish_collection(
        &pk,
        &meta,
        RespValue::Array(vec![next, RespValue::Array(values)]),
    ))
}
