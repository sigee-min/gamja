//! A ZM node holds its own score (sc) and up to 256 one-byte children (sc00..scff).
//! A member has exactly one owner. Keep existing scores in place, including singleton
//! rows, and pack new siblings together. No scans or unbounded buckets are needed.

use std::collections::{BTreeMap, BTreeSet};

use contracts::table::{AttributeValue, Item, TransactWriteAction};

use super::{
    ATTR_PK, ATTR_SCORE, ATTR_SK, KeyMeta, KvEngine, RespValue, build_zs_item, ordered_f64, schema,
};

struct Member<'a> {
    raw: &'a [u8],
    exact: String,
    parent: String,
    field: String,
}

impl<'a> Member<'a> {
    fn new(version: u64, raw: &'a [u8]) -> Result<Self, RespValue> {
        let exact = schema::zset_member_sk(version, raw)?;
        let (parent, field) = match raw.split_last() {
            Some((last, prefix)) => (
                schema::zset_member_sk(version, prefix)?,
                format!("{ATTR_SCORE}{last:02x}"),
            ),
            None => (exact.clone(), ATTR_SCORE.to_owned()),
        };
        Ok(Self {
            raw,
            exact,
            parent,
            field,
        })
    }

    fn locate(&self, rows: &Rows, pack: bool) -> Result<(String, String, Option<f64>), RespValue> {
        let own = rows.get(&self.exact).and_then(|row| row.get(ATTR_SCORE));
        let child = rows.get(&self.parent).and_then(|row| row.get(&self.field));
        if !self.raw.is_empty() && own.is_some() && child.is_some() {
            return Err(RespValue::error("ERR duplicate sorted set score"));
        }
        let (sk, field, value) = if own.is_some() || (child.is_none() && !pack) {
            (&self.exact, ATTR_SCORE, own)
        } else {
            (&self.parent, self.field.as_str(), child)
        };
        let score = value
            .map(|v| {
                super::score_value(v)
                    .ok_or_else(|| RespValue::error("ERR corrupt sorted set score"))
            })
            .transpose()?;
        Ok((sk.clone(), field.to_owned(), score))
    }
}

type Rows = BTreeMap<String, Item>;

fn load(engine: &KvEngine, pk: &str, members: &[Member<'_>]) -> Result<Rows, RespValue> {
    let keys = members
        .iter()
        .flat_map(|m| [&m.exact, &m.parent])
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|sk| schema::table_key(pk, sk.clone()))
        .collect::<Vec<_>>();
    engine
        .batch_get_chunked(&keys)?
        .into_iter()
        .map(|mut item| {
            let Some(AttributeValue::S(sk)) = item.remove(ATTR_SK) else {
                return Err(RespValue::error("ERR corrupt sorted set key"));
            };
            item.remove(ATTR_PK);
            Ok((sk, item))
        })
        .collect()
}

pub(super) fn score(
    engine: &KvEngine,
    pk: &str,
    version: u64,
    raw: &[u8],
) -> Result<Option<f64>, RespValue> {
    let member = Member::new(version, raw)?;
    let rows = load(engine, pk, std::slice::from_ref(&member))?;
    Ok(member.locate(&rows, false)?.2)
}

/// Root CAS fences the entire read-modify-write, including untouched sibling
/// fields. Rebuild all nodes and ordered index actions on every conflict.
pub(super) fn plan<'a>(
    engine: &KvEngine,
    pk: &str,
    version: u64,
    current: Option<&KeyMeta>,
    changes: impl Iterator<Item = (&'a [u8], Option<f64>)>,
) -> Result<(Vec<TransactWriteAction>, u64), RespValue> {
    // next_rev saturates. A saturated revision cannot fence a shared node.
    if current.is_some_and(|meta| meta.rev == u64::MAX) {
        return Err(RespValue::error("ERR sorted set revision overflow"));
    }
    let mut members = Vec::new();
    let mut scores = Vec::new();
    let mut counts = BTreeMap::new();
    for (raw, score) in changes {
        let member = Member::new(version, raw)?;
        *counts.entry(member.parent.clone()).or_insert(0usize) += 1;
        members.push(member);
        scores.push(score);
    }
    let mut rows = if current.is_none() {
        Rows::new()
    } else {
        load(engine, pk, &members)?
    };
    let table_id = engine.table_id();
    let mut dirty = BTreeSet::new();
    let mut actions = Vec::new();
    let mut count = 0;
    for (member, score) in members.into_iter().zip(scores) {
        let (sk, field, old) = member.locate(&rows, counts[&member.parent] > 1)?;
        if old.map(ordered_f64) == score.map(ordered_f64) {
            continue;
        }
        if let Some(prev) = old {
            let old_sk = schema::zset_score_sk(version, prev, member.raw)?;
            actions.push(TransactWriteAction::Delete {
                table_id,
                key: schema::table_key(pk, old_sk),
                condition: None,
            });
        }
        count += u64::from(old.is_none() || score.is_none());
        dirty.insert(sk.clone());
        let row = rows.entry(sk).or_default();
        if let Some(next) = score {
            row.insert(field, AttributeValue::B(next.to_be_bytes().to_vec()));
            let next_sk = schema::zset_score_sk(version, next, member.raw)?;
            actions.push(TransactWriteAction::Put {
                table_id,
                item: build_zs_item(pk, next_sk, next, member.raw.to_vec()),
                condition: None,
            });
        } else {
            row.remove(&field);
        }
    }
    for sk in dirty {
        let Some(mut item) = rows.remove(&sk) else {
            return Err(RespValue::error("ERR missing sorted set node"));
        };
        actions.push(if item.is_empty() {
            TransactWriteAction::Delete {
                table_id,
                key: schema::table_key(pk, sk),
                condition: None,
            }
        } else {
            item.insert(ATTR_PK.into(), AttributeValue::S(pk.to_owned()));
            item.insert(ATTR_SK.into(), AttributeValue::S(sk));
            TransactWriteAction::Put {
                table_id,
                item,
                condition: None,
            }
        });
    }
    Ok((actions, count))
}
