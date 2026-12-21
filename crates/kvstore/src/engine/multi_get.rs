//! Batched key metadata decoding and bounded MGET/HMGET replies.

use bytes::Bytes;
use contracts::table::{AttributeValue, Item, TableKey};
use std::collections::BTreeMap;

use super::{
    KvEngine, ReplyBudget, aggregate_header_len,
    schema::{self, ATTR_PK, KeyMeta},
};
use crate::resp::RespValue;

pub(super) fn parse_batch_meta(mut item: Item) -> Result<(String, KeyMeta), RespValue> {
    let Some(AttributeValue::S(pk)) = item.remove(ATTR_PK) else {
        return Err(RespValue::error(
            "ERR corrupt key metadata: invalid partition key",
        ));
    };
    Ok((pk, schema::parse_meta(item)?))
}

/// Optimistic command snapshot. Each first observation precedes the start
/// of validation. Matching revisions prove a common cut at that instant,
/// including across shards and retries. A missing R also needs its permanent
/// M fence to exclude create/delete ABA between the two observations.
#[derive(Default)]
pub(super) struct RootView {
    pub roots: BTreeMap<String, KeyMeta>,
    absent: BTreeMap<String, Option<u64>>,
}

impl RootView {
    pub fn collect(
        &mut self,
        engine: &KvEngine,
        keys: &[TableKey],
        string_time: Option<u64>,
    ) -> Result<Vec<(String, Bytes)>, RespValue> {
        let projection = string_time
            .is_none()
            .then(|| format!("{ATTR_PK},{}", super::storage::fence_columns()));
        let rows = engine.read_roots(keys, projection.as_deref(), &mut self.absent)?;
        let mut values = Vec::new();
        for item in rows {
            let (pk, mut meta) = parse_batch_meta(item)?;
            self.absent.remove(&pk);
            let payload = meta.val.take();
            if let Some(now) = string_time
                && meta.is_live(now)
                && meta.kind == schema::KeyType::String
            {
                let val = super::string::string_payload(payload)?;
                values.push((pk.clone(), Bytes::from(val)));
            }
            self.roots.insert(pk, meta);
        }
        Ok(values)
    }

    pub fn validate(&self, engine: &KvEngine) -> Result<(), RespValue> {
        if self.roots.len() + self.absent.len() <= 1 {
            return Ok(());
        }
        let keys: Vec<_> = self
            .roots
            .keys()
            .chain(self.absent.keys())
            .map(|pk| schema::table_key(pk, schema::META_SK))
            .collect();
        for chunk in keys.chunks(contracts::table::MAX_BATCH_GET_ITEMS) {
            let mut check = Self::default();
            check.collect(engine, chunk, None)?;
            for (pk, current) in check.roots {
                if !self
                    .roots
                    .get(&pk)
                    .is_some_and(|old| old.same_fence(&current))
                {
                    return Err(super::storage::conflict_err());
                }
            }
            for (pk, mark) in check.absent {
                if self.absent.get(&pk) != Some(&mark) {
                    return Err(super::storage::conflict_err());
                }
            }
        }
        Ok(())
    }
}

impl ReplyBudget {
    /// Remember the first output slot even for misses. Only the current
    /// bounded batch needs scratch values, and duplicates share Bytes.
    pub(super) fn multi_get(
        mut self,
        mut read: impl FnMut(&[TableKey]) -> Result<Vec<(String, Bytes)>, RespValue>,
        mut rest: &[Bytes],
        key: impl Fn(&Bytes) -> Result<(String, TableKey), RespValue>,
    ) -> RespValue {
        use std::collections::{HashMap, hash_map::Entry};
        let mut first = HashMap::new();
        let mut out: Vec<RespValue> = Vec::new();
        if let Err(e) = self.charge(aggregate_header_len(rest.len()), &[]) {
            return e;
        }
        while let Some(chunk) = self.next_batch(&mut rest) {
            let mut keys = Vec::new();
            let mut ids = Vec::new();
            for (offset, raw) in chunk.iter().enumerate() {
                if let Entry::Vacant(slot) = first.entry(raw) {
                    let (id, lookup) = match key(raw) {
                        Ok(pair) => pair,
                        Err(e) => return e,
                    };
                    slot.insert(out.len() + offset);
                    ids.push(id);
                    keys.push(lookup);
                }
            }
            let mut values = HashMap::new();
            if !keys.is_empty() {
                let rows = match read(&keys) {
                    Ok(rows) => rows,
                    Err(e) => return e,
                };
                values.extend(rows);
            }
            let mut ids = ids.into_iter();
            for raw in chunk {
                let value = match out.get(first[raw]) {
                    Some(previous) => previous.clone(),
                    None => ids
                        .next()
                        .and_then(|id| values.remove(&id))
                        .map_or(RespValue::Null, RespValue::BulkString),
                };
                if let Err(e) = self.push(&mut out, value) {
                    return e;
                }
            }
        }
        RespValue::Array(out)
    }
}
