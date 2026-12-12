//! Batched key metadata decoding and bounded MGET/HMGET replies.

use bytes::Bytes;
use contracts::table::{AttributeValue, Item, TableKey};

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

impl ReplyBudget {
    /// Remember the first output slot even for misses. Only the current
    /// bounded batch needs scratch values, and duplicates share Bytes.
    pub(super) fn multi_get(
        mut self,
        engine: &KvEngine,
        mut rest: &[Bytes],
        key: impl Fn(&Bytes) -> Result<(String, TableKey), RespValue>,
        decode: impl Fn(Item) -> Result<Option<(String, Bytes)>, RespValue>,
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
                let rows = match engine.batch_get_chunked(&keys) {
                    Ok(rows) => rows,
                    Err(e) => return e,
                };
                for row in rows {
                    match decode(row) {
                        Ok(Some((id, value))) => {
                            values.insert(id, value);
                        }
                        Ok(None) => {}
                        Err(e) => return e,
                    }
                }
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
