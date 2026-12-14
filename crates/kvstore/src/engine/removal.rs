//! Each hash field or set member owns exactly one row. ZREM also owns a score index.
use std::collections::HashSet;

use bytes::Bytes;
use contracts::table::{AttributeValue, TransactWriteAction};

use super::{
    KvEngine, arity_err,
    schema::{self, ATTR_SK, ERR_WRONGTYPE, KeyMeta, KeyType, Keyspace, MAX_CMD_KEYS},
    storage::{MAX_TX_CONFLICT_RETRIES, WriteErr, conflict_err},
};
use crate::resp::RespValue;

type Encode = fn(u64, &[u8]) -> Result<String, RespValue>;
pub(super) struct Removal(&'static str, &'static str, KeyType, Encode);

pub(super) const HDEL: Removal = Removal("HDEL", "fields", KeyType::Hash, schema::hash_sk);
pub(super) const SREM: Removal = Removal("SREM", "members", KeyType::Set, schema::set_sk);

impl Removal {
    pub(super) fn remove(self, engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> RespValue {
        self.apply(engine, ks, args)
            .map_or_else(std::convert::identity, RespValue::integer)
    }

    fn apply(self, engine: &KvEngine, ks: &Keyspace, args: &[Bytes]) -> Result<i64, RespValue> {
        let Self(cmd, noun, kind, encode) = self;
        if args.len() < 2 {
            return Err(arity_err(cmd));
        }
        let (key, operands) = (&args[0], &args[1..]);
        if operands.len() > MAX_CMD_KEYS {
            return Err(RespValue::error(format!(
                "ERR too many {noun} (max {MAX_CMD_KEYS})"
            )));
        }
        let pk = schema::data_pk(ks, key)?;
        let mut seen = HashSet::with_capacity(operands.len());
        let mut unique = Vec::with_capacity(operands.len());
        for operand in operands {
            schema::check_field_len(operand)?;
            if seen.insert(operand) {
                unique.push(operand);
            }
        }

        for _ in 0..MAX_TX_CONFLICT_RETRIES {
            let meta = engine.get_collection_meta(&pk)?;
            let Some(prev) = meta.filter(|m| m.is_live(engine.now_ms())) else {
                return Ok(0);
            };
            if prev.kind != kind {
                return Err(RespValue::error(ERR_WRONGTYPE));
            }
            let mut keys = Vec::with_capacity(unique.len());
            for operand in &unique {
                keys.push(schema::table_key(&pk, encode(prev.version, operand)?));
            }
            let existing = engine.batch_get_field_keys(&keys)?;
            if existing.is_empty() {
                if !engine.collection_unchanged(&pk, Some(&prev))? {
                    continue;
                }
                return Ok(0);
            }

            let removed = existing.len();
            let delete = |key| TransactWriteAction::Delete {
                table_id: engine.table_id(),
                key,
                condition: None,
            };
            let mut actions = Vec::with_capacity(removed + 2);
            for mut item in existing {
                let Some(AttributeValue::S(sk)) = item.remove(ATTR_SK) else {
                    return Err(RespValue::error("ERR missing collection sort key"));
                };
                actions.push(delete(schema::table_key(&pk, sk)));
            }
            let publication = engine.publication(&pk, Some(&prev), false)?;
            if prev.len <= removed as u64 {
                publication.retire(engine, &pk, &mut actions);
                actions.push(delete(schema::key_index_key(ks, key)?));
            } else {
                let mut next = prev.clone();
                next.len -= removed as u64;
                next.rev = KeyMeta::next_rev(Some(&prev));
                publication.publish(engine, &pk, &mut next, &mut actions);
            }
            match engine.transact_write_cond(actions) {
                Ok(()) => return Ok(removed as i64),
                Err(WriteErr::Conflict) => continue,
                Err(WriteErr::Fatal(e)) => return Err(e),
            }
        }
        Err(conflict_err())
    }
}
