//! Each hash field or set member owns exactly one row. ZREM also owns a score index.
use bytes::Bytes;
use contracts::table::{AttributeValue, TransactWriteAction};

use super::{
    KvEngine,
    schema::{self, ATTR_SK, ERR_WRONGTYPE, KeyMeta, KeyType, Keyspace},
    storage::TxStep,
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
        let (pk, unique) = super::prepare_operands(ks, args, cmd, noun, schema::check_field_len)?;
        let key = &args[0];

        engine.retry_tx(|| {
            let meta = engine.get_fence(&pk)?;
            let Some(prev) = meta.filter(|m| m.is_live(engine.now_ms())) else {
                return Ok(TxStep::Done(0));
            };
            if prev.kind != kind {
                return Err(RespValue::error(ERR_WRONGTYPE).into());
            }
            let mut keys = Vec::with_capacity(unique.len());
            for operand in &unique {
                keys.push(schema::table_key(&pk, encode(prev.version, operand)?));
            }
            let existing = engine.batch_get_field_keys(&keys)?;
            if existing.is_empty() {
                return Ok(if engine.collection_unchanged(&pk, Some(&prev))? {
                    TxStep::Done(0)
                } else {
                    TxStep::Retry
                });
            }

            let removed = existing.len();
            let Some(remaining) = engine.checked_remove_len(&pk, &prev, removed as u64)? else {
                return Ok(TxStep::Retry);
            };
            let mut actions = Vec::with_capacity(removed + 2);
            for mut item in existing {
                let Some(AttributeValue::S(sk)) = item.remove(ATTR_SK) else {
                    return Err(RespValue::error("ERR missing collection sort key").into());
                };
                actions.push(TransactWriteAction::Delete {
                    table_id: engine.table_id(),
                    key: schema::table_key(&pk, sk),
                    condition: None,
                });
            }
            let mut next = prev.clone();
            next.len = remaining;
            next.rev = KeyMeta::next_rev(Some(&prev));
            engine
                .publication(&pk, Some(&prev), false)?
                .finish_collection_removal(engine, ks, key, &pk, &mut next, &mut actions)?;
            Ok(TxStep::Commit(actions, removed as i64))
        })
    }
}
