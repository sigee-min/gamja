//! One-way adoption. M was the old root. Replacing it with an untyped,
//! permanent high-water mark defeats both old attribute_not_exists writes
//! and stale root CAS operations. Only R can hold a published root now.

use super::{
    KvEngine,
    schema::{self, ATTR_PK, ATTR_SK, KeyMeta, KeyType, META_SK, WATERMARK_SK},
    storage::{MAX_TX_CONFLICT_RETRIES, WriteErr, conflict_err},
};
use crate::resp::RespValue;
use contracts::table::{
    AttributeValue, ConditionExpr, Item, KeyScalar, TableKey, TransactWriteAction,
    kv_retirement::HIGH,
};
use std::collections::{BTreeMap, HashSet};

/// Recognize a complete permanent fence, excluding pre-adoption roots in the same slot.
pub fn is_generation_watermark(item: &Item) -> bool {
    matches!(watermark(item), Ok(Some(_)))
}

// Only a complete M row can prove absence. A projection cannot distinguish
// a permanent mark from one carrying a payload or legacy metadata.
fn watermark(item: &Item) -> Result<Option<u64>, RespValue> {
    let Some(high) = schema::get_u64_attr(item, HIGH)? else {
        return Ok(None);
    };
    if item.len() != 3
        || !matches!(item.get(ATTR_PK), Some(AttributeValue::S(_)))
        || !matches!(item.get(ATTR_SK), Some(AttributeValue::S(sk)) if sk == WATERMARK_SK)
    {
        return Err(RespValue::error("ERR corrupt generation watermark"));
    }
    Ok(Some(high))
}

pub(super) struct Publication {
    pub version: u64,
    mark: Option<TransactWriteAction>,
    root: ConditionExpr,
}

impl Publication {
    pub fn fresh(&self, kind: KeyType, prev: Option<&KeyMeta>) -> KeyMeta {
        KeyMeta::fresh(kind, self.version, prev)
    }

    pub fn extra_actions(&self) -> usize {
        usize::from(self.mark.is_some())
    }

    /// The table projects the retired root preimage into its durable work queue.
    pub fn retire(self, engine: &KvEngine, pk: &str, actions: &mut Vec<TransactWriteAction>) {
        actions.extend(self.mark);
        actions.push(TransactWriteAction::Delete {
            table_id: engine.table_id(),
            key: schema::table_key(pk, META_SK),
            condition: Some(self.root),
        });
    }

    pub fn publish(
        self,
        engine: &KvEngine,
        pk: &str,
        meta: &mut KeyMeta,
        actions: &mut Vec<TransactWriteAction>,
    ) {
        debug_assert_eq!(meta.version, self.version);
        if let Some(mark) = self.mark {
            actions.push(mark);
        }
        actions.push(TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: schema::meta_item(pk.to_owned(), meta),
            condition: Some(self.root),
        });
    }
}

#[derive(Default)]
pub(super) struct GenerationSlots {
    pub root: Option<KeyMeta>,
    pub mark: Option<u64>,
}

impl KvEngine {
    /// Only the cutover may interpret M as metadata. Read the whole item even
    /// for projected commands, and never return its contents to the caller.
    /// A concurrent adopter can publish R between the initial miss and M read.
    fn cutover(&self, pk: &str, mut item: Item) -> Result<u64, RespValue> {
        for _ in 0..MAX_TX_CONFLICT_RETRIES {
            if let Some(high) = watermark(&item)? {
                return Ok(high);
            }
            let mut old = schema::parse_meta(item)?;
            let high = self.highest_retained_version(pk)?.max(old.version);
            let actions = vec![
                self.watermark_put(pk, high, schema::meta_cas_condition(Some(&old))),
                TransactWriteAction::Put {
                    table_id: self.table_id(),
                    item: schema::meta_item(pk.to_owned(), &mut old),
                    condition: Some(schema::attr_not_exists_condition()),
                },
            ];
            match self.transact_write_cond(actions) {
                Ok(()) => return Ok(high),
                Err(WriteErr::Conflict) => {
                    item = self
                        .get_item(schema::table_key(pk, WATERMARK_SK))?
                        .ok_or_else(conflict_err)?;
                }
                Err(WriteErr::Fatal(e)) => return Err(e),
            }
        }
        Err(conflict_err())
    }

    pub(super) fn root_item(
        &self,
        pk: &str,
        projection: Option<String>,
    ) -> Result<Option<Item>, RespValue> {
        let key = schema::table_key(pk, META_SK);
        if let Some(root) = self.read_item(key.clone(), projection.clone())? {
            return Ok(Some(root));
        }
        let Some(item) = self.get_item(schema::table_key(pk, WATERMARK_SK))? else {
            return Ok(None);
        };
        self.cutover(pk, item)?;
        self.read_item(key, projection)
    }

    // Bound transient legacy payloads even when every key needs adoption.
    fn read_marks(&self, keys: &[TableKey]) -> Result<BTreeMap<String, u64>, RespValue> {
        let mut marks = BTreeMap::new();
        for chunk in
            keys.chunks((crate::resp::MAX_FRAME_BYTES / contracts::table::MAX_ITEM_BYTES).max(1))
        {
            for item in self.read_batch(chunk, None)? {
                let Some(AttributeValue::S(pk)) = item.get(ATTR_PK) else {
                    return Err(RespValue::error("ERR missing partition key"));
                };
                let pk = pk.clone();
                let high = self.cutover(&pk, item)?;
                marks.insert(pk, high);
            }
        }
        Ok(marks)
    }

    pub(super) fn read_roots(
        &self,
        keys: &[TableKey],
        projection: Option<&str>,
        absent: &mut BTreeMap<String, Option<u64>>,
    ) -> Result<Vec<Item>, RespValue> {
        let mut rows = self.read_batch(keys, projection)?;
        let seen: HashSet<_> = rows
            .iter()
            .filter_map(|row| match row.get(ATTR_PK) {
                Some(AttributeValue::S(pk)) => Some(pk.as_str()),
                _ => None,
            })
            .collect();
        let missing: Vec<_> = keys
            .iter()
            .filter_map(|key| match &key.pk {
                KeyScalar::String(pk) if !seen.contains(pk.as_str()) => {
                    Some(schema::table_key(pk, WATERMARK_SK))
                }
                _ => None,
            })
            .collect();
        let marks = self.read_marks(&missing)?;
        let moved: Vec<_> = marks
            .keys()
            .map(|pk| schema::table_key(pk, META_SK))
            .collect();
        // Recheck R after observing M, including concurrent adoption.
        rows.extend(self.read_batch(&moved, projection)?);
        for key in missing {
            if let KeyScalar::String(pk) = key.pk {
                let high = marks.get(&pk).copied();
                absent.insert(pk, high);
            }
        }
        Ok(rows)
    }

    /// Collection and numeric commands mutate a live value in place. Only an
    /// absent, expired or deleted value needs a fresh generation and index.
    pub(super) fn plan_value(
        &self,
        pk: &str,
        prev: Option<&KeyMeta>,
        kind: KeyType,
    ) -> Result<(Publication, KeyMeta, bool), RespValue> {
        let now = self.now_ms();
        if let Some(current) = prev.filter(|m| m.is_live(now)) {
            if current.kind != kind {
                return Err(RespValue::error(schema::ERR_WRONGTYPE));
            }
            let mut next = current.clone();
            next.rev = KeyMeta::next_rev(prev);
            Ok((self.publication(pk, prev, false)?, next, false))
        } else {
            let plan = self.publication(pk, prev, true)?;
            let next = plan.fresh(kind, prev);
            Ok((plan, next, true))
        }
    }

    pub(super) fn publication(
        &self,
        pk: &str,
        prev: Option<&KeyMeta>,
        allocate: bool,
    ) -> Result<Publication, RespValue> {
        if let Some(m) = prev.filter(|_| !allocate) {
            return Ok(Publication {
                version: m.version,
                mark: None,
                root: schema::meta_cas_condition(prev),
            });
        }
        self.plan_publication(
            pk,
            prev,
            self.get_item(schema::table_key(pk, WATERMARK_SK))?
                .map(|item| watermark(&item)?.ok_or_else(conflict_err))
                .transpose()?,
        )
    }

    /// The transaction checks both observations. Replan if they straddle
    /// adoption or a new generation.
    pub(super) fn generation_slots<'a>(
        &self,
        order: impl Iterator<Item = &'a String>,
    ) -> Result<BTreeMap<String, GenerationSlots>, WriteErr> {
        let mut keys: Vec<_> = order
            .map(|pk| schema::table_key(pk, WATERMARK_SK))
            .collect();
        let mut slots = BTreeMap::<String, GenerationSlots>::new();
        for (pk, high) in self.read_marks(&keys).map_err(WriteErr::Fatal)? {
            slots.entry(pk).or_default().mark = Some(high);
        }
        for key in &mut keys {
            key.sk = Some(KeyScalar::String(META_SK.into()));
        }
        let cols = format!("{ATTR_PK},{}", super::storage::fence_columns());
        for item in self
            .read_batch(&keys, Some(&cols))
            .map_err(WriteErr::Fatal)?
        {
            let (pk, root) = super::multi_get::parse_batch_meta(item).map_err(WriteErr::Fatal)?;
            let slot = slots.entry(pk).or_default();
            if slot.mark.is_none_or(|high| high < root.version) {
                return Err(WriteErr::Conflict);
            }
            slot.root = Some(root);
        }
        Ok(slots)
    }

    pub(super) fn plan_replacements(
        &self,
        order: &[String],
    ) -> Result<BTreeMap<String, (Publication, KeyMeta)>, WriteErr> {
        let mut slots = self.generation_slots(order.iter())?;
        let mut plans = BTreeMap::new();
        for pk in order {
            let GenerationSlots { root, mark } = slots.remove(pk).unwrap_or_default();
            let prev = root.as_ref();
            let publication = self
                .plan_publication(pk, prev, mark)
                .map_err(WriteErr::Fatal)?;
            let meta = publication.fresh(KeyType::String, prev);
            plans.insert(pk.clone(), (publication, meta));
        }
        Ok(plans)
    }

    fn plan_publication(
        &self,
        pk: &str,
        prev: Option<&KeyMeta>,
        observed: Option<u64>,
    ) -> Result<Publication, RespValue> {
        let root = schema::meta_cas_condition(prev);
        let (highest, condition) = match observed {
            Some(high) => {
                if prev.is_some_and(|m| m.version > high) {
                    return Err(RespValue::error("ERR inconsistent generation watermark"));
                }
                (
                    high,
                    ConditionExpr {
                        expression: format!("{HIGH} = :high"),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([(
                            ":high".into(),
                            AttributeValue::N(high.to_string()),
                        )]),
                    },
                )
            }
            None => {
                // If an old writer raced an absent observation, the M absence
                // guard fails, forcing a fresh command plan.
                let max = self
                    .highest_retained_version(pk)?
                    .max(prev.map_or(0, |m| m.version));
                (max, schema::attr_not_exists_condition())
            }
        };
        let high = highest
            .checked_add(1)
            .ok_or_else(|| RespValue::error("ERR generation overflow"))?;
        let mark = self.watermark_put(pk, high, condition);
        Ok(Publication {
            version: high,
            mark: Some(mark),
            root,
        })
    }

    fn watermark_put(&self, pk: &str, high: u64, condition: ConditionExpr) -> TransactWriteAction {
        TransactWriteAction::Put {
            table_id: self.table_id(),
            item: Item::from([
                (ATTR_PK.into(), AttributeValue::S(pk.into())),
                (ATTR_SK.into(), AttributeValue::S(WATERMARK_SK.into())),
                (HIGH.into(), AttributeValue::N(high.to_string())),
            ]),
            condition: Some(condition),
        }
    }
}
