//! One-way adoption. M was the old root. Replacing it with an untyped,
//! permanent high-water mark defeats both old attribute_not_exists writes
//! and stale root CAS operations. Only R can hold a published root now.

use super::{
    KvEngine,
    schema::{self, ATTR_PK, ATTR_SK, KeyMeta, KeyType, META_SK, WATERMARK_SK},
    storage::{MAX_TX_CONFLICT_RETRIES, RetiredBound, WriteErr, conflict_err},
};
use crate::resp::RespValue;
use contracts::table::{
    AttributeValue, ConditionExpr, Item, KeyScalar, TableKey, TransactWriteAction,
};
use std::collections::{BTreeMap, HashSet};

const HIGH: &str = "high";

/// Recognize a complete permanent fence, excluding pre-adoption roots in the same slot.
pub fn is_generation_watermark(item: &Item) -> bool {
    item.len() == 3
        && matches!(item.get(ATTR_PK), Some(AttributeValue::S(_)))
        && matches!(item.get(ATTR_SK), Some(AttributeValue::S(sk)) if sk == WATERMARK_SK)
        && matches!(schema::get_u64_attr(item, HIGH), Ok(Some(_)))
}

pub(super) struct Publication {
    pub version: u64,
    mark: Option<TransactWriteAction>,
    root: ConditionExpr,
}

impl Publication {
    pub fn fresh(&self, kind: KeyType, prev: Option<&KeyMeta>) -> KeyMeta {
        KeyMeta {
            kind,
            version: self.version,
            rev: KeyMeta::next_rev(prev),
            incarnation: u128::from(self.version),
            exp_ms: None,
            val: None,
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    pub(super) fn retirement_bound(&self) -> RetiredBound {
        RetiredBound::UpTo(self.version)
    }

    pub fn extra_actions(&self) -> usize {
        usize::from(self.mark.is_some())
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
    pub mark: Option<Item>,
}

impl KvEngine {
    /// Only the cutover may interpret M as metadata. Read the whole item even
    /// for projected commands, and never return its contents to the caller.
    /// A concurrent adopter can publish R between the initial miss and M read.
    /// Returns whether M was present and R must be read again.
    fn cutover(&self, pk: &str) -> Result<bool, RespValue> {
        for _ in 0..MAX_TX_CONFLICT_RETRIES {
            let Some(item) = self.get_item(schema::table_key(pk, WATERMARK_SK))? else {
                return Ok(false);
            };
            if is_generation_watermark(&item) {
                return Ok(true);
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
                Ok(()) => return Ok(true),
                Err(WriteErr::Conflict) => continue,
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
        if !self.cutover(pk)? {
            return Ok(None);
        }
        self.read_item(key, projection)
    }

    pub(super) fn read_roots(
        &self,
        keys: &[TableKey],
        projection: Option<&str>,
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
        let mut moved = Vec::new();
        // Probe only the missing keys. Fetch full payloads one at a time
        // during cutover, then load the published roots in a single batch.
        let probe = format!("{ATTR_PK},{HIGH}");
        for row in self.read_batch(&missing, Some(&probe))? {
            let Some(AttributeValue::S(pk)) = row.get(ATTR_PK) else {
                return Err(RespValue::error("ERR missing partition key"));
            };
            if !row.contains_key(HIGH) && !self.cutover(pk)? {
                continue;
            }
            moved.push(schema::table_key(pk, META_SK));
        }
        rows.extend(self.read_batch(&moved, projection)?);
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
            allocate,
            self.get_item(schema::table_key(pk, WATERMARK_SK))?,
        )
    }

    /// DEL and MSET read both slots in one bounded batch. Retry split
    /// observations that straddle adoption or a concurrent publication.
    pub(super) fn generation_slots<'a>(
        &self,
        order: impl Iterator<Item = &'a String>,
    ) -> Result<BTreeMap<String, GenerationSlots>, WriteErr> {
        let keys: Vec<_> = order
            .flat_map(|pk| [META_SK, WATERMARK_SK].map(|sk| schema::table_key(pk, sk)))
            .collect();
        let cols = format!(
            "{ATTR_PK},{ATTR_SK},{HIGH},{}",
            super::storage::fence_columns()
        );
        let mut slots = BTreeMap::<String, GenerationSlots>::new();
        let mut migrated = false;
        for mut item in self
            .read_batch(&keys, Some(&cols))
            .map_err(WriteErr::Fatal)?
        {
            let Some(AttributeValue::S(pk)) = item.remove(ATTR_PK) else {
                return Err(WriteErr::Fatal(RespValue::error(
                    "ERR missing partition key",
                )));
            };
            match item.get(ATTR_SK) {
                Some(AttributeValue::S(sk)) if sk == WATERMARK_SK => {
                    if item.contains_key(HIGH) {
                        slots.entry(pk).or_default().mark = Some(item);
                    } else {
                        self.cutover(&pk).map_err(WriteErr::Fatal)?;
                        migrated = true;
                    }
                }
                Some(AttributeValue::S(sk)) if sk == META_SK => {
                    slots.entry(pk).or_default().root =
                        Some(schema::parse_meta(item).map_err(WriteErr::Fatal)?);
                }
                _ => {
                    return Err(WriteErr::Fatal(RespValue::error(
                        "ERR invalid generation slot",
                    )));
                }
            }
        }
        // Replan the entire command against the newly published roots.
        if migrated {
            return Err(WriteErr::Conflict);
        }
        for slot in slots.values() {
            if let Some(root) = &slot.root {
                let item = slot.mark.as_ref().ok_or(WriteErr::Conflict)?;
                let high = schema::get_u64_attr(item, HIGH).map_err(WriteErr::Fatal)?;
                if high.is_none_or(|n| n < root.version) {
                    return Err(WriteErr::Conflict);
                }
            }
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
                .plan_publication(pk, prev, true, mark)
                .map_err(WriteErr::Fatal)?;
            let meta = publication.fresh(KeyType::String, prev);
            plans.insert(pk.clone(), (publication, meta));
        }
        Ok(plans)
    }

    /// Without allocation, version is the inclusive retirement bound, even
    /// if a previous in-place adoption kept an older live root.
    pub(super) fn plan_publication(
        &self,
        pk: &str,
        prev: Option<&KeyMeta>,
        allocate: bool,
        observed: Option<Item>,
    ) -> Result<Publication, RespValue> {
        let root = schema::meta_cas_condition(prev);
        let (highest, condition) = match observed {
            Some(item) => {
                let high = schema::get_u64_attr(&item, HIGH)?
                    .ok_or_else(|| RespValue::error("ERR missing watermark"))?;
                if prev.is_some_and(|m| m.version > high) {
                    return Err(RespValue::error("ERR inconsistent generation watermark"));
                }
                if !allocate {
                    return Ok(Publication {
                        version: high,
                        mark: None,
                        root,
                    });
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
            .checked_add(u64::from(allocate))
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

    // Preserve the last evidence of a pre-cutover orphan before cleanup.
    pub(super) fn fence_reclamation(
        &self,
        pk: &str,
        prev: Option<&KeyMeta>,
        live_version: Option<u64>,
    ) -> Result<Option<RetiredBound>, RespValue> {
        if let Some(version) = live_version {
            return Ok(Some(RetiredBound::StrictlyBefore(version)));
        }
        let plan = self.plan_publication(
            pk,
            prev,
            false,
            self.get_item(schema::table_key(pk, WATERMARK_SK))?,
        )?;
        let bound = plan.retirement_bound();
        if plan.mark.is_none() || (prev.is_none() && plan.version == 0) {
            return Ok(Some(bound));
        }
        let mut actions = Vec::new();
        actions.extend(plan.mark);
        actions.push(TransactWriteAction::ConditionCheck {
            table_id: self.table_id(),
            key: schema::table_key(pk, META_SK),
            condition: plan.root,
        });
        match self.transact_write_cond(actions) {
            Ok(()) => Ok(Some(bound)),
            Err(WriteErr::Conflict) => Ok(None),
            Err(WriteErr::Fatal(e)) => Err(e),
        }
    }
}
