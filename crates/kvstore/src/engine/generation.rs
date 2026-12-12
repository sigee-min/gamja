//! One-way adoption. M was the old root. Replacing it with an untyped,
//! permanent high-water mark defeats both old attribute_not_exists writes
//! and stale root CAS operations. Only R can hold a published root now.

use super::{
    KvEngine,
    schema::{self, ATTR_PK, ATTR_SK, KeyMeta, KeyType, META_SK, WATERMARK_SK},
    storage::{RetiredBound, WriteErr},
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
            adopting: false,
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
        // An in-place adoption keeps the existing child namespace. The
        // permanent mark may already cover a higher retained generation.
        debug_assert!(
            meta.version == self.version || (self.mark.is_some() && meta.version < self.version)
        );
        if let Some(mark) = self.mark {
            actions.push(mark);
        }
        meta.adopting = false;
        actions.push(TransactWriteAction::Put {
            table_id: engine.table_id(),
            item: schema::meta_item(pk.to_owned(), meta),
            condition: Some(self.root),
        });
    }
}

fn adoption_columns(projection: Option<&str>) -> Option<String> {
    projection.map(|cols| format!("{cols},{ATTR_SK},{HIGH}"))
}

#[derive(Default)]
pub(super) struct GenerationSlots {
    pub root: Option<KeyMeta>,
    pub mark: Option<Item>,
}

impl KvEngine {
    pub(super) fn root_item(
        &self,
        pk: &str,
        projection: Option<String>,
    ) -> Result<Option<Item>, RespValue> {
        let key = schema::table_key(pk, META_SK);
        if let Some(root) = self.read_item(key.clone(), projection.clone())? {
            return Ok(Some(root));
        }
        let old = self.read_item(
            schema::table_key(pk, WATERMARK_SK),
            adoption_columns(projection.as_deref()),
        )?;
        if old.as_ref().is_some_and(|m| m.contains_key(HIGH)) {
            // Adoption may have moved a live root between these two reads.
            return self.read_item(key, projection);
        }
        Ok(old)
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
        for row in self.read_batch(&missing, adoption_columns(projection).as_deref())? {
            if row.contains_key(HIGH) {
                if let Some(AttributeValue::S(pk)) = row.get(ATTR_PK) {
                    moved.push(schema::table_key(pk, META_SK));
                }
            } else {
                rows.push(row);
            }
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
        if let Some(m) = prev.filter(|m| !allocate && !m.adopting) {
            return Ok(Publication {
                version: m.version,
                mark: None,
                root: schema::meta_cas_condition(prev),
            });
        }
        self.plan_publication(pk, prev, allocate, self.read_mark(pk, prev)?)
    }

    fn read_mark(&self, pk: &str, prev: Option<&KeyMeta>) -> Result<Option<Item>, RespValue> {
        if prev.is_some_and(|m| m.adopting) {
            Ok(None)
        } else {
            self.get_item(schema::table_key(pk, WATERMARK_SK))
        }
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
        for mut item in self
            .read_batch(&keys, Some(&cols))
            .map_err(WriteErr::Fatal)?
        {
            let Some(AttributeValue::S(pk)) = item.remove(ATTR_PK) else {
                return Err(WriteErr::Fatal(RespValue::error(
                    "ERR missing partition key",
                )));
            };
            let slot = slots.entry(pk).or_default();
            if item.contains_key(HIGH) {
                slot.mark = Some(item);
            } else {
                let meta = schema::parse_meta(item).map_err(WriteErr::Fatal)?;
                if slot.root.replace(meta).is_some() {
                    return Err(WriteErr::Conflict);
                }
            }
        }
        for slot in slots.values() {
            if let Some(root) = &slot.root {
                if root.adopting != slot.mark.is_none() {
                    return Err(WriteErr::Conflict);
                }
                if let Some(item) = &slot.mark {
                    let high = schema::get_u64_attr(item, HIGH).map_err(WriteErr::Fatal)?;
                    if high.is_some_and(|n| n < root.version) {
                        return Err(WriteErr::Conflict);
                    }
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
        let old = prev.filter(|m| m.adopting);
        let root = schema::meta_cas_condition(prev.filter(|m| !m.adopting));
        let (highest, condition) = match observed {
            Some(item) if old.is_none() && item.contains_key(HIGH) => {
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
            _ => {
                // If an old writer raced an absent observation, the M absence
                // guard fails, forcing a fresh command plan.
                let max = self
                    .highest_retained_version(pk)?
                    .max(prev.map_or(0, |m| m.version));
                (max, schema::meta_cas_condition(old))
            }
        };
        let high = highest
            .checked_add(u64::from(allocate))
            .ok_or_else(|| RespValue::error("ERR generation overflow"))?;
        let mark = TransactWriteAction::Put {
            table_id: self.table_id(),
            item: Item::from([
                (ATTR_PK.into(), AttributeValue::S(pk.into())),
                (ATTR_SK.into(), AttributeValue::S(WATERMARK_SK.into())),
                (HIGH.into(), AttributeValue::N(high.to_string())),
            ]),
            condition: Some(condition),
        };
        Ok(Publication {
            version: high,
            mark: Some(mark),
            root,
        })
    }

    // Preserve the last evidence of a pre-cutover orphan before cleanup.
    pub(super) fn fence_reclamation(
        &self,
        pk: &str,
        prev: Option<&KeyMeta>,
        live_version: Option<u64>,
    ) -> Result<Option<RetiredBound>, RespValue> {
        if let Some(version) = live_version.filter(|_| prev.is_some_and(|m| !m.adopting)) {
            return Ok(Some(RetiredBound::StrictlyBefore(version)));
        }
        let plan = self.plan_publication(pk, prev, false, self.read_mark(pk, prev)?)?;
        let bound =
            live_version.map_or_else(|| plan.retirement_bound(), RetiredBound::StrictlyBefore);
        if plan.mark.is_none() || (prev.is_none() && plan.version == 0) {
            return Ok(Some(bound));
        }
        let mut actions = Vec::new();
        if let Some(mut meta) = prev.cloned() {
            plan.publish(self, pk, &mut meta, &mut actions);
        } else {
            actions.extend(plan.mark);
            actions.push(TransactWriteAction::ConditionCheck {
                table_id: self.table_id(),
                key: schema::table_key(pk, META_SK),
                condition: plan.root,
            });
        }
        match self.transact_write_cond(actions) {
            Ok(()) => Ok(Some(bound)),
            Err(WriteErr::Conflict) => Ok(None),
            Err(WriteErr::Fatal(e)) => Err(e),
        }
    }
}
