//! Schema definition, incremental bounded document upsert/removal,
//! and posting maintenance for [`PayloadIndex`].

#![forbid(unsafe_code)]

use std::{cmp::Ordering, collections::HashMap, sync::Arc};

use super::super::{PayloadFieldType, PayloadValue};
use super::{FieldIndex, OrderedNumeric, PayloadIndex};
use crate::{Error, Result};

struct PreflightDelta {
    removed_postings: usize,
    added_postings: usize,
    removed_fields: Vec<usize>,
    updates: Vec<FieldUpdate>,
}

#[derive(Default)]
struct FieldUpdate {
    old_index: Option<usize>,
    change: FieldChange,
}

#[derive(Default)]
enum FieldChange {
    #[default]
    Unchanged,
    Replace,
    Tags(TagSetDiff),
}

/// Positions in the validated, sorted unique tag slices. Keeping positions rather
/// than owned keys lets the plan survive moving the old document out of the index.
#[derive(Default)]
struct TagSetDiff {
    removed: Vec<usize>,
    added: Vec<usize>,
}

impl TagSetDiff {
    fn between(old: &[String], new: &[String]) -> Self {
        let mut diff = Self::default();
        let (mut i, mut j) = (0, 0);
        while i < old.len() && j < new.len() {
            match old[i].as_str().cmp(new[j].as_str()) {
                Ordering::Less => {
                    diff.removed.push(i);
                    i += 1;
                }
                Ordering::Greater => {
                    diff.added.push(j);
                    j += 1;
                }
                Ordering::Equal => {
                    i += 1;
                    j += 1;
                }
            }
        }
        diff.removed.extend(i..old.len());
        diff.added.extend(j..new.len());
        diff
    }
}

impl PayloadIndex {
    /// Registers an indexed payload field of `field_type`.
    pub fn define_field(
        &mut self,
        name: impl Into<String>,
        field_type: PayloadFieldType,
    ) -> Result<()> {
        let name = name.into();
        if name.is_empty() || name.len() > self.limits.max_value_bytes {
            return Err(Error::InvalidArgument(
                "payload field name must be non-empty and within byte bounds".into(),
            ));
        }
        if let Some(existing) = self.fields.get(name.as_str()) {
            if existing.field_type() != field_type {
                return Err(Error::InvalidArgument(
                    "payload field already defined with different type".into(),
                ));
            }
            return Ok(());
        }
        if self.fields.len() >= self.limits.max_fields {
            return Err(Error::ResourceExhausted(
                "payload field limit reached".into(),
            ));
        }
        self.fields
            .insert(Arc::<str>::from(name), FieldIndex::new(field_type));
        Ok(())
    }

    /// Inserts or incrementally updates all indexed payload attributes for `doc_id`.
    pub fn upsert_doc(&mut self, doc_id: u32, attrs: &[(&str, PayloadValue)]) -> Result<()> {
        let mut positions = HashMap::with_capacity(attrs.len());
        let (validated, new_fields) = self.validate_attrs(attrs, &mut positions)?;
        let delta = self.preflight_bounds(doc_id, &validated, &positions, new_fields)?;

        let old_attrs = self.doc_values.remove(&doc_id).unwrap_or_default();
        let stored_attrs = self.apply_incremental_diff(doc_id, &old_attrs, validated, &delta)?;

        self.live_docs.insert(doc_id);
        self.doc_values.insert(doc_id, stored_attrs);
        self.total_postings = self
            .total_postings
            .saturating_sub(delta.removed_postings)
            .saturating_add(delta.added_postings);
        Ok(())
    }

    /// Removes `doc_id` from all payload inverted lists and live-document tracking.
    pub fn remove_doc(&mut self, doc_id: u32) -> bool {
        if !self.live_docs.remove(doc_id) {
            return false;
        }
        if let Some(old_attrs) = self.doc_values.remove(&doc_id) {
            let mut removed = 0usize;
            for (field_name, val) in old_attrs {
                if let Some(fidx) = self.fields.get_mut(field_name.as_ref()) {
                    removed += remove_field_posting(fidx, doc_id, &val);
                }
            }
            self.total_postings = self.total_postings.saturating_sub(removed);
        }
        true
    }

    fn validate_attrs<'a>(
        &self,
        attrs: &[(&'a str, PayloadValue)],
        positions: &mut HashMap<&'a str, usize>,
    ) -> Result<(Vec<(&'a str, PayloadValue)>, usize)> {
        let mut validated = Vec::with_capacity(attrs.len());
        let mut new_fields = 0usize;

        for (field_name, value) in attrs {
            if field_name.is_empty() || field_name.len() > self.limits.max_value_bytes {
                return Err(Error::InvalidArgument(
                    "payload field name must be non-empty and within byte bounds".into(),
                ));
            }
            let ftype = value.field_type();
            if positions.insert(*field_name, validated.len()).is_some() {
                return Err(Error::InvalidArgument(
                    "duplicate payload field in upsert_doc".into(),
                ));
            }
            let existing = self.fields.get(*field_name);
            if existing.is_some_and(|f| f.field_type() != ftype) {
                return Err(Error::InvalidArgument(
                    "payload value type mismatch against field schema".into(),
                ));
            }
            new_fields += usize::from(existing.is_none());
            let clean_val = match value {
                PayloadValue::Keyword(s) => {
                    if s.len() > self.limits.max_value_bytes {
                        return Err(Error::InvalidArgument(
                            "keyword payload value exceeds byte bound".into(),
                        ));
                    }
                    PayloadValue::Keyword(s.clone())
                }
                PayloadValue::Int(i) => PayloadValue::Float(OrderedNumeric::new(*i as f64)?.0),
                PayloadValue::Float(n) => PayloadValue::Float(OrderedNumeric::new(*n)?.0),
                PayloadValue::Bool(b) => PayloadValue::Bool(*b),
                PayloadValue::TagSet(tags) => {
                    if tags.len() > self.limits.max_tags_per_doc {
                        return Err(Error::InvalidArgument(
                            "tag set exceeds max_tags_per_doc bound".into(),
                        ));
                    }
                    let mut unique = Vec::with_capacity(tags.len());
                    for tag in tags {
                        if tag.len() > self.limits.max_value_bytes {
                            return Err(Error::InvalidArgument(
                                "payload tag exceeds byte bound".into(),
                            ));
                        }
                        unique.push(tag.as_str());
                    }
                    unique.sort_unstable();
                    unique.dedup();
                    PayloadValue::TagSet(unique.into_iter().map(str::to_owned).collect())
                }
            };
            validated.push((*field_name, clean_val));
        }
        Ok((validated, new_fields))
    }

    fn preflight_bounds(
        &self,
        doc_id: u32,
        validated: &[(&str, PayloadValue)],
        positions: &HashMap<&str, usize>,
        new_fields: usize,
    ) -> Result<PreflightDelta> {
        if !self.live_docs.contains(doc_id) && self.live_docs.len() >= self.limits.max_docs {
            return Err(Error::ResourceExhausted(
                "payload index max_docs limit reached".into(),
            ));
        }
        if self.fields.len().saturating_add(new_fields) > self.limits.max_fields {
            return Err(Error::ResourceExhausted(
                "payload field limit reached".into(),
            ));
        }

        let old_attrs = self.doc_values.get(&doc_id).map_or(&[][..], Vec::as_slice);
        let (mut removed_postings, mut added_postings) = (0usize, 0usize);
        let mut removed_fields = Vec::new();
        let mut updates = Vec::with_capacity(validated.len());
        updates.resize_with(validated.len(), FieldUpdate::default);

        for (i, (old_field, old_val)) in old_attrs.iter().enumerate() {
            if let Some(&new_idx) = positions.get(old_field.as_ref()) {
                updates[new_idx].old_index = Some(i);
            } else {
                removed_postings += posting_len(old_val);
                removed_fields.push(i);
            }
        }
        for ((field_name, new_val), update) in validated.iter().zip(&mut updates) {
            let old_val = update.old_index.map(|i| &old_attrs[i].1);
            let fidx = self.fields.get(*field_name);
            let (change, rem, add, retired_terms, new_terms) =
                plan_field_change(fidx, old_val, new_val);
            removed_postings += rem;
            added_postings += add;
            let projected_terms = fidx
                .map_or(0, FieldIndex::term_count)
                .saturating_sub(retired_terms)
                .saturating_add(new_terms);
            if projected_terms > self.limits.max_terms_per_field {
                return Err(Error::ResourceExhausted(
                    "payload max_terms_per_field limit reached".into(),
                ));
            }
            update.change = change;
        }

        let projected = self
            .total_postings
            .saturating_sub(removed_postings)
            .checked_add(added_postings)
            .ok_or_else(|| Error::ResourceExhausted("payload total_postings overflow".into()))?;
        if projected > self.limits.max_total_postings {
            return Err(Error::ResourceExhausted(
                "payload max_total_postings limit reached".into(),
            ));
        }
        Ok(PreflightDelta {
            removed_postings,
            added_postings,
            removed_fields,
            updates,
        })
    }

    fn apply_incremental_diff(
        &mut self,
        doc_id: u32,
        old_attrs: &[(Arc<str>, PayloadValue)],
        validated: Vec<(&str, PayloadValue)>,
        delta: &PreflightDelta,
    ) -> Result<Vec<(Arc<str>, PayloadValue)>> {
        for &i in &delta.removed_fields {
            let (old_field, old_val) = &old_attrs[i];
            if let Some(fidx) = self.fields.get_mut(old_field.as_ref()) {
                remove_field_posting(fidx, doc_id, old_val);
            }
        }

        let mut stored_attrs = Vec::with_capacity(validated.len());
        for ((field_name, new_val), update) in validated.into_iter().zip(&delta.updates) {
            let canonical = if let Some(i) = update.old_index {
                Arc::clone(&old_attrs[i].0)
            } else if let Some((existing, _)) = self.fields.get_key_value(field_name) {
                Arc::clone(existing)
            } else {
                let key: Arc<str> = Arc::from(field_name);
                self.fields
                    .insert(Arc::clone(&key), FieldIndex::new(new_val.field_type()));
                key
            };
            if let Some(fidx) = self.fields.get_mut(canonical.as_ref()) {
                let old_val = update.old_index.map(|i| &old_attrs[i].1);
                match (&update.change, &new_val) {
                    (FieldChange::Unchanged, _) => {}
                    (FieldChange::Tags(diff), PayloadValue::TagSet(new_tags)) => {
                        apply_tagset_diff(fidx, doc_id, tag_slice(old_val), new_tags, diff)?;
                    }
                    (FieldChange::Replace, _) => {
                        if let Some(old_val) = old_val {
                            remove_field_posting(fidx, doc_id, old_val);
                        }
                        insert_field_posting(fidx, doc_id, &new_val)?;
                    }
                    _ => {
                        return Err(Error::InvalidArgument("payload field type mismatch".into()));
                    }
                }
            }
            stored_attrs.push((canonical, new_val));
        }
        Ok(stored_attrs)
    }
}

fn posting_len(val: &PayloadValue) -> usize {
    match val {
        PayloadValue::TagSet(tags) => tags.len(),
        _ => 1,
    }
}

fn tag_slice(value: Option<&PayloadValue>) -> &[String] {
    match value {
        Some(PayloadValue::TagSet(tags)) => tags,
        _ => &[],
    }
}

fn plan_field_change(
    fidx: Option<&FieldIndex>,
    old_val: Option<&PayloadValue>,
    new_val: &PayloadValue,
) -> (FieldChange, usize, usize, usize, usize) {
    if let PayloadValue::TagSet(new_tags) = new_val {
        let old_tags = tag_slice(old_val);
        let diff = TagSetDiff::between(old_tags, new_tags);
        let posting_len = |tag: &str| match fidx {
            Some(FieldIndex::TagSet(map)) => map.get(tag).map_or(0, Vec::len),
            _ => 0,
        };
        let retired_terms = diff
            .removed
            .iter()
            .filter(|&&i| posting_len(old_tags[i].as_str()) == 1)
            .count();
        let new_terms = diff
            .added
            .iter()
            .filter(|&&i| posting_len(new_tags[i].as_str()) == 0)
            .count();
        let (removed, added) = (diff.removed.len(), diff.added.len());
        return (
            FieldChange::Tags(diff),
            removed,
            added,
            retired_terms,
            new_terms,
        );
    }
    if let Some(old) = old_val
        && super::scalar_eq(old, new_val)
    {
        return (FieldChange::Unchanged, 0, 0, 0, 0);
    }
    let removed = old_val.map_or(0, posting_len);
    let retired_terms = usize::from(old_val.is_some_and(|v| term_posting_len(fidx, v) == 1));
    let new_terms = usize::from(term_posting_len(fidx, new_val) == 0);
    (FieldChange::Replace, removed, 1, retired_terms, new_terms)
}

fn term_posting_len(fidx: Option<&FieldIndex>, val: &PayloadValue) -> usize {
    let Some(fidx) = fidx else {
        return 0;
    };
    match (fidx, val) {
        (FieldIndex::Keyword(m), PayloadValue::Keyword(s)) => m.get(s.as_str()).map_or(0, Vec::len),
        (FieldIndex::Numeric(m), v @ (PayloadValue::Int(_) | PayloadValue::Float(_))) => v
            .as_f64()
            .and_then(|n| OrderedNumeric::new(n).ok())
            .and_then(|ord| m.get(&ord))
            .map_or(0, Vec::len),
        (FieldIndex::Bool(_), PayloadValue::Bool(_)) => 2,
        _ => 0,
    }
}

fn apply_tagset_diff(
    fidx: &mut FieldIndex,
    doc_id: u32,
    old_tags: &[String],
    new_tags: &[String],
    diff: &TagSetDiff,
) -> Result<()> {
    let FieldIndex::TagSet(map) = fidx else {
        return Err(Error::InvalidArgument("payload field type mismatch".into()));
    };
    for &i in &diff.removed {
        remove_text_posting(map, old_tags[i].as_str(), doc_id);
    }
    for &i in &diff.added {
        insert_text_posting(map, new_tags[i].as_str(), doc_id);
    }
    Ok(())
}

fn insert_sorted_unique(vec: &mut Vec<u32>, doc_id: u32) -> bool {
    if let Err(pos) = vec.binary_search(&doc_id) {
        vec.insert(pos, doc_id);
        true
    } else {
        false
    }
}

fn remove_sorted(vec: &mut Vec<u32>, doc_id: u32) -> bool {
    if let Ok(pos) = vec.binary_search(&doc_id) {
        vec.remove(pos);
        if vec.is_empty() || (vec.capacity() > 64 && vec.len().saturating_mul(4) <= vec.capacity())
        {
            vec.shrink_to_fit();
        }
        true
    } else {
        false
    }
}

fn insert_field_posting(fidx: &mut FieldIndex, doc_id: u32, val: &PayloadValue) -> Result<()> {
    match (fidx, val) {
        (FieldIndex::Keyword(map), PayloadValue::Keyword(s)) => {
            insert_text_posting(map, s.as_str(), doc_id);
            Ok(())
        }
        (FieldIndex::Numeric(map), v @ (PayloadValue::Int(_) | PayloadValue::Float(_))) => {
            let n = v
                .as_f64()
                .ok_or_else(|| Error::InvalidArgument("payload field type mismatch".into()))?;
            let ord = OrderedNumeric::new(n)?;
            insert_sorted_unique(map.entry(ord).or_default(), doc_id);
            Ok(())
        }
        (FieldIndex::Bool(buckets), PayloadValue::Bool(b)) => {
            insert_sorted_unique(&mut buckets[usize::from(*b)], doc_id);
            Ok(())
        }
        _ => Err(Error::InvalidArgument("payload field type mismatch".into())),
    }
}

fn insert_text_posting(map: &mut HashMap<String, Vec<u32>>, term: &str, doc_id: u32) {
    if let Some(list) = map.get_mut(term) {
        insert_sorted_unique(list, doc_id);
    } else {
        map.insert(term.to_owned(), vec![doc_id]);
    }
}

fn remove_text_posting(map: &mut HashMap<String, Vec<u32>>, term: &str, doc_id: u32) -> usize {
    let Some(list) = map.get_mut(term) else {
        return 0;
    };
    let removed = usize::from(remove_sorted(list, doc_id));
    if list.is_empty() {
        map.remove(term);
    }
    removed
}

fn remove_field_posting(fidx: &mut FieldIndex, doc_id: u32, val: &PayloadValue) -> usize {
    match (fidx, val) {
        (FieldIndex::Keyword(map), PayloadValue::Keyword(s)) => {
            remove_text_posting(map, s.as_str(), doc_id)
        }
        (FieldIndex::Numeric(map), v @ (PayloadValue::Int(_) | PayloadValue::Float(_))) => {
            let mut removed = 0usize;
            if let Some(n) = v.as_f64()
                && let Ok(ord) = OrderedNumeric::new(n)
                && let Some(list) = map.get_mut(&ord)
            {
                removed = usize::from(remove_sorted(list, doc_id));
                if list.is_empty() {
                    map.remove(&ord);
                }
            }
            removed
        }
        (FieldIndex::Bool(buckets), PayloadValue::Bool(b)) => {
            usize::from(remove_sorted(&mut buckets[usize::from(*b)], doc_id))
        }
        (FieldIndex::TagSet(map), PayloadValue::TagSet(tags)) => tags
            .iter()
            .map(|tag| remove_text_posting(map, tag.as_str(), doc_id))
            .sum(),
        _ => 0,
    }
}
