//! Predicate evaluation, range scans, boolean set operations, and cardinality estimation
//! for [`PayloadIndex`].

#![forbid(unsafe_code)]

use std::ops::Bound;

use super::super::{DocIdSet, PayloadPredicate, PayloadValue, PostingUnion, intersect_sorted};
use super::{FieldIndex, OrderedNumeric, PayloadIndex};
use crate::{Error, Result};

impl PayloadIndex {
    /// Evaluates `predicate` and returns the matching [`DocIdSet`].
    pub fn evaluate(&self, predicate: &PayloadPredicate) -> Result<DocIdSet> {
        match predicate {
            PayloadPredicate::Eq { attribute, value } => self.eval_eq(attribute, value),
            PayloadPredicate::Range {
                attribute,
                min,
                max,
            } => self.eval_range(attribute, *min, true, *max, true),
            PayloadPredicate::RangeBounds {
                attribute,
                min,
                min_inclusive,
                max,
                max_inclusive,
            } => self.eval_range(attribute, *min, *min_inclusive, *max, *max_inclusive),
            PayloadPredicate::BoolEq { attribute, value } => {
                self.eval_eq(attribute, &PayloadValue::Bool(*value))
            }
            PayloadPredicate::TagContainsAll { attribute, tags } => {
                self.eval_tags_all(attribute, tags)
            }
            PayloadPredicate::And(children) => self.eval_and(children),
            PayloadPredicate::In { .. }
            | PayloadPredicate::TagContainsAny { .. }
            | PayloadPredicate::Or(_) => Ok(self.posting_union(predicate)?.finish()),
        }
    }

    fn eq_slice(&self, field: &str, value: &PayloadValue) -> Result<&[u32]> {
        let Some(fidx) = self.fields.get(field) else {
            return Ok(&[]);
        };
        lookup_eq_slice(fidx, value)
    }

    fn eval_eq(&self, field: &str, value: &PayloadValue) -> Result<DocIdSet> {
        Ok(DocIdSet::from_sorted(self.eq_slice(field, value)?.to_vec()))
    }

    fn count_eq(&self, field: &str, value: &PayloadValue) -> Result<usize> {
        Ok(self.eq_slice(field, value)?.len())
    }

    fn posting_union(&self, predicate: &PayloadPredicate) -> Result<PostingUnion<'_>> {
        let mut union = PostingUnion::default();
        self.collect_union(predicate, &mut union)?;
        Ok(union)
    }

    /// Flatten union-only subtrees into one merge while preserving evaluation
    /// order and validation errors. Direct leaf postings stay borrowed; each
    /// computed child result is consolidated before evaluating the next child.
    fn collect_union<'a>(
        &'a self,
        predicate: &PayloadPredicate,
        union: &mut PostingUnion<'a>,
    ) -> Result<()> {
        match predicate {
            PayloadPredicate::Eq { attribute, value } => {
                union.push_borrowed(self.eq_slice(attribute, value)?);
            }
            PayloadPredicate::BoolEq { attribute, value } => {
                union.push_borrowed(self.eq_slice(attribute, &PayloadValue::Bool(*value))?);
            }
            PayloadPredicate::In { attribute, values } => {
                if let Some(fidx) = self.fields.get(attribute.as_str()) {
                    for value in values {
                        union.push_borrowed(lookup_eq_slice(fidx, value)?);
                    }
                }
            }
            PayloadPredicate::TagContainsAny { attribute, tags } => {
                if let Some(fidx) = self.fields.get(attribute.as_str()) {
                    let FieldIndex::TagSet(map) = fidx else {
                        return Err(Error::InvalidArgument(
                            "TagContainsAny predicate requires TagSet payload field".into(),
                        ));
                    };
                    for tag in tags {
                        if let Some(list) = map.get(tag) {
                            union.push_borrowed(list);
                        }
                    }
                }
            }
            PayloadPredicate::Or(children) => {
                for child in children {
                    self.collect_union(child, union)?;
                }
            }
            _ => union.push_owned(self.evaluate(predicate)?),
        }
        Ok(())
    }

    fn eval_range(
        &self,
        field: &str,
        min: Option<f64>,
        min_inclusive: bool,
        max: Option<f64>,
        max_inclusive: bool,
    ) -> Result<DocIdSet> {
        let (lo, hi) = build_numeric_bounds(min, min_inclusive, max, max_inclusive)?;
        let Some(fidx) = self.fields.get(field) else {
            return Ok(DocIdSet::empty());
        };
        let FieldIndex::Numeric(map) = fidx else {
            return Err(Error::InvalidArgument(
                "Range predicate requires Numeric payload field".into(),
            ));
        };
        if empty_bounds(&lo, &hi) {
            return Ok(DocIdSet::empty());
        }
        let mut ids = Vec::new();
        for (_, list) in map.range((lo, hi)) {
            ids.extend_from_slice(list);
        }
        ids.sort_unstable();
        Ok(DocIdSet::from_sorted(ids))
    }

    fn eval_tags_all(&self, field: &str, tags: &[String]) -> Result<DocIdSet> {
        if tags.is_empty() {
            return Ok(DocIdSet::from_bitset(self.live_docs.clone()));
        }
        let Some(fidx) = self.fields.get(field) else {
            return Ok(DocIdSet::empty());
        };
        let FieldIndex::TagSet(map) = fidx else {
            return Err(Error::InvalidArgument(
                "TagContainsAll predicate requires TagSet payload field".into(),
            ));
        };
        let mut lists: Vec<&[u32]> = Vec::with_capacity(tags.len());
        for tag in tags {
            let Some(list) = map.get(tag) else {
                return Ok(DocIdSet::empty());
            };
            lists.push(list.as_slice());
        }
        lists.sort_by_key(|l| l.len());
        if lists[0].is_empty() {
            return Ok(DocIdSet::empty());
        }
        let mut acc = if lists.len() == 1 {
            DocIdSet::from_sorted(lists[0].to_vec())
        } else {
            DocIdSet::from_sorted(intersect_sorted(lists[0], lists[1]))
        };
        for list in lists.iter().skip(2) {
            if acc.is_empty() {
                break;
            }
            acc = acc.intersect_sorted_slice(list);
        }
        Ok(acc)
    }

    fn eval_and(&self, children: &[PayloadPredicate]) -> Result<DocIdSet> {
        if children.is_empty() {
            return Ok(DocIdSet::from_bitset(self.live_docs.clone()));
        }
        if children.len() == 1 {
            return self.evaluate(&children[0]);
        }
        let mut ordered: Vec<(u8, usize, usize)> = children
            .iter()
            .enumerate()
            .map(|(idx, child)| {
                let (tier, est) = self.and_child_priority(child);
                (tier, est, idx)
            })
            .collect();
        ordered.sort_unstable();

        let mut iter = ordered.into_iter().map(|(_, _, idx)| &children[idx]);
        let Some(first) = iter.next() else {
            return Ok(DocIdSet::from_bitset(self.live_docs.clone()));
        };
        let mut acc = self.evaluate(first)?;
        for child in iter {
            if acc.is_empty() {
                return Ok(DocIdSet::empty());
            }
            acc = self.intersect_with_predicate(acc, child)?;
        }
        Ok(acc)
    }

    fn and_child_priority(&self, pred: &PayloadPredicate) -> (u8, usize) {
        match pred {
            PayloadPredicate::Eq { attribute, value } => {
                (0, self.count_eq(attribute, value).unwrap_or(0))
            }
            PayloadPredicate::BoolEq { attribute, value } => (
                0,
                self.count_eq(attribute, &PayloadValue::Bool(*value))
                    .unwrap_or(0),
            ),
            PayloadPredicate::TagContainsAll { attribute, tags } => {
                let est = if tags.is_empty() {
                    self.live_docs.len()
                } else if let Some(FieldIndex::TagSet(map)) = self.fields.get(attribute.as_str()) {
                    tags.iter()
                        .map(|t| map.get(t).map_or(0, Vec::len))
                        .min()
                        .unwrap_or(0)
                } else {
                    0
                };
                (0, est)
            }
            PayloadPredicate::In { attribute, values } => {
                let est = if let Some(fidx) = self.fields.get(attribute.as_str()) {
                    values
                        .iter()
                        .map(|v| lookup_eq_slice(fidx, v).map_or(0, |s| s.len()))
                        .sum()
                } else {
                    0
                };
                (1, est)
            }
            PayloadPredicate::TagContainsAny { attribute, tags } => {
                let est = if let Some(FieldIndex::TagSet(map)) = self.fields.get(attribute.as_str())
                {
                    tags.iter().map(|t| map.get(t).map_or(0, Vec::len)).sum()
                } else {
                    0
                };
                (1, est)
            }
            PayloadPredicate::Range { .. }
            | PayloadPredicate::RangeBounds { .. }
            | PayloadPredicate::And(_) => (2, usize::MAX),
            PayloadPredicate::Or(_) => (3, usize::MAX),
        }
    }

    fn intersect_with_predicate(
        &self,
        acc: DocIdSet,
        child: &PayloadPredicate,
    ) -> Result<DocIdSet> {
        match child {
            PayloadPredicate::Eq { attribute, value } => {
                let Some(fidx) = self.fields.get(attribute.as_str()) else {
                    return Ok(DocIdSet::empty());
                };
                let slice = lookup_eq_slice(fidx, value)?;
                Ok(acc.intersect_sorted_slice(slice))
            }
            PayloadPredicate::BoolEq { attribute, value } => {
                let Some(fidx) = self.fields.get(attribute.as_str()) else {
                    return Ok(DocIdSet::empty());
                };
                let slice = lookup_eq_slice(fidx, &PayloadValue::Bool(*value))?;
                Ok(acc.intersect_sorted_slice(slice))
            }
            PayloadPredicate::TagContainsAll { attribute, tags } if !tags.is_empty() => {
                let Some(fidx) = self.fields.get(attribute.as_str()) else {
                    return Ok(DocIdSet::empty());
                };
                let FieldIndex::TagSet(map) = fidx else {
                    return Err(Error::InvalidArgument(
                        "TagContainsAll predicate requires TagSet payload field".into(),
                    ));
                };
                let mut lists: Vec<&[u32]> = Vec::with_capacity(tags.len());
                for tag in tags {
                    let Some(list) = map.get(tag) else {
                        return Ok(DocIdSet::empty());
                    };
                    lists.push(list.as_slice());
                }
                lists.sort_by_key(|l| l.len());
                let mut cur = acc;
                for list in lists {
                    if cur.is_empty() {
                        return Ok(DocIdSet::empty());
                    }
                    cur = cur.intersect_sorted_slice(list);
                }
                Ok(cur)
            }
            _ => {
                let rhs = self.evaluate(child)?;
                Ok(acc.intersect(&rhs))
            }
        }
    }
}

fn build_numeric_bounds(
    min: Option<f64>,
    min_inclusive: bool,
    max: Option<f64>,
    max_inclusive: bool,
) -> Result<(Bound<OrderedNumeric>, Bound<OrderedNumeric>)> {
    let lo = match min {
        Some(v) => {
            let ord = OrderedNumeric::new(v)?;
            if min_inclusive {
                Bound::Included(ord)
            } else {
                Bound::Excluded(ord)
            }
        }
        None => Bound::Unbounded,
    };
    let hi = match max {
        Some(v) => {
            let ord = OrderedNumeric::new(v)?;
            if max_inclusive {
                Bound::Included(ord)
            } else {
                Bound::Excluded(ord)
            }
        }
        None => Bound::Unbounded,
    };
    Ok((lo, hi))
}

fn empty_bounds(lo: &Bound<OrderedNumeric>, hi: &Bound<OrderedNumeric>) -> bool {
    match (lo, hi) {
        (Bound::Included(a), Bound::Included(b)) => a > b,
        (Bound::Included(a), Bound::Excluded(b))
        | (Bound::Excluded(a), Bound::Included(b))
        | (Bound::Excluded(a), Bound::Excluded(b)) => a >= b,
        _ => false,
    }
}

fn lookup_eq_slice<'a>(fidx: &'a FieldIndex, value: &PayloadValue) -> Result<&'a [u32]> {
    match (fidx, value) {
        (FieldIndex::Keyword(map), PayloadValue::Keyword(k)) => {
            Ok(map.get(k).map_or(&[], Vec::as_slice))
        }
        (FieldIndex::Numeric(map), v) => {
            let ord = OrderedNumeric::from_payload(v)?;
            Ok(map.get(&ord).map_or(&[], Vec::as_slice))
        }
        (FieldIndex::Bool(buckets), PayloadValue::Bool(b)) => Ok(&buckets[usize::from(*b)]),
        (FieldIndex::TagSet(map), PayloadValue::Keyword(tag)) => {
            Ok(map.get(tag).map_or(&[], Vec::as_slice))
        }
        _ => Err(Error::InvalidArgument(
            "payload predicate value type does not match field type".into(),
        )),
    }
}
