//! Zero-copy condition/filter evaluation, canonical comparison, and set algebra.

pub use super::key_condition::extract_key_condition;
pub use super::projection::{apply_projection, apply_projection_refs};

use super::ast::{AttrPath, Comparator, ConditionNode, Operand, PathSegment};
use contracts::table::{AttributeValue, Item, cmp_number_str, item::CanonicalNumber};
use model::{Error, Result};
use std::{
    borrow::Cow,
    cmp::Ordering,
    collections::{BTreeMap, HashSet},
    hash::Hash,
};

/// Resolves a document path inside `item` by borrowing without cloning.
pub fn resolve_path<'a>(item: &'a Item, path: &AttrPath) -> Option<&'a AttributeValue> {
    let mut segs = path.0.iter();
    let PathSegment::Attr(first) = segs.next()? else {
        return None;
    };
    let mut cur = item.get(first)?;
    for seg in segs {
        cur = match (cur, seg) {
            (AttributeValue::M(map), PathSegment::Attr(name)) => map.get(name)?,
            (AttributeValue::L(list), PathSegment::Index(idx)) => list.get(*idx)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// Evaluates a compiled condition or filter AST against `item` without cloning attributes.
pub fn eval_condition(
    node: &ConditionNode,
    item: &Item,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
    match node {
        ConditionNode::And(lhs, rhs) => {
            Ok(eval_condition(lhs, item, values)? && eval_condition(rhs, item, values)?)
        }
        ConditionNode::Or(lhs, rhs) => {
            Ok(eval_condition(lhs, item, values)? || eval_condition(rhs, item, values)?)
        }
        ConditionNode::Not(inner) => Ok(!eval_condition(inner, item, values)?),
        ConditionNode::AttrExists(path) => Ok(resolve_path(item, path).is_some()),
        ConditionNode::AttrNotExists(path) => Ok(resolve_path(item, path).is_none()),
        ConditionNode::AttrType { path, kind } => eval_attr_type(path, kind, item, values),
        ConditionNode::BeginsWith { path, prefix } => eval_begins_with(path, prefix, item, values),
        ConditionNode::Contains { path, operand } => {
            let (Some(val), Some(target)) = (
                resolve_path(item, path),
                resolve_operand(operand, item, values),
            ) else {
                return Ok(false);
            };
            eval_contains(val, target.as_ref())
        }
        ConditionNode::Compare { lhs, op, rhs } => {
            let (Some(l), Some(r)) = (
                resolve_operand(lhs, item, values),
                resolve_operand(rhs, item, values),
            ) else {
                return Ok(false);
            };
            eval_compare(l.as_ref(), *op, r.as_ref())
        }
        ConditionNode::Between { operand, low, high } => {
            eval_between(operand, low, high, item, values)
        }
        ConditionNode::In { operand, list } => eval_in(operand, list, item, values),
    }
}

fn eval_attr_type(
    path: &AttrPath,
    kind: &Operand,
    item: &Item,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
    let Some(val) = resolve_path(item, path) else {
        return Ok(false);
    };
    let Some(expected) = resolve_operand(kind, item, values) else {
        return Ok(false);
    };
    let AttributeValue::S(type_code) = expected.as_ref() else {
        return Err(Error::InvalidArgument(
            "attribute_type second argument must be a string type code".into(),
        ));
    };
    Ok(matches_attr_type(val, type_code))
}

fn eval_begins_with(
    path: &AttrPath,
    prefix: &Operand,
    item: &Item,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
    let (Some(val), Some(pfx)) = (
        resolve_path(item, path),
        resolve_operand(prefix, item, values),
    ) else {
        return Ok(false);
    };
    Ok(match (val, pfx.as_ref()) {
        (AttributeValue::S(s), AttributeValue::S(p)) => s.starts_with(p.as_str()),
        (AttributeValue::B(b), AttributeValue::B(p)) => b.starts_with(p.as_slice()),
        _ => false,
    })
}

fn eval_between(
    operand: &Operand,
    low: &Operand,
    high: &Operand,
    item: &Item,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
    let (Some(v), Some(lo), Some(hi)) = (
        resolve_operand(operand, item, values),
        resolve_operand(low, item, values),
        resolve_operand(high, item, values),
    ) else {
        return Ok(false);
    };
    let ge_low = eval_compare(v.as_ref(), Comparator::Ge, lo.as_ref())?;
    let le_high = eval_compare(v.as_ref(), Comparator::Le, hi.as_ref())?;
    Ok(ge_low && le_high)
}

fn eval_in(
    operand: &Operand,
    list: &[Operand],
    item: &Item,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<bool> {
    let Some(lhs) = resolve_operand(operand, item, values) else {
        return Ok(false);
    };
    for candidate in list {
        if let Some(rhs) = resolve_operand(candidate, item, values)
            && attr_eq(lhs.as_ref(), rhs.as_ref())?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn resolve_operand<'a>(
    operand: &'a Operand,
    item: &'a Item,
    values: &'a BTreeMap<String, AttributeValue>,
) -> Option<Cow<'a, AttributeValue>> {
    match operand {
        Operand::Path(path) => resolve_path(item, path).map(Cow::Borrowed),
        Operand::Value(name) => values.get(name).map(Cow::Borrowed),
        Operand::Size(path) => {
            let val = resolve_path(item, path)?;
            let sz = attr_size(val)?;
            Some(Cow::Owned(AttributeValue::N(sz.to_string())))
        }
    }
}

fn attr_size(val: &AttributeValue) -> Option<usize> {
    match val {
        AttributeValue::S(s) => Some(s.len()),
        AttributeValue::B(b) => Some(b.len()),
        AttributeValue::L(l) => Some(l.len()),
        AttributeValue::M(m) => Some(m.len()),
        AttributeValue::Ss(s) => Some(s.len()),
        AttributeValue::Ns(s) => Some(s.len()),
        AttributeValue::Bs(s) => Some(s.len()),
        AttributeValue::V(v) => Some(v.len()),
        AttributeValue::SparseVector(sv) => Some(sv.len()),
        AttributeValue::MultiVector(mv) => Some(mv.len()),
        AttributeValue::N(_) | AttributeValue::Bool(_) | AttributeValue::Null => None,
    }
}

fn matches_attr_type(val: &AttributeValue, code: &str) -> bool {
    matches!(
        (val, code),
        (AttributeValue::S(_), "S")
            | (AttributeValue::N(_), "N")
            | (AttributeValue::B(_), "B")
            | (AttributeValue::Bool(_), "BOOL")
            | (AttributeValue::Null, "NULL")
            | (AttributeValue::L(_), "L")
            | (AttributeValue::M(_), "M")
            | (AttributeValue::Ss(_), "SS")
            | (AttributeValue::Ns(_), "NS")
            | (AttributeValue::Bs(_), "BS")
            | (AttributeValue::V(_), "V")
            | (AttributeValue::SparseVector(_), "SV")
            | (AttributeValue::MultiVector(_), "MV")
    )
}

fn eval_contains(container: &AttributeValue, target: &AttributeValue) -> Result<bool> {
    match (container, target) {
        (AttributeValue::S(s), AttributeValue::S(sub)) => Ok(s.contains(sub.as_str())),
        (AttributeValue::Ss(set), AttributeValue::S(elem)) => Ok(set.iter().any(|x| x == elem)),
        (AttributeValue::Bs(set), AttributeValue::B(elem)) => Ok(set.iter().any(|x| x == elem)),
        (AttributeValue::Ns(set), AttributeValue::N(elem)) => {
            for candidate in set {
                if cmp_number_str(candidate, elem)? == Ordering::Equal {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        (AttributeValue::L(list), other) => {
            for elem in list {
                if attr_eq(elem, other)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

fn eval_compare(lhs: &AttributeValue, op: Comparator, rhs: &AttributeValue) -> Result<bool> {
    match op {
        Comparator::Eq => attr_eq(lhs, rhs),
        Comparator::Ne => Ok(!attr_eq(lhs, rhs)?),
        Comparator::Lt | Comparator::Le | Comparator::Gt | Comparator::Ge => {
            let Some(ord) = scalar_cmp(lhs, rhs)? else {
                return Ok(false);
            };
            Ok(match op {
                Comparator::Lt => ord == Ordering::Less,
                Comparator::Le => ord != Ordering::Greater,
                Comparator::Gt => ord == Ordering::Greater,
                Comparator::Ge => ord != Ordering::Less,
                Comparator::Eq | Comparator::Ne => unreachable!(),
            })
        }
    }
}

fn scalar_cmp(lhs: &AttributeValue, rhs: &AttributeValue) -> Result<Option<Ordering>> {
    match (lhs, rhs) {
        (AttributeValue::S(a), AttributeValue::S(b)) => Ok(Some(a.cmp(b))),
        (AttributeValue::N(a), AttributeValue::N(b)) => Ok(Some(cmp_number_str(a, b)?)),
        (AttributeValue::B(a), AttributeValue::B(b)) => Ok(Some(a.cmp(b))),
        _ => Ok(None),
    }
}

/// Canonical structural equality for two `AttributeValue`s (numeric equality for `N` and `Ns`).
pub fn attr_eq(lhs: &AttributeValue, rhs: &AttributeValue) -> Result<bool> {
    match lhs {
        AttributeValue::S(a) => Ok(matches!(rhs, AttributeValue::S(b) if a == b)),
        AttributeValue::N(a) => match rhs {
            AttributeValue::N(b) => Ok(cmp_number_str(a, b)? == Ordering::Equal),
            _ => Ok(false),
        },
        AttributeValue::B(a) => Ok(matches!(rhs, AttributeValue::B(b) if a == b)),
        AttributeValue::Bool(a) => Ok(matches!(rhs, AttributeValue::Bool(b) if a == b)),
        AttributeValue::Null => Ok(matches!(rhs, AttributeValue::Null)),
        AttributeValue::L(a) => {
            let AttributeValue::L(b) = rhs else {
                return Ok(false);
            };
            if a.len() != b.len() {
                return Ok(false);
            }
            for (x, y) in a.iter().zip(b.iter()) {
                if !attr_eq(x, y)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        AttributeValue::M(a) => {
            let AttributeValue::M(b) = rhs else {
                return Ok(false);
            };
            if a.len() != b.len() {
                return Ok(false);
            }
            for (k, v) in a {
                let Some(rv) = b.get(k) else {
                    return Ok(false);
                };
                if !attr_eq(v, rv)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        AttributeValue::Ss(_) | AttributeValue::Ns(_) | AttributeValue::Bs(_) => {
            SetPair::new(lhs, rhs).map_or(Ok(false), SetPair::equals)
        }
        AttributeValue::V(a) => Ok(matches!(rhs, AttributeValue::V(b) if a == b)),
        AttributeValue::SparseVector(a) => {
            Ok(matches!(rhs, AttributeValue::SparseVector(b) if a == b))
        }
        AttributeValue::MultiVector(a) => {
            Ok(matches!(rhs, AttributeValue::MultiVector(b) if a == b))
        }
    }
}

/// Two set attributes of the same type, borrowed for set algebra.
pub(super) enum SetPair<'a> {
    Strings(&'a [String], &'a [String]),
    Numbers(&'a [String], &'a [String]),
    Binaries(&'a [Vec<u8>], &'a [Vec<u8>]),
}

impl<'a> SetPair<'a> {
    /// Borrow two attributes if both are sets of the same type.
    pub(super) fn new(left: &'a AttributeValue, right: &'a AttributeValue) -> Option<Self> {
        match (left, right) {
            (AttributeValue::Ss(left), AttributeValue::Ss(right)) => {
                Some(Self::Strings(left, right))
            }
            (AttributeValue::Ns(left), AttributeValue::Ns(right)) => {
                Some(Self::Numbers(left, right))
            }
            (AttributeValue::Bs(left), AttributeValue::Bs(right)) => {
                Some(Self::Binaries(left, right))
            }
            _ => None,
        }
    }

    /// Compare set members without regard to their order or decimal spelling.
    pub(super) fn equals(self) -> Result<bool> {
        match self {
            Self::Strings(left, right) => sets_equal(left, right, Ok),
            Self::Numbers(left, right) => sets_equal(left, right, |n| CanonicalNumber::parse(n)),
            Self::Binaries(left, right) => sets_equal(left, right, Ok),
        }
    }

    /// Retain the left members, then append new right members in input order.
    pub(super) fn union(self) -> Result<AttributeValue> {
        match self {
            Self::Strings(left, right) => set_union(left, right, Ok).map(AttributeValue::Ss),
            Self::Numbers(left, right) => {
                set_union(left, right, |n| CanonicalNumber::parse(n)).map(AttributeValue::Ns)
            }
            Self::Binaries(left, right) => set_union(left, right, Ok).map(AttributeValue::Bs),
        }
    }

    /// Retain the left members absent from the right set, in their original order.
    /// An empty result removes the attribute.
    pub(super) fn difference(self) -> Result<Option<AttributeValue>> {
        match self {
            Self::Strings(left, right) => {
                Ok(set_difference(left, right, Ok)?.map(AttributeValue::Ss))
            }
            Self::Numbers(left, right) => {
                Ok(set_difference(left, right, |n| CanonicalNumber::parse(n))?
                    .map(AttributeValue::Ns))
            }
            Self::Binaries(left, right) => {
                Ok(set_difference(left, right, Ok)?.map(AttributeValue::Bs))
            }
        }
    }
}

fn index_set<'a, T, K: Eq + Hash>(
    members: &'a [T],
    key: &mut impl FnMut(&'a T) -> Result<K>,
) -> Result<HashSet<K>> {
    let mut index = HashSet::with_capacity(members.len());
    for member in members {
        index.insert(key(member)?);
    }
    Ok(index)
}

fn sets_equal<'a, T, K: Eq + Hash>(
    left: &'a [T],
    right: &'a [T],
    mut key: impl FnMut(&'a T) -> Result<K>,
) -> Result<bool> {
    if left.len() != right.len() {
        return Ok(false);
    }
    let right_index = index_set(right, &mut key)?;
    for member in left {
        if !right_index.contains(&key(member)?) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn set_union<'a, T: Clone, K: Eq + Hash>(
    left: &'a [T],
    right: &'a [T],
    mut key: impl FnMut(&'a T) -> Result<K>,
) -> Result<Vec<T>> {
    let mut seen = index_set(left, &mut key)?;
    let mut result = left.to_vec();
    for member in right {
        if seen.insert(key(member)?) {
            result.push(member.clone());
        }
    }
    Ok(result)
}

fn set_difference<'a, T: Clone, K: Eq + Hash>(
    left: &'a [T],
    right: &'a [T],
    mut key: impl FnMut(&'a T) -> Result<K>,
) -> Result<Option<Vec<T>>> {
    let right_index = index_set(right, &mut key)?;
    let mut result = Vec::new();
    for member in left {
        if !right_index.contains(&key(member)?) {
            result.push(member.clone());
        }
    }
    Ok((!result.is_empty()).then_some(result))
}

