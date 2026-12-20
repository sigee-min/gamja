use contracts::table::{PayloadPredicate, PayloadValue};
use std::{
    borrow::Borrow,
    collections::{HashMap, HashSet},
    hash::Hash,
};
use vector::payload::index::matches_payload_eq;

/// Maximum query tag count kept as a borrowed slice instead of building a HashSet/HashMap.
/// Avoids SipHash and heap-allocation overhead on tiny predicates while keeping per-row work O(D).
const SMALL_TAG_LIMIT: usize = 4;

/// Maximum `In` operand count evaluated linearly via `matches_payload_eq` before building
/// borrowed `HashSet`s. Measured crossover on 128×256 `TagSet` misses is ~24 operands.
const SMALL_IN_LIMIT: usize = 24;

enum PreparedSet<T> {
    Empty,
    One(T),
    Set(HashSet<T>),
}

impl<T: Copy + Eq + Hash> PreparedSet<T> {
    #[inline]
    fn insert(&mut self, value: T, cap: usize) {
        match self {
            Self::Empty => *self = Self::One(value),
            Self::One(existing) if *existing == value => {}
            Self::One(first) => {
                let mut set = HashSet::with_capacity(cap);
                set.insert(*first);
                set.insert(value);
                *self = Self::Set(set);
            }
            Self::Set(set) => {
                set.insert(value);
            }
        }
    }

    #[inline]
    fn contains<Q>(&self, value: &Q) -> bool
    where
        T: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        match self {
            Self::Empty => false,
            Self::One(target) => target.borrow() == value,
            Self::Set(set) => set.contains(value),
        }
    }

    #[inline]
    fn matches_any_tag(&self, doc_tags: &[String]) -> bool
    where
        T: Borrow<str>,
    {
        match self {
            Self::Empty => false,
            Self::One(target) => doc_tags.iter().any(|t| t.as_str() == target.borrow()),
            Self::Set(set) => doc_tags.iter().any(|t| set.contains(t.as_str())),
        }
    }
}

#[inline]
fn numeric_key(value: &PayloadValue) -> Option<u64> {
    let n = value.as_f64()?;
    if !n.is_finite() {
        return None;
    }
    Some((if n == 0.0 { 0.0 } else { n }).to_bits())
}

enum PreparedTagAny<'a> {
    Small(&'a [String]),
    Set(PreparedSet<&'a str>),
}

struct PreparedIn<'a> {
    keywords: PreparedSet<&'a str>,
    numerics: PreparedSet<u64>,
    bools: u8,
}

impl<'a> PreparedIn<'a> {
    fn compile(many: &'a [PayloadValue]) -> Option<Self> {
        let (mut kw_cap, mut num_cap) = (0usize, 0usize);
        for value in many {
            match value {
                PayloadValue::Keyword(_) => kw_cap += 1,
                PayloadValue::Int(_) | PayloadValue::Float(_) => num_cap += 1,
                PayloadValue::Bool(_) | PayloadValue::TagSet(_) => {}
            }
        }
        let mut keywords = PreparedSet::Empty;
        let mut numerics = PreparedSet::Empty;
        let mut bools = 0u8;
        for value in many {
            match value {
                PayloadValue::Keyword(s) => keywords.insert(s.as_str(), kw_cap),
                PayloadValue::Bool(b) => bools |= 1 << u8::from(*b),
                PayloadValue::Int(_) | PayloadValue::Float(_) => {
                    if let Some(key) = numeric_key(value) {
                        numerics.insert(key, num_cap);
                    }
                }
                PayloadValue::TagSet(_) => {}
            }
        }
        if matches!(keywords, PreparedSet::Empty)
            && matches!(numerics, PreparedSet::Empty)
            && bools == 0
        {
            None
        } else {
            Some(Self {
                keywords,
                numerics,
                bools,
            })
        }
    }

    fn matches(&self, stored: &PayloadValue) -> bool {
        match stored {
            PayloadValue::Keyword(s) => self.keywords.contains(s.as_str()),
            PayloadValue::TagSet(tags) => self.keywords.matches_any_tag(tags),
            PayloadValue::Bool(b) => self.bools & (1 << u8::from(*b)) != 0,
            PayloadValue::Int(_) | PayloadValue::Float(_) => {
                numeric_key(stored).is_some_and(|k| self.numerics.contains(&k))
            }
        }
    }
}

enum PreparedTagAll<'a> {
    Empty,
    Small(&'a [String]),
    Map(HashMap<&'a str, usize>),
}

pub(super) struct PreparedPredicate<'a> {
    root: PredicateNode<'a>,
    scratch: TagAllScratch,
}

enum PredicateNode<'a> {
    False,
    Leaf(&'a PayloadPredicate),
    In {
        attribute: &'a str,
        values: PreparedIn<'a>,
    },
    TagAny {
        attribute: &'a str,
        tags: PreparedTagAny<'a>,
    },
    TagAll {
        attribute: &'a str,
        tags: PreparedTagAll<'a>,
    },
    And(Vec<PredicateNode<'a>>),
    Or(Vec<PredicateNode<'a>>),
}

struct TagAllScratch {
    seen: Vec<u32>,
    stamp: u32,
}

impl TagAllScratch {
    fn new(max_tags: usize) -> Self {
        Self {
            seen: vec![0; max_tags],
            stamp: 0,
        }
    }

    #[inline]
    fn next_stamp(&mut self) -> u32 {
        if self.stamp == u32::MAX {
            self.seen.fill(0);
            self.stamp = 1;
        } else {
            self.stamp += 1;
        }
        self.stamp
    }
}

impl<'a> PreparedPredicate<'a> {
    pub(super) fn compile(pred: &'a PayloadPredicate) -> Self {
        let mut max_all_tags = 0;
        let root = PredicateNode::compile(pred, &mut max_all_tags);
        let scratch_len = if max_all_tags > u64::BITS as usize {
            max_all_tags
        } else {
            0
        };
        Self {
            root,
            scratch: TagAllScratch::new(scratch_len),
        }
    }

    pub(super) fn matches(&mut self, attrs: &[(String, PayloadValue)]) -> bool {
        self.root.matches(attrs, &mut self.scratch)
    }
}

impl<'a> PredicateNode<'a> {
    fn compile(pred: &'a PayloadPredicate, max_all_tags: &mut usize) -> Self {
        match pred {
            PayloadPredicate::In { attribute, values } => match values.as_slice() {
                [] => Self::False,
                small if small.len() <= SMALL_IN_LIMIT => Self::Leaf(pred),
                many => PreparedIn::compile(many)
                    .map_or(Self::False, |values| Self::In { attribute, values }),
            },
            PayloadPredicate::TagContainsAny { attribute, tags } => match tags.as_slice() {
                [] => Self::False,
                small if small.len() <= SMALL_TAG_LIMIT => Self::TagAny {
                    attribute,
                    tags: PreparedTagAny::Small(small),
                },
                many => {
                    let mut set = PreparedSet::Empty;
                    for tag in many {
                        set.insert(tag.as_str(), many.len());
                    }
                    Self::TagAny {
                        attribute,
                        tags: PreparedTagAny::Set(set),
                    }
                }
            },
            PayloadPredicate::TagContainsAll { attribute, tags } => Self::TagAll {
                attribute,
                tags: match tags.as_slice() {
                    [] => PreparedTagAll::Empty,
                    small if small.len() <= SMALL_TAG_LIMIT => PreparedTagAll::Small(small),
                    many => {
                        let mut map = HashMap::with_capacity(many.len());
                        for tag in many {
                            let next = map.len();
                            map.entry(tag.as_str()).or_insert(next);
                        }
                        if map.len() <= 1 {
                            PreparedTagAll::Small(&many[..1])
                        } else {
                            *max_all_tags = (*max_all_tags).max(map.len());
                            PreparedTagAll::Map(map)
                        }
                    }
                },
            },
            PayloadPredicate::And(children) => Self::And(
                children
                    .iter()
                    .map(|c| Self::compile(c, max_all_tags))
                    .collect(),
            ),
            PayloadPredicate::Or(children) => Self::Or(
                children
                    .iter()
                    .map(|c| Self::compile(c, max_all_tags))
                    .collect(),
            ),
            leaf => Self::Leaf(leaf),
        }
    }

    fn matches(&self, attrs: &[(String, PayloadValue)], scratch: &mut TagAllScratch) -> bool {
        let find = |attribute: &str| attrs.iter().find(|(f, _)| f == attribute).map(|(_, v)| v);
        match self {
            Self::False => false,
            Self::In { attribute, values } => find(attribute).is_some_and(|v| values.matches(v)),
            Self::TagAny { attribute, tags } => find(attribute).is_some_and(|v| {
                let PayloadValue::TagSet(doc_tags) = v else {
                    return false;
                };
                match tags {
                    PreparedTagAny::Small(targets) => doc_tags.iter().any(|t| targets.contains(t)),
                    PreparedTagAny::Set(set) => set.matches_any_tag(doc_tags),
                }
            }),
            Self::TagAll { attribute, tags } => find(attribute).is_some_and(|v| {
                let PayloadValue::TagSet(doc_tags) = v else {
                    return false;
                };
                match tags {
                    PreparedTagAll::Empty => true,
                    PreparedTagAll::Small(targets) => matches_small_all(doc_tags, targets),
                    PreparedTagAll::Map(map) => matches_all_map(doc_tags, map, scratch),
                }
            }),
            Self::And(children) => children.iter().all(|c| c.matches(attrs, scratch)),
            Self::Or(children) => children.iter().any(|c| c.matches(attrs, scratch)),
            Self::Leaf(pred) => match pred {
                PayloadPredicate::Eq { attribute, value } => {
                    find(attribute).is_some_and(|v| matches_payload_eq(v, value))
                }
                PayloadPredicate::In { attribute, values } => {
                    find(attribute).is_some_and(|v| values.iter().any(|q| matches_payload_eq(v, q)))
                }
                PayloadPredicate::Range {
                    attribute,
                    min,
                    max,
                } => matches_range(find(attribute), *min, true, *max, true),
                PayloadPredicate::RangeBounds {
                    attribute,
                    min,
                    min_inclusive,
                    max,
                    max_inclusive,
                } => matches_range(find(attribute), *min, *min_inclusive, *max, *max_inclusive),
                PayloadPredicate::BoolEq { attribute, value } => find(attribute)
                    .is_some_and(|v| matches!(v, PayloadValue::Bool(b) if b == value)),
                PayloadPredicate::TagContainsAny { .. }
                | PayloadPredicate::TagContainsAll { .. }
                | PayloadPredicate::And(_)
                | PayloadPredicate::Or(_) => false,
            },
        }
    }
}

fn matches_small_all(doc_tags: &[String], targets: &[String]) -> bool {
    let mut seen = 0u8;
    let full = (1u8 << targets.len()) - 1;
    for tag in doc_tags {
        for (i, target) in targets.iter().enumerate() {
            if tag == target {
                seen |= 1u8 << i;
            }
        }
        if seen == full {
            return true;
        }
    }
    false
}

fn matches_all_map(
    doc_tags: &[String],
    map: &HashMap<&str, usize>,
    scratch: &mut TagAllScratch,
) -> bool {
    let mut remaining = map.len();
    if doc_tags.len() < remaining {
        return false;
    }
    if remaining <= u64::BITS as usize {
        let mut seen = 0u64;
        for tag in doc_tags {
            if let Some(&idx) = map.get(tag.as_str()) {
                let bit = 1u64 << idx;
                if seen & bit == 0 {
                    seen |= bit;
                    remaining -= 1;
                    if remaining == 0 {
                        return true;
                    }
                }
            }
        }
        return false;
    }
    let stamp = scratch.next_stamp();
    for tag in doc_tags {
        if let Some(&idx) = map.get(tag.as_str())
            && scratch.seen[idx] != stamp
        {
            scratch.seen[idx] = stamp;
            remaining -= 1;
            if remaining == 0 {
                return true;
            }
        }
    }
    false
}

fn matches_range(
    value: Option<&PayloadValue>,
    min: Option<f64>,
    min_inclusive: bool,
    max: Option<f64>,
    max_inclusive: bool,
) -> bool {
    value.and_then(PayloadValue::as_f64).is_some_and(|n| {
        let lo_ok = min.is_none_or(|lo| if min_inclusive { n >= lo } else { n > lo });
        let hi_ok = max.is_none_or(|hi| if max_inclusive { n <= hi } else { n < hi });
        lo_ok && hi_ok
    })
}

#[cfg(test)]
mod tests {
    use super::{PayloadPredicate::*, PayloadValue::TagSet, *};

    #[test]
    fn prepared_tag_predicates_match_contract() {
        let attr = "tags".to_string();
        let row = |v: Vec<String>| vec![(attr.clone(), TagSet(v))];
        let sv = |s: &[&str]| s.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        let t64: Vec<String> = (0..64).map(|i| format!("t{i}")).collect();
        let t65: Vec<String> = (0..65).map(|i| format!("t{i}")).collect();
        let mut t65_miss = t65.clone();
        t65_miss[64] = "zzz".into();
        let mut t64_dup = t64[..63].to_vec();
        t64_dup.push("t0".into());
        let mut t65_dup = t65[..64].to_vec();
        t65_dup.push("t0".into());
        let rows = [
            row(sv(&["a", "b"])),
            row(sv(&["a", "a"])),
            row(sv(&["A"])),
            row(vec![]),
            vec![(attr.clone(), PayloadValue::Bool(true))],
            vec![],
            row(t64_dup),
            row(t64.clone()),
            row(t65_dup),
            row(t65.clone()),
        ];
        let any = |tags| TagContainsAny {
            attribute: attr.clone(),
            tags,
        };
        let all = |tags| TagContainsAll {
            attribute: attr.clone(),
            tags,
        };
        let mask = |p| {
            let mut prep = PreparedPredicate::compile(&p);
            rows.iter()
                .enumerate()
                .fold(0u16, |m, (i, r)| m | (u16::from(prep.matches(r)) << i))
        };
        for (pred, want) in [
            (any(vec![]), 0),
            (all(vec![]), 0b11_1100_1111),
            (any(vec!["A".into(); 5]), 0b00_0000_0100),
            (all(sv(&["a", "b", "a"])), 0b00_0000_0001),
            (all(t64), 0b11_1000_0000),
            (
                And(vec![
                    all(t65.clone()),
                    Or(vec![all(t65_miss), all(t65.clone())]),
                ]),
                0b10_0000_0000,
            ),
            (all([&t65[..], &t65[..5]].concat()), 0b10_0000_0000),
        ] {
            assert_eq!(mask(pred), want);
        }
        use PayloadValue::{Bool, Float, Int, Keyword};
        let kv = |v| vec![(attr.clone(), v)];
        let (kw, w) = (|s: &str| Keyword(s.into()), SMALL_IN_LIMIT + 1);
        let ir = [
            kv(kw("a")),
            kv(kw("A")),
            kv(TagSet(sv(&["x", "a"]))),
            kv(Int(0)),
            kv(Float(-0.0)),
            kv(Int(1)),
            kv(Float(f64::NAN)),
            kv(Bool(true)),
            kv(Bool(false)),
            vec![],
        ];
        let ip = |values| In {
            attribute: attr.clone(),
            values,
        };
        let run = |p: &PayloadPredicate| {
            let mut prep = PreparedPredicate::compile(p);
            ir.iter()
                .enumerate()
                .fold(0u16, |m, (i, r)| m | (u16::from(prep.matches(r)) << i))
        };
        let pad = |mut v: Vec<PayloadValue>, fill| {
            v.resize(v.len().max(w), fill);
            v
        };
        for values in [
            vec![],
            vec![kw("a"), kw("b")],
            vec![kw("a"); w],
            pad(
                vec![
                    kw("z"),
                    kw("a"),
                    Int(0),
                    Float(1.0),
                    Bool(true),
                    TagSet(sv(&["x", "a"])),
                    Float(f64::NAN),
                ],
                kw("m"),
            ),
            pad(
                vec![Float(f64::NAN), Float(f64::INFINITY)],
                TagSet(sv(&["x"])),
            ),
            vec![Float(0.0); w],
            vec![Bool(false); w],
        ] {
            let want = ir.iter().enumerate().fold(0u16, |m, (i, r)| {
                let hit = r
                    .iter()
                    .find(|(f, _)| f == &attr)
                    .is_some_and(|(_, v)| values.iter().any(|q| matches_payload_eq(v, q)));
                m | (u16::from(hit) << i)
            });
            assert_eq!(run(&ip(values)), want);
        }
        assert_eq!(
            run(&And(vec![
                ip(pad(vec![kw("a")], kw("z"))),
                Or(vec![ip(vec![]), ip(vec![kw("a"); w])])
            ])),
            0b101
        );
    }
}
