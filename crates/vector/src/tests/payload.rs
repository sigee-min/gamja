#![forbid(unsafe_code)]

use std::{collections::BTreeSet, sync::Arc};

use crate::payload::{
    DocBitset, DocIdSet, FilterExecutionPlan, OptimizerConfig, PayloadFieldType, PayloadIndex,
    PayloadIndexLimits, PayloadPredicate, PayloadValue, plan_filter,
};

fn kw_eq(field: &str, v: &str) -> PayloadPredicate {
    PayloadPredicate::Eq {
        attribute: field.into(),
        value: PayloadValue::Keyword(v.into()),
    }
}
fn bool_eq(field: &str, value: bool) -> PayloadPredicate {
    PayloadPredicate::BoolEq {
        attribute: field.into(),
        value,
    }
}
fn range(field: &str, min: f64, min_inc: bool, max: f64, max_inc: bool) -> PayloadPredicate {
    PayloadPredicate::RangeBounds {
        attribute: field.into(),
        min: Some(min),
        min_inclusive: min_inc,
        max: Some(max),
        max_inclusive: max_inc,
    }
}
fn tags_all(field: &str, tags: &[&str]) -> PayloadPredicate {
    PayloadPredicate::TagContainsAll {
        attribute: field.into(),
        tags: tags.iter().map(|&s| s.into()).collect(),
    }
}
fn tags_any(field: &str, tags: &[&str]) -> PayloadPredicate {
    PayloadPredicate::TagContainsAny {
        attribute: field.into(),
        tags: tags.iter().map(|&s| s.into()).collect(),
    }
}

#[test]
fn payload_index_crud_predicates_and_optimizer_plans() {
    let mut idx = PayloadIndex::new();
    for (f, t) in [
        ("category", PayloadFieldType::Keyword),
        ("price", PayloadFieldType::Numeric),
        ("active", PayloadFieldType::Bool),
        ("tags", PayloadFieldType::TagSet),
    ] {
        idx.define_field(f, t).unwrap();
    }
    let upsert = |idx: &mut PayloadIndex, id, cat: &str, price, act, tags: &[&str]| {
        idx.upsert_doc(
            id,
            &[
                ("category", PayloadValue::Keyword(cat.into())),
                ("price", PayloadValue::Float(price)),
                ("active", PayloadValue::Bool(act)),
                (
                    "tags",
                    PayloadValue::TagSet(tags.iter().map(|&s| s.into()).collect()),
                ),
            ],
        )
        .unwrap();
    };
    upsert(&mut idx, 1, "books", 19.5, true, &["rust", "db"]);
    upsert(&mut idx, 2, "books", 45.0, false, &["rust", "ai"]);
    upsert(&mut idx, 3, "music", 15.0, true, &["jazz", "db"]);
    assert_eq!(idx.total_docs(), 3);
    upsert(&mut idx, 2, "books", 25.0, true, &["ai"]);

    let rp = range("price", 15.0, false, 30.0, true);
    assert_eq!(idx.estimate_cardinality(&rp).unwrap(), 2);
    assert_eq!(idx.evaluate(&rp).unwrap().to_sorted_vec(), vec![1, 2]);

    let combo = PayloadPredicate::And(vec![
        kw_eq("category", "books"),
        bool_eq("active", true),
        tags_any("tags", &["db", "jazz"]),
    ]);
    assert_eq!(
        (
            idx.estimate_cardinality(&combo).unwrap(),
            idx.evaluate(&combo).unwrap().to_sorted_vec()
        ),
        (1, vec![1])
    );
    let tall = tags_all("tags", &["rust", "db"]);
    assert_eq!(idx.evaluate(&tall).unwrap().to_sorted_vec(), vec![1]);

    let or_p = PayloadPredicate::Or(vec![
        PayloadPredicate::In {
            attribute: "category".into(),
            values: vec![PayloadValue::Keyword("music".into())],
        },
        tags_any("tags", &["ai"]),
    ]);
    assert_eq!(idx.evaluate(&or_p).unwrap().to_sorted_vec(), vec![2, 3]);

    assert!(idx.remove_doc(1) && !idx.remove_doc(1) && idx.total_docs() == 2);
    assert!(idx.evaluate(&tall).unwrap().to_sorted_vec().is_empty());
    assert!(
        idx.upsert_doc(9, &[("price", PayloadValue::Keyword("oops".into()))])
            .is_err()
    );

    // Cost-based optimizer switching: PreFilterExact vs PostFilterIvfBitmap.
    let mut opt = PayloadIndex::new();
    for id in 0..1_000u32 {
        let tier = if id < 20 {
            "rare"
        } else if id < 420 {
            "mid"
        } else {
            "common"
        };
        opt.upsert_doc(
            id,
            &[
                ("tier", PayloadValue::Keyword(tier.into())),
                ("score", PayloadValue::Float(id as f64)),
            ],
        )
        .unwrap();
    }
    let cfg = OptimizerConfig::default();
    let rare = plan_filter(&opt, &kw_eq("tier", "rare"), cfg).unwrap();
    assert_eq!(
        (
            rare.plan,
            rare.matched_count,
            rare.selectivity_bps,
            rare.to_sorted_ids().len()
        ),
        (FilterExecutionPlan::PreFilterExact, 20, 200, 20)
    );
    let mid = plan_filter(&opt, &kw_eq("tier", "mid"), cfg).unwrap();
    assert_eq!(
        (mid.plan, mid.matched_count, mid.selectivity_bps),
        (FilterExecutionPlan::PostFilterIvfBitmap, 400, 4_000)
    );
    assert!(matches!(mid.matches, DocIdSet::Bitset(_)));
    let bs = mid.into_bitset();
    assert!(!bs.contains(19) && bs.contains(20) && bs.contains(419) && !bs.contains(420));
    let small_r = plan_filter(&opt, &range("score", 0.0, true, 199.0, true), cfg).unwrap();
    assert_eq!(
        (small_r.plan, small_r.matched_count),
        (FilterExecutionPlan::PreFilterExact, 200)
    );
}

fn in_keywords(field: &str, terms: &[&str]) -> PayloadPredicate {
    PayloadPredicate::In {
        attribute: field.into(),
        values: terms
            .iter()
            .map(|term| PayloadValue::Keyword((*term).into()))
            .collect(),
    }
}

#[test]
fn payload_bulk_union_matches_oracle_at_boundaries() {
    let docs: &[(u32, &str, &[&str])] = &[
        (0, "a", &["a", "b"]),
        (63, "b", &["b", "c"]),
        (64, "c", &["a", "c"]),
        (99, "other", &[]),
        (u32::MAX - 1, "a", &["a"]),
        (u32::MAX, "c", &["c"]),
    ];
    let mut idx = PayloadIndex::new();
    for &(id, category, tags) in docs {
        idx.upsert_doc(
            id,
            &[
                ("category", PayloadValue::Keyword(category.into())),
                (
                    "tags",
                    PayloadValue::TagSet(tags.iter().map(|tag| (*tag).into()).collect()),
                ),
                ("active", PayloadValue::Bool(id == 99)),
            ],
        )
        .unwrap();
    }

    for terms in [
        &[][..],
        &["missing"][..],
        &["a"][..],
        &["a", "a", "missing"][..],
        &["c", "b", "a", "missing", "c"][..],
    ] {
        let expected_keywords: Vec<_> = docs
            .iter()
            .filter(|(_, category, _)| terms.contains(category))
            .map(|(id, _, _)| *id)
            .collect();
        let expected_tags: Vec<_> = docs
            .iter()
            .filter(|(_, _, tags)| tags.iter().any(|tag| terms.contains(tag)))
            .map(|(id, _, _)| *id)
            .collect();
        for (predicate, expected) in [
            (in_keywords("category", terms), &expected_keywords),
            (in_keywords("tags", terms), &expected_tags),
            (tags_any("tags", terms), &expected_tags),
            (
                PayloadPredicate::Or(terms.iter().map(|tag| kw_eq("tags", tag)).collect()),
                &expected_tags,
            ),
            (
                PayloadPredicate::Or(vec![
                    in_keywords("tags", terms),
                    PayloadPredicate::Or(vec![
                        tags_any("tags", terms),
                        in_keywords("unknown", terms),
                        PayloadPredicate::Or(vec![]),
                    ]),
                ]),
                &expected_tags,
            ),
        ] {
            let actual = idx.evaluate(&predicate).unwrap();
            assert_eq!(actual.len(), expected.len());
            assert_eq!(&actual.to_sorted_vec(), expected);
            let planned = plan_filter(&idx, &predicate, OptimizerConfig::default()).unwrap();
            assert_eq!(planned.plan, FilterExecutionPlan::PreFilterExact);
            assert_eq!(planned.matched_count, expected.len());
            assert_eq!(&planned.to_sorted_ids(), expected);
        }
    }

    // Or also accepts computed child sets (including the live-doc bitmap).
    let computed = PayloadPredicate::Or(vec![
        PayloadPredicate::And(vec![tags_all("tags", &["a"]), kw_eq("category", "a")]),
        bool_eq("active", true),
        tags_any("tags", &["missing"]),
    ]);
    assert_eq!(
        idx.evaluate(&computed).unwrap().to_sorted_vec(),
        vec![0, 99, u32::MAX - 1]
    );
    let all = PayloadPredicate::Or(vec![
        computed,
        PayloadPredicate::And(vec![]),
        tags_all("tags", &[]),
        kw_eq("category", "c"),
    ]);
    let actual = idx.evaluate(&all).unwrap();
    assert_eq!(actual.len(), docs.len());
    assert_eq!(
        actual.to_sorted_vec(),
        docs.iter().map(|(id, _, _)| *id).collect::<Vec<_>>()
    );

    // The bitmap union must maintain its count for both dense and overflow
    // words, including a repeated ID in the final u32 word.
    let a = DocBitset::from_sorted_ids(&[0, 63, u32::MAX - 1]);
    let b = DocBitset::from_sorted_ids(&[64, u32::MAX - 1, u32::MAX]);
    for merged in [a.union(&b), b.union(&a)] {
        assert_eq!(merged.len(), 5);
        assert_eq!(
            merged.to_sorted_vec(),
            vec![0, 63, 64, u32::MAX - 1, u32::MAX]
        );
    }
}

#[test]
fn payload_bulk_union_preserves_late_validation_errors() {
    let mut idx = PayloadIndex::new();
    idx.upsert_doc(
        7,
        &[
            ("category", PayloadValue::Keyword("a".into())),
            ("price", PayloadValue::Float(1.0)),
        ],
    )
    .unwrap();

    let invalid_in = PayloadPredicate::In {
        attribute: "category".into(),
        values: vec![PayloadValue::Keyword("a".into()), PayloadValue::Bool(true)],
    };
    let invalid_numeric = PayloadPredicate::In {
        attribute: "price".into(),
        values: vec![PayloadValue::Float(1.0), PayloadValue::Float(f64::NAN)],
    };
    for invalid in [invalid_in, invalid_numeric, tags_any("category", &[])] {
        assert!(matches!(
            idx.evaluate(&invalid),
            Err(crate::Error::InvalidArgument(_))
        ));
        // A match-all branch must not hide a later invalid union child.
        let nested = PayloadPredicate::Or(vec![
            PayloadPredicate::And(vec![]),
            PayloadPredicate::Or(vec![kw_eq("category", "a"), invalid]),
        ]);
        assert!(matches!(
            idx.evaluate(&nested),
            Err(crate::Error::InvalidArgument(_))
        ));
    }
    assert_eq!(
        idx.evaluate(&kw_eq("category", "a"))
            .unwrap()
            .to_sorted_vec(),
        vec![7]
    );
}

#[test]
fn payload_bulk_union_allocation_and_visit_benchmark() {
    // Deterministic work/space counters instead of wall-clock budgets.
    // At most 8,192 documents per fixture; data construction is excluded.
    const PER_TERM: u32 = 128;
    for term_count in [16u32, 64] {
        for stride in [PER_TERM, PER_TERM / 2, 0] {
            let terms: Vec<_> = (0..term_count).map(|i| format!("term-{i}")).collect();
            let posting_ranges: Vec<_> = (0..term_count)
                .map(|i| i * stride..i * stride + PER_TERM)
                .collect();
            let doc_count = (term_count - 1) * stride + PER_TERM;
            let mut idx = PayloadIndex::new();
            for id in 0..doc_count {
                let tags = posting_ranges
                    .iter()
                    .zip(&terms)
                    .filter(|(range, _)| range.contains(&id))
                    .map(|(_, tag)| tag.clone())
                    .collect();
                idx.upsert_doc(id, &[("tags", PayloadValue::TagSet(tags))])
                    .unwrap();
            }

            // Repeat a nonempty posting and include a missing term in each
            // predicate. The independent ordered-set oracle also provides a
            // conservative baseline for the old left-deep merges (excluding
            // the per-term input copies and the first accumulator allocation).
            let mut requested: Vec<_> = terms.iter().map(String::as_str).collect();
            requested.extend([terms[0].as_str(), "missing"]);
            let mut oracle = BTreeSet::new();
            let mut legacy_visits = 0;
            let mut total_postings = 0;
            for posting in posting_ranges
                .iter()
                .chain(std::iter::once(&posting_ranges[0]))
            {
                let len = posting.len();
                total_postings += len;
                if !oracle.is_empty() {
                    legacy_visits += oracle.len() + len;
                }
                oracle.extend(posting.clone());
            }
            let expected: Vec<_> = oracle.into_iter().collect();
            let legacy_requested_bytes = legacy_visits * std::mem::size_of::<u32>();

            for predicate in [
                in_keywords("tags", &requested),
                tags_any("tags", &requested),
                PayloadPredicate::Or(requested.iter().map(|tag| kw_eq("tags", tag)).collect()),
            ] {
                let (measured, stats) = idx.measure_posting_union(&predicate).unwrap();
                assert_eq!(measured.to_sorted_vec(), expected);
                assert_eq!(idx.evaluate(&predicate).unwrap().to_sorted_vec(), expected);
                let planned = plan_filter(&idx, &predicate, OptimizerConfig::default()).unwrap();
                let expected_plan = if expected.len() <= 256 {
                    FilterExecutionPlan::PreFilterExact
                } else {
                    FilterExecutionPlan::PostFilterIvfBitmap
                };
                assert_eq!(planned.plan, expected_plan);
                assert_eq!(planned.matched_count, expected.len());
                assert_eq!(planned.selectivity_bps, 10_000);
                assert_eq!(planned.to_sorted_ids(), expected);
                assert_eq!(stats.owned_postings, 0);
                assert_eq!(stats.element_visits, total_postings);
                assert!(stats.element_visits < legacy_visits);
                assert!(
                    stats.requested_bytes * 2 < legacy_requested_bytes,
                    "terms={term_count} stride={stride}: {stats:?} vs {legacy_requested_bytes} legacy bytes"
                );
                eprintln!(
                    "terms={term_count} stride={stride} visits={}/{} requested_bytes={}/{}",
                    stats.element_visits,
                    legacy_visits,
                    stats.requested_bytes,
                    legacy_requested_bytes
                );
            }

            // Nested union-only branches are flattened into the same cursor
            // merge; none materializes an intermediate sorted child result.
            let split = requested.len() / 2;
            let nested = PayloadPredicate::Or(vec![
                in_keywords("tags", &requested[..split]),
                PayloadPredicate::Or(vec![
                    tags_any("tags", &requested[split..]),
                    PayloadPredicate::Or(vec![]),
                ]),
            ]);
            let (measured, stats) = idx.measure_posting_union(&nested).unwrap();
            assert_eq!(measured.to_sorted_vec(), expected);
            assert_eq!(idx.evaluate(&nested).unwrap().to_sorted_vec(), expected);
            assert_eq!(stats.owned_postings, 0);
            assert_eq!(stats.element_visits, total_postings);
        }
    }
}

#[test]
fn payload_bulk_union_bounds_live_owned_computed_children() {
    const MATCHED: u32 = 1024;
    const CHILDREN: u32 = 64;
    let mut idx = PayloadIndex::new();
    for ordinal in 0..=MATCHED + 1 {
        // Include a borrowed posting at the highest possible ID, with an
        // unmatched sparse ID to ensure the union is not simply match-all.
        let id = match ordinal {
            MATCHED => u32::MAX,
            n if n == MATCHED + 1 => u32::MAX - 1,
            n => n,
        };
        let tags = if ordinal < MATCHED - 1 {
            vec!["shared".into(), "overlap".into()]
        } else {
            vec![]
        };
        idx.upsert_doc(
            id,
            &[
                ("score", PayloadValue::Float(ordinal as f64)),
                ("tags", PayloadValue::TagSet(tags)),
                ("tail", PayloadValue::Bool(ordinal == MATCHED)),
            ],
        )
        .unwrap();
    }

    let children: Vec<_> = (0..CHILDREN)
        .map(|i| match i % 3 {
            // All but the last range omit the final computed ID. Tag
            // intersections contribute ID 0, which the ranges also omit.
            0 => range(
                "score",
                (1 + i % 16) as f64,
                true,
                (if i == CHILDREN - 1 {
                    MATCHED - 1
                } else {
                    MATCHED - 2
                }) as f64,
                true,
            ),
            1 => tags_all("tags", &["shared", "overlap"]),
            _ => PayloadPredicate::And(vec![
                tags_all("tags", &["shared"]),
                range("score", 1.0, true, (MATCHED - 2) as f64, true),
            ]),
        })
        .collect();
    // Each computed child materializes a sorted result, not a borrowed
    // posting or bitmap. Verify the workload really has high overlap.
    let mut total_owned = 0;
    let mut largest_child_capacity = 0;
    for child in &children {
        let DocIdSet::Sorted(ids) = idx.evaluate(child).unwrap() else {
            panic!("expected a computed sorted child");
        };
        assert!(ids.len() >= MATCHED as usize - 17);
        total_owned += ids.len();
        largest_child_capacity = largest_child_capacity.max(ids.capacity());
    }

    let computed_only = PayloadPredicate::Or(children.clone());
    let computed_expected = DocIdSet::Sorted((0..MATCHED).collect());
    assert_eq!(idx.evaluate(&computed_only).unwrap(), computed_expected);

    let predicate = PayloadPredicate::Or(vec![
        PayloadPredicate::Or(children[..32].to_vec()),
        bool_eq("tail", true),
        PayloadPredicate::Or(children[32..].to_vec()),
    ]);
    let expected: Vec<_> = (0..MATCHED).chain([u32::MAX]).collect();
    let (measured, stats) = idx.measure_posting_union(&predicate).unwrap();
    assert_eq!(measured, DocIdSet::Sorted(expected.clone()));
    assert_eq!(idx.evaluate(&predicate).unwrap(), measured);
    assert_eq!(stats.owned_postings, total_owned);
    // Count actual vector capacities, including the incoming child and the
    // output allocated during consolidation/final merge. A distinct-sized
    // accumulator and up to two current buffers fit this bound even with
    // geometric growth. Retaining all children would need >=64k ID slots.
    assert!(stats.peak_live_owned_ids >= largest_child_capacity);
    assert!(
        stats.peak_live_owned_ids <= 4 * expected.len(),
        "peak live ID capacity must scale with distinct IDs, not all children: {stats:?}"
    );
    assert!(stats.peak_live_owned_ids * 8 < total_owned);
    eprintln!("overlapping computed children: {stats:?}");

    let reference = range("score", 0.0, true, MATCHED as f64, true);
    for (cfg, execution) in [
        (
            OptimizerConfig::default(),
            FilterExecutionPlan::PostFilterIvfBitmap,
        ),
        (
            OptimizerConfig {
                prefilter_max_docs: expected.len(),
                ..OptimizerConfig::default()
            },
            FilterExecutionPlan::PreFilterExact,
        ),
    ] {
        let planned = plan_filter(&idx, &predicate, cfg).unwrap();
        assert_eq!(planned, plan_filter(&idx, &reference, cfg).unwrap());
        assert_eq!(planned.plan, execution);
        assert_eq!(planned.matched_count, expected.len());
        assert_eq!(planned.total_docs, MATCHED as usize + 2);
        assert_eq!(planned.to_sorted_ids(), expected);
    }

    // A bitmap arriving before or after computed sorted children must absorb
    // their IDs without suppressing evaluation of subsequent children.
    let all = PayloadPredicate::And(vec![]);
    let all_expected: Vec<_> = (0..MATCHED).chain([u32::MAX - 1, u32::MAX]).collect();
    for mixed in [
        PayloadPredicate::Or(vec![all.clone(), predicate.clone()]),
        PayloadPredicate::Or(vec![predicate.clone(), all.clone(), predicate.clone()]),
    ] {
        let result = idx.evaluate(&mixed).unwrap();
        assert!(matches!(result, DocIdSet::Bitset(_)));
        assert_eq!(result.to_sorted_vec(), all_expected);
        assert_eq!(
            plan_filter(&idx, &mixed, OptimizerConfig::default()).unwrap(),
            plan_filter(&idx, &all, OptimizerConfig::default()).unwrap()
        );
    }

    // Validate even after many computed children have been consolidated, in
    // traversal order, for both computed and borrowed invalid predicates.
    let invalid_computed = range("score", f64::NAN, true, 1.0, true);
    let invalid_borrowed = tags_any("score", &["not-a-tag"]);
    let computed_error = idx.evaluate(&invalid_computed).unwrap_err().to_string();
    let borrowed_error = idx.evaluate(&invalid_borrowed).unwrap_err().to_string();
    assert_ne!(computed_error, borrowed_error);
    for (first, second, error) in [
        (
            invalid_computed.clone(),
            invalid_borrowed.clone(),
            computed_error,
        ),
        (invalid_borrowed, invalid_computed, borrowed_error),
    ] {
        let invalid = PayloadPredicate::Or(vec![
            predicate.clone(),
            PayloadPredicate::Or(vec![first, second]),
        ]);
        assert_eq!(idx.evaluate(&invalid).unwrap_err().to_string(), error);
        assert_eq!(
            idx.measure_posting_union(&invalid).unwrap_err().to_string(),
            error
        );
        assert_eq!(
            plan_filter(&idx, &invalid, OptimizerConfig::default())
                .unwrap_err()
                .to_string(),
            error
        );
        let after_bitmap = PayloadPredicate::Or(vec![all.clone(), invalid]);
        assert_eq!(idx.evaluate(&after_bitmap).unwrap_err().to_string(), error);
    }
}

#[test]
fn doc_id_set_mixed_and_and_arc_interning() {
    let a = DocIdSet::from_sorted(vec![1, 3, 5, 100, 101]);
    let b = DocIdSet::from_bitset(DocBitset::from_sorted_ids(&[2, 3, 100, 200]));
    assert_eq!(a.intersect(&b).to_sorted_vec(), vec![3, 100]);
    assert_eq!(a.union(&b).to_sorted_vec(), vec![1, 2, 3, 5, 100, 101, 200]);
    assert!(b.contains(100) && !b.contains(101));

    let dense: Vec<u32> = (0..1_000).step_by(2).collect();
    let sparse = [4u32, 100, 512, 998, 1_500];
    let disjoint = [1u32, 3, 5, 999];
    let sorted = DocIdSet::from_sorted(dense.clone());
    let bitset = DocIdSet::from_bitset(DocBitset::from_sorted_ids(&dense));
    for got in [
        sorted.intersect_sorted_slice(&sparse),
        bitset.intersect_sorted_slice(&sparse),
        DocIdSet::from_sorted(sparse.to_vec()).intersect_sorted_slice(&dense),
    ] {
        assert_eq!(got.to_sorted_vec(), vec![4, 100, 512, 998]);
    }
    let mid: Vec<u32> = (100..600).step_by(3).collect();
    let exp_mid: Vec<u32> = mid.iter().copied().filter(|x| x % 2 == 0).collect();
    assert_eq!(sorted.intersect_sorted_slice(&mid).to_sorted_vec(), exp_mid);
    assert_eq!(bitset.intersect_sorted_slice(&mid).to_sorted_vec(), exp_mid);
    assert!(sorted.intersect_sorted_slice(&disjoint).is_empty());
    assert!(bitset.intersect_sorted_slice(&disjoint).is_empty());
    assert!(sorted.intersect_sorted_slice(&[]).is_empty());
    assert!(DocIdSet::empty().intersect_sorted_slice(&dense).is_empty());

    let mut idx = PayloadIndex::new();
    for id in 0..240u32 {
        let tenant = match id % 12 {
            0 => "acme",
            1 | 2 => "beta",
            _ => "gamma",
        };
        let mut tags = vec!["common".into()];
        for (d, t) in [(3, "fast"), (4, "verified"), (5, "prod")] {
            if id % d == 0 {
                tags.push(t.into());
            }
        }
        idx.upsert_doc(
            id,
            &[
                ("tenant", PayloadValue::Keyword(tenant.into())),
                ("active", PayloadValue::Bool(id % 2 == 0)),
                ("score", PayloadValue::Float(id as f64)),
                ("tags", PayloadValue::TagSet(tags)),
                (
                    "region",
                    PayloadValue::Keyword(if id % 2 == 0 { "us" } else { "eu" }.into()),
                ),
            ],
        )
        .unwrap();
    }
    for f in ["tenant", "active", "score", "tags", "region"] {
        let canon = idx.field_key_arc(f).unwrap();
        for d in [0, 1, 239] {
            assert!(Arc::ptr_eq(canon, idx.doc_field_key_arc(d, f).unwrap()));
        }
    }

    assert_eq!(
        idx.evaluate(&tags_all("tags", &["prod"]))
            .unwrap()
            .to_sorted_vec(),
        (0..240u32).filter(|d| d % 5 == 0).collect::<Vec<_>>()
    );
    assert_eq!(
        idx.evaluate(&tags_all("tags", &["common", "fast", "verified", "prod"]))
            .unwrap()
            .to_sorted_vec(),
        vec![0, 60, 120, 180]
    );
    assert!(
        idx.evaluate(&tags_all("tags", &["common", "nonexistent"]))
            .unwrap()
            .is_empty()
    );
    assert_eq!(idx.evaluate(&tags_all("tags", &[])).unwrap().len(), 240);

    let mixed = PayloadPredicate::And(vec![
        PayloadPredicate::Or(vec![
            range("score", 0.0, true, 150.0, true),
            PayloadPredicate::In {
                attribute: "tenant".into(),
                values: vec![
                    PayloadValue::Keyword("acme".into()),
                    PayloadValue::Keyword("beta".into()),
                ],
            },
        ]),
        range("score", 20.0, true, 200.0, false),
        tags_all("tags", &["common", "fast", "prod"]),
        bool_eq("active", true),
        kw_eq("tenant", "acme"),
    ]);
    assert_eq!(
        idx.evaluate(&mixed).unwrap().to_sorted_vec(),
        vec![60, 120, 180]
    );

    let empty = PayloadPredicate::And(vec![
        PayloadPredicate::Or(vec![bool_eq("active", true), bool_eq("active", false)]),
        range("score", 0.0, true, 240.0, true),
        kw_eq("tenant", "no-such-tenant"),
    ]);
    assert!(idx.evaluate(&empty).unwrap().is_empty());
}

#[test]
fn explicit_id_replacement_and_rejection_preserve_membership() {
    let mut idx = PayloadIndex::with_limits(PayloadIndexLimits {
        max_docs: 1,
        ..PayloadIndexLimits::default()
    })
    .unwrap();
    let field = "alpine-sensor-zone";
    for zone in ["ridge", "valley", "ridge", "ridge"] {
        idx.upsert_doc(u32::MAX, &[(field, PayloadValue::Keyword(zone.into()))])
            .unwrap();
        assert_eq!(idx.total_docs(), 1);
        assert_eq!(idx.total_postings(), 1);
        assert_eq!(
            idx.evaluate(&kw_eq(field, zone)).unwrap().to_sorted_vec(),
            [u32::MAX]
        );
    }
    assert!(matches!(
        idx.upsert_doc(u32::MAX, &[(field, PayloadValue::Bool(true))]),
        Err(crate::Error::InvalidArgument(_))
    ));
    assert!(matches!(
        idx.upsert_doc(0, &[(field, PayloadValue::Keyword("valley".into()))]),
        Err(crate::Error::ResourceExhausted(_))
    ));
    assert!(!idx.remove_doc(0));
    assert_eq!(
        idx.evaluate(&kw_eq(field, "ridge"))
            .unwrap()
            .to_sorted_vec(),
        [u32::MAX]
    );
    assert!(idx.evaluate(&kw_eq(field, "valley")).unwrap().is_empty());
    assert!(idx.remove_doc(u32::MAX));
    idx.assert_no_retired_docs();
    idx.upsert_doc(0, &[]).unwrap();
    assert!(idx.remove_doc(0));
    idx.assert_no_retired_docs();
}

#[test]
fn sparse_explicit_id_churn_releases_all_occupancy() {
    let mut idx = PayloadIndex::new();
    let attrs = [("isotope", PayloadValue::Keyword("argon".into()))];
    // Keep a neighbor in the same overflow word while retiring distinct words.
    idx.upsert_doc(u32::MAX, &attrs).unwrap();
    for word in 0..1024 {
        let id = u32::MAX - 1 - word * u64::BITS;
        idx.upsert_doc(id, &attrs).unwrap();
        assert!(idx.remove_doc(id));
        assert!(!idx.remove_doc(id));
        assert_eq!(idx.total_docs(), 1);
        assert_eq!(idx.total_postings(), 1);
    }
    assert_eq!(
        idx.evaluate(&kw_eq("isotope", "argon"))
            .unwrap()
            .to_sorted_vec(),
        [u32::MAX]
    );
    assert!(idx.remove_doc(u32::MAX));
    idx.assert_no_retired_docs();
}

#[test]
fn sparse_bitset_handles_extreme_ids() {
    let mut bs = DocBitset::from_sorted_ids(&[2, u32::MAX - 1, u32::MAX]);
    assert!(bs.contains(2) && bs.contains(u32::MAX - 1) && bs.contains(u32::MAX));
    assert_eq!(bs.to_sorted_vec(), vec![2, u32::MAX - 1, u32::MAX]);
    assert!(bs.remove(u32::MAX));
    assert!(!bs.contains(u32::MAX));
    assert_eq!(
        bs.intersect(&DocBitset::from_sorted_ids(&[u32::MAX - 1, 5]))
            .to_sorted_vec(),
        vec![u32::MAX - 1]
    );
}

#[test]
fn payload_index_incremental_updates_and_bounds_are_atomic() {
    let limits = PayloadIndexLimits {
        max_docs: 3,
        max_fields: 3,
        max_terms_per_field: 2,
        max_tags_per_doc: 2,
        max_value_bytes: 16,
        max_total_postings: 5,
    };
    let mut idx = PayloadIndex::with_limits(limits).unwrap();
    idx.upsert_doc(
        1,
        &[
            ("cat", PayloadValue::Keyword("books".into())),
            ("tags", PayloadValue::TagSet(vec!["a".into(), "b".into()])),
        ],
    )
    .unwrap();
    assert_eq!(idx.total_postings(), 3);

    // Incremental update changing only tag `b` -> `c` keeps `cat` and `a` accurate.
    idx.upsert_doc(
        1,
        &[
            ("cat", PayloadValue::Keyword("books".into())),
            ("tags", PayloadValue::TagSet(vec!["a".into(), "c".into()])),
        ],
    )
    .unwrap();
    assert_eq!(idx.total_postings(), 3);
    assert_eq!(
        idx.evaluate(&kw_eq("cat", "books"))
            .unwrap()
            .to_sorted_vec(),
        vec![1]
    );
    assert!(idx.evaluate(&tags_all("tags", &["b"])).unwrap().is_empty());
    assert_eq!(
        idx.evaluate(&tags_all("tags", &["a", "c"]))
            .unwrap()
            .to_sorted_vec(),
        vec![1]
    );

    // Violations fail closed atomically with zero partial state mutation.
    assert!(
        idx.upsert_doc(2, &[("cat", PayloadValue::Keyword("x".repeat(17)))])
            .is_err()
    );
    assert!(
        idx.upsert_doc(
            2,
            &[(
                "tags",
                PayloadValue::TagSet(vec!["x".into(), "y".into(), "z".into()])
            )]
        )
        .is_err()
    );
    // `max_terms_per_field = 2`: `tags` already has `a` and `c`; adding `d` must fail cleanly.
    assert!(matches!(
        idx.upsert_doc(
            2,
            &[
                ("cat", PayloadValue::Keyword("music".into())),
                ("tags", PayloadValue::TagSet(vec!["d".into()]))
            ]
        ),
        Err(crate::Error::ResourceExhausted(_))
    ));
    assert_eq!(idx.total_docs(), 1);
    assert_eq!(idx.total_postings(), 3);
    assert!(idx.evaluate(&kw_eq("cat", "music")).unwrap().is_empty());

    // `max_total_postings = 5`: adding 2 postings fits (`3 + 2 == 5`), 6th posting rejects.
    idx.upsert_doc(
        2,
        &[
            ("cat", PayloadValue::Keyword("music".into())),
            ("tags", PayloadValue::TagSet(vec!["a".into()])),
        ],
    )
    .unwrap();
    assert_eq!(idx.total_postings(), 5);
    assert!(matches!(
        idx.upsert_doc(3, &[("cat", PayloadValue::Keyword("books".into()))]),
        Err(crate::Error::ResourceExhausted(_))
    ));
    assert_eq!(idx.total_docs(), 2);
    assert_eq!(idx.total_postings(), 5);

    // Updating an existing document must account for shared terms: removing its
    // posting for `a` cannot retire the dictionary entry while doc 2 owns one.
    assert!(matches!(
        idx.upsert_doc(
            1,
            &[
                ("cat", PayloadValue::Keyword("music".into())),
                ("tags", PayloadValue::TagSet(vec!["d".into(), "c".into()])),
            ]
        ),
        Err(crate::Error::ResourceExhausted(_))
    ));
    // Adding only an existing term would exceed the global posting limit, even
    // though the dictionary itself is still within bounds.
    assert!(matches!(
        idx.upsert_doc(
            2,
            &[
                ("tags", PayloadValue::TagSet(vec!["c".into(), "a".into()])),
                ("cat", PayloadValue::Keyword("music".into())),
            ]
        ),
        Err(crate::Error::ResourceExhausted(_))
    ));
    assert_eq!(idx.total_docs(), 2);
    assert_eq!(idx.total_postings(), 5);
    assert_eq!(
        idx.evaluate(&kw_eq("cat", "books"))
            .unwrap()
            .to_sorted_vec(),
        vec![1]
    );
    assert_eq!(
        idx.evaluate(&kw_eq("cat", "music"))
            .unwrap()
            .to_sorted_vec(),
        vec![2]
    );
    assert_eq!(
        idx.evaluate(&tags_all("tags", &["a"]))
            .unwrap()
            .to_sorted_vec(),
        vec![1, 2]
    );
    assert_eq!(
        idx.evaluate(&tags_all("tags", &["c"]))
            .unwrap()
            .to_sorted_vec(),
        vec![1]
    );
    assert!(idx.evaluate(&tags_all("tags", &["d"])).unwrap().is_empty());

    // At both limits, each sole-owner term retirement permits exactly one new
    // term. Reorder the input fields and tags on each repeated update.
    let mut retired = "c";
    for added in ["d", "e", "c"] {
        idx.upsert_doc(
            1,
            &[
                ("tags", PayloadValue::TagSet(vec![added.into(), "a".into()])),
                ("cat", PayloadValue::Keyword("books".into())),
            ],
        )
        .unwrap();
        assert_eq!(idx.total_postings(), 5);
        assert!(
            idx.evaluate(&tags_all("tags", &[retired]))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            idx.evaluate(&tags_all("tags", &[added, "a"]))
                .unwrap()
                .to_sorted_vec(),
            vec![1]
        );
        assert_eq!(
            idx.evaluate(&tags_all("tags", &["a"]))
                .unwrap()
                .to_sorted_vec(),
            vec![1, 2]
        );
        retired = added;
    }

    // Duplicate inputs collapse to a single posting; an already canonicalized
    // set is a no-op. Empty and omitted sets both remove all of the doc's tags.
    for (tags, expected_postings) in [
        (vec!["a".into(), "a".into()], 4),
        (vec!["a".into()], 4),
        (vec![], 3),
        (vec!["d".into(), "a".into()], 5),
    ] {
        idx.upsert_doc(
            1,
            &[
                ("cat", PayloadValue::Keyword("books".into())),
                ("tags", PayloadValue::TagSet(tags)),
            ],
        )
        .unwrap();
        assert_eq!(idx.total_postings(), expected_postings);
    }
    idx.upsert_doc(1, &[("cat", PayloadValue::Keyword("books".into()))])
        .unwrap();
    assert_eq!(idx.total_postings(), 3);
    assert_eq!(
        idx.evaluate(&tags_all("tags", &["a"]))
            .unwrap()
            .to_sorted_vec(),
        vec![2]
    );
    assert!(idx.evaluate(&tags_all("tags", &["d"])).unwrap().is_empty());
    assert!(idx.remove_doc(1));
    assert!(idx.remove_doc(2));
    assert_eq!(idx.total_docs(), 0);
    assert_eq!(idx.total_postings(), 0);
    // Both dictionary slots must be free following the removals.
    idx.upsert_doc(
        3,
        &[("tags", PayloadValue::TagSet(vec!["x".into(), "y".into()]))],
    )
    .unwrap();
    assert_eq!(idx.total_postings(), 2);
    assert_eq!(
        idx.evaluate(&tags_all("tags", &["x", "y"]))
            .unwrap()
            .to_sorted_vec(),
        vec![3]
    );
}
