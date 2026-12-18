use super::*;
use crate::{
    keys,
    test_support::{simple_schema, tkey},
};
use contracts::table::{
    AttributeValue, ConditionExpr, FilterExpr, Item, KeyScalar, ReturnValues, TableId, TableKey,
    UpdateExpr, cmp_number_str,
};
use model::Error;
use std::{cmp::Ordering, collections::BTreeMap};

fn sample_item() -> Item {
    let nested = BTreeMap::from([
        ("score".into(), AttributeValue::N("42.5".into())),
        ("active".into(), AttributeValue::Bool(true)),
    ]);
    let meta = BTreeMap::from([
        (
            "items".into(),
            AttributeValue::L(vec![
                AttributeValue::M(nested),
                AttributeValue::S("second".into()),
                AttributeValue::S("third".into()),
            ]),
        ),
        ("note".into(), AttributeValue::S("hello world".into())),
    ]);
    BTreeMap::from([
        ("pk".into(), AttributeValue::S("user#1".into())),
        ("sk".into(), AttributeValue::N("100".into())),
        ("status".into(), AttributeValue::S("active_v2".into())),
        ("count".into(), AttributeValue::N("10".into())),
        (
            "tags".into(),
            AttributeValue::Ss(vec!["rust".into(), "storage".into()]),
        ),
        (
            "nums".into(),
            AttributeValue::Ns(vec!["1".into(), "2.5".into()]),
        ),
        ("raw".into(), AttributeValue::B(vec![1, 2, 3, 4])),
        ("nil".into(), AttributeValue::Null),
        ("vec".into(), AttributeValue::V(vec![0.5, -0.25, 1.0])),
        ("meta".into(), AttributeValue::M(meta)),
    ])
}

#[test]
fn keys_ordering_prefix_isolation_and_index_codecs() {
    let tid = TableId(7);
    let (pks, sks) = (
        ["a", "a\0", "a\0b", "ab", "b"],
        ["-100", "-2.5", "0", "1", "9.5", "10", "100.25"],
    );
    let mut rows = vec![];
    for pk in pks {
        for sk in sks {
            let tk = TableKey {
                pk: KeyScalar::String(pk.into()),
                sk: Some(KeyScalar::Number(sk.into())),
            };
            let k = keys::row_key(tid, &tk).unwrap();
            let dec = keys::decode_row_key(tid, &k).unwrap();
            assert!(
                dec.pk == tk.pk
                    && dec
                        .sk
                        .as_ref()
                        .unwrap()
                        .cmp_canonical(tk.sk.as_ref().unwrap())
                        .unwrap()
                        == Ordering::Equal
            );
            rows.push((pk, k));
        }
    }
    assert!(rows.windows(2).all(|w| w[0].1 < w[1].1));
    let pfx = keys::row_pk_prefix(tid, &KeyScalar::String("a".into())).unwrap();
    let end = keys::prefix_end(&pfx).unwrap();
    let matched: Vec<_> = rows
        .iter()
        .filter(|(_, k)| k.as_slice() >= pfx.as_slice() && k.as_slice() < end.as_slice())
        .map(|(p, _)| *p)
        .collect();
    assert!(matched.len() == sks.len() && matched.iter().all(|&p| p == "a"));

    let (tid, lsi_id, pk) = (
        TableId(42),
        keys::deterministic_index_id("by-score"),
        KeyScalar::String("p1".into()),
    );
    let k1 = keys::lsi_key(
        tid,
        lsi_id,
        &pk,
        &KeyScalar::Number("-5".into()),
        &KeyScalar::String("b".into()),
    )
    .unwrap();
    let k2 = keys::lsi_key(
        tid,
        lsi_id,
        &pk,
        &KeyScalar::Number("10".into()),
        &KeyScalar::String("a".into()),
    )
    .unwrap();
    assert!(
        k1 < k2
            && keys::decode_lsi_key(tid, lsi_id, &k1).unwrap()
                == (
                    pk,
                    KeyScalar::Number("-5".into()),
                    KeyScalar::String("b".into())
                )
    );

    let tk = TableKey {
        pk: KeyScalar::Binary(vec![0, 1, 0, 2]),
        sk: Some(KeyScalar::String("s".into())),
    };
    assert_eq!(
        keys::decode_vec_delta_key(tid, 3, &keys::vec_delta_key(tid, 3, &tk).unwrap()).unwrap(),
        tk
    );
    let (ttl1, ttl2, upper) = (
        keys::ttl_key(tid, 1000, &tk).unwrap(),
        keys::ttl_key(tid, 1001, &tk).unwrap(),
        keys::ttl_upper_bound(tid, 1000).unwrap(),
    );
    assert!(
        ttl1 < upper
            && ttl2 >= upper
            && keys::decode_ttl_key(tid, &ttl1).unwrap() == (1000, tk.clone())
    );
    assert!(
        keys::cdc_key(tid, 9).unwrap() < keys::cdc_key(tid, 10).unwrap()
            && keys::decode_cdc_key(tid, &keys::cdc_key(tid, 10).unwrap()).unwrap() == 10
    );
    assert_ne!(
        keys::meta_prefix(TableId(1)).unwrap(),
        keys::meta_prefix(TableId(2)).unwrap()
    );
    assert!(
        keys::vec_list_extent_key(tid, 1, 0).unwrap()
            < keys::vec_list_extent_key(tid, 1, 99).unwrap()
    );
    assert!(
        keys::vec_raw_extent_key(tid, 1, 0).unwrap()
            < keys::vec_raw_extent_key(tid, 1, 99).unwrap()
    );
    assert_eq!(
        keys::decode_spfresh_map_key(
            tid,
            1,
            &keys::spfresh_map_key(tid, 1, &tk.encode_composite_key().unwrap()).unwrap()
        )
        .unwrap(),
        tk
    );
    let sp = keys::encode_scalar_prefix(&KeyScalar::String("pre\0".into())).unwrap();
    assert!(
        KeyScalar::String("pre\0fix".into())
            .encode_order_key()
            .unwrap()
            .starts_with(&sp)
            && !KeyScalar::String("preX".into())
                .encode_order_key()
                .unwrap()
                .starts_with(&sp)
    );
}

#[test]
fn condition_filter_key_projection_and_update_expressions() {
    let (schema, item) = (
        simple_schema(TableId(1), "t", "pk", true).key_schema,
        sample_item(),
    );
    let names = BTreeMap::from([
        ("#st".into(), "status".into()),
        ("#m".into(), "meta".into()),
    ]);
    let vals = BTreeMap::from([
        (":pfx".into(), AttributeValue::S("active".into())),
        (":lo".into(), AttributeValue::N("40".into())),
        (":hi".into(), AttributeValue::N("100".into())),
        (":tag".into(), AttributeValue::S("rust".into())),
        (":t_str".into(), AttributeValue::S("S".into())),
        (":t_vec".into(), AttributeValue::S("V".into())),
        (":ten".into(), AttributeValue::N("10.00".into())),
        (":two".into(), AttributeValue::N("2".into())),
        (":five".into(), AttributeValue::N("5".into())),
        (":raw_pfx".into(), AttributeValue::B(vec![1, 2])),
        (":num_in".into(), AttributeValue::N("2.50".into())),
        (":missing".into(), AttributeValue::S("nope".into())),
    ]);
    let cond = ConditionExpr {
        expression: "(begins_with(#st, :pfx) AND #m.items[0].score BETWEEN :lo AND :hi) AND attribute_exists(nil) AND attribute_not_exists(ghost) AND attribute_type(#st, :t_str) AND attribute_type(vec, :t_vec) AND contains(tags, :tag) AND contains(nums, :num_in) AND begins_with(raw, :raw_pfx) AND size(tags) = :two AND size(meta.note) > :five AND count = :ten AND sk IN (:lo, :ten, :hi) OR ghost = :missing".into(),
        expr_attr_names: names.clone(), expr_attr_values: vals.clone(),
    };
    assert!(
        CompiledCondition::compile(&cond)
            .unwrap()
            .eval(&item)
            .unwrap()
    );
    for (expr, exp) in [("ghost <> :pfx", false), ("NOT (ghost = :pfx)", true)] {
        assert_eq!(
            CompiledFilter::compile(&FilterExpr {
                expression: expr.into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: vals.clone()
            })
            .unwrap()
            .eval(&item)
            .unwrap(),
            exp
        );
    }

    let kvals = BTreeMap::from([
        (":pk".into(), AttributeValue::S("user#1".into())),
        (":lo".into(), AttributeValue::N("10".into())),
        (":hi".into(), AttributeValue::N("200".into())),
    ]);
    let kc = CompiledKeyCondition::compile(
        &KeyCondition {
            expression: "pk = :pk AND sk BETWEEN :lo AND :hi".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: kvals.clone(),
        },
        &schema,
    )
    .unwrap();
    assert_eq!(
        (kc.pk, kc.sk),
        (
            KeyScalar::String("user#1".into()),
            Some(SortKeyCondition::Between {
                low: KeyScalar::Number("10".into()),
                high: KeyScalar::Number("200".into())
            })
        )
    );
    for bad in [
        "pk = :pk AND sk BETWEEN :hi AND :lo",
        "pk = :pk AND begins_with(sk, :lo)",
        "pk = :pk OR sk = :lo",
    ] {
        assert!(
            CompiledKeyCondition::compile(
                &KeyCondition {
                    expression: bad.into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: kvals.clone()
                },
                &schema
            )
            .is_err()
        );
    }

    let out = CompiledProjection::compile(
        "pk, #m.items[2], #m.items[0].score, #m.items[0].active, nonexistent",
        &names,
    )
    .unwrap()
    .apply(&item)
    .unwrap();
    assert!(
        out.get("pk") == Some(&AttributeValue::S("user#1".into()))
            && !out.contains_key("nonexistent")
    );
    let AttributeValue::M(meta) = &out["meta"] else {
        panic!()
    };
    let AttributeValue::L(items) = &meta["items"] else {
        panic!()
    };
    assert!(
        items.len() == 2
            && matches!(&items[0], AttributeValue::M(m) if m.len() == 2)
            && items[1] == AttributeValue::S("third".into())
    );

    let key = tkey("user#1", Some(100));
    let uvals = BTreeMap::from([
        (":inc".into(), AttributeValue::N("0.2".into())),
        (":base".into(), AttributeValue::N("0.1".into())),
        (
            ":extra".into(),
            AttributeValue::L(vec![AttributeValue::S("fourth".into())]),
        ),
        (
            ":add_tags".into(),
            AttributeValue::Ss(vec!["rust".into(), "nvme".into()]),
        ),
        (
            ":del_nums".into(),
            AttributeValue::Ns(vec!["1.0".into(), "2.50".into()]),
        ),
        (":new_st".into(), AttributeValue::S("ready".into())),
    ]);
    let upd = UpdateExpr {
        expression: "SET #st = :new_st, dec_sum = if_not_exists(missing_dec, :base) + :inc, meta.items = list_append(meta.items, :extra) REMOVE nil ADD count :inc, tags :add_tags DELETE nums :del_nums".into(),
        expr_attr_names: names.clone(), expr_attr_values: uvals.clone(),
    };
    let (updated, ret_new) = CompiledUpdate::compile(&upd)
        .unwrap()
        .apply(Some(&item), &key, &schema, ReturnValues::UpdatedNew)
        .unwrap();
    assert_eq!(
        (
            updated.get("dec_sum"),
            updated.get("count"),
            updated.get("status")
        ),
        (
            Some(&AttributeValue::N("0.3".into())),
            Some(&AttributeValue::N("10.2".into())),
            Some(&AttributeValue::S("ready".into()))
        )
    );
    assert!(
        !updated.contains_key("nil")
            && !updated.contains_key("nums")
            && updated.get("tags")
                == Some(&AttributeValue::Ss(vec![
                    "rust".into(),
                    "storage".into(),
                    "nvme".into()
                ]))
    );
    let ret = ret_new.unwrap();
    assert_eq!(
        (ret.get("status"), ret.get("dec_sum")),
        (
            Some(&AttributeValue::S("ready".into())),
            Some(&AttributeValue::N("0.3".into()))
        )
    );

    let (created, ret_old) = CompiledUpdate::compile(&UpdateExpr {
        expression: "SET hits = if_not_exists(hits, :base) + :inc".into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: uvals.clone(),
    })
    .unwrap()
    .apply(None, &key, &schema, ReturnValues::UpdatedOld)
    .unwrap();
    assert!(
        ret_old.is_none()
            && created.get("pk") == Some(&AttributeValue::S("user#1".into()))
            && created.get("hits") == Some(&AttributeValue::N("0.3".into()))
    );
    assert!(
        CompiledUpdate::compile(&UpdateExpr {
            expression: "SET meta.note = :new_st REMOVE meta".into(),
            expr_attr_names: names,
            expr_attr_values: uvals.clone()
        })
        .is_err()
    );
    assert!(
        CompiledUpdate::compile(&UpdateExpr {
            expression: "SET pk = :new_st".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: uvals
        })
        .unwrap()
        .apply(Some(&item), &key, &schema, ReturnValues::None)
        .is_err()
    );
    assert_eq!(
        cmp_number_str(
            &update::decimal_add("100.00", "99.95", true).unwrap(),
            "0.05"
        )
        .unwrap(),
        Ordering::Equal
    );
    assert_eq!(update::decimal_add("42.5", "42.5", true).unwrap(), "0");
}

#[test]
fn update_rejects_overlapping_targets_after_alias_resolution() {
    let names = BTreeMap::from([
        ("#doc".into(), "doc".into()),
        ("#same".into(), "doc".into()),
        ("#literal".into(), "doc.child".into()),
    ]);
    let values = BTreeMap::from([(":v".into(), AttributeValue::N("1".into()))]);

    for expression in [
        "SET doc = :v, doc = :v",
        "SET #doc = :v ADD count :v DELETE #same :v",
        "SET doc.child = :v REMOVE #doc",
        "SET #doc = :v REMOVE doc.child",
        "REMOVE doc[1].child ADD #doc[01] :v",
        "ADD #doc[1] :v DELETE doc[01] :v",
    ] {
        let error = parser::parse_update(expression, &names, &values).unwrap_err();
        assert!(
            matches!(
                error,
                Error::InvalidArgument(ref message)
                    if message.as_ref() == "two document paths overlap in a single update expression"
            ),
            "{expression}: {error:?}"
        );
    }

    parser::parse_update(
        "SET #literal = doc.child, doc.child = :v, doc.other = :v REMOVE doc0 ADD count :v DELETE tags :v",
        &names,
        &values,
    )
    .unwrap();
}

#[test]
fn update_rejects_primary_key_targets_in_every_clause() {
    let schema = simple_schema(TableId(1), "t", "pk", true).key_schema;
    let key = tkey("user#1", Some(100));
    let item = sample_item();

    for (target, attribute) in [
        ("#key", "pk"),
        ("#key.child", "pk"),
        ("#key", "sk"),
        ("#key[0]", "sk"),
    ] {
        for (expression, value) in [
            (
                format!("SET {target} = :v"),
                Some(AttributeValue::N("1".into())),
            ),
            (format!("REMOVE {target}"), None),
            (
                format!("ADD {target} :v"),
                Some(AttributeValue::N("1".into())),
            ),
            (
                format!("DELETE {target} :v"),
                Some(AttributeValue::Ss(vec!["tag".into()])),
            ),
        ] {
            let update = UpdateExpr {
                expression,
                expr_attr_names: BTreeMap::from([("#key".into(), attribute.into())]),
                expr_attr_values: value
                    .into_iter()
                    .map(|value| (":v".into(), value))
                    .collect(),
            };
            let error = CompiledUpdate::compile(&update)
                .unwrap()
                .apply(Some(&item), &key, &schema, ReturnValues::None)
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    Error::InvalidArgument(ref message)
                        if message.as_ref() == "update expression cannot modify primary key attributes"
                ),
                "{} ({attribute}): {error:?}",
                update.expression
            );
        }
    }
}

const THREE_ACTION_ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

#[test]
fn positional_list_updates_preserve_preimage_across_permutations() {
    let text = |value: &str| AttributeValue::S(value.into());
    let list =
        |values: &[&str]| AttributeValue::L(values.iter().map(|value| text(value)).collect());
    let key = tkey("user#1", None);
    let schema = simple_schema(TableId(1), "test", "pk", false);
    let item = Item::from([
        ("pk".into(), text("user#1")),
        ("items".into(), list(&["a", "b", "c", "d", "e"])),
    ]);
    let mut expected = item.clone();
    expected.insert("items".into(), list(&["b", "d", "c", "first", "last"]));
    let expected_new = Item::from([("items".into(), list(&["c", "first", "last"]))]);
    let expected_old = Item::from([("items".into(), list(&["a", "c", "e"]))]);

    let sets = [
        "items[4] = items[2]",
        "items[5] = :first",
        "items[10] = :last",
    ];
    let removes = ["items[0]", "items[2]", "items[6]"];
    for set_order in THREE_ACTION_ORDERS {
        let set = format!("SET {}", set_order.map(|idx| sets[idx]).join(", "));
        for remove_order in THREE_ACTION_ORDERS {
            let remove = format!("REMOVE {}", remove_order.map(|idx| removes[idx]).join(", "));
            for expression in [format!("{set} {remove}"), format!("{remove} {set}")] {
                let expr = UpdateExpr {
                    expression,
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([
                        (":first".into(), text("first")),
                        (":last".into(), text("last")),
                    ]),
                };
                let compiled = CompiledUpdate::compile(&expr).unwrap();
                for (mode, projected) in [
                    (ReturnValues::UpdatedNew, &expected_new),
                    (ReturnValues::UpdatedOld, &expected_old),
                ] {
                    let (updated, returned) = compiled
                        .apply(Some(&item), &key, &schema.key_schema, mode)
                        .unwrap();
                    assert_eq!(updated, expected, "{}", expr.expression);
                    assert_eq!(returned.as_ref(), Some(projected), "{}", expr.expression);
                }
            }
        }
    }
}

#[test]
fn fuzz_expr_lexer_parser_and_eval_adversarial_inputs_never_panic() {
    use contracts::test_support::{assert_no_panic, run_prop};

    let item = sample_item();
    let schema = simple_schema(TableId(1), "t", "pk", true).key_schema;
    let key = tkey("user#1", Some(100));
    let names = BTreeMap::from([
        ("#a".into(), "status".into()),
        ("#b".into(), "count".into()),
        ("#m".into(), "meta".into()),
    ]);
    let values = BTreeMap::from([
        (":v".into(), AttributeValue::N("10".into())),
        (":s".into(), AttributeValue::S("active".into())),
    ]);

    // Targeted boundary & depth-bomb expressions must fail cleanly.
    let deep_parens = format!("{}#a = :s{}", "(".repeat(70), ")".repeat(70));
    let deep_nots = format!("{}#a = :s", "NOT ".repeat(70));
    let huge_expr = "a".repeat(5000);
    let overflow_idx = "meta.items[99999999999999999999999999999999999999]";
    for bad in [
        "",
        "   \t\n ",
        "#",
        ":",
        "123abc = :v",
        "(",
        ")",
        "#a = :v AND",
        "AND #a = :v",
        "#a IN ()",
        "#a BETWEEN :v",
        "SET",
        "SET #a =",
        "REMOVE",
        deep_parens.as_str(),
        deep_nots.as_str(),
        huge_expr.as_str(),
        overflow_idx,
    ] {
        assert!(parser::parse_condition(bad, &names, &values).is_err());
        assert!(parser::parse_update(bad, &names, &values).is_err());
        assert!(parser::parse_projection(bad, &names).is_err());
    }

    const TOKENS: &[&str] = &[
        "(",
        ")",
        "[",
        "]",
        ".",
        ",",
        "=",
        "<>",
        "<",
        "<=",
        ">",
        ">=",
        "+",
        "-",
        "AND",
        "OR",
        "NOT",
        "BETWEEN",
        "IN",
        "SET",
        "REMOVE",
        "ADD",
        "DELETE",
        "#a",
        "#b",
        "#missing",
        ":v",
        ":s",
        ":missing",
        "count",
        "status",
        "meta",
        "0",
        "99",
        "attribute_exists",
        "attribute_not_exists",
        "attribute_type",
        "begins_with",
        "contains",
        "size",
        "if_not_exists",
        "list_append",
        "#",
        ":",
        "!",
        "@",
        "\"",
        "\0",
    ];

    run_prop(
        "fuzz_expr_lexer_parser_and_eval_adversarial_inputs_never_panic",
        250,
        0xE490_F002,
        |rng, _| {
            let expr_str = if rng.chance(3, 4) {
                // Random token soup stressing recursive descent and error recovery.
                let len = rng.gen_range(24);
                let mut s = String::new();
                for i in 0..len {
                    if i > 0 && rng.chance(4, 5) {
                        s.push(' ');
                    }
                    s.push_str(TOKENS[rng.gen_range(TOKENS.len())]);
                }
                s
            } else {
                // Arbitrary UTF-8 edge string with control chars and Unicode.
                rng.utf8_edge_string(16)
            };

            assert_no_panic("expr fuzz", || {
                let _ = lexer::tokenize(&expr_str);

                let cond = ConditionExpr {
                    expression: expr_str.clone(),
                    expr_attr_names: names.clone(),
                    expr_attr_values: values.clone(),
                };
                if let Ok(compiled) = CompiledCondition::compile(&cond) {
                    let _ = compiled.eval(&item);
                }

                let kc = contracts::table::KeyCondition {
                    expression: expr_str.clone(),
                    expr_attr_names: names.clone(),
                    expr_attr_values: values.clone(),
                };
                let _ = CompiledKeyCondition::compile(&kc, &schema);

                let upd = UpdateExpr {
                    expression: expr_str.clone(),
                    expr_attr_names: names.clone(),
                    expr_attr_values: values.clone(),
                };
                if let Ok(compiled) = CompiledUpdate::compile(&upd) {
                    let _ = compiled.apply(Some(&item), &key, &schema, ReturnValues::AllNew);
                }

                if let Ok(proj) = CompiledProjection::compile(&expr_str, &names) {
                    let _ = proj.apply(&item);
                }
            });
        },
    );
}
