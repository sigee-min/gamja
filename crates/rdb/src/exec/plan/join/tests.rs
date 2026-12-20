use super::*;
use crate::{
    catalog::{ColumnDef, IndexMeta, IndexMethod, TableMeta},
    exec::plan::{PlanRequest, plan_table_access},
    sql::{ast::OrderByItem, parse_expr_str},
};
use contracts::rdb::RdbSessionContext;

fn col(name: &str, is_pk: bool) -> ColumnDef {
    ColumnDef {
        name: name.into(),
        col_type: RdbColumnType::Int4,
        nullable: !is_pk,
        default_sql: None,
        is_serial: false,
        is_identity: false,
        is_primary_key: is_pk,
        is_unique: is_pk,
    }
}

#[test]
fn plan_join_lookup_respects_rhs_alias_and_lhs_shadowing() {
    let tbl = TableMeta {
        table_oid: 1,
        db_id: 1,
        schema_name: "public".into(),
        name: "t".into(),
        owner: "postgres".into(),
        columns: vec![col("id", true), col("val", false)],
        constraints: vec![],
        primary_key_cols: vec![0],
        schema_version: 1,
        created_at_ms: 0,
    };
    let sec_idx = IndexMeta {
        index_oid: 2,
        db_id: 1,
        schema_name: "public".into(),
        table_oid: 1,
        table_name: "t".into(),
        name: "idx_t_val".into(),
        unique: false,
        method: IndexMethod::BTree,
        columns: vec!["val".into()],
        vector_op_class: None,
        created_at_ms: 0,
    };
    let t_lhs = vec![
        (Some("t".into()), "id".into()),
        (Some("t".into()), "val".into()),
    ];
    let a_lhs = vec![
        (Some("a".into()), "id".into()),
        (Some("a".into()), "val".into()),
    ];
    let dup_lhs = vec![
        (Some("t".into()), "id".into()),
        (Some("u".into()), "id".into()),
        (Some("t".into()), "val".into()),
    ];

    for (lhs, rhs_alias, on_sql, expected) in [
        (&t_lhs, "b", "t.val = t.id", None),
        (&t_lhs, "b", "t.val = t.id AND b.id <> t.id", None),
        (&t_lhs, "b", "t.val = id", None),
        (&dup_lhs, "b", "t.val = id", None),
        (&dup_lhs, "b", "id = t.val", None),
        (&dup_lhs, "b", "id = b.val", None),
        (&dup_lhs, "b", "b.val = id", None),
        (&dup_lhs, "b", "t.id = b.val", Some("idx")),
        (&t_lhs, "t", "t.val = t.id", None),
        (&t_lhs, "b", "t.id = t.val", None),
        (&t_lhs, "b", "t.val = b.id", Some("pk")),
        (&t_lhs, "b", "b.id = t.val", Some("pk")),
        (&t_lhs, "b", "T.val = B.id", Some("pk")),
        (&t_lhs, "b", "t.val = b.id AND b.id <> t.id", Some("pk")),
        (&a_lhs, "t", "a.val = t.id", Some("pk")),
        (&t_lhs, "b", "t.id = b.val", Some("idx")),
        (&t_lhs, "b", "t.id = b.val AND b.id <> t.id", Some("idx")),
    ] {
        let lhs_types = vec![RdbColumnType::Int4; lhs.len()];
        let on = parse_expr_str(on_sql).expect("valid ON expression");
        let plan = plan_join_lookup(
            JoinKind::Inner,
            lhs,
            &lhs_types,
            &tbl,
            rhs_alias,
            std::slice::from_ref(&sec_idx),
            Some(&on),
        );
        let kind = plan.as_ref().map(|p| match p.index {
            None => "pk",
            Some((index_oid, _)) => {
                assert_eq!(index_oid, 2);
                "idx"
            }
        });
        assert_eq!(kind, expected, "alias={rhs_alias} on={on_sql}");
        let rhs_cols = [
            (Some(rhs_alias.into()), "id".into()),
            (Some(rhs_alias.into()), "val".into()),
        ];
        let eq = plan_materialized_equijoin(
            lhs,
            &lhs_types,
            &rhs_cols,
            &[RdbColumnType::Int4, RdbColumnType::Int4],
            &on,
        );
        assert_eq!(eq.is_some(), expected.is_some() && !on_sql.contains("<>"));
    }
    assert_eq!(
        plan_materialized_equijoin(
            &t_lhs,
            &[RdbColumnType::Int4, RdbColumnType::Int4],
            &[(None, "x".into()), (None, "x".into())],
            &[RdbColumnType::Int4, RdbColumnType::Int4],
            &parse_expr_str("t.val = x").expect("valid ON"),
        ),
        None
    );
    // Wide SlotTable (len >= 16): DUP_BIT shadowing and qualified first-match.
    let mut wide = dup_lhs.clone();
    wide.push((Some("t".into()), "id".into()));
    wide.extend((0..14).map(|i| (Some("t".into()), format!("c{i}"))));
    let wt = vec![RdbColumnType::Int4; wide.len()];
    let rb = [
        (Some("b".into()), "id".into()),
        (Some("b".into()), "val".into()),
    ];
    let rt = [RdbColumnType::Int4, RdbColumnType::Int4];
    for (sql, want_eq, want_lk) in [
        (
            "t.c0=b.id AND t.c1=b.id AND b.id=t.id",
            Some(vec![(4, 0), (5, 0), (0, 0)]),
            true,
        ),
        ("c0=c1 AND c2=c3 AND id=b.id AND b.id=id", None, false),
        ("c0=c1 AND c2=c3 AND c4=id", None, false),
        (
            "t.c0=b.id AND t.c1=b.id AND t.c2=b.id AND b.val=id",
            None,
            true,
        ),
    ] {
        let on = parse_expr_str(sql).expect("valid ON");
        assert_eq!(
            plan_materialized_equijoin(&wide, &wt, &rb, &rt, &on),
            want_eq,
            "{sql}"
        );
        let lk = plan_join_lookup(JoinKind::Inner, &wide, &wt, &tbl, "b", &[], Some(&on));
        assert_eq!(lk.is_some(), want_lk, "{sql}");
    }
    // Wide equijoin dedup (>= PairSeen::LINEAR_LIMIT): order, reversed dups, shared LHS/RHS, fallbacks.
    let rwide: Vec<_> = (0..12)
        .map(|i| (Some("b".into()), format!("r{i}")))
        .collect();
    let rwt = vec![RdbColumnType::Int4; 12];
    let mut rwt_bad = rwt.clone();
    rwt_bad[11] = RdbColumnType::Float8;
    let base_10: Vec<_> = (0..10).map(|i| (4 + i, i)).collect();
    let pfx = "t.c0=b.r0 AND b.r1=t.c1 AND t.c2=b.r2 AND b.r3=t.c3 AND t.c4=b.r4 AND b.r5=t.c5 AND t.c6=b.r6 AND b.r7=t.c7 AND t.c8=b.r8 AND b.r9=t.c9";
    for (tail, rt, add) in [
        (
            "b.r0=t.c0 AND t.c9=b.r9 AND t.c10=b.r10",
            &rwt,
            Some(&[(14, 10)][..]),
        ),
        (
            "t.c0=b.r11 AND t.c11=b.r0",
            &rwt,
            Some(&[(4, 11), (15, 0)][..]),
        ),
        ("t.c11=b.r11", &rwt_bad, None),
        ("t.c0<>b.r0", &rwt, None),
        ("id=b.r0", &rwt, None),
    ] {
        let on = parse_expr_str(&format!("{pfx} AND {tail}")).expect("valid ON");
        let want = add.map(|x| [&base_10[..], x].concat());
        assert_eq!(
            plan_materialized_equijoin(&wide, &wt, &rwide, rt, &on),
            want,
            "{tail}"
        );
    }
}

#[test]
fn plan_join_lookup_checks_both_operand_types_and_mixed_composite_keys() {
    let typed_col = |name: &str, col_type: RdbColumnType, is_pk: bool| ColumnDef {
        name: name.into(),
        col_type,
        nullable: !is_pk,
        default_sql: None,
        is_serial: false,
        is_identity: false,
        is_primary_key: is_pk,
        is_unique: is_pk,
    };
    let make_tbl = |cols: Vec<ColumnDef>, pk: Vec<usize>| TableMeta {
        table_oid: 1,
        db_id: 1,
        schema_name: "public".into(),
        name: "r".into(),
        owner: "postgres".into(),
        columns: cols,
        constraints: vec![],
        primary_key_cols: pk,
        schema_version: 1,
        created_at_ms: 0,
    };
    let make_idx = |oid: u32, name: &str, cols: &[&str]| IndexMeta {
        index_oid: oid,
        db_id: 1,
        schema_name: "public".into(),
        table_oid: 1,
        table_name: "r".into(),
        name: name.into(),
        unique: false,
        method: IndexMethod::BTree,
        columns: cols.iter().map(|c| (*c).into()).collect(),
        vector_op_class: None,
        created_at_ms: 0,
    };
    let plan_kind = |plan: Option<JoinLookupPlan>| {
        plan.map(|p| {
            (
                if p.index.is_some() { "idx" } else { "pk" },
                p.lhs_col_indices,
            )
        })
    };

    let lhs_cols = vec![(Some("l".into()), "k".into())];
    for (lty, rty, want_ok) in [
        (RdbColumnType::Int2, RdbColumnType::Int4, true),
        (RdbColumnType::Int4, RdbColumnType::Int8, true),
        (RdbColumnType::Int8, RdbColumnType::Int4, true),
        (RdbColumnType::Timestamp, RdbColumnType::Timestamptz, true),
        (RdbColumnType::Numeric, RdbColumnType::Int4, false),
        (RdbColumnType::Float8, RdbColumnType::Int8, false),
        (RdbColumnType::Float4, RdbColumnType::Int8, false),
        (RdbColumnType::Text, RdbColumnType::Int4, false),
        (RdbColumnType::Int4, RdbColumnType::Numeric, false),
        (RdbColumnType::Int8, RdbColumnType::Float8, false),
    ] {
        let tbl = make_tbl(
            vec![
                typed_col("id", rty.clone(), true),
                typed_col("val", rty, false),
            ],
            vec![0],
        );
        let idx = make_idx(2, "idx_r_val", &["val"]);
        let lty_slice = std::slice::from_ref(&lty);
        for (on_sql, want_tag) in [
            ("l.k = r.id", "pk"),
            ("r.id = l.k", "pk"),
            ("l.k = r.val", "idx"),
            ("r.val = l.k", "idx"),
        ] {
            let on = parse_expr_str(on_sql).expect("valid ON expression");
            let got = plan_kind(plan_join_lookup(
                JoinKind::Inner,
                &lhs_cols,
                lty_slice,
                &tbl,
                "r",
                std::slice::from_ref(&idx),
                Some(&on),
            ));
            let expected = want_ok.then_some((want_tag, vec![0]));
            assert_eq!(got, expected, "lty={lty:?} on={on_sql}");
        }
    }

    // Mixed composite PK (id, tag): exclude unsafe NUMERIC=INT component before picking plan.
    let comp_tbl = make_tbl(
        vec![
            typed_col("id", RdbColumnType::Int4, true),
            typed_col("tag", RdbColumnType::Int4, true),
        ],
        vec![0, 1],
    );
    let tag_idx = make_idx(3, "idx_r_tag", &["tag"]);
    let mix_cols = vec![
        (Some("l".into()), "n".into()),
        (Some("l".into()), "i".into()),
        (Some("l".into()), "t".into()),
    ];
    let mix_types = vec![
        RdbColumnType::Numeric,
        RdbColumnType::Int4,
        RdbColumnType::Int8,
    ];
    let on_unsafe_pk = parse_expr_str("l.n = r.id AND l.t = r.tag").expect("valid ON");
    assert_eq!(
        plan_kind(plan_join_lookup(
            JoinKind::Inner,
            &mix_cols,
            &mix_types,
            &comp_tbl,
            "r",
            &[],
            Some(&on_unsafe_pk)
        )),
        None
    );
    assert_eq!(
        plan_kind(plan_join_lookup(
            JoinKind::Inner,
            &mix_cols,
            &mix_types,
            &comp_tbl,
            "r",
            std::slice::from_ref(&tag_idx),
            Some(&on_unsafe_pk),
        )),
        Some(("idx", vec![2]))
    );
    let on_safe_override =
        parse_expr_str("l.n = r.id AND l.i = r.id AND l.t = r.tag").expect("valid ON");
    assert_eq!(
        plan_kind(plan_join_lookup(
            JoinKind::Inner,
            &mix_cols,
            &mix_types,
            &comp_tbl,
            "r",
            std::slice::from_ref(&tag_idx),
            Some(&on_safe_override),
        )),
        Some(("pk", vec![1, 2]))
    );
    let rhs_mix = [
        (Some("r".into()), "id".into()),
        (Some("r".into()), "tag".into()),
    ];
    let rhs_mix_ty = [RdbColumnType::Int4, RdbColumnType::Int4];
    assert_eq!(
        plan_materialized_equijoin(&mix_cols, &mix_types, &rhs_mix, &rhs_mix_ty, &on_unsafe_pk),
        None
    );
    let on_dup = parse_expr_str("l.i = r.id AND l.i = r.id AND l.t = r.tag").expect("valid ON");
    assert_eq!(
        plan_materialized_equijoin(&mix_cols, &mix_types, &rhs_mix, &rhs_mix_ty, &on_dup),
        Some(vec![(1, 0), (2, 1)])
    );

    let wtbl = make_tbl(
        (0..32).map(|i| col(&format!("c{i}"), false)).collect(),
        vec![],
    );
    let mut u3 = make_idx(3, "ix3", &["c29", "c28"]);
    u3.unique = true;
    let widx = [
        make_idx(1, "ix1", &["c31", "no_such"]),
        make_idx(2, "ix2", &["c31", "c30"]),
        u3,
    ];
    let session = RdbSessionContext::default();
    for (alias, sql, want) in [
        (
            Some("a"),
            "a.C31 = 1 AND 1 = A.c30 AND a.c29 = 2 AND a.c28 = 3",
            "BTreeIndexPoint(oid=3, unique=true)",
        ),
        (Some("a"), "r.c31 = 1 AND r.c30 = 1", "StreamingSeqScan"),
        (
            None,
            "c31 = 1 AND c30 > 1 AND c29 >= 2 AND c28 BETWEEN 1 AND 5 AND c27 <> 9",
            "BTreeIndexRange(oid=2, unique=false)",
        ),
        (None, "c31 > 1", "BTreeIndexRange(oid=2, unique=false)"),
    ] {
        let sel = parse_expr_str(sql).expect("valid WHERE");
        let req = PlanRequest {
            root_db_id: 1,
            tbl: &wtbl,
            alias,
            indexes: &widx,
            selection: Some(&sel),
            projection: &[],
            order_by: &[],
            limit: None,
            offset: None,
            allow_vector_topk: false,
            session: &session,
            params: &[],
            region: "us-east-1",
        };
        assert_eq!(plan_table_access(&req).expect("plan").describe(), want);
    }

    // Vector top-k: validate OFFSET before filtering out absent/zero LIMIT.
    let vtbl = make_tbl(
        vec![typed_col("emb", RdbColumnType::Vector(Some(3)), false)],
        vec![],
    );
    let mut vidx = make_idx(4, "ix_emb", &["emb"]);
    vidx.method = IndexMethod::Hnsw;
    vidx.vector_op_class = Some(crate::catalog::VectorOpClass::L2);
    let vord = [OrderByItem {
        expr: parse_expr_str("emb <-> '[0.9, 0.1, 0.0]'").expect("valid vec expr"),
        desc: false,
        nulls_first: None,
    }];
    for (lim, off, want) in [
        (None, Some("-1"), Err("2201X")),
        (Some("0"), Some("-1"), Err("2201X")),
        (Some("1"), Some("0"), Ok("VectorTopK(oid=4, top_k=1)")),
    ] {
        let lim = lim.map(|s| parse_expr_str(s).expect("valid limit"));
        let off = off.map(|s| parse_expr_str(s).expect("valid offset"));
        let req = PlanRequest {
            root_db_id: 1,
            tbl: &vtbl,
            alias: None,
            indexes: std::slice::from_ref(&vidx),
            selection: None,
            projection: &[],
            order_by: &vord,
            limit: lim.as_ref(),
            offset: off.as_ref(),
            allow_vector_topk: true,
            session: &session,
            params: &[],
            region: "us-east-1",
        };
        let got = plan_table_access(&req)
            .map(|p| p.describe())
            .map_err(|e| e.sqlstate());
        assert_eq!(got.as_deref(), want.as_deref(), "lim={lim:?} off={off:?}");
    }
}
