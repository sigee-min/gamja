use crate::{
    legacy_vector_fixture::rekey_store_to_legacy,
    support::{RdbHarness, t},
};
use RdbValue::{Int4 as I4, Int8 as I8};
use contracts::rdb::{
    RdbErrorCode, RdbIsolationLevel, RdbPort, RdbResultCap, RdbSessionContext, RdbValue,
};

#[tokio::test]
async fn vector_topk_preserves_sql_window_distinct_and_grouped_results() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();

    // Small indexed fixture with distinct distances and duplicate group/projected values.
    h.exec(
        &s,
        "CREATE TABLE docs (id INT PRIMARY KEY, grp TEXT, emb VECTOR(2))",
    )
    .await;
    h.exec(
        &s,
        "INSERT INTO docs VALUES \
         (1, 'a', '[1.0, 0.0]'), \
         (2, 'a', '[0.9, 0.0]'), \
         (3, 'b', '[0.8, 0.0]'), \
         (4, 'b', '[0.7, 0.0]'), \
         (5, 'c', '[0.6, 0.0]')",
    )
    .await;
    h.exec(
        &s,
        "CREATE INDEX docs_emb_idx ON docs USING hnsw (emb vector_l2_ops)",
    )
    .await;

    // Confirm the WHERE true baseline forces the ordinary scan.
    let baseline_plan = h
        .explain(
            &s,
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 2",
        )
        .await;
    assert!(
        baseline_plan.contains("StreamingSeqScan"),
        "expected ordinary baseline plan, got: {baseline_plan}"
    );

    // Table-driven pagination, DISTINCT, and grouped comparisons against the ordinary scan.
    let cases = [
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 2",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 2",
            vec![vec![I4(3)], vec![I4(4)]],
            "VectorTopK",
            Some("top_k=4"),
        ),
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 0",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 0",
            vec![vec![I4(1)], vec![I4(2)]],
            "VectorTopK",
            Some("top_k=2"),
        ),
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 4",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 4",
            vec![vec![I4(5)]],
            "VectorTopK",
            Some("top_k=6"),
        ),
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 0",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 0",
            vec![],
            "StreamingSeqScan",
            None,
        ),
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 0 OFFSET 2",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 0 OFFSET 2",
            vec![],
            "StreamingSeqScan",
            None,
        ),
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 10",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 10",
            vec![],
            "VectorTopK",
            Some("top_k=12"),
        ),
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 9223372036854775807 OFFSET 9223372036854775807",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 9223372036854775807 OFFSET 9223372036854775807",
            vec![],
            "StreamingSeqScan",
            None,
        ),
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]' OFFSET 2",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' OFFSET 2",
            vec![vec![I4(3)], vec![I4(4)], vec![I4(5)]],
            "StreamingSeqScan",
            None,
        ),
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]'",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]'",
            vec![
                vec![I4(1)],
                vec![I4(2)],
                vec![I4(3)],
                vec![I4(4)],
                vec![I4(5)],
            ],
            "StreamingSeqScan",
            None,
        ),
        (
            "SELECT DISTINCT grp FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2",
            "SELECT DISTINCT grp FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2",
            vec![vec![t("a")], vec![t("b")]],
            "StreamingSeqScan",
            None,
        ),
        (
            "SELECT DISTINCT grp FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 1",
            "SELECT DISTINCT grp FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 1",
            vec![vec![t("b")], vec![t("c")]],
            "StreamingSeqScan",
            None,
        ),
        (
            "SELECT grp, COUNT(*) FROM docs GROUP BY grp ORDER BY MIN(id) LIMIT 2",
            "SELECT grp, COUNT(*) FROM docs WHERE true GROUP BY grp ORDER BY MIN(id) LIMIT 2",
            vec![vec![t("a"), I8(2)], vec![t("b"), I8(2)]],
            "StreamingSeqScan",
            None,
        ),
        (
            "SELECT grp, COUNT(*) FROM docs GROUP BY grp ORDER BY grp LIMIT 2 OFFSET 1",
            "SELECT grp, COUNT(*) FROM docs WHERE true GROUP BY grp ORDER BY grp LIMIT 2 OFFSET 1",
            vec![vec![t("b"), I8(2)], vec![t("c"), I8(1)]],
            "StreamingSeqScan",
            None,
        ),
        (
            "SELECT grp, MIN(emb <-> '[1,0]') FROM docs GROUP BY grp ORDER BY MIN(emb <-> '[1,0]') LIMIT 2",
            "SELECT grp, MIN(emb <-> '[1,0]') FROM docs WHERE true GROUP BY grp ORDER BY MIN(emb <-> '[1,0]') LIMIT 2",
            vec![
                vec![t("a"), RdbValue::Float8(0.0)],
                vec![t("b"), RdbValue::Float8(0.19999998807907104)],
            ],
            "StreamingSeqScan",
            None,
        ),
        (
            "SELECT COUNT(*) FROM docs ORDER BY MIN(emb <-> '[1,0]') LIMIT 1",
            "SELECT COUNT(*) FROM docs WHERE true ORDER BY MIN(emb <-> '[1,0]') LIMIT 1",
            vec![vec![I8(5)]],
            "StreamingSeqScan",
            None,
        ),
    ];

    for (sql, baseline_sql, expected, want_plan, want_detail) in cases {
        let got = h.rows(&s, sql).await;
        let baseline = h.rows(&s, baseline_sql).await;
        assert_eq!(got, baseline, "vs baseline: {sql}");
        assert_eq!(got, expected, "expected rows: {sql}");
        let plan = h.explain(&s, sql).await;
        assert!(
            plan.contains(want_plan),
            "plan mismatch for {sql}: expected {want_plan}, got {plan}"
        );
        if let Some(detail) = want_detail {
            assert!(
                plan.contains(detail),
                "plan detail mismatch for {sql}: expected {detail}, got {plan}"
            );
        }
    }

    for (sql, baseline_sql, code, state) in [
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET -5",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET -5",
            RdbErrorCode::InvalidRowCountInResultOffsetClause,
            "2201X",
        ),
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT -1",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT -1",
            RdbErrorCode::InvalidRowCountInLimitClause,
            "2201W",
        ),
    ] {
        h.assert_err_state(&s, sql, code, state).await;
        h.assert_err_state(&s, baseline_sql, code, state).await;
        h.assert_err_state(&s, &format!("EXPLAIN {sql}"), code, state)
            .await;
    }

    // Checked float -> bigint parity for LIMIT and OFFSET (VectorTopK, normal SELECT, EXPLAIN).
    for (sql, want) in [
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT (1.75::float8)",
            Ok(vec![vec![I4(1)], vec![I4(2)]]),
        ),
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET ((-0.75)::float4)",
            Err("2201X"),
        ),
    ] {
        let got = h
            .engine
            .execute_statement(&s, sql, &[])
            .await
            .map(crate::support::row_values)
            .map_err(|e| e.sqlstate());
        assert_eq!(got, want, "{sql}");
    }
    let (p63, f4, f8) = (2.0f64.powi(63), RdbValue::Float4, RdbValue::Float8);
    for (v, want) in [
        (f8(1.75), Ok(2i64)),
        (f4(-0.75), Err("neg")),
        (f8(0.5), Ok(0)),
        (f8(-0.5), Ok(0)),
        (f4(1.5), Ok(2)),
        (f8(2.5), Ok(2)),
        (f8(3.5), Ok(4)),
        (f4(f32::NAN), Err("22003")),
        (f8(f64::INFINITY), Err("22003")),
        (f8(f64::NEG_INFINITY), Err("22003")),
        (f8(p63), Err("22003")),
        (f8(p63 - 1024.0), Ok(i64::MAX - 1023)),
        (f4(2.0f32.powi(63)), Err("22003")),
        (f8(-p63), Err("neg")),
        (RdbValue::Null, Ok(-1)),
        (I4(-1), Err("neg")),
    ] {
        for (q, c, neg, lim) in [
            ("LIMIT $1", "LIMIT ($1)::bigint", "2201W", true),
            (
                "LIMIT 2 OFFSET $1",
                "LIMIT 2 OFFSET ($1)::bigint",
                "2201X",
                false,
            ),
        ] {
            let exp_err = want.err().map(|e| if e == "neg" { neg } else { e });
            for pfx in [
                "SELECT id FROM docs ORDER BY emb <-> '[1,0]'",
                "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]'",
                "EXPLAIN SELECT id FROM docs ORDER BY emb <-> '[1,0]'",
            ] {
                let (mut res, ps) = (Vec::with_capacity(2), [v.clone()]);
                for tail in [q, c] {
                    let sql = format!("{pfx} {tail}");
                    res.push(
                        h.engine
                            .execute_statement(&s, &sql, &ps)
                            .await
                            .map(crate::support::row_values)
                            .map_err(|e| e.sqlstate()),
                    );
                }
                assert_eq!(
                    (res[0].as_ref().err().copied(), &res[0]),
                    (exp_err, &res[1]),
                    "{pfx} {q} {v:?}"
                );
                if pfx.starts_with("EXPLAIN")
                    && let (Ok(n), Ok(rows)) = (want, &res[0])
                    && let RdbValue::Text(plan) = &rows[0][0]
                {
                    let (tk, ok) = if lim {
                        (n, (1..=1024).contains(&n))
                    } else {
                        (n.max(0).saturating_add(2), n <= 1022)
                    };
                    let want_p = if ok {
                        format!("top_k={tk}")
                    } else {
                        "StreamingSeqScan".into()
                    };
                    assert!(
                        plan.contains(&want_p),
                        "{pfx} {q} {v:?}: {want_p} not in {plan}"
                    );
                }
            }
        }
    }

    // Transactions must still bypass VectorTopK.
    let (tx_s, tx_id) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    let tx_plan = h
        .explain(
            &tx_s,
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 2 OFFSET 2",
        )
        .await;
    assert!(
        tx_plan.contains("StreamingSeqScan"),
        "expected StreamingSeqScan inside tx, got: {tx_plan}"
    );
    h.engine.rollback_tx(&tx_s, tx_id).await.unwrap();

    // Large fixture (> 1024 rows) exercising omitted LIMIT (> 64), exact 1024 bound,
    // > 1024 fallback, and explicit RdbResultCap preservation.
    const TOTAL_ROWS: i32 = 1030;
    h.exec(
        &s,
        "CREATE TABLE big_docs (id INT PRIMARY KEY, emb VECTOR(2))",
    )
    .await;
    h.exec(
        &s,
        "CREATE INDEX big_docs_emb_idx ON big_docs USING hnsw (emb vector_l2_ops)",
    )
    .await;
    let mut start = 1;
    while start <= TOTAL_ROWS {
        let end = (start + 99).min(TOTAL_ROWS);
        let values = (start..=end)
            .map(|i| format!("({i}, '[{i}.0, 0.0]')"))
            .collect::<Vec<_>>()
            .join(", ");
        h.exec(&s, &format!("INSERT INTO big_docs VALUES {values}"))
            .await;
        start = end + 1;
    }

    let generous_cap = Some(RdbResultCap {
        max_rows: Some(2000),
        max_bytes: Some(4 * 1024 * 1024),
    });
    let ids = |rows: &[contracts::rdb::RdbRow]| -> Vec<i32> {
        rows.iter()
            .map(|r| match r.values[0] {
                I4(v) => v,
                ref other => panic!("expected int4 id, got {other:?}"),
            })
            .collect()
    };

    for (sql, want_ids, want_plan, want_detail) in [
        (
            "SELECT id FROM big_docs ORDER BY emb <-> '[0,0]'",
            (1..=TOTAL_ROWS).collect::<Vec<_>>(),
            "StreamingSeqScan",
            None,
        ),
        (
            "SELECT id FROM big_docs ORDER BY emb <-> '[0,0]' LIMIT 1024",
            (1..=1024).collect::<Vec<_>>(),
            "VectorTopK",
            Some("top_k=1024"),
        ),
        (
            "SELECT id FROM big_docs ORDER BY emb <-> '[0,0]' LIMIT 1023 OFFSET 1",
            (2..=1024).collect::<Vec<_>>(),
            "VectorTopK",
            Some("top_k=1024"),
        ),
        (
            "SELECT id FROM big_docs ORDER BY emb <-> '[0,0]' LIMIT 1025",
            (1..=1025).collect::<Vec<_>>(),
            "StreamingSeqScan",
            None,
        ),
        (
            "SELECT id FROM big_docs ORDER BY emb <-> '[0,0]' LIMIT 1024 OFFSET 1",
            (2..=1025).collect::<Vec<_>>(),
            "StreamingSeqScan",
            None,
        ),
    ] {
        let plan = h.explain(&s, sql).await;
        assert!(
            plan.contains(want_plan),
            "big plan mismatch for {sql}: expected {want_plan}, got {plan}"
        );
        if let Some(detail) = want_detail {
            assert!(
                plan.contains(detail),
                "big plan detail mismatch for {sql}: expected {detail}, got {plan}"
            );
        }
        let res = h
            .engine
            .execute_statement_capped(&s, sql, &[], generous_cap)
            .await
            .expect(sql);
        assert!(!res.truncated, "unexpected truncation for {sql}");
        assert_eq!(ids(&res.rows), want_ids, "big rows mismatch for {sql}");
    }

    // Explicit result caps still truncate both VectorTopK and fallback plans.
    for (sql, max_rows, want_ids) in [
        (
            "SELECT id FROM big_docs ORDER BY emb <-> '[0,0]' LIMIT 1024",
            100,
            (1..=100).collect::<Vec<_>>(),
        ),
        (
            "SELECT id FROM big_docs ORDER BY emb <-> '[0,0]' LIMIT 1025",
            1024,
            (1..=1024).collect::<Vec<_>>(),
        ),
    ] {
        let res = h
            .engine
            .execute_statement_capped(
                &s,
                sql,
                &[],
                Some(RdbResultCap {
                    max_rows: Some(max_rows),
                    max_bytes: None,
                }),
            )
            .await
            .expect(sql);
        assert!(res.truncated, "expected truncation for {sql}");
        assert_eq!(ids(&res.rows), want_ids, "capped rows mismatch for {sql}");
    }

    // Nullable vector columns must match ordinary scans across hnsw/spfresh,
    // index creation before/after inserts, mixed/all-NULL rows, and vector-to-NULL updates.
    async fn assert_null_window_parity(
        h: &RdbHarness,
        s: &RdbSessionContext,
        tbl: &str,
        case: &str,
    ) {
        let queries = [
            (
                format!("SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' NULLS FIRST LIMIT 1"),
                format!(
                    "SELECT id FROM {tbl} WHERE true ORDER BY emb <-> '[1,0]' NULLS FIRST LIMIT 1"
                ),
                "StreamingSeqScan",
            ),
            (
                format!("SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' LIMIT 1 OFFSET 1"),
                format!(
                    "SELECT id FROM {tbl} WHERE true ORDER BY emb <-> '[1,0]' LIMIT 1 OFFSET 1"
                ),
                "VectorTopK",
            ),
            (
                format!("SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' LIMIT 2"),
                format!("SELECT id FROM {tbl} WHERE true ORDER BY emb <-> '[1,0]' LIMIT 2"),
                "VectorTopK",
            ),
            (
                format!("SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' NULLS LAST LIMIT 1"),
                format!(
                    "SELECT id FROM {tbl} WHERE true ORDER BY emb <-> '[1,0]' NULLS LAST LIMIT 1"
                ),
                "VectorTopK",
            ),
            (
                format!(
                    "SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' NULLS LAST LIMIT 1 OFFSET 1"
                ),
                format!(
                    "SELECT id FROM {tbl} WHERE true ORDER BY emb <-> '[1,0]' NULLS LAST LIMIT 1 OFFSET 1"
                ),
                "VectorTopK",
            ),
            (
                format!("SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' NULLS LAST LIMIT 2"),
                format!(
                    "SELECT id FROM {tbl} WHERE true ORDER BY emb <-> '[1,0]' NULLS LAST LIMIT 2"
                ),
                "VectorTopK",
            ),
        ];
        for (sql, baseline_sql, want_plan) in queries {
            let got: Vec<_> = h.rows(s, &sql).await;
            let baseline: Vec<_> = h.rows(s, &baseline_sql).await;
            assert_eq!(got, baseline, "{case}: parity mismatch for {sql}");
            let plan = h.explain(s, &sql).await;
            assert!(
                plan.contains(want_plan),
                "{case}: plan mismatch for {sql}: expected {want_plan}, got {plan}"
            );
        }
    }

    for method in ["hnsw", "spfresh"] {
        for create_before in [false, true] {
            let phase = if create_before { "before" } else { "after" };
            let tbl = format!("null_docs_{method}_{phase}");
            let idx = format!("{tbl}_emb");
            h.exec(
                &s,
                &format!("CREATE TABLE {tbl} (id INT PRIMARY KEY, emb VECTOR(2))"),
            )
            .await;
            if create_before {
                h.exec(
                    &s,
                    &format!("CREATE INDEX {idx} ON {tbl} USING {method} (emb vector_l2_ops)"),
                )
                .await;
            }
            h.exec(
                &s,
                &format!("INSERT INTO {tbl} VALUES (1, '[1,0]'), (2, NULL)"),
            )
            .await;
            if !create_before {
                h.exec(
                    &s,
                    &format!("CREATE INDEX {idx} ON {tbl} USING {method} (emb vector_l2_ops)"),
                )
                .await;
            }
            assert_null_window_parity(&h, &s, &tbl, &format!("{method}/{phase}/mixed")).await;
            assert_eq!(
                ids(&h
                    .exec(
                        &s,
                        &format!(
                            "SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' NULLS FIRST LIMIT 1"
                        ),
                    )
                    .await
                    .rows),
                vec![2],
                "{method}/{phase}/mixed: NULLS FIRST LIMIT 1"
            );
            assert_eq!(
                ids(&h
                    .exec(
                        &s,
                        &format!("SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' LIMIT 1 OFFSET 1"),
                    )
                    .await
                    .rows),
                vec![2],
                "{method}/{phase}/mixed: LIMIT 1 OFFSET 1"
            );
            assert_eq!(
                ids(&h
                    .exec(
                        &s,
                        &format!("SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' LIMIT 2"),
                    )
                    .await
                    .rows),
                vec![1, 2],
                "{method}/{phase}/mixed: LIMIT 2"
            );
            assert_eq!(
                ids(&h
                    .exec(
                        &s,
                        &format!(
                            "SELECT id FROM {tbl} ORDER BY emb <-> '[1,0]' NULLS LAST LIMIT 1"
                        ),
                    )
                    .await
                    .rows),
                vec![1],
                "{method}/{phase}/mixed: NULLS LAST LIMIT 1"
            );

            // Vector-to-NULL update while keeping the index nonempty, then all-NULL.
            h.exec(&s, &format!("INSERT INTO {tbl} VALUES (3, '[0.5,0]')"))
                .await;
            h.exec(&s, &format!("UPDATE {tbl} SET emb = NULL WHERE id = 3"))
                .await;
            assert_null_window_parity(&h, &s, &tbl, &format!("{method}/{phase}/vec_to_null")).await;
            h.exec(&s, &format!("UPDATE {tbl} SET emb = NULL WHERE id = 1"))
                .await;
            assert_null_window_parity(&h, &s, &tbl, &format!("{method}/{phase}/all_null")).await;
        }

        // Fresh all-NULL fixture and non-nullable fast-path fixture.
        let all_null = format!("all_null_{method}");
        h.exec(
            &s,
            &format!("CREATE TABLE {all_null} (id INT PRIMARY KEY, emb VECTOR(2))"),
        )
        .await;
        h.exec(
            &s,
            &format!("INSERT INTO {all_null} VALUES (1, NULL), (2, NULL)"),
        )
        .await;
        h.exec(
            &s,
            &format!(
                "CREATE INDEX {all_null}_emb ON {all_null} USING {method} (emb vector_l2_ops)"
            ),
        )
        .await;
        assert_null_window_parity(&h, &s, &all_null, &format!("{method}/fresh_all_null")).await;

        let nn_tbl = format!("nn_docs_{method}");
        h.exec(
            &s,
            &format!("CREATE TABLE {nn_tbl} (id INT PRIMARY KEY, emb VECTOR(2) NOT NULL)"),
        )
        .await;
        h.exec(&s, &format!("INSERT INTO {nn_tbl} VALUES (1, '[1,0]')"))
            .await;
        h.exec(
            &s,
            &format!("CREATE INDEX {nn_tbl}_emb ON {nn_tbl} USING {method} (emb vector_l2_ops)"),
        )
        .await;
        for sql in [
            format!("SELECT id FROM {nn_tbl} ORDER BY emb <-> '[1,0]' NULLS FIRST LIMIT 1"),
            format!("SELECT id FROM {nn_tbl} ORDER BY emb <-> '[1,0]' LIMIT 2"),
        ] {
            let plan = h.explain(&s, &sql).await;
            assert!(
                plan.contains("VectorTopK"),
                "{method}: NOT NULL expected VectorTopK for {sql}, got {plan}"
            );
            assert_eq!(ids(&h.exec(&s, &sql).await.rows), vec![1]);
        }
    }

    // Distance probes that are NULL or row-dependent must decline VectorTopK and match
    // ordinary scan baselines; valid constant/bound probes keep VectorTopK and real errors.
    h.exec(
        &s,
        "CREATE TABLE probe_docs (id INT PRIMARY KEY, emb VECTOR(2), probe VECTOR(2))",
    )
    .await;
    h.exec(
        &s,
        "INSERT INTO probe_docs VALUES (1, '[3,0]', '[0,0]'), (2, '[1,0]', '[1,0]')",
    )
    .await;
    h.exec(
        &s,
        "CREATE INDEX probe_docs_emb ON probe_docs USING hnsw (emb vector_l2_ops)",
    )
    .await;

    for (sql, baseline_sql, params, expected, want_plan) in [
        (
            "SELECT id FROM probe_docs ORDER BY emb <-> probe LIMIT 1",
            "SELECT id FROM probe_docs WHERE true ORDER BY emb <-> probe LIMIT 1",
            vec![],
            vec![2],
            "StreamingSeqScan",
        ),
        (
            "SELECT id FROM probe_docs ORDER BY probe <-> emb LIMIT 1",
            "SELECT id FROM probe_docs WHERE true ORDER BY probe <-> emb LIMIT 1",
            vec![],
            vec![2],
            "StreamingSeqScan",
        ),
        (
            "SELECT id FROM probe_docs ORDER BY emb <-> NULL, id LIMIT 2",
            "SELECT id FROM probe_docs WHERE true ORDER BY emb <-> NULL, id LIMIT 2",
            vec![],
            vec![1, 2],
            "StreamingSeqScan",
        ),
        (
            "SELECT id FROM probe_docs ORDER BY NULL <-> emb, id LIMIT 2",
            "SELECT id FROM probe_docs WHERE true ORDER BY NULL <-> emb, id LIMIT 2",
            vec![],
            vec![1, 2],
            "StreamingSeqScan",
        ),
        (
            "SELECT id FROM probe_docs ORDER BY emb <-> NULL::vector(2), id LIMIT 2",
            "SELECT id FROM probe_docs WHERE true ORDER BY emb <-> NULL::vector(2), id LIMIT 2",
            vec![],
            vec![1, 2],
            "StreamingSeqScan",
        ),
        (
            "SELECT id FROM probe_docs ORDER BY emb <-> $1, id LIMIT 2",
            "SELECT id FROM probe_docs WHERE true ORDER BY emb <-> $1, id LIMIT 2",
            vec![RdbValue::Null],
            vec![1, 2],
            "StreamingSeqScan",
        ),
        (
            "SELECT id FROM probe_docs ORDER BY emb <-> (CASE WHEN id = 1 THEN '[0,0]' ELSE '[1,0]' END) LIMIT 1",
            "SELECT id FROM probe_docs WHERE true ORDER BY emb <-> (CASE WHEN id = 1 THEN '[0,0]' ELSE '[1,0]' END) LIMIT 1",
            vec![],
            vec![2],
            "StreamingSeqScan",
        ),
        (
            "SELECT id FROM probe_docs ORDER BY emb <-> '[1,0]' LIMIT 1",
            "SELECT id FROM probe_docs WHERE true ORDER BY emb <-> '[1,0]' LIMIT 1",
            vec![],
            vec![2],
            "VectorTopK",
        ),
        (
            "SELECT id FROM probe_docs ORDER BY '[1,0]' <-> emb LIMIT 1",
            "SELECT id FROM probe_docs WHERE true ORDER BY '[1,0]' <-> emb LIMIT 1",
            vec![],
            vec![2],
            "VectorTopK",
        ),
        (
            "SELECT id FROM probe_docs ORDER BY emb <-> $1 LIMIT 1",
            "SELECT id FROM probe_docs WHERE true ORDER BY emb <-> $1 LIMIT 1",
            vec![RdbValue::Vector(vec![1.0, 0.0])],
            vec![2],
            "VectorTopK",
        ),
        (
            "SELECT id FROM probe_docs p ORDER BY p.emb <-> '[1,0]' LIMIT 1",
            "SELECT id FROM probe_docs p WHERE true ORDER BY p.emb <-> '[1,0]' LIMIT 1",
            vec![],
            vec![2],
            "VectorTopK",
        ),
    ] {
        let got = ids(&h.exec_p(&s, sql, &params).await.rows);
        let baseline = ids(&h.exec_p(&s, baseline_sql, &params).await.rows);
        assert_eq!(got, baseline, "probe parity mismatch for {sql}");
        assert_eq!(got, expected, "probe rows mismatch for {sql}");
        let plan = h.explain_p(&s, sql, &params).await;
        assert!(
            plan.contains(want_plan),
            "probe plan mismatch for {sql}: expected {want_plan}, got {plan}"
        );
    }

    // Invalid qualifiers must decline VectorTopK and still fail with UndefinedColumn.
    for sql in [
        "SELECT id FROM probe_docs ORDER BY other.emb <-> '[1,0]' LIMIT 1",
        "SELECT id FROM probe_docs p ORDER BY probe_docs.emb <-> '[1,0]' LIMIT 1",
    ] {
        let plan = h.explain(&s, sql).await;
        assert!(
            plan.contains("StreamingSeqScan"),
            "invalid qualifier must decline VectorTopK for {sql}, got {plan}"
        );
        let err = h.err(&s, sql).await;
        assert_eq!(
            err.code,
            RdbErrorCode::UndefinedColumn,
            "expected UndefinedColumn for {sql}"
        );
    }

    // Real binding, malformed vector, and dimension errors must stay intact.
    let missing = h
        .engine
        .execute_statement(
            &s,
            "SELECT id FROM probe_docs ORDER BY emb <-> $1 LIMIT 1",
            &[],
        )
        .await
        .expect_err("missing bind parameter must fail");
    assert_eq!(missing.code, RdbErrorCode::InvalidTextRepresentation);
    assert!(missing.message.contains("missing bind parameter"));

    let malformed = h
        .err(
            &s,
            "SELECT id FROM probe_docs ORDER BY emb <-> 'not-a-vector' LIMIT 1",
        )
        .await;
    assert_eq!(malformed.code, RdbErrorCode::InvalidTextRepresentation);

    let dim_err = h
        .err(
            &s,
            "SELECT id FROM probe_docs ORDER BY emb <-> '[1,0,0]' LIMIT 1",
        )
        .await;
    assert_eq!(dim_err.code, RdbErrorCode::InvalidTextRepresentation);
    assert!(
        dim_err.message.contains("dimension"),
        "expected dimension error, got: {}",
        dim_err.message
    );
}

#[tokio::test]
async fn vector_index_rejects_unique_and_multicolumn_definitions() {
    use contracts::slab::release_intent::RDB_VECTOR_PREFIX;

    let h = RdbHarness::new();
    let s = RdbSessionContext::default();

    h.exec(
        &s,
        "CREATE TABLE docs (id INT PRIMARY KEY, grp TEXT, emb VECTOR(2), alt VECTOR(2))",
    )
    .await;
    let db_id = h.db_id(&s);

    let unsupported_cases = [
        (
            "uq_hnsw",
            "CREATE UNIQUE INDEX uq_hnsw ON docs USING hnsw (emb vector_l2_ops)",
            "hnsw",
        ),
        (
            "uq_spfresh",
            "CREATE UNIQUE INDEX uq_spfresh ON docs USING spfresh (emb vector_l2_ops)",
            "spfresh",
        ),
        (
            "pair_hnsw",
            "CREATE INDEX pair_hnsw ON docs USING hnsw (emb, alt)",
            "hnsw",
        ),
        (
            "pair_spfresh",
            "CREATE INDEX pair_spfresh ON docs USING spfresh (emb, alt)",
            "spfresh",
        ),
        (
            "uq_pair_hnsw",
            "CREATE UNIQUE INDEX uq_pair_hnsw ON docs USING hnsw (emb, alt)",
            "hnsw",
        ),
        (
            "uq_pair_spfresh",
            "CREATE UNIQUE INDEX uq_pair_spfresh ON docs USING spfresh (emb, alt)",
            "spfresh",
        ),
    ];

    // 1. Empty table: every unsupported shape fails before catalog or vector publication.
    for (name, sql, method) in unsupported_cases {
        let err = h
            .assert_err_state(&s, sql, RdbErrorCode::FeatureNotSupported, "0A000")
            .await;
        assert!(
            err.message.contains(method),
            "empty table {name} error should name {method}: {}",
            err.message
        );
    }
    assert!(
        h.engine.catalog().list_indexes(db_id).unwrap().is_empty(),
        "empty table rejections must not publish catalog entries"
    );
    assert!(
        h.store
            .scan_prefix(RDB_VECTOR_PREFIX, None, 10)
            .unwrap()
            .entries
            .is_empty(),
        "empty table rejections must not persist vector state"
    );

    let h = h.reopen();
    assert!(
        h.engine.catalog().list_indexes(db_id).unwrap().is_empty(),
        "catalog must remain empty after reopen"
    );
    assert!(
        h.store
            .scan_prefix(RDB_VECTOR_PREFIX, None, 10)
            .unwrap()
            .entries
            .is_empty(),
        "vector state must remain empty after reopen"
    );

    // 2. Duplicate vectors: same rejections, no catalog entry, no vector state, no OID gap.
    h.exec(
        &s,
        "INSERT INTO docs VALUES (1, 'a', '[1,0]', '[0,1]'), (2, 'a', '[1,0]', '[1,1]')",
    )
    .await;
    h.exec(&s, "CREATE INDEX anchor_btree ON docs (id, grp)")
        .await;
    let anchor_oid = h
        .engine
        .catalog()
        .list_indexes(db_id)
        .unwrap()
        .into_iter()
        .find(|ix| ix.name == "anchor_btree")
        .unwrap()
        .index_oid;

    for (name, sql, method) in unsupported_cases {
        let err = h
            .assert_err_state(&s, sql, RdbErrorCode::FeatureNotSupported, "0A000")
            .await;
        assert!(
            err.message.contains(method),
            "duplicate vectors {name} error should name {method}: {}",
            err.message
        );
    }

    let h = h.reopen();
    let names_after_dup: Vec<String> = h
        .engine
        .catalog()
        .list_indexes(db_id)
        .unwrap()
        .into_iter()
        .map(|ix| ix.name)
        .collect();
    assert_eq!(
        names_after_dup,
        vec!["anchor_btree"],
        "duplicate vector rejections must not publish catalog entries"
    );
    assert!(
        h.store
            .scan_prefix(RDB_VECTOR_PREFIX, None, 10)
            .unwrap()
            .entries
            .is_empty(),
        "duplicate vector rejections must not persist vector state"
    );

    // Table resolution still runs before shape validation.
    let missing_err = h
        .err(
            &s,
            "CREATE UNIQUE INDEX uq_missing ON no_such_table USING hnsw (emb vector_l2_ops)",
        )
        .await;
    assert_eq!(missing_err.code, RdbErrorCode::UndefinedTable);

    // 3. Reuse rejected names for valid single-vector indexes (hnsw and spfresh).
    let mut h = h;
    for (expected_next_oid, (idx_name, method, probe_id, target_vec)) in (anchor_oid + 1..).zip([
        ("uq_hnsw", "hnsw", 3, "[0,2]"),
        ("pair_spfresh", "spfresh", 4, "[0,3]"),
    ]) {
        h.exec(
            &s,
            &format!("CREATE INDEX {idx_name} ON docs USING {method} (emb vector_l2_ops)"),
        )
        .await;
        let created = h
            .engine
            .catalog()
            .list_indexes(db_id)
            .unwrap()
            .into_iter()
            .find(|ix| ix.name == idx_name)
            .unwrap();
        assert_eq!(
            created.index_oid, expected_next_oid,
            "rejected CREATE INDEX statements must not consume OIDs"
        );

        // Existing name resolution and IF NOT EXISTS stay intact on duplicate names.
        h.exec(
            &s,
            &format!(
                "CREATE UNIQUE INDEX IF NOT EXISTS {idx_name} ON docs USING {method} (emb vector_l2_ops)"
            ),
        )
        .await;
        let dup_err = h
            .err(
                &s,
                &format!(
                    "CREATE UNIQUE INDEX {idx_name} ON docs USING {method} (emb vector_l2_ops)"
                ),
            )
            .await;
        assert_eq!(dup_err.code, RdbErrorCode::DuplicateObject);

        // Indexed reads reflect both INSERT and UPDATE across reopen.
        h.exec(
            &s,
            &format!("INSERT INTO docs VALUES ({probe_id}, 'b', '[0,1]', '[0,0]')"),
        )
        .await;
        h.exec(
            &s,
            &format!("UPDATE docs SET emb = '{target_vec}' WHERE id = {probe_id}"),
        )
        .await;
        h = h.reopen();

        let query = format!("SELECT id FROM docs ORDER BY emb <-> '{target_vec}' LIMIT 1");
        let plan = h.explain(&s, &query).await;
        assert!(
            plan.contains("VectorTopK"),
            "{method} expected VectorTopK plan, got: {plan}"
        );
        let rows = h.exec(&s, &query).await.rows;
        assert_eq!(
            rows.iter().map(|r| r.values.clone()).collect::<Vec<_>>(),
            vec![vec![I4(probe_id)]],
            "{method} indexed read after insert+update+reopen"
        );

        h.exec(&s, &format!("DROP INDEX {idx_name}")).await;
    }

    // 4. Composite B-tree stays valid and unique B-tree duplicates still raise 23505.
    h.exec(&s, "CREATE INDEX btree_pair ON docs (grp, id)")
        .await;
    h.assert_err_state(
        &s,
        "CREATE UNIQUE INDEX btree_uq ON docs (grp)",
        RdbErrorCode::UniqueViolation,
        "23505",
    )
    .await;
    h.exec(
        &s,
        "CREATE TABLE btree_uq_docs (id INT PRIMARY KEY, code TEXT)",
    )
    .await;
    h.exec(
        &s,
        "CREATE UNIQUE INDEX btree_uq_ok ON btree_uq_docs (code)",
    )
    .await;
    h.exec(&s, "INSERT INTO btree_uq_docs VALUES (1, 'k1')")
        .await;
    h.assert_err_state(
        &s,
        "INSERT INTO btree_uq_docs VALUES (2, 'k1')",
        RdbErrorCode::UniqueViolation,
        "23505",
    )
    .await;
}

#[tokio::test]
async fn spfresh_delete_merge_publishes_moved_survivor_records() {
    use contracts::{slab::release_intent::RDB_VECTOR_PREFIX as V, storage::KvDurabilityPort};
    use {contracts_test_support::LocalDurability as LD, std::collections::*, std::sync::Arc};
    use {rdb::vector_idx::VectorIndexRegistry as Reg, volume::Store};
    let (h, s) = (RdbHarness::new(), RdbSessionContext::default());
    let mut rx: BTreeMap<i32, f32> = (1..=129)
        .map(|i| (i, if i <= 16 { 0.0 } else { 100.0 } + i as f32 * 0.001))
        .collect();
    let vals: Vec<_> = rx.iter().map(|(i, x)| format!("({i},'[{x},0]')")).collect();
    h.exec(&s, "CREATE TABLE md (id INT PRIMARY KEY, e VECTOR(2))")
        .await;
    h.exec(&s, &format!("INSERT INTO md VALUES {}", vals.join(",")))
        .await;
    h.exec(&s, "CREATE INDEX mx ON md USING spfresh (e vector_l2_ops)")
        .await;
    let db = h.db_id(&s);
    let oid = h.engine.catalog().list_indexes(db).unwrap()[0].index_oid;
    let pfx = [V, &db.to_be_bytes(), &oid.to_be_bytes()].concat();
    let lists = |h: &RdbHarness| -> Vec<vector::spfresh::PostingList> {
        let es = h.store.scan_prefix(&[&pfx[..], b"p"].concat(), None, 16);
        let f = |(_, v): &(_, Vec<u8>)| vector::spfresh::PostingList::decode(v).unwrap();
        es.unwrap().entries.iter().map(f).collect()
    };
    let recs = |h: &RdbHarness| {
        let rp = [&pfx[..], b"k"].concat();
        let mut out = BTreeMap::new();
        for r in h.store.snapshot().unwrap().scan_prefix_iter(&rp, 128) {
            let (k, v) = r.unwrap();
            let u = |b: &[u8]| u64::from_be_bytes(b.try_into().unwrap());
            let lid = u32::from_be_bytes(v[2..6].try_into().unwrap());
            out.insert(u(&k[rp.len()..]), (lid, u(&v[6..14]), v[18..].to_vec()));
        }
        out
    };
    let rid = |p: &[u8]| (u64::from_be_bytes(p[1..9].try_into().unwrap()) ^ (1 << 63)) as i32;
    let (l0, r0) = (lists(&h), recs(&h));
    let sm = l0.iter().find(|l| l.len() == 16).unwrap();
    let sb = l0.iter().find(|l| l.len() == 113).unwrap();
    let (sib_id, sr) = (sb.list_id, &sm.record_ids);
    let (sd, vid) = (rid(&r0[&sb.record_ids[0]].2), rid(&r0[&sr[0]].2));
    h.rows(&s, &format!("DELETE FROM md WHERE id={sd}")).await;
    rx.remove(&sd);
    assert_eq!(lists(&h).len(), 2); // no-merge delete keeps both lists
    h.rows(&s, &format!("DELETE FROM md WHERE id={vid}")).await;
    rx.remove(&vid);
    let (l1, r1) = (lists(&h), recs(&h));
    assert_eq!((l1.len(), l1[0].list_id, l1[0].len()), (1, sib_id, 127));
    assert!(!r1.contains_key(&sr[0]));
    for &id in &sr[1..] {
        assert_eq!((r1[&id].0, r1[&id].1), (sib_id, r0[&id].1 + 1));
    }
    let (mut h, mut n) = (h, 127usize);
    for (i, q, re) in [(1usize, 0.5f32, false), (3, 0.4, true)] {
        if re {
            h = h.reopen();
        }
        let (u, d) = (rid(&r0[&sr[i]].2), rid(&r0[&sr[i + 1]].2));
        h.rows(&s, &format!("UPDATE md SET e='[{q},0]' WHERE id={u}"))
            .await;
        rx.insert(u, q);
        h.rows(&s, &format!("DELETE FROM md WHERE id={d}")).await;
        rx.remove(&d);
        n -= 1;
        let ls = lists(&h);
        let uniq: BTreeSet<_> = ls[0].record_ids.iter().copied().collect();
        assert_eq!((ls[0].list_id, ls[0].len(), uniq.len()), (sib_id, n, n));
        assert!(!uniq.contains(&sr[0]) && !uniq.contains(&sr[i + 1]));
        let mut ex: Vec<_> = rx.iter().map(|(&k, &x)| ((x - q).abs(), k)).collect();
        ex.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        let want: Vec<_> = ex.iter().take(16).map(|e| vec![I4(e.1)]).collect();
        let q = format!("SELECT id FROM md ORDER BY e<->'[{q},0]' LIMIT 16");
        assert_eq!(h.rows(&s, &q).await, want);
    }
    struct FR(Arc<Store>, Arc<LD>);
    impl rdb::RdbStoreRouter for FR {
        fn store_for_shard(&self, _: &[u8]) -> model::Result<Arc<Store>> {
            Ok(self.0.clone())
        }
        fn all_stores(&self) -> Vec<Arc<Store>> {
            vec![self.0.clone()]
        }
        fn durability_for_store(&self, _: &Store) -> model::Result<Arc<dyn KvDurabilityPort>> {
            Ok(self.1.clone())
        }
    }
    let dur = Arc::new(LD::default());
    let reg = Reg::with_router(Arc::new(FR(h.store.clone(), dur.clone())));
    let (key, before) = ((db, oid), recs(&h));
    assert!(reg.hydrate_index(key, &h.store, h.slab.as_ref()).unwrap());
    dur.commit.fail_io_after(0, "inject");
    let err = reg.delete(key, &r0[&sr[5]].2, &h.store, h.slab.as_ref());
    assert!(err.is_err());
    assert!(!reg.is_loaded(key));
    assert_eq!(recs(&h), before);
}

#[tokio::test]
async fn offline_vector_key_rebuild_contract_and_durability() {
    use crate::support::{new_platform_client, open_store, row_values};
    use contracts::slab::{SlabPort, release_intent::RDB_VECTOR_PREFIX};
    use rdb::{
        RdbEngine,
        maintenance::vector_key_rebuild::{
            CatalogPin, CrashPoint, ExitCode, InspectionMode, PublicationStatus, RebuildConfig,
            inventory_image, rebuild_store, value_has_vector_neg_zero, verify_store,
        },
        storage::{
            branch_io::pin_time_travel_point,
            keys::{
                encode_legacy_order_key, encode_order_key, encode_target_order_key,
                index_entry_key, ordered_vector_f32, table_row_key,
            },
        },
    };
    use std::{fs, process::Command, sync::Arc};
    let v = |x: f32| RdbValue::Vector(vec![x]);
    let hash_file =
        |p: &std::path::Path| blake3::hash(&model::fs::read_bounded(p, 64 << 20).unwrap());

    // Subprocess hard-kill target: runs rebuild_store and exits immediately with code 42
    // inside `on_crash` (zero Rust destructors, zero staging cleanup).
    if let Ok(mode) = std::env::var("GAMJA_REBUILD_CRASH_MODE") {
        let dir = std::path::PathBuf::from(std::env::var("GAMJA_REBUILD_CRASH_DIR").unwrap());
        let src = dir.join("src.img");
        let dst = dir.join("dst.img");
        let rep = dir.join("verify.txt");
        let pin = CatalogPin::read_from_file(&dir.join("cat.pin")).unwrap();
        let inv_pin = rdb::maintenance::vector_key_rebuild::InventoryReport::read_source_pin(
            &dir.join("inv.txt"),
        )
        .unwrap();
        let slab = contracts_test_support::MemSlab::default();
        if mode == "enospc" {
            let mut cfg = RebuildConfig::new(src, dst, inv_pin);
            cfg.catalog_path = Some(dir.join("cat.pin"));
            cfg.inventory_path = Some(dir.join("inv.txt"));
            cfg.report_path = Some(rep);
            volume::block_container::ring_wal::arm_wal_write_enospc_after(1);
            let err = rebuild_store(&cfg, &pin, &slab, None).unwrap_err();
            let (ok, hits) = volume::block_container::ring_wal::take_wal_write_enospc_state();
            assert_eq!((ok, hits, err.code), (1, 1, ExitCode::DiskExhausted));
            std::process::exit(0);
        }
        let cp = match mode.as_str() {
            "row" => CrashPoint::DuringRowCopy,
            "idx" => CrashPoint::DuringIndexBuild,
            "ver" => CrashPoint::DuringVerification,
            "pub" => CrashPoint::DuringPublication,
            "link" => CrashPoint::AfterLinkBeforeDirSync,
            other => panic!("unknown crash mode {other}"),
        };
        let mut cfg = RebuildConfig::new(src, dst, inv_pin);
        cfg.catalog_path = Some(dir.join("cat.pin"));
        cfg.inventory_path = Some(dir.join("inv.txt"));
        cfg.report_path = Some(rep);
        cfg.crash_at = Some(cp);
        cfg.on_crash = Some(Arc::new(|_| std::process::exit(42)));
        let _ = rebuild_store(&cfg, &pin, &slab, None);
        std::process::exit(99);
    }

    // 1. Runtime writer matches shared target leaf and distinguishes -0.0 in vectors/arrays only.
    let (neg_k, pos_k) = (
        encode_target_order_key(&[v(-0.0)]),
        encode_target_order_key(&[v(0.0)]),
    );
    assert_eq!(encode_order_key(&[v(-0.0)]), neg_k);
    assert_eq!(encode_legacy_order_key(&[v(-0.0)]), pos_k);
    assert!(neg_k < pos_k && ordered_vector_f32(-0.0) == 0x7fff_ffff_ffff_ffff);
    assert_eq!(ordered_vector_f32(0.0), 0x8000_0000_0000_0000);
    let nested = RdbValue::Array(vec![RdbValue::Array(vec![v(-0.0)])]);
    assert!(
        value_has_vector_neg_zero(&nested)
            && !value_has_vector_neg_zero(&RdbValue::Float4(-0.0))
            && !value_has_vector_neg_zero(&RdbValue::Float8(-0.0))
    );
    assert_eq!(
        encode_order_key(std::slice::from_ref(&nested)),
        encode_target_order_key(std::slice::from_ref(&nested))
    );

    // 2. Rich legacy fixture + acknowledged write replay before backup (both-persist vz is in constraints.rs).
    let s = RdbSessionContext::default();
    let big = "z".repeat(4200);
    let h = RdbHarness::new();
    h.exec_all(
        &s,
        &[
            "CREATE TABLE vp (v vector(1) PRIMARY KEY, tag TEXT, note TEXT)",
            "CREATE INDEX idx_vp_tag ON vp (tag)",
            &format!("INSERT INTO vp VALUES ('[-0.0]', 'neg', '{big}')"),
            "CREATE TABLE vc (g INT, v vector(1), PRIMARY KEY (g, v))",
            "INSERT INTO vc VALUES (1, '[-0.0]'), (2, '[1.5]')",
            "CREATE TABLE vu (id INT PRIMARY KEY, v vector(1) UNIQUE)",
            "INSERT INTO vu VALUES (1, '[-0.0]'), (2, NULL)",
            "CREATE TABLE vr (v vector(1))",
            "CREATE INDEX idx_vr_v ON vr (v)",
            "INSERT INTO vr VALUES ('[-0.0]'), ('[2.0]')",
            "CREATE TABLE fk_child (id INT PRIMARY KEY, pv vector(1) REFERENCES vp(v))",
            "INSERT INTO fk_child VALUES (1, '[-0.0]')",
            "CREATE TABLE vs (v vector(1) PRIMARY KEY, tag TEXT)",
            "INSERT INTO vs VALUES ('[-0.0]', 's0')",
            "INSERT INTO vs VALUES ('[-0.0]', 's1') ON CONFLICT (v) DO UPDATE SET tag = 'upd'",
            "CREATE INDEX idx_vs_sp ON vs USING spfresh (v vector_l2_ops)",
            "CREATE TABLE vf (id INT PRIMARY KEY, f FLOAT)",
            "INSERT INTO vf VALUES (1, -0.0)",
            "CREATE TABLE rd (tag TEXT)",
            "INSERT INTO rd VALUES ('dup'), ('dup'), ('uniq')",
        ],
    )
    .await;
    let db = h.db_id(&s);
    let vp_oid = h.table(db, "public", "vp").table_oid;
    let sp_oid = h
        .engine
        .catalog()
        .list_indexes(db)
        .unwrap()
        .into_iter()
        .find(|i| i.name == "idx_vs_sp")
        .unwrap()
        .index_oid;
    let snap_seq = h.engine.current_commit_seq();
    let noop = contracts::storage::NoopKvDurabilityPort;
    pin_time_travel_point(&h.store, &noop, "p1", snap_seq).unwrap();
    h.exec(
        &s,
        "UPDATE vp SET tag = 'neg_after' WHERE v = '[-0.0]'::vector",
    )
    .await;
    h.exec(&s, "INSERT INTO rd VALUES ('dup')").await;
    let b_s = RdbSessionContext {
        database: "b_del".into(),
        ..s.clone()
    };
    h.exec(
        &s,
        &format!("CREATE DATABASE b_del TEMPLATE {}", s.database),
    )
    .await;
    h.exec(&b_s, "DELETE FROM fk_child WHERE id = 1").await;
    h.exec(&b_s, "DELETE FROM vp WHERE v = '[-0.0]'::vector")
        .await;
    h.exec(&b_s, "INSERT INTO rd VALUES ('uniq')").await;
    // Replay acknowledged writes by reopening legacy store before capture/backup.
    h.exec(&s, "INSERT INTO vf VALUES (2, 1.25)").await;
    let h = h.reopen();
    let cat_pin = CatalogPin::capture(h.engine.catalog(), &s.cluster).unwrap();
    {
        use contracts::table::{self as tbl, AttributeValue as Av, ReturnValues as Rv};
        let (pt, cat) = (new_platform_client(&h.store, &h.slab), h.engine.catalog());
        let tid = pt
            .ensure_tables(&tbl::platform_specs::rdb_platform_table_specs())
            .unwrap()[0];
        let key = tbl::TableKey {
            pk: tbl::KeyScalar::String(s.cluster.clone()),
            sk: None,
        };
        let (t, get_req) = (
            pt.tables(),
            tbl::GetItemReq {
                table_id: tid,
                key: key.clone(),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            },
        );
        let orig = t.get_item(&get_req).unwrap().item.unwrap();
        let put = |item| {
            t.put_item(&tbl::PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: Rv::None,
            })
            .unwrap()
        };
        assert!(cat.get_table(db, "public", "vp").unwrap().is_some());
        for bad in [
            None,
            Some(None),
            Some(Some(Av::S("7".into()))),
            Some(Some(Av::N("18446744073709551616".into()))),
        ] {
            if let Some(attr) = bad {
                let mut item = orig.clone();
                item.remove("schema_epoch");
                if let Some(v) = attr {
                    item.insert("schema_epoch".into(), v);
                }
                put(item);
            } else {
                t.delete_item(&tbl::DeleteItemReq {
                    table_id: tid,
                    key: key.clone(),
                    condition: None,
                    return_values: Rv::None,
                })
                .unwrap();
            }
            let code = CatalogPin::capture(cat, &s.cluster).unwrap_err().code;
            assert_eq!(code, ExitCode::SourceUnsafe);
            assert!(cat.get_table(db, "public", "vp").is_err());
            assert_eq!(cat.schema_epoch(), cat_pin.schema_epoch);
        }
        put(orig);
        let pin = CatalogPin::capture(cat, &s.cluster).unwrap();
        assert_eq!(pin.schema_epoch, cat_pin.schema_epoch);
        assert!(cat.get_table(db, "public", "vp").unwrap().is_some());
    }
    rekey_store_to_legacy(&h.store, &cat_pin, h.slab.as_ref());
    assert!(
        h.store
            .get(&table_row_key(db, vp_oid, &neg_k))
            .unwrap()
            .is_none()
            && h.store
                .get(&table_row_key(db, vp_oid, &pos_k))
                .unwrap()
                .is_some()
    );

    let src_path = h._dir.path().join("rdb-test.img");
    let RdbHarness {
        _dir,
        store,
        slab,
        sqs: _,
        engine,
    } = h;
    drop((engine, store));
    let before_hash = hash_file(&src_path);
    let cat_file = _dir.path().join("cat.pin");
    cat_pin.write_to_file(&cat_file).unwrap();
    // Reload catalog pin independently from file (independent backup catalog).
    let independent_cat = CatalogPin::read_from_file(&cat_file).unwrap();

    // 4. Dry-run inventory leaves source byte-identical; scratch measured independently.
    let inv = inventory_image(
        &src_path,
        &independent_cat,
        slab.as_ref(),
        InspectionMode::SourceLegacy,
    )
    .unwrap();
    assert_eq!(hash_file(&src_path), before_hash);
    assert!(
        inv.pending_row_rewrites == 4
            && inv.pending_index_rewrites >= 3
            && inv.counts.vector_indexes == 1
            && inv.counts.toast_rows >= 1
            && inv.counts.tombstones >= 1
            && inv.estimated_peak_scratch_bytes > 0
            && inv.estimated_peak_scratch_bytes < fs::metadata(&src_path).unwrap().len()
    );
    let inv_file = _dir.path().join("inv.txt");
    inv.write_to_file_checked(&inv_file, &[&src_path, &cat_file])
        .unwrap();

    // 5. Report isolation (aliases, symlinks, existing file) and post-preflight dest race.
    let alias_sym = _dir.path().join("alias_src.txt");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&src_path, &alias_sym).unwrap();
    let existing_rep = _dir.path().join("existing_rep.txt");
    model::fs::atomic_write(&existing_rep, b"keep-me", None).unwrap();
    let mut bad_reps = vec![
        src_path.clone(),
        cat_file.clone(),
        inv_file.clone(),
        existing_rep.clone(),
    ];
    #[cfg(unix)]
    bad_reps.push(alias_sym);
    for bad_rep in bad_reps {
        let mut cfg = RebuildConfig::new(
            src_path.clone(),
            _dir.path().join("rep_dst.img"),
            inv.pin.clone(),
        );
        cfg.catalog_path = Some(cat_file.clone());
        cfg.inventory_path = Some(inv_file.clone());
        cfg.report_path = Some(bad_rep);
        assert_eq!(
            rebuild_store(&cfg, &independent_cat, slab.as_ref(), None)
                .unwrap_err()
                .code,
            ExitCode::DuplicateDestination
        );
    }
    assert_eq!(
        model::fs::read_bounded(&existing_rep, 64).unwrap(),
        b"keep-me"
    );
    assert_eq!(hash_file(&src_path), before_hash);

    // Post-preflight destination race: destination appears right before hard_link publication.
    let race_dst = _dir.path().join("race.img");
    let race_rep = _dir.path().join("race_verify.txt");
    let race_dst_hook = race_dst.clone();
    let mut cfg = RebuildConfig::new(src_path.clone(), race_dst.clone(), inv.pin.clone());
    cfg.report_path = Some(race_rep.clone());
    cfg.crash_at = Some(CrashPoint::DuringPublication);
    cfg.on_crash = Some(Arc::new(move |_| {
        let _ = model::fs::atomic_write(&race_dst_hook, b"interloper", None);
    }));
    // Triggered DuringPublication returns InjectedCrash; re-run direct link collision without crash_at.
    assert_eq!(
        rebuild_store(&cfg, &independent_cat, slab.as_ref(), None)
            .unwrap_err()
            .code,
        ExitCode::InjectedCrash
    );
    assert_eq!(
        model::fs::read_bounded(&race_dst, 64).unwrap(),
        b"interloper"
    );
    assert!(!race_rep.exists());
    let race_stg_rep = _dir.path().join("race_verify.txt.staging");
    let stg_text = model::fs::read_text(&race_stg_rep, 65536).unwrap();
    assert!(
        stg_text.contains("status=staging_verified") && stg_text.contains("publication=pending")
    );

    // 6. Real subprocess hard-kill across all 5 crash boundaries (zero destructors).
    // Build a standalone inline-only legacy fixture so the child process has zero MemSlab dependency.
    let crash_fixture = tempfile::tempdir().unwrap();
    let ch = RdbHarness::new();
    ch.exec_all(
        &s,
        &[
            "CREATE TABLE vp (v vector(1) PRIMARY KEY, tag TEXT)",
            "CREATE INDEX idx_vp_tag ON vp (tag)",
            "INSERT INTO vp VALUES ('[-0.0]', 'neg')",
            "CREATE TABLE vf (id INT PRIMARY KEY, f FLOAT)",
            "CREATE INDEX idx_vf_f ON vf (f)",
            "INSERT INTO vf VALUES (1, -0.0)",
        ],
    )
    .await;
    let c_src = ch._dir.path().join("rdb-test.img");
    let c_cat = CatalogPin::capture(ch.engine.catalog(), &s.cluster).unwrap();
    let c_slab = Arc::clone(&ch.slab);
    rekey_store_to_legacy(&ch.store, &c_cat, c_slab.as_ref());
    drop(ch.engine);
    drop(ch.store);
    let c_src_dst = crash_fixture.path().join("src.img");
    fs::copy(&c_src, &c_src_dst).unwrap();
    let c_src_hash = hash_file(&c_src_dst);
    let c_cat_file = crash_fixture.path().join("cat.pin");
    c_cat.write_to_file(&c_cat_file).unwrap();
    let c_inv = inventory_image(
        &c_src_dst,
        &c_cat,
        c_slab.as_ref(),
        InspectionMode::SourceLegacy,
    )
    .unwrap();
    let c_inv_file = crash_fixture.path().join("inv.txt");
    c_inv
        .write_to_file_checked(&c_inv_file, &[&c_src_dst, &c_cat_file])
        .unwrap();
    let exe = std::env::current_exe().unwrap();
    for (mode, want_code, expect_dst, expect_stg) in [
        ("row", 42, false, true),
        ("idx", 42, false, true),
        ("ver", 42, false, true),
        ("pub", 42, false, true),
        ("link", 42, true, true),
        ("enospc", 0, false, false),
    ] {
        let cdir = tempfile::tempdir().unwrap();
        fs::copy(&c_src_dst, cdir.path().join("src.img")).unwrap();
        fs::copy(&c_cat_file, cdir.path().join("cat.pin")).unwrap();
        fs::copy(&c_inv_file, cdir.path().join("inv.txt")).unwrap();
        let status = Command::new(&exe)
            .args([
                "--exact",
                "engine_integration::vector_plans::offline_vector_key_rebuild_contract_and_durability",
            ])
            .env("GAMJA_REBUILD_CRASH_MODE", mode)
            .env("GAMJA_REBUILD_CRASH_DIR", cdir.path())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(want_code), "{mode}");
        assert_eq!(
            hash_file(&cdir.path().join("src.img")),
            c_src_hash,
            "{mode}"
        );
        assert_eq!(cdir.path().join("dst.img").exists(), expect_dst, "{mode}");
        assert_eq!(
            cdir.path().join("dst.img.staging").exists(),
            expect_stg,
            "{mode}"
        );
        assert!(!cdir.path().join("verify.txt").exists(), "{mode}");
        if mode == "idx" {
            let stg = open_store(&cdir.path().join("dst.img.staging"), 0, false);
            let n = stg
                .snapshot()
                .unwrap()
                .scan_prefix(b"\x83rdb/i", None, 16)
                .unwrap()
                .entries
                .len();
            assert_eq!(n, 1, "expected partial flushed index writes (1 of 2)");
        }
        if mode == "ver" {
            assert!(
                verify_store(
                    &cdir.path().join("dst.img.staging"),
                    &c_cat,
                    c_slab.as_ref(),
                    1024
                )
                .unwrap()
                .is_clean_target()
            );
        }
        if mode == "enospc" {
            assert!(!cdir.path().join("verify.txt.staging").exists());
        }
        if mode != "link" {
            let _ = fs::remove_file(cdir.path().join("dst.img.staging"));
            let _ = fs::remove_file(cdir.path().join("verify.txt.staging"));
            let r_inv = inventory_image(
                &cdir.path().join("src.img"),
                &c_cat,
                c_slab.as_ref(),
                InspectionMode::SourceLegacy,
            )
            .unwrap();
            let mut r_cfg = RebuildConfig::new(
                cdir.path().join("src.img"),
                cdir.path().join("dst.img"),
                r_inv.pin,
            );
            r_cfg.report_path = Some(cdir.path().join("verify.txt"));
            let r_res = rebuild_store(&r_cfg, &c_cat, c_slab.as_ref(), None).unwrap();
            assert_eq!(
                r_res.verify_report.publication_status,
                PublicationStatus::Published
            );
            assert!(
                verify_store(&cdir.path().join("dst.img"), &c_cat, c_slab.as_ref(), 1024)
                    .unwrap()
                    .is_clean_target()
            );
        }
        if mode == "link" {
            let stg_r =
                model::fs::read_text(&cdir.path().join("verify.txt.staging"), 65536).unwrap();
            assert!(
                stg_r.contains("status=staging_verified") && stg_r.contains("publication=pending")
            );
            assert!(
                verify_store(&cdir.path().join("dst.img"), &c_cat, c_slab.as_ref(), 1024)
                    .unwrap()
                    .is_clean_target()
            );
        }
    }

    // 7. Failure matrix (duplicate dest, stale staging, capacity, missing input, stale pin, missing report dir).
    let stale_dst = _dir.path().join("stale_dst.img");
    model::fs::atomic_write(
        std::path::Path::new(&format!("{}.staging", stale_dst.display())),
        b"x",
        None,
    )
    .unwrap();
    let mut bad_pin = inv.pin.clone();
    bad_pin.catalog_epoch += 1;
    let existing = _dir.path().join("exists.img");
    model::fs::atomic_write(&existing, b"x", None).unwrap();
    for (src, dst, pin, cap, rep, want) in [
        (
            src_path.clone(),
            src_path.clone(),
            inv.pin.clone(),
            None,
            None,
            ExitCode::DuplicateDestination,
        ),
        (
            src_path.clone(),
            existing,
            inv.pin.clone(),
            None,
            None,
            ExitCode::DuplicateDestination,
        ),
        (
            src_path.clone(),
            stale_dst,
            inv.pin.clone(),
            None,
            None,
            ExitCode::DuplicateDestination,
        ),
        (
            src_path.clone(),
            _dir.path().join("tiny.img"),
            inv.pin.clone(),
            Some(1024),
            None,
            ExitCode::DiskExhausted,
        ),
        (
            _dir.path().join("missing.img"),
            _dir.path().join("m.img"),
            inv.pin.clone(),
            None,
            None,
            ExitCode::MissingInput,
        ),
        (
            src_path.clone(),
            _dir.path().join("sp.img"),
            bad_pin,
            None,
            None,
            ExitCode::StaleInventory,
        ),
        (
            src_path.clone(),
            _dir.path().join("mr.img"),
            inv.pin.clone(),
            None,
            Some(_dir.path().join("no_such_dir/verify.txt")),
            ExitCode::MissingInput,
        ),
    ] {
        let mut cfg = RebuildConfig::new(src, dst, pin);
        cfg.dest_capacity_bytes = cap;
        cfg.report_path = rep;
        assert_eq!(
            rebuild_store(&cfg, &independent_cat, slab.as_ref(), None)
                .unwrap_err()
                .code,
            want
        );
    }

    // 8. Independent legacy backup restore drill -> rebuild -> certified publication.
    let backup = _dir.path().join("backup.img");
    fs::copy(&src_path, &backup).unwrap();
    let dst_path = _dir.path().join("rebuilt.img");
    let report_path = _dir.path().join("verify.txt");
    let backup_inv = inventory_image(
        &backup,
        &independent_cat,
        slab.as_ref(),
        InspectionMode::SourceLegacy,
    )
    .unwrap();
    let mut cfg = RebuildConfig::new(backup.clone(), dst_path.clone(), backup_inv.pin.clone());
    cfg.catalog_path = Some(cat_file.clone());
    cfg.inventory_path = Some(inv_file.clone());
    cfg.report_path = Some(report_path.clone());
    let res = rebuild_store(&cfg, &independent_cat, slab.as_ref(), None).unwrap();
    assert_eq!(
        res.verify_report.publication_status,
        PublicationStatus::Published
    );
    assert!(report_path.exists() && !_dir.path().join("verify.txt.staging").exists());
    let rep_text = model::fs::read_text(&report_path, 65536).unwrap();
    assert!(rep_text.contains("status=certified") && rep_text.contains("publication=published"));
    assert_eq!(res.rows_rewritten, 4);
    assert_eq!(res.vector_indexes_rebuilt, 1);
    assert_eq!(hash_file(&src_path), before_hash);
    assert!(
        verify_store(&dst_path, &independent_cat, slab.as_ref(), 1024)
            .unwrap()
            .is_clean_target()
    );

    // 9. Rebuilt key placement + vector_idx internal pk_hash64 proof.
    // (End-to-end SQL proof against held #3641 runs on an unpublished local combination.)
    let dst_store = open_store(&dst_path, 32 << 20, false);
    assert!(
        dst_store
            .get(&table_row_key(db, vp_oid, &neg_k))
            .unwrap()
            .is_some()
            && dst_store
                .get(&table_row_key(db, vp_oid, &pos_k))
                .unwrap()
                .is_none()
    );
    let sp_pfx = [
        RDB_VECTOR_PREFIX,
        &db.to_be_bytes(),
        &sp_oid.to_be_bytes(),
        b"k",
    ]
    .concat();
    let sp_recs = dst_store
        .scan_prefix(&sp_pfx, None, 16)
        .unwrap()
        .entries
        .clone();
    assert_eq!(sp_recs.len(), 1);
    assert_eq!(&sp_recs[0].1[18..], neg_k.as_slice());
    drop(dst_store);

    // Corrupt a posting list's stored pk_hash and confirm vector_idx internal verification rejects it.
    let bad_ph_path = _dir.path().join("bad_pk_hash.img");
    fs::copy(&dst_path, &bad_ph_path).unwrap();
    {
        let st = open_store(&bad_ph_path, 32 << 20, false);
        let p_pfx = [
            RDB_VECTOR_PREFIX,
            &db.to_be_bytes(),
            &sp_oid.to_be_bytes(),
            b"p",
        ]
        .concat();
        let (pk_k, pk_v) = st.scan_prefix(&p_pfx, None, 4).unwrap().entries[0].clone();
        let lid = u32::from_be_bytes(pk_k[p_pfx.len()..].try_into().unwrap());
        let mut list = vector::spfresh::PostingList::decode(&pk_v).unwrap();
        let raw_k = [
            RDB_VECTOR_PREFIX,
            &db.to_be_bytes(),
            &sp_oid.to_be_bytes(),
            b"v",
            &lid.to_be_bytes(),
        ]
        .concat();
        let raw = st.get(&raw_k).unwrap().unwrap().to_vec();
        list.restore_raw(raw).unwrap();
        list.slot_meta.pk_hashes[0] ^= 0xdead_beef;
        st.commit_kv_ops(
            &[volume::KvOp::Put(&pk_k, &list.encode().unwrap())],
            volume::DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    }
    assert_eq!(
        verify_store(&bad_ph_path, &independent_cat, slab.as_ref(), 1024)
            .unwrap_err()
            .code,
        ExitCode::VerificationFailed
    );
    // Complete/manifest loss, branch/unrelated DB, extras, empty HNSW+SPFresh siblings, scope.
    let ic = &independent_cat;
    let vp = |d: u32, o: u32| [RDB_VECTOR_PREFIX, &d.to_be_bytes(), &o.to_be_bytes()].concat();
    let (spb, dh) = (vp(db, sp_oid), hash_file(&dst_path));
    let (spm, spp) = ([spb.as_slice(), b"m"].concat(), format!("({db}, {sp_oid})"));
    let ix0 = ic.indexes.iter().find(|i| i.index_oid == sp_oid).unwrap();
    let mut ix = ix0.clone();
    let mut odb = ic.databases.iter().find(|d| d.db_id == db).unwrap().clone();
    (odb.db_id, odb.parent_db_id, odb.branch_id, odb.name) = (99_001, None, None, "o".into());
    let bid = ic.database_for_branch("rdb/b_del").unwrap().db_id;
    let (mut co, mut cb) = (ic.clone(), ic.clone());
    (ix.db_id, ix.index_oid, ix.method) = (99_001, 99_002, rdb::catalog::IndexMethod::Hnsw);
    co.databases.push(odb);
    co.indexes.push(ix.clone());
    (ix.db_id, ix.index_oid, ix.name) = (bid, 99_003, "ib".into());
    cb.indexes.push(ix);
    let ek = [vp(bid, sp_oid).as_slice(), b"k", &1u64.to_be_bytes()].concat();
    let eh = RdbHarness::new();
    let q = "CREATE TABLE vt(id INT PRIMARY KEY,v vector(1));CREATE INDEX ih ON vt USING hnsw(v vector_l2_ops);CREATE INDEX isp ON vt USING spfresh(v vector_l2_ops);CREATE TABLE kt(id INT PRIMARY KEY);INSERT INTO kt VALUES(1)";
    eh.exec_all(&s, &q.split(';').collect::<Vec<_>>()).await;
    let ecat = CatalogPin::capture(eh.engine.catalog(), &s.cluster).unwrap();
    let ed = ecat.databases[0].db_id;
    let (i0, i1) = (ecat.indexes[0].index_oid, ecat.indexes[1].index_oid);
    let (esrc, esl) = (eh._dir.path().join("rdb-test.img"), Arc::clone(&eh.slab));
    let (ep0, ep1, sc) = (vp(ed, i0), vp(ed, i1), [RDB_VECTOR_PREFIX, b"\x83rdb/r"]);
    let (bp, xp) = (format!("({bid}, 99003)"), format!("({bid}, {sp_oid})"));
    let (p0, p1) = (format!("({ed}, {i0})"), format!("({ed}, {i1})"));
    drop((eh.engine, eh.store));
    let mut eo = ecat.clone();
    eo.databases.push(co.databases.last().unwrap().clone());
    eo.indexes.push(co.indexes.last().unwrap().clone());
    let (cats, to) = (
        [ic, &co, &cb, &ecat, &eo],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    );
    let s0 = slab.as_ref() as &dyn SlabPort;
    let (fxs, vf) = (
        [(&dst_path, s0), (&esrc, esl.as_ref())],
        ExitCode::VerificationFailed,
    );
    for (t, ci, ws, put, w) in [
        ("full", 0, &[&spb[..]][..], &[][..], spp.as_str()),
        ("man", 0, &[&spm[..]][..], &[][..], spp.as_str()),
        ("other", 1, &[][..], &[][..], ""),
        ("branch", 2, &[][..], &[][..], &bp),
        ("extra", 0, &[][..], &ek[..], &xp),
        ("eok", 3, &[][..], &[][..], ""),
        ("eother", 4, &[][..], &[][..], ""),
        ("e0", 3, &[&ep0[..]][..], &[][..], &p0),
        ("e1", 3, &[&ep1[..]][..], &[][..], &p1),
        ("scope", 3, &sc[..], &[][..], "scope"),
    ] {
        let (src, sl) = fxs[usize::from(ci >= 3)];
        let p = _dir.path().join(format!("v_{t}.img"));
        fs::copy(src, &p).unwrap();
        if !ws.is_empty() || !put.is_empty() {
            let (st, mut ks) = (open_store(&p, 32 << 20, false), Vec::new());
            for f in ws {
                ks.extend(st.scan_prefix(f, None, 64).unwrap().entries.clone());
            }
            let mut ops: Vec<_> = ks.iter().map(|(k, _)| volume::KvOp::Delete(k)).collect();
            ops.extend((!put.is_empty()).then_some(volume::KvOp::Put(put, &[0; 18])));
            st.commit_kv_ops(&ops, to).unwrap();
        }
        let h0 = hash_file(&p);
        let r = verify_store(&p, cats[ci], sl, 1024);
        let ok = match &r {
            Ok(v) => w.is_empty() && v.is_clean_target(),
            Err(q) => !w.is_empty() && q.code == vf && q.message.contains(w),
        };
        assert!(ok && hash_file(&p) == h0, "{t}: {r:?} want {w}");
        if ci >= 3 {
            let pin = inventory_image(&p, cats[ci], sl, InspectionMode::SourceLegacy)
                .unwrap()
                .pin;
            let (d, rp) = (
                _dir.path().join(format!("rd_{t}.img")),
                _dir.path().join(format!("rr_{t}.txt")),
            );
            let mut rc = RebuildConfig::new(p.clone(), d.clone(), pin);
            rc.report_path = Some(rp.clone());
            let rr = rebuild_store(&rc, cats[ci], sl, None);
            let (dx, rx) = (d.exists(), rp.exists());
            let rok = match &rr {
                Ok(_) => {
                    w.is_empty()
                        && dx
                        && rx
                        && verify_store(&d, cats[ci], sl, 1024).is_ok_and(|v| v.is_clean_target())
                }
                Err(q) => !w.is_empty() && q.code == vf && q.message.contains(w) && !dx && !rx,
            };
            let st_gone = !_dir.path().join(format!("rd_{t}.img.staging")).exists()
                && !_dir.path().join(format!("rr_{t}.txt.staging")).exists();
            assert!(
                rok && st_gone && hash_file(&p) == h0,
                "rebuild {t}: {rr:?} want {w}"
            );
        }
    }
    // Invalid vector index bindings across HNSW/SPFresh (empty + nullable non-empty).
    let (eslr, eh0) = (esl.as_ref(), hash_file(&esrc));
    let nsrc = _dir.path().join("v_null.img");
    fs::copy(&esrc, &nsrc).unwrap();
    let check_bad = |tag: &str, img: &std::path::Path, h0: blake3::Hash, kind: u8, want: &str| {
        for idx in 0..2 {
            let mut bad = ecat.clone();
            let ix = &mut bad.indexes[idx];
            match kind {
                0 => ix.columns.push("id".into()),
                1 => ix.columns = vec!["id".into()],
                2 => ix.columns = vec!["V".into()],
                3 => ix.unique = true,
                4 => {
                    ix.method = if ix.method == rdb::catalog::IndexMethod::Hnsw {
                        rdb::catalog::IndexMethod::Spfresh
                    } else {
                        rdb::catalog::IndexMethod::Hnsw
                    };
                }
                5 => ix.vector_op_class = Some(rdb::catalog::VectorOpClass::Cosine),
                _ => {
                    let mut t2 = bad
                        .tables
                        .iter()
                        .find(|t| t.table_oid == ix.table_oid)
                        .unwrap()
                        .clone();
                    t2.table_oid = 99_099;
                    t2.name = "vt_dim".into();
                    t2.columns
                        .iter_mut()
                        .find(|c| c.name == "v")
                        .unwrap()
                        .col_type = contracts::rdb::RdbColumnType::Vector(Some(2));
                    ix.table_oid = t2.table_oid;
                    bad.tables.push(t2);
                }
            }
            let id_tok = [&p0, &p1][idx];
            let ve = verify_store(img, &bad, eslr, 1024).unwrap_err();
            assert!(
                ve.code == vf && ve.message.contains(id_tok) && ve.message.contains(want),
                "{tag}/{idx}: {ve:?}"
            );
            let pin = inventory_image(img, &bad, eslr, InspectionMode::SourceLegacy)
                .unwrap()
                .pin;
            let (d, rp) = (
                _dir.path().join(format!("vb_{tag}_{idx}.img")),
                _dir.path().join(format!("vbr_{tag}_{idx}.txt")),
            );
            let mut rc = RebuildConfig::new(img.to_path_buf(), d.clone(), pin);
            rc.report_path = Some(rp.clone());
            let re = rebuild_store(&rc, &bad, eslr, None).unwrap_err();
            let st_gone = !d.with_extension("img.staging").exists()
                && !rp.with_extension("txt.staging").exists();
            assert!(
                re.code == ExitCode::SourceUnsafe
                    && re.message.contains(id_tok)
                    && re.message.contains(want)
                    && !d.exists()
                    && !rp.exists()
                    && st_gone
                    && hash_file(img) == h0,
                "rebuild {tag}/{idx}: {re:?}"
            );
        }
    };
    for (tag, kind, want) in [
        ("e_multi", 0, "exactly one"),
        ("e_nonvec", 1, "vector type"),
        ("e_case", 2, "exact match"),
        ("e_uniq", 3, "non-unique"),
        ("e_method", 4, "method"),
        ("e_metric", 5, "metric"),
        ("e_dim", 6, "dimension"),
    ] {
        check_bad(tag, &esrc, eh0, kind, want);
    }
    let mut ecat_ok = ecat.clone();
    ecat_ok
        .tables
        .iter_mut()
        .find(|t| t.name == "vt")
        .unwrap()
        .columns
        .iter_mut()
        .find(|c| c.name == "v")
        .unwrap()
        .col_type = contracts::rdb::RdbColumnType::Vector(None);
    ecat_ok
        .indexes
        .iter_mut()
        .for_each(|i| i.vector_op_class = None);
    assert!(
        verify_store(&esrc, &ecat_ok, eslr, 1024)
            .unwrap()
            .is_clean_target()
    );
    // Mutating nsrc after empty checks avoids freeing esrc's directory extent from shared MemSlab.
    {
        let st = open_store(&nsrc, 32 << 20, false);
        let eng = RdbEngine::open(
            Arc::new(rdb::SingleStoreRouter::new(Arc::clone(&st))),
            Arc::clone(&esl) as Arc<dyn SlabPort>,
            new_platform_client(&st, &esl),
            None,
            rdb::RdbConfig::default(),
        )
        .unwrap();
        eng.execute_statement(&s, "INSERT INTO vt VALUES (1, '[1.0]'), (2, NULL)", &[])
            .await
            .unwrap();
    }
    for cat in [&ecat, &ecat_ok] {
        assert!(
            verify_store(&nsrc, cat, eslr, 1024)
                .unwrap()
                .is_clean_target()
        );
    }
    check_bad("n_multi", &nsrc, hash_file(&nsrc), 0, "exactly one");
    assert_eq!(hash_file(&dst_path), dh);
    // Unrebuilt legacy store: verify_store blocks with MixedState; vu holds only -0.0 and NULL,
    // so re-inserting -0.0 on a new id misses the legacy +0.0-encoded key and duplicates -0.0.
    let unrebuilt_path = _dir.path().join("unrebuilt.img");
    fs::copy(&src_path, &unrebuilt_path).unwrap();
    assert_eq!(
        verify_store(&unrebuilt_path, &independent_cat, slab.as_ref(), 1024)
            .unwrap_err()
            .code,
        ExitCode::MixedState
    );
    let u_neg_path = _dir.path().join("unrebuilt_neg.img");
    fs::copy(&src_path, &u_neg_path).unwrap();
    let u_store = open_store(&u_neg_path, 32 << 20, false);
    let u_eng = RdbEngine::open(
        Arc::new(rdb::SingleStoreRouter::new(Arc::clone(&u_store))),
        Arc::clone(&slab) as Arc<dyn SlabPort>,
        new_platform_client(&u_store, &slab),
        None,
        rdb::RdbConfig::default(),
    )
    .unwrap();
    let dup_res = u_eng
        .execute_statement(&s, "INSERT INTO vu VALUES (3, '[-0.0]')", &[])
        .await;
    assert!(
        dup_res.is_ok(),
        "unexpected error on unrebuilt -0.0 re-insert: {dup_res:?}"
    );
    let dup_rows = row_values(
        u_eng
            .execute_statement(&s, "SELECT id, v FROM vu ORDER BY id", &[])
            .await
            .unwrap(),
    );
    assert_eq!(
        dup_rows,
        vec![
            vec![I4(1), v(-0.0)],
            vec![I4(2), RdbValue::Null],
            vec![I4(3), v(-0.0)]
        ]
    );
    drop((u_eng, u_store));

    // Reopen rebuilt store and an independently rebuilt backup copy under RdbEngine.
    let restored_path = _dir.path().join("restored.img");
    let r_cfg = RebuildConfig::new(
        backup.clone(),
        restored_path.clone(),
        backup_inv.pin.clone(),
    );
    rebuild_store(&r_cfg, &independent_cat, slab.as_ref(), None).unwrap();
    for (label, path) in [("rebuilt", &dst_path), ("restored", &restored_path)] {
        let open_eng = |p: &std::path::Path| {
            let st = open_store(p, 32 << 20, false);
            let eng = RdbEngine::open(
                Arc::new(rdb::SingleStoreRouter::new(Arc::clone(&st))),
                Arc::clone(&slab) as Arc<dyn SlabPort>,
                new_platform_client(&st, &slab),
                None,
                rdb::RdbConfig::default(),
            )
            .unwrap();
            (st, eng)
        };
        let (st, eng) = open_eng(path);
        let as_of = format!("SELECT tag FROM vp AS OF SYSTEM TIME {snap_seq}");
        let as_of_rd = format!("SELECT tag FROM rd AS OF SYSTEM TIME {snap_seq} ORDER BY tag");
        let r = |xs: &[&str]| xs.iter().map(|s| vec![t(s)]).collect::<Vec<_>>();
        for (sess, sql, want) in [
            (
                &s,
                "SELECT tag, note FROM vp",
                vec![vec![t("neg_after"), t(&big)]],
            ),
            (
                &s,
                "SELECT id FROM vf ORDER BY id",
                vec![vec![I4(1)], vec![I4(2)]],
            ),
            (
                &s,
                "SELECT tag FROM rd ORDER BY tag",
                r(&["dup", "dup", "dup", "uniq"]),
            ),
            (
                &b_s,
                "SELECT tag FROM rd ORDER BY tag",
                r(&["dup", "dup", "dup", "uniq", "uniq"]),
            ),
            (&b_s, "SELECT tag FROM vp", vec![]),
            (&s, as_of.as_str(), vec![vec![t("neg")]]),
            (&s, as_of_rd.as_str(), r(&["dup", "dup", "uniq"])),
        ] {
            assert_eq!(
                row_values(eng.execute_statement(sess, sql, &[]).await.unwrap()),
                want,
                "{label}: {sql}"
            );
        }
        for (sql, want_err) in [
            ("INSERT INTO vu VALUES (3, '[0.0]')", None),
            ("INSERT INTO vp VALUES ('[0.0]', 'pos', 'p')", None),
            ("INSERT INTO fk_child VALUES (2, '[0.0]')", None),
            (
                "INSERT INTO vs VALUES ('[-0.0]', 'x') ON CONFLICT (v) DO UPDATE SET tag = 'upd2'",
                None,
            ),
            ("INSERT INTO vs VALUES ('[0.0]', 'pos')", None),
            ("INSERT INTO vu VALUES (4, '[-0.0]')", Some("23505")),
            ("INSERT INTO vu VALUES (5, '[0.0]')", Some("23505")),
            ("INSERT INTO fk_child VALUES (3, '[9.0]')", Some("23503")),
            ("UPDATE vu SET v = '[1.5]' WHERE id = 3", None),
            ("DELETE FROM vu WHERE id = 3", None),
            ("INSERT INTO vu VALUES (3, '[0.0]')", None),
        ] {
            let res = eng.execute_statement(&s, sql, &[]).await;
            match want_err {
                None => {
                    res.unwrap_or_else(|e| panic!("{label}: {sql}: {e:?}"));
                }
                Some(code) => assert_eq!(res.unwrap_err().sqlstate(), code, "{label}: {sql}"),
            }
        }
        drop((eng, st));
        let (st2, eng2) = open_eng(path);
        for (sql, want) in [
            (
                "SELECT id, v FROM vu WHERE v IS NOT NULL ORDER BY id",
                vec![vec![I4(1), v(-0.0)], vec![I4(3), v(0.0)]],
            ),
            (
                "SELECT v, tag FROM vs ORDER BY v",
                vec![vec![v(-0.0), t("upd2")], vec![v(0.0), t("pos")]],
            ),
        ] {
            assert_eq!(
                row_values(eng2.execute_statement(&s, sql, &[]).await.unwrap()),
                want,
                "{label}: {sql}"
            );
        }
        drop((eng2, st2));
    }

    // 10. Negative inventory matrix (mixed state, unknown prefix, ambiguous tombstone, orphan index, pending clone).
    let vc_oid = independent_cat
        .tables
        .iter()
        .find(|t| t.name == "vc")
        .map(|t| t.table_oid)
        .unwrap();
    let neg_k_ix = neg_k.clone();
    type MutCase = (&'static str, ExitCode, Box<dyn FnOnce(&volume::Store)>);
    let mut mut_cases: Vec<MutCase> = vec![
        (
            "mix",
            ExitCode::MixedState,
            Box::new(move |st| {
                let lv = st.get(&table_row_key(db, vp_oid, &pos_k)).unwrap().unwrap();
                st.commit_kv_ops(
                    &[volume::KvOp::Put(&table_row_key(db, vp_oid, &neg_k), &lv)],
                    volume::DEFAULT_KV_COMMIT_TIMEOUT,
                )
                .unwrap();
            }),
        ),
        (
            "unk",
            ExitCode::SourceUnsafe,
            Box::new(|st| {
                st.commit_kv_ops(
                    &[volume::KvOp::Put(b"\x99unknown/x", b"1")],
                    volume::DEFAULT_KV_COMMIT_TIMEOUT,
                )
                .unwrap();
            }),
        ),
        (
            "amb",
            ExitCode::CollisionOrAmbiguous,
            Box::new(move |st| {
                let bid = contracts::branch::BranchId::parse("rdb/b_del").unwrap();
                let ghost = branch::keys::branch_overlay_key(
                    &bid,
                    &table_row_key(db, vc_oid, &encode_order_key(&[I4(99), v(0.0)])),
                )
                .unwrap();
                st.commit_kv_ops(
                    &[volume::KvOp::Put(&ghost, &branch::keys::encode_tombstone())],
                    volume::DEFAULT_KV_COMMIT_TIMEOUT,
                )
                .unwrap();
            }),
        ),
        (
            "orphan_ix",
            ExitCode::SourceUnsafe,
            Box::new(move |st| {
                let ik = index_entry_key(db, vp_oid, 999_999, &neg_k_ix, None);
                st.commit_kv_ops(
                    &[volume::KvOp::Put(&ik, &neg_k_ix)],
                    volume::DEFAULT_KV_COMMIT_TIMEOUT,
                )
                .unwrap();
            }),
        ),
        (
            "pending",
            ExitCode::SourceUnsafe,
            Box::new(|st| {
                st.commit_kv_ops(
                    &[volume::KvOp::Put(b"\x83rdb_sys/clone/rdb/inflight", b"x")],
                    volume::DEFAULT_KV_COMMIT_TIMEOUT,
                )
                .unwrap();
            }),
        ),
    ];
    for (name, want, mutate) in mut_cases.drain(..) {
        let p = _dir.path().join(format!("{name}.img"));
        fs::copy(&src_path, &p).unwrap();
        let st = open_store(&p, 32 << 20, false);
        mutate(&st);
        drop(st);
        assert_eq!(
            inventory_image(
                &p,
                &independent_cat,
                slab.as_ref(),
                InspectionMode::SourceLegacy
            )
            .unwrap_err()
            .code,
            want,
            "{name}"
        );
    }

    // Sequence key/value width checks across scopes and valid rebuild preservation.
    use {branch::keys as bk, volume::KvOp::Put};
    let bid = contracts::branch::BranchId::parse("rdb/b_del").unwrap();
    let ok = rdb::storage::keys::sequence_key(db, vp_oid, u16::MAX);
    let (sh, lg) = (ok[..ok.len() - 1].to_vec(), [ok.as_slice(), &[0]].concat());
    let (mb, pk) = (i64::MAX.to_be_bytes(), bk::HistoryChangeKind::Put.encode());
    let c = &independent_cat;
    let m = InspectionMode::SourceLegacy;
    let sl = slab.as_ref();
    let tmo = volume::DEFAULT_KV_COMMIT_TIMEOUT;
    let lv = |b: &[u8]| bk::encode_live_value(b).unwrap();
    let w = |p: &std::path::Path, ops: &[volume::KvOp<'_>]| {
        fs::copy(&src_path, p).unwrap();
        let st = open_store(p, 32 << 20, false);
        st.commit_kv_ops(ops, tmo).unwrap();
    };
    let mut bad = Vec::new();
    let ps = [(&sh[..], &mb[..]), (&lg, &mb), (&ok, &[]), (&ok, &[0; 7])];
    for (u, r) in ps.into_iter().chain([(&ok[..], &[0; 9][..])]) {
        bad.push((u.to_vec(), r.to_vec()));
        bad.push((bk::branch_overlay_key(&bid, u).unwrap(), lv(r)));
        bad.push((bk::branch_hist_key(u, 1).unwrap(), lv(r)));
        bad.push((bk::branch_ohist_key(&bid, u, 1).unwrap(), lv(r)));
        if u.len() != ok.len() {
            bad.push((bk::branch_hist_gen_key(1, u).unwrap(), pk.to_vec()));
        }
    }
    for (i, (k, v)) in bad.into_iter().enumerate() {
        let p = _dir.path().join(format!("bs{i}.img"));
        w(&p, &[Put(&k, &v)]);
        assert_eq!(
            inventory_image(&p, c, sl, m).unwrap_err().code,
            ExitCode::SourceUnsafe
        );
        if matches!(i, 0 | 1 | 10 | 11) {
            let d = _dir.path().join(format!("bd{i}.img"));
            let rc = RebuildConfig::new(p, d.clone(), inv.pin.clone());
            let re = rebuild_store(&rc, c, sl, None).unwrap_err();
            assert_eq!((re.code, d.exists()), (ExitCode::SourceUnsafe, false));
        }
    }
    let (tm, ab) = (bk::encode_tombstone(), bk::encode_absent());
    let keep = [
        (ok.clone(), mb.to_vec()),
        (bk::branch_overlay_key(&bid, &ok).unwrap(), lv(&mb)),
        (bk::branch_hist_key(&ok, 1).unwrap(), tm.to_vec()),
        (bk::branch_ohist_key(&bid, &ok, 1).unwrap(), ab.to_vec()),
        (bk::branch_hist_gen_key(1, &ok).unwrap(), pk.to_vec()),
    ];
    let (ok_p, ok_d) = (_dir.path().join("os.img"), _dir.path().join("od.img"));
    let ops: Vec<_> = keep.iter().map(|(k, v)| Put(k, v)).collect();
    w(&ok_p, &ops);
    let pin = inventory_image(&ok_p, c, sl, m).unwrap().pin;
    rebuild_store(&RebuildConfig::new(ok_p, ok_d.clone(), pin), c, sl, None).unwrap();
    let dst = open_store(&ok_d, 32 << 20, false);
    for (k, v) in keep {
        assert_eq!(dst.get(&k).unwrap().as_deref(), Some(v.as_slice()));
    }
}

// The engine waits synchronously for storage approval, so no runtime may drive this thread.
#[test]
fn offline_vector_key_rebuild_multishard_slabfabric_drill() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _handle = runtime.enter();
    futures_executor::block_on(rebuild_drill());
}

async fn rebuild_drill() {
    use crate::support::row_values;
    use contracts::{
        slab::{ContentId, SlabPort},
        storage::KvDurabilityPort,
        table::{PlatformTableClient, PlatformTableEnsurePort, TablePort},
    };
    use pool::{Pool, approval::Owner};
    use rdb::{
        RdbConfig, RdbEngine, SingleStoreRouter,
        maintenance::vector_key_rebuild::{
            CatalogPin, ExitCode, InspectionMode, RebuildConfig, inventory_image, rebuild_store,
            rebuild_to_port,
        },
        storage::keys::{encode_target_order_key, table_row_key},
    };
    use std::sync::Arc;
    use table::engine::TableEngine;
    use volume::{Limits, RawStoreTestCapability};

    let dir = tempfile::tempdir().unwrap();
    struct Pump(
        Arc<std::sync::atomic::AtomicBool>,
        Option<std::thread::JoinHandle<()>>,
    );
    impl Pump {
        fn start(rt: Arc<pool::approval::Runtime>) -> Self {
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let s = Arc::clone(&stop);
            let h = std::thread::spawn(move || {
                while !s.load(std::sync::atomic::Ordering::Acquire) {
                    let _ = rt.dispatch_batch(std::time::Duration::from_millis(5));
                    let _ = rt.background_checkpoint(64);
                }
            });
            Self(stop, Some(h))
        }
    }
    impl Drop for Pump {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Release);
            if let Some(h) = self.1.take() {
                let _ = h.join();
            }
        }
    }
    let s_slab_path = dir.path().join("slab_host.img");
    let s0_path = dir.path().join("s0.img");
    let s1_path = dir.path().join("s1.img");
    let dst_path = dir.path().join("dst.img");
    drop(Pool::create_image(&s_slab_path, 32 << 20, Limits::default()).unwrap());
    let slab_host =
        Owner::open_for_serving(std::slice::from_ref(&s_slab_path), Limits::default()).unwrap();
    let fabric = Arc::clone(slab_host.pool().blob().fabric().unwrap());
    drop(Pool::create_image(&s0_path, 32 << 20, Limits::default()).unwrap());
    let src0 = Owner::open_for_serving_with_fabric(
        std::slice::from_ref(&s0_path),
        Limits::default(),
        Some(Arc::clone(&fabric)),
    )
    .unwrap();
    src0.runtime().set_shard_id(0);
    let _src0_pump = Pump::start(Arc::clone(src0.runtime()));
    drop(Pool::create_image(&s1_path, 32 << 20, Limits::default()).unwrap());
    let src1 = Owner::open_for_serving_with_fabric(
        std::slice::from_ref(&s1_path),
        Limits::default(),
        Some(Arc::clone(&fabric)),
    )
    .unwrap();
    src1.runtime().set_shard_id(1);
    drop(Pool::create_image(&dst_path, 32 << 20, Limits::default()).unwrap());
    let dst_owner = Owner::open_for_serving_with_fabric(
        std::slice::from_ref(&dst_path),
        Limits::default(),
        Some(Arc::clone(&fabric)),
    )
    .unwrap();
    dst_owner.runtime().set_shard_id(0);
    let _dst_pump = Pump::start(Arc::clone(dst_owner.runtime()));

    let cap = RawStoreTestCapability::acquire();
    let s0_store = src0.raw_store_with_cap(cap);
    let s0_dur = src0.runtime().clone() as Arc<dyn KvDurabilityPort>;
    let slab = Arc::clone(&fabric) as Arc<dyn SlabPort>;
    let tbl = Arc::new(TableEngine::new(Arc::clone(&s0_store), Arc::clone(&slab)));
    let plat = PlatformTableClient::new(
        Arc::clone(&tbl) as Arc<dyn TablePort>,
        Arc::clone(&tbl) as Arc<dyn PlatformTableEnsurePort>,
    );
    struct DurRouter(Arc<volume::Store>, Arc<dyn KvDurabilityPort>);
    impl rdb::RdbStoreRouter for DurRouter {
        fn store_for_shard(&self, _: &[u8]) -> model::Result<Arc<volume::Store>> {
            Ok(Arc::clone(&self.0))
        }
        fn all_stores(&self) -> Vec<Arc<volume::Store>> {
            vec![Arc::clone(&self.0)]
        }
        fn durability_for_store(
            &self,
            _: &volume::Store,
        ) -> model::Result<Arc<dyn KvDurabilityPort>> {
            Ok(Arc::clone(&self.1))
        }
    }
    let eng = RdbEngine::open(
        Arc::new(DurRouter(Arc::clone(&s0_store), Arc::clone(&s0_dur))),
        Arc::clone(&slab),
        plat,
        None,
        RdbConfig::default(),
    )
    .unwrap();
    let s = RdbSessionContext::default();
    let big = "b".repeat(5000);
    let big_u = "u".repeat(5000);
    let cid = ContentId::from_bytes(big.as_bytes());
    let cid_u = ContentId::from_bytes(big_u.as_bytes());
    eng.execute_statement(
        &s,
        "CREATE TABLE bt (v vector(1) PRIMARY KEY, payload TEXT)",
        &[],
    )
    .await
    .unwrap();
    eng.execute_statement(&s, "CREATE TABLE bm (id INT PRIMARY KEY)", &[])
        .await
        .unwrap();
    eng.execute_statement(&s, "INSERT INTO bm VALUES (1)", &[])
        .await
        .unwrap();
    eng.execute_statement(
        &s,
        &format!("INSERT INTO bt VALUES ('[-0.0]', '{big}'), ('[1.0]', '{big_u}')"),
        &[],
    )
    .await
    .unwrap();
    let _ = eng
        .execute_statement(
            &s,
            "UPDATE bt SET payload = payload || '' WHERE v = '[-0.0]'::vector",
            &[],
        )
        .await
        .unwrap();
    let b_s = RdbSessionContext {
        database: "b_toast".into(),
        ..s.clone()
    };
    eng.execute_statement(
        &s,
        &format!("CREATE DATABASE b_toast TEMPLATE {}", s.database),
        &[],
    )
    .await
    .unwrap();
    eng.execute_statement(
        &b_s,
        &format!("UPDATE bt SET payload = '{big}' WHERE v = '[-0.0]'::vector"),
        &[],
    )
    .await
    .unwrap();

    let ref_before = fabric.cas_index().refcount_of(cid).unwrap_or(0);
    let ref_u_before = fabric.cas_index().refcount_of(cid_u).unwrap_or(0);
    assert!(ref_before >= 1 && ref_u_before >= 1);
    let acq_pfx = contracts::slab::acquisition::PREFIX;
    let owner_pfx = b"\x80repl/slab/owner/v1/";
    let src_owner_k = [owner_pfx.as_slice(), &[0x11u8; 32]].concat();
    let dst_owner_k = [owner_pfx.as_slice(), &[0x22u8; 32]].concat();
    s0_store
        .commit_kv_ops(
            &[volume::KvOp::Put(&src_owner_k, b"src")],
            volume::DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    let src_acq_keys: Vec<Vec<u8>> = s0_store
        .snapshot()
        .unwrap()
        .scan_prefix(acq_pfx, None, 128)
        .unwrap()
        .entries
        .iter()
        .map(|(k, _)| k.clone())
        .collect();
    assert!(!src_acq_keys.is_empty());
    let db = eng
        .catalog()
        .list_databases(&s.cluster)
        .unwrap()
        .into_iter()
        .find(|d| d.name == s.database)
        .unwrap()
        .db_id;
    let bt_oid = eng
        .catalog()
        .list_tables(db)
        .unwrap()
        .into_iter()
        .find(|t| t.name == "bt")
        .unwrap()
        .table_oid;
    let cat_pin = CatalogPin::capture(eng.catalog(), &s.cluster).unwrap();
    rekey_store_to_legacy(&s0_store, &cat_pin, slab.as_ref());
    drop((eng, tbl, s0_dur, s0_store, _src0_pump, src0));

    let inv = inventory_image(
        &s0_path,
        &cat_pin,
        slab.as_ref(),
        InspectionMode::SourceLegacy,
    )
    .unwrap();
    assert!(inv.counts.toast_rows >= 1);

    let dst_dur = dst_owner.runtime().clone() as Arc<dyn KvDurabilityPort>;
    let mut cfg = RebuildConfig::new(s0_path.clone(), dir.path().join("bad.img"), inv.pin.clone());
    // rebuild_store rejects moved BOUND TOAST without an acquisition ledger,
    // and rejects a durability port carrying an acquisition ledger.
    assert_eq!(
        rebuild_store(&cfg, &cat_pin, slab.as_ref(), None)
            .unwrap_err()
            .code,
        ExitCode::ToastError
    );
    assert_eq!(
        rebuild_store(&cfg, &cat_pin, slab.as_ref(), Some(Arc::clone(&dst_dur)))
            .unwrap_err()
            .code,
        ExitCode::InvalidInput
    );

    // Write-time ENOSPC during real-port rebuild fences staging store; ledger reopens cleanly.
    cfg.dest_path = dst_path.clone();
    let fail_store = dst_owner.raw_store_with_cap(cap);
    let fail_dur = Arc::clone(&dst_dur);
    let fail_cat = cat_pin.clone();
    let fail_src_slab = Arc::clone(&slab);
    let fail_dst_slab = Arc::clone(&slab);
    let fail_cfg = RebuildConfig::new(s0_path.clone(), dst_path.clone(), inv.pin.clone());
    let (f_ok, f_hits, f_code) = tokio::task::spawn_blocking(move || {
        volume::block_container::ring_wal::arm_wal_write_enospc_after(1);
        let code = rebuild_to_port(
            &fail_cfg,
            &fail_cat,
            fail_src_slab.as_ref(),
            fail_store,
            fail_dur,
            fail_dst_slab.as_ref(),
        )
        .unwrap_err()
        .code;
        let (ok, hits) = volume::block_container::ring_wal::take_wal_write_enospc_state();
        (ok, hits, code)
    })
    .await
    .unwrap();
    assert_eq!((f_ok, f_hits, f_code), (1, 1, ExitCode::DiskExhausted));
    drop((dst_dur, _dst_pump, dst_owner));
    let _reopened_ledger = Owner::open_for_serving_with_fabric(
        std::slice::from_ref(&dst_path),
        Limits::default(),
        Some(Arc::clone(&fabric)),
    )
    .unwrap();
    drop(_reopened_ledger);

    // Clean retry into a fresh empty destination Owner sharing SlabFabric.
    let dst_retry_path = dir.path().join("dst_retry.img");
    drop(Pool::create_image(&dst_retry_path, 32 << 20, Limits::default()).unwrap());
    let dst_owner = Owner::open_for_serving_with_fabric(
        std::slice::from_ref(&dst_retry_path),
        Limits::default(),
        Some(Arc::clone(&fabric)),
    )
    .unwrap();
    dst_owner.runtime().set_shard_id(0);
    let _dst_pump = Pump::start(Arc::clone(dst_owner.runtime()));
    let dst_dur = dst_owner.runtime().clone() as Arc<dyn KvDurabilityPort>;
    cfg.dest_path = dst_retry_path.clone();
    let dst_store = dst_owner.raw_store_with_cap(cap);
    dst_store
        .commit_kv_ops(
            &[volume::KvOp::Put(&dst_owner_k, b"dst")],
            volume::DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    let res = {
        let cat_pin = cat_pin.clone();
        let src_slab = Arc::clone(&slab);
        let dst_slab = Arc::clone(&slab);
        let d_store = Arc::clone(&dst_store);
        let d_dur = Arc::clone(&dst_dur);
        tokio::task::spawn_blocking(move || {
            rebuild_to_port(
                &cfg,
                &cat_pin,
                src_slab.as_ref(),
                d_store,
                d_dur,
                dst_slab.as_ref(),
            )
        })
        .await
        .unwrap()
        .unwrap()
    };
    assert!(res.rows_rewritten >= 1);
    let ref_after = fabric.cas_index().refcount_of(cid).unwrap_or(0);
    let ref_u_after = fabric.cas_index().refcount_of(cid_u).unwrap_or(0);
    assert!(ref_after > ref_before && ref_u_after > ref_u_before);
    assert!(
        src_acq_keys
            .iter()
            .all(|k| dst_store.get(k).unwrap().is_none())
    );
    assert!(dst_store.get(&src_owner_k).unwrap().is_none());
    assert_eq!(
        dst_store.get(&dst_owner_k).unwrap().as_deref(),
        Some(b"dst".as_slice())
    );
    let neg_k = encode_target_order_key(&[RdbValue::Vector(vec![-0.0])]);
    assert!(
        dst_store
            .get(&table_row_key(db, bt_oid, &neg_k))
            .unwrap()
            .is_some()
    );
    // Delete both moved and unmoved source rows and drain release intents; destination pins survive.
    let s0_backup = dir.path().join("s0_backup.img");
    std::fs::copy(&s0_path, &s0_backup).unwrap();
    {
        let s0_re = Owner::open_for_serving_with_fabric(
            std::slice::from_ref(&s0_path),
            Limits::default(),
            Some(Arc::clone(&fabric)),
        )
        .unwrap();
        let _s0_re_pump = Pump::start(Arc::clone(s0_re.runtime()));
        let s0_re_store = s0_re.raw_store_with_cap(cap);
        let s0_re_dur = s0_re.runtime().clone() as Arc<dyn KvDurabilityPort>;
        let s0_tbl = Arc::new(TableEngine::new(
            Arc::clone(&s0_re_store),
            Arc::clone(&slab),
        ));
        let s0_plat = PlatformTableClient::new(
            Arc::clone(&s0_tbl) as Arc<dyn TablePort>,
            Arc::clone(&s0_tbl) as Arc<dyn PlatformTableEnsurePort>,
        );
        let s0_eng = RdbEngine::open(
            Arc::new(DurRouter(Arc::clone(&s0_re_store), s0_re_dur)),
            Arc::clone(&slab),
            s0_plat,
            None,
            RdbConfig::default(),
        )
        .unwrap();
        s0_eng
            .execute_statement(&s, "DROP DATABASE b_toast", &[])
            .await
            .unwrap();
        s0_eng
            .execute_statement(&s, "DROP TABLE bt", &[])
            .await
            .unwrap();
        let _ = volume::drain_slab_release_intents(&s0_re_store, slab.as_ref()).unwrap();
    }
    let ref_post = fabric.cas_index().refcount_of(cid).unwrap_or(0);
    let ref_u_post = fabric.cas_index().refcount_of(cid_u).unwrap_or(0);
    assert!(
        ref_post >= 1 && ref_post < ref_after,
        "{ref_after} -> {ref_post}"
    );
    assert!(
        ref_u_post >= 1 && ref_u_post < ref_u_after,
        "{ref_u_after} -> {ref_u_post}"
    );

    // Record an acknowledged write and persist catalog before destroying all original services.
    {
        let tbl = Arc::new(TableEngine::new(Arc::clone(&dst_store), Arc::clone(&slab)));
        let plat = PlatformTableClient::new(
            Arc::clone(&tbl) as Arc<dyn TablePort>,
            Arc::clone(&tbl) as Arc<dyn PlatformTableEnsurePort>,
        );
        let eng = RdbEngine::open(
            Arc::new(DurRouter(Arc::clone(&dst_store), Arc::clone(&dst_dur))),
            Arc::clone(&slab),
            plat,
            None,
            RdbConfig::default(),
        )
        .unwrap();
        eng.execute_statement(
            &s,
            "CREATE TABLE bt_ack (id INT PRIMARY KEY, note TEXT)",
            &[],
        )
        .await
        .unwrap();
        eng.execute_statement(&s, "INSERT INTO bt_ack VALUES (1, 'replayed')", &[])
            .await
            .unwrap();
    }

    // Independent restore: copy slab, catalog, source, and rebuilt image; drop and delete
    // every original service and file so zero live SlabFabric or original service is reused.
    let src_cat_file = dir.path().join("src_cat.pin");
    cat_pin.write_to_file(&src_cat_file).unwrap();
    let rdir = tempfile::tempdir().unwrap();
    let r_slab = rdir.path().join("slab.img");
    let r_s0 = rdir.path().join("s0.img");
    let r_dst = rdir.path().join("dst.img");
    let r_src_cat_file = rdir.path().join("src_cat.pin");
    drop((
        dst_dur, dst_store, _dst_pump, dst_owner, src1, slab, fabric, slab_host,
    ));
    std::fs::copy(&s_slab_path, &r_slab).unwrap();
    std::fs::copy(&s0_backup, &r_s0).unwrap();
    std::fs::copy(&dst_retry_path, &r_dst).unwrap();
    std::fs::copy(&src_cat_file, &r_src_cat_file).unwrap();
    for orig in [&s_slab_path, &s0_path, &s1_path, &dst_path, &dst_retry_path] {
        std::fs::remove_file(orig).unwrap();
    }
    let r_src_cat = CatalogPin::read_from_file(&r_src_cat_file).unwrap();
    let r_slab_host =
        Owner::open_for_serving(std::slice::from_ref(&r_slab), Limits::default()).unwrap();
    let r_fabric = Arc::clone(r_slab_host.pool().blob().fabric().unwrap());
    let r_slab_port = Arc::clone(&r_fabric) as Arc<dyn SlabPort>;
    let r_inv = inventory_image(
        &r_s0,
        &r_src_cat,
        r_slab_port.as_ref(),
        InspectionMode::SourceLegacy,
    )
    .unwrap();
    assert!(r_inv.counts.toast_rows >= 1);
    let dst_re = Owner::open_for_serving_with_fabric(
        &[r_dst],
        Limits::default(),
        Some(Arc::clone(&r_fabric)),
    )
    .unwrap();
    let _dst_re_pump = Pump::start(Arc::clone(dst_re.runtime()));
    let d_store = dst_re.raw_store_with_cap(cap);
    let d_dur = dst_re.runtime().clone() as Arc<dyn KvDurabilityPort>;
    let d_tbl = Arc::new(TableEngine::new(
        Arc::clone(&d_store),
        Arc::clone(&r_slab_port),
    ));
    let d_plat = PlatformTableClient::new(
        Arc::clone(&d_tbl) as Arc<dyn TablePort>,
        Arc::clone(&d_tbl) as Arc<dyn PlatformTableEnsurePort>,
    );
    let d_eng = RdbEngine::open(
        Arc::new(DurRouter(Arc::clone(&d_store), d_dur)),
        Arc::clone(&r_slab_port),
        d_plat,
        None,
        RdbConfig::default(),
    )
    .unwrap();
    let got = row_values(
        d_eng
            .execute_statement(&s, "SELECT payload FROM bt ORDER BY v", &[])
            .await
            .unwrap(),
    );
    assert_eq!(got, vec![vec![t(&big)], vec![t(&big_u)]]);
    let got_b = row_values(
        d_eng
            .execute_statement(
                &b_s,
                "SELECT payload FROM bt WHERE v = '[-0.0]'::vector",
                &[],
            )
            .await
            .unwrap(),
    );
    assert_eq!(got_b, vec![vec![t(&big)]]);
    assert_eq!(
        row_values(
            d_eng
                .execute_statement(&s, "SELECT note FROM bt_ack WHERE id = 1", &[])
                .await
                .unwrap(),
        ),
        vec![vec![t("replayed")]]
    );
    d_eng
        .execute_statement(&b_s, "DELETE FROM bt WHERE v = '[-0.0]'::vector", &[])
        .await
        .unwrap();
    let _ = SingleStoreRouter::new(d_store);
}
