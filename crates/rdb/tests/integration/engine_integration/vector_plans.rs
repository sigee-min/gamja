use crate::support::{RdbHarness, t};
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
