use crate::support::{RdbHarness, t};
use RdbValue::{Int4 as I4, Null};
use contracts::rdb::{RdbErrorCode, RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue};

#[tokio::test]
async fn inbound_foreign_keys_enforced_on_delete_update_and_concurrency() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();

    // Base schema: parent with secondary index + unique column, child referencing PK and unique.
    h.exec_all(&s, &[
        "CREATE TABLE p (id INT PRIMARY KEY, label TEXT NOT NULL, ucode TEXT UNIQUE)",
        "CREATE INDEX idx_p_label ON p (label)",
        "CREATE TABLE c (id INT PRIMARY KEY, pid INT REFERENCES p(id), uref TEXT REFERENCES p(ucode))",
        "CREATE INDEX idx_c_pid ON c (pid)",
        "INSERT INTO p (id, label, ucode) VALUES (1, 'one', 'u1'), (2, 'two', 'u2'), (3, 'three', 'u3')",
        "INSERT INTO c (id, pid, uref) VALUES (10, 1, 'u1'), (11, NULL, NULL), (12, 3, NULL)",
        // Composite key target (renamed below).
        "CREATE TABLE cp_orig (a INT, b INT, val TEXT, PRIMARY KEY (a, b))",
        "INSERT INTO cp_orig (a, b, val) VALUES (1, 10, 'x'), (1, 20, 'y')",
        "CREATE TABLE cc (id INT PRIMARY KEY, pa INT, pb INT, FOREIGN KEY (pa, pb) REFERENCES cp_orig (a, b))",
        "INSERT INTO cc (id, pa, pb) VALUES (1, 1, 10)",
        // Self-referencing tree.
        "CREATE TABLE tree (id INT PRIMARY KEY, parent_id INT REFERENCES tree(id))",
        "INSERT INTO tree (id, parent_id) VALUES (1, NULL), (2, 1), (3, NULL)",
        "UPDATE tree SET parent_id = 3 WHERE id = 3",
        // PK-only table for concurrent non-key UPDATE compatibility check.
        "CREATE TABLE pk_p (id INT PRIMARY KEY, name TEXT NOT NULL)",
        "CREATE TABLE pk_c (id INT PRIMARY KEY, pid INT REFERENCES pk_p(id))",
        "INSERT INTO pk_p (id, name) VALUES (1, 'init')",
    ]).await;

    // Control: inserting a child referencing a missing key fails 23503.
    h.assert_err_state(
        &s,
        "INSERT INTO c (id, pid, uref) VALUES (99, 999, NULL)",
        RdbErrorCode::ForeignKeyViolation,
        "23503",
    )
    .await;

    // Rename composite parent table and key column; inbound FK enforcement must follow the rename.
    h.exec(&s, "ALTER TABLE cp_orig RENAME TO cp_ren").await;
    h.exec(&s, "ALTER TABLE cp_ren RENAME COLUMN a TO a_new")
        .await;

    // 1. Conflicting DELETE on referenced PK, unique key, renamed composite target, and self-ref.
    for bad_sql in [
        "DELETE FROM p WHERE id = 1",
        "DELETE FROM p WHERE id = 3",
        "DELETE FROM p WHERE id IN (1, 2)",
        "UPDATE p SET id = 100 WHERE id = 1",
        "UPDATE p SET ucode = 'u1_new' WHERE id = 1",
        "INSERT INTO p (id, label, ucode) VALUES (1, 'one', 'u1') ON CONFLICT (id) DO UPDATE SET ucode = 'u1_alt'",
        "DELETE FROM cp_ren WHERE a_new = 1 AND b = 10",
        "UPDATE cp_ren SET b = 99 WHERE a_new = 1 AND b = 10",
        "DELETE FROM tree WHERE id = 1",
        "UPDATE tree SET id = 10 WHERE id = 1",
    ] {
        h.assert_err_state(&s, bad_sql, RdbErrorCode::ForeignKeyViolation, "23503")
            .await;
    }

    // Verify parent, child, and index lookups are completely unchanged (no partial writes).
    async fn assert_intact_after_reject(h: &RdbHarness, s: &RdbSessionContext) {
        assert_eq!(
            h.rows(s, "SELECT id, label, ucode FROM p ORDER BY id")
                .await,
            vec![
                vec![I4(1), t("one"), t("u1")],
                vec![I4(2), t("two"), t("u2")],
                vec![I4(3), t("three"), t("u3")],
            ]
        );
        assert_eq!(
            h.exec(s, "SELECT id FROM p WHERE label = 'one'").await.rows[0].values,
            vec![I4(1)]
        );
        assert_eq!(
            h.exec(s, "SELECT id FROM p WHERE label = 'two'").await.rows[0].values,
            vec![I4(2)]
        );
        assert_eq!(
            h.exec(s, "SELECT id FROM p WHERE ucode = 'u1'").await.rows[0].values,
            vec![I4(1)]
        );
        assert_eq!(
            h.rows(s, "SELECT id, pid, uref FROM c WHERE pid = 1 ORDER BY id")
                .await,
            vec![vec![I4(10), I4(1), t("u1")]]
        );
        assert_eq!(
            h.rows(s, "SELECT id, pid, uref FROM c ORDER BY id").await,
            vec![
                vec![I4(10), I4(1), t("u1")],
                vec![I4(11), Null, Null],
                vec![I4(12), I4(3), Null],
            ]
        );
        assert_eq!(
            h.rows(s, "SELECT a_new, b FROM cp_ren ORDER BY a_new, b")
                .await,
            vec![vec![I4(1), I4(10)], vec![I4(1), I4(20)]]
        );
        assert_eq!(
            h.rows(s, "SELECT id, parent_id FROM tree ORDER BY id")
                .await,
            vec![vec![I4(1), Null], vec![I4(2), I4(1)], vec![I4(3), I4(3)],]
        );
    }
    assert_intact_after_reject(&h, &s).await;

    // Reopen and verify persisted state matches before reopen.
    let h = h.reopen();
    assert_intact_after_reject(&h, &s).await;

    // 2. Statement rollback inside explicit BEGIN ... COMMIT preserves prior staged writes.
    let (txs, tx_id) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(
        &txs,
        "INSERT INTO p (id, label, ucode) VALUES (4, 'four', 'u4')",
    )
    .await;
    h.assert_err_state(
        &txs,
        "DELETE FROM p WHERE id IN (1, 4)",
        RdbErrorCode::ForeignKeyViolation,
        "23503",
    )
    .await;
    h.engine.commit_tx(&txs, tx_id).await.unwrap();
    assert_eq!(
        h.rows(&s, "SELECT id FROM p WHERE id IN (1, 4) ORDER BY id")
            .await,
        vec![vec![I4(1)], vec![I4(4)]]
    );

    // 3. Valid operations: non-key update, unrelated key delete, NULL ref ignored,
    //    self-referencing row delete, composite unrelated key delete.
    h.exec(&s, "UPDATE p SET label = 'one_v2' WHERE id = 1")
        .await;
    h.exec(&s, "DELETE FROM p WHERE id = 4").await;
    h.exec(&s, "DELETE FROM cp_ren WHERE a_new = 1 AND b = 20")
        .await;
    h.exec(&s, "DELETE FROM tree WHERE id = 3").await;
    // Multi-row delete of whole self-referencing hierarchy in one statement succeeds.
    h.exec(&s, "DELETE FROM tree").await;
    assert_eq!(h.exec(&s, "SELECT id FROM tree").await.rows.len(), 0);

    // Self-referencing INSERT validates against final surviving statement rows.
    h.exec(&s, "ALTER TABLE tree ADD COLUMN u INT").await;
    h.exec(&s, "CREATE UNIQUE INDEX idx_tree_u ON tree (u)")
        .await;
    h.exec(&s, "INSERT INTO tree (id, parent_id, u) VALUES (1, 1, 10)")
        .await;
    h.exec(
        &s,
        "INSERT INTO tree (id, parent_id, u) VALUES (2, 3, 20), (3, NULL, 30)",
    )
    .await;
    for bad in [
        "INSERT INTO tree (id, parent_id, u) VALUES (4, 5, 40), (5, 999, 50) RETURNING id",
        "INSERT INTO tree (id, parent_id, u) VALUES (6, 7, 60), (7, NULL, 10) ON CONFLICT (u) DO NOTHING RETURNING id",
    ] {
        h.assert_err_state(&s, bad, RdbErrorCode::ForeignKeyViolation, "23503")
            .await;
    }
    assert!(
        h.rows(&s, "SELECT id FROM tree WHERE u IN (40, 60)")
            .await
            .is_empty()
    );
    let (txs, tx_id) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(
        &txs,
        "INSERT INTO tree (id, parent_id, u) VALUES (8, 9, 80), (9, 8, 90)",
    )
    .await;
    h.assert_err_state(
        &txs,
        "INSERT INTO tree (id, parent_id, u) VALUES (10, 11, 100), (11, NULL, 20) ON CONFLICT (u) DO NOTHING",
        RdbErrorCode::ForeignKeyViolation,
        "23503",
    )
    .await;
    h.exec(
        &txs,
        "INSERT INTO tree (id, parent_id, u) VALUES (12, 8, 120)",
    )
    .await;
    h.engine.commit_tx(&txs, tx_id).await.unwrap();
    assert_eq!(
        h.rows(&s, "SELECT id, parent_id FROM tree ORDER BY id")
            .await,
        vec![
            vec![I4(1), I4(1)],
            vec![I4(2), I4(3)],
            vec![I4(3), Null],
            vec![I4(8), I4(9)],
            vec![I4(9), I4(8)],
            vec![I4(12), I4(8)],
        ]
    );

    // Self-referencing UPDATE validates outgoing refs against final surviving statement rows.
    let q = "SELECT id, parent_id FROM tree ORDER BY id";
    h.exec_all(&s, &[
        "DELETE FROM tree",
        "INSERT INTO tree (id, parent_id, u) VALUES (1, NULL, 1), (10, NULL, 10), (11, NULL, 11)",
    ]).await;
    let r = h
        .exec(
            &s,
            "UPDATE tree SET id = 2, parent_id = 2 WHERE id = 1 RETURNING id, parent_id",
        )
        .await;
    assert_eq!(r.rows[0].values, [I4(2), I4(2)]);
    h.exec(
        &s,
        "UPDATE tree SET id = CASE WHEN id = 10 THEN 20 ELSE 30 END, parent_id = CASE WHEN id = 10 THEN 30 ELSE 20 END WHERE id IN (10, 11)",
    )
    .await;
    let expected = [[I4(2), I4(2)], [I4(20), I4(30)], [I4(30), I4(20)]];
    assert_eq!(h.rows(&s, q).await, expected);
    for bad in [
        "UPDATE tree SET id = CASE WHEN id = 20 THEN 21 ELSE 31 END, parent_id = CASE WHEN id = 20 THEN 31 ELSE 999 END WHERE id IN (20, 30)",
        "UPDATE tree SET id = 40 WHERE id = 20",
        "UPDATE tree SET id = 40, parent_id = 2 WHERE id = 2",
    ] {
        h.assert_err_state(&s, bad, RdbErrorCode::ForeignKeyViolation, "23503")
            .await;
    }
    assert_eq!(h.rows(&s, q).await, expected);
    let (txs, tx_id) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&txs, "UPDATE tree SET id = 3, parent_id = 3 WHERE id = 2")
        .await;
    h.assert_err_state(
        &txs,
        "UPDATE tree SET id = CASE WHEN id = 20 THEN 22 ELSE 32 END, parent_id = CASE WHEN id = 20 THEN 32 ELSE 999 END WHERE id IN (20, 30)",
        RdbErrorCode::ForeignKeyViolation,
        "23503",
    )
    .await;
    assert_eq!(
        h.rows(&txs, q).await,
        [[I4(3), I4(3)], [I4(20), I4(30)], [I4(30), I4(20)]]
    );
    h.engine.rollback_tx(&txs, tx_id).await.unwrap();
    assert_eq!(h.rows(&s, q).await, expected);

    // 4. Same-transaction child-first deletion succeeds.
    let (txs, tx_id) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&txs, "DELETE FROM c WHERE id = 12").await;
    h.exec(&txs, "DELETE FROM p WHERE id = 3").await;
    h.engine.commit_tx(&txs, tx_id).await.unwrap();
    assert_eq!(
        h.exec(&s, "SELECT id FROM p WHERE id = 3").await.rows.len(),
        0
    );

    // 5. Delete after removing child succeeds.
    h.exec(&s, "DELETE FROM c WHERE id = 10").await;
    h.exec(&s, "DELETE FROM p WHERE id = 1").await;
    // NULL-only child row (id=11) survives and does not block anything.
    assert_eq!(
        h.exec(&s, "SELECT id, pid FROM c").await.rows[0].values,
        vec![I4(11), Null]
    );

    // 6. Concurrent delete vs child insert in BOTH orders (ReadCommitted).
    // Order A: parent DELETE runs first (uncommitted) -> child INSERT fails 40001.
    let (tx_del, id_del) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    let (tx_ins, id_ins) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&tx_del, "DELETE FROM p WHERE id = 2").await;
    h.assert_err_state(
        &tx_ins,
        "INSERT INTO c (id, pid, uref) VALUES (20, 2, NULL)",
        RdbErrorCode::SerializationFailure,
        "40001",
    )
    .await;
    h.engine.commit_tx(&tx_del, id_del).await.unwrap();
    // Retry after parent DELETE commits must fail with 23503 (no committed orphan).
    h.assert_err_state(
        &tx_ins,
        "INSERT INTO c (id, pid, uref) VALUES (20, 2, NULL)",
        RdbErrorCode::ForeignKeyViolation,
        "23503",
    )
    .await;
    h.engine.rollback_tx(&tx_ins, id_ins).await.unwrap();
    assert_eq!(
        h.exec(&s, "SELECT id FROM c WHERE id = 20")
            .await
            .rows
            .len(),
        0
    );

    // Order B: child INSERT runs first (uncommitted) -> parent DELETE fails 40001.
    h.exec(
        &s,
        "INSERT INTO p (id, label, ucode) VALUES (5, 'five', 'u5')",
    )
    .await;
    let (tx_ins, id_ins) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    let (tx_del, id_del) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(
        &tx_ins,
        "INSERT INTO c (id, pid, uref) VALUES (21, 5, 'u5')",
    )
    .await;
    h.assert_err_state(
        &tx_del,
        "DELETE FROM p WHERE id = 5",
        RdbErrorCode::SerializationFailure,
        "40001",
    )
    .await;
    h.engine.commit_tx(&tx_ins, id_ins).await.unwrap();
    // Retry after child INSERT commits must fail with 23503.
    h.assert_err_state(
        &tx_del,
        "DELETE FROM p WHERE id = 5",
        RdbErrorCode::ForeignKeyViolation,
        "23503",
    )
    .await;
    h.engine.rollback_tx(&tx_del, id_del).await.unwrap();
    assert_eq!(
        h.exec(&s, "SELECT id FROM p WHERE id = 5").await.rows.len(),
        1
    );
    assert_eq!(
        h.exec(&s, "SELECT id FROM c WHERE id = 21")
            .await
            .rows
            .len(),
        1
    );

    // Order C: unique non-PK referenced target — child INSERT vs parent DELETE.
    h.exec(
        &s,
        "INSERT INTO p (id, label, ucode) VALUES (6, 'six', 'u6')",
    )
    .await;
    let (tx_ins, id_ins) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    let (tx_del, id_del) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(
        &tx_ins,
        "INSERT INTO c (id, pid, uref) VALUES (22, NULL, 'u6')",
    )
    .await;
    h.assert_err_state(
        &tx_del,
        "UPDATE p SET ucode = 'u6_x' WHERE id = 6",
        RdbErrorCode::SerializationFailure,
        "40001",
    )
    .await;
    h.engine.commit_tx(&tx_ins, id_ins).await.unwrap();
    h.assert_err_state(
        &tx_del,
        "UPDATE p SET ucode = 'u6_x' WHERE id = 6",
        RdbErrorCode::ForeignKeyViolation,
        "23503",
    )
    .await;
    h.engine.rollback_tx(&tx_del, id_del).await.unwrap();

    // Non-key parent UPDATE on PK-only table remains compatible with concurrent child INSERT.
    let (tx_upd, id_upd) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    let (tx_ins, id_ins) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&tx_upd, "UPDATE pk_p SET name = 'changed' WHERE id = 1")
        .await;
    h.exec(&tx_ins, "INSERT INTO pk_c (id, pid) VALUES (1, 1)")
        .await;
    h.engine.commit_tx(&tx_upd, id_upd).await.unwrap();
    h.engine.commit_tx(&tx_ins, id_ins).await.unwrap();
    assert_eq!(
        h.exec(&s, "SELECT name FROM pk_p WHERE id = 1").await.rows[0].values,
        vec![t("changed")]
    );
    assert_eq!(
        h.exec(&s, "SELECT pid FROM pk_c WHERE id = 1").await.rows[0].values,
        vec![I4(1)]
    );

    // Rolled-back parent DELETE releases reservation so waiting/retrying child INSERT succeeds.
    h.exec(
        &s,
        "INSERT INTO p (id, label, ucode) VALUES (7, 'seven', 'u7')",
    )
    .await;
    let (tx_del, id_del) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    let (tx_ins, id_ins) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&tx_del, "DELETE FROM p WHERE id = 7").await;
    assert_eq!(
        h.err(
            &tx_ins,
            "INSERT INTO c (id, pid, uref) VALUES (23, 7, 'u7')"
        )
        .await
        .code,
        RdbErrorCode::SerializationFailure
    );
    h.engine.rollback_tx(&tx_del, id_del).await.unwrap();
    h.exec(
        &tx_ins,
        "INSERT INTO c (id, pid, uref) VALUES (23, 7, 'u7')",
    )
    .await;
    h.engine.commit_tx(&tx_ins, id_ins).await.unwrap();
    assert_eq!(
        h.exec(&s, "SELECT id FROM c WHERE id = 23")
            .await
            .rows
            .len(),
        1
    );

    // ON CONFLICT validates FK on the written row, keeping candidate NOT NULL/CHECK checks.
    h.exec_all(&s, &[
        "CREATE TABLE oc_p (id INT PRIMARY KEY)",
        "CREATE TABLE oc_c (id INT PRIMARY KEY, pid INT REFERENCES oc_p(id), qty INT NOT NULL CHECK (qty >= 0))",
        "INSERT INTO oc_p VALUES (1), (2)",
        "INSERT INTO oc_c VALUES (7, 1, 0)",
    ]).await;
    let ins = "INSERT INTO oc_c VALUES";
    let r = h
        .exec(
            &s,
            &format!("{ins} (7, 999, 1) ON CONFLICT (id) DO NOTHING RETURNING id, pid, qty"),
        )
        .await;
    assert_eq!((r.rows_affected, r.rows.len()), (0, 0));
    assert_eq!(
        h.rows(&s, "SELECT id, pid, qty FROM oc_c").await,
        [[I4(7), I4(1), I4(0)]]
    );
    let r = h.exec(&s, &format!("{ins} (7, 999, 1) ON CONFLICT (id) DO UPDATE SET qty = EXCLUDED.qty RETURNING id, pid, qty")).await;
    assert_eq!(
        (r.rows_affected, r.rows[0].values.as_slice()),
        (1, [I4(7), I4(1), I4(1)].as_slice())
    );
    for (vals_act, code, state) in [
        (
            "(8, 999, 1) ON CONFLICT (id) DO NOTHING",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        ),
        (
            "(7, 999, 1) ON CONFLICT (id) DO UPDATE SET pid = EXCLUDED.pid",
            RdbErrorCode::ForeignKeyViolation,
            "23503",
        ),
        (
            "(7, 999, NULL) ON CONFLICT (id) DO NOTHING",
            RdbErrorCode::NotNullViolation,
            "23502",
        ),
        (
            "(7, 999, -1) ON CONFLICT (id) DO UPDATE SET qty = 2",
            RdbErrorCode::CheckViolation,
            "23514",
        ),
    ] {
        h.assert_err_state(&s, &format!("{ins} {vals_act}"), code, state)
            .await;
    }
    let (tx_p, id_p) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&tx_p, "DELETE FROM oc_p WHERE id = 2").await;
    assert_eq!(
        h.exec(&s, &format!("{ins} (7, 2, 2) ON CONFLICT (id) DO NOTHING"))
            .await
            .rows_affected,
        0
    );
    h.exec(
        &s,
        &format!("{ins} (7, 2, 2) ON CONFLICT (id) DO UPDATE SET qty = EXCLUDED.qty"),
    )
    .await;
    h.engine.rollback_tx(&tx_p, id_p).await.unwrap();
    assert_eq!(
        h.rows(&s, "SELECT id, pid, qty FROM oc_c").await,
        [[I4(7), I4(1), I4(2)]]
    );
    // Quoted write/conflict targets preserve case and fail 42703 before row/conflict processing.
    for sql in [
        r#"INSERT INTO oc_c VALUES (7, 1, 2) ON CONFLICT ("ID") DO UPDATE SET qty = EXCLUDED.qty"#,
        r#"INSERT INTO oc_c VALUES (8, 1, 9) ON CONFLICT ("ID") DO NOTHING"#,
        r#"INSERT INTO oc_c VALUES (7, 1, 9) ON CONFLICT (id) DO UPDATE SET "QTY" = 9"#,
        r#"INSERT INTO oc_c VALUES (8, 1, 9) ON CONFLICT (id) DO UPDATE SET "QTY" = 9"#,
        r#"INSERT INTO oc_c (id, pid, "QTY") VALUES (8, 1, 9)"#,
        r#"UPDATE oc_c SET "QTY" = 2 WHERE id = 7"#,
        r#"UPDATE oc_c SET "QTY" = 9 WHERE id = 999"#,
    ] {
        h.assert_err_state(&s, sql, RdbErrorCode::UndefinedColumn, "42703")
            .await;
    }
    let cp_bad = r#"COPY oc_c ("ID", pid, qty) FROM STDIN WITH (FORMAT csv)"#;
    for p in [b"".as_slice(), b"8,1,9\n"] {
        let e = h.engine.copy_in(&s, cp_bad, p).await.unwrap_err();
        assert_eq!(e.sqlstate(), "42703");
    }
    let oc_sel = "SELECT id, pid, qty FROM oc_c ORDER BY id";
    assert_eq!(h.rows(&s, oc_sel).await, [[I4(7), I4(1), I4(2)]]);
    for sql in [
        "INSERT INTO oc_c (id, ID) VALUES (8, 1)",
        "INSERT INTO oc_c VALUES (7, 1, 2) ON CONFLICT (id, ID) DO NOTHING",
        "UPDATE oc_c SET qty = 1, QTY = 2 WHERE id = 7",
    ] {
        h.assert_err_state(&s, sql, RdbErrorCode::SyntaxError, "42601")
            .await;
    }
    h.exec_all(&s, &[
        "INSERT INTO oc_c (ID, pid, qty) VALUES (7, 1, 3) ON CONFLICT (ID) DO UPDATE SET QTY = EXCLUDED.qty",
        r#"INSERT INTO oc_c ("id", pid, "qty") VALUES (7, 1, 4) ON CONFLICT ("id") DO UPDATE SET "qty" = EXCLUDED.qty"#,
        "UPDATE oc_c SET QTY = 5 WHERE ID = 7",
        r#"UPDATE oc_c SET "qty" = 2 WHERE "id" = 7"#,
    ]).await;
    for (cols, p) in [
        ("(ID, pid, qty)", b"8,1,1\n"),
        (r#"("id", pid, qty)"#, b"9,1,1\n"),
    ] {
        let sql = format!("COPY oc_c {cols} FROM STDIN WITH (FORMAT csv)");
        h.engine.copy_in(&s, &sql, p).await.unwrap();
    }
    assert_eq!(
        h.rows(&s, oc_sel).await,
        [
            [I4(7), I4(1), I4(2)],
            [I4(8), I4(1), I4(1)],
            [I4(9), I4(1), I4(1)]
        ]
    );
    // Multi-row ON CONFLICT DO UPDATE rejects a second write to the same row with 21000.
    let (di, ds) = (
        "INSERT INTO oc_dup VALUES",
        "SELECT id, u, v FROM oc_dup ORDER BY id",
    );
    let (du, cv, cs) = (
        "ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v",
        RdbErrorCode::CardinalityViolation,
        "21000",
    );
    h.exec(
        &s,
        "CREATE TABLE oc_dup (id INT PRIMARY KEY, u INT UNIQUE, v INT)",
    )
    .await;
    h.exec(&s, "CREATE INDEX idx_oc_dup_v ON oc_dup (v)").await;
    h.exec(&s, "INSERT INTO oc_dup VALUES (1, 10, 0)").await;
    let uu = "ON CONFLICT (u) DO UPDATE SET v = EXCLUDED.v";
    for bad in [
        format!(
            "{di} (1,10,1),(1,10,2) ON CONFLICT(id) DO UPDATE SET v=CASE WHEN EXCLUDED.v=2 THEN 1/0 ELSE EXCLUDED.v END RETURNING id"
        ),
        format!("{di} (2,20,1),(2,20,2) ON CONFLICT(id) DO UPDATE SET v=1/0 RETURNING id"),
        format!("{di} (10,10,1),(20,10,2) {uu}"),
        format!("{di} (10,30,1),(20,30,2) {uu}"),
        format!("{di} (1,10,1),(2,20,2) ON CONFLICT(id) DO UPDATE SET id=2,v=EXCLUDED.v"),
    ] {
        h.assert_err_state(&s, &bad, cv, cs).await;
    }
    let eq = (cv.sqlstate(), RdbErrorCode::from_sqlstate(cs));
    assert_eq!(eq, (cs, Some(cv)));
    for bad in [
        "", "2350", "235050", " 23505", "23505 ", "42p01", "xx000", "2bp01", "2201w", "2201x",
        "25p02", "0a000", "00000", "99999", "42P99",
    ] {
        assert_eq!(RdbErrorCode::from_sqlstate(bad), None, "{bad:?}");
    }
    let uq = format!("{di} (2,10,2) {du}");
    h.assert_err_state(&s, &uq, RdbErrorCode::UniqueViolation, "23505")
        .await;
    assert_eq!(h.rows(&s, ds).await, [[I4(1), I4(10), I4(0)]]);
    assert_eq!(
        h.rows(&s, "SELECT id FROM oc_dup WHERE u=10").await,
        [[I4(1)]]
    );
    assert_eq!(
        h.rows(&s, "SELECT id FROM oc_dup WHERE v=0").await,
        [[I4(1)]]
    );
    assert!(
        h.rows(
            &s,
            "SELECT id FROM oc_dup WHERE id IN (2,10,20) OR u IN (20,30)"
        )
        .await
        .is_empty()
    );
    h.exec(
        &s,
        &format!("{di} (1,10,5),(1,10,6) ON CONFLICT(id) DO NOTHING"),
    )
    .await;
    h.exec(&s, &format!("{di} (1,10,1),(2,20,2) {du}")).await;
    let (txs, tx_id) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&txs, &format!("{di} (1,10,3) {du}")).await;
    h.assert_err_state(&txs, &format!("{di} (1,10,4),(1,10,5) {du}"), cv, cs)
        .await;
    h.exec(&txs, &format!("{di} (1,10,4) {du}")).await;
    h.engine.commit_tx(&txs, tx_id).await.unwrap();
    assert_eq!(
        h.rows(&s, ds).await,
        [[I4(1), I4(10), I4(4)], [I4(2), I4(20), I4(2)]]
    );
}

#[tokio::test]
async fn drop_and_truncate_enforce_inbound_foreign_keys_across_reopen() {
    use rdb::catalog::{TableConstraint, codec::CatalogRecord};

    let h = RdbHarness::new();
    let s = RdbSessionContext::default();

    let fk_names = |h: &RdbHarness, db_id: u32, schema: &str, table: &str| -> Vec<String> {
        h.table(db_id, schema, table)
            .constraints
            .into_iter()
            .filter_map(|c| match c {
                TableConstraint::ForeignKey { name, .. } => Some(name),
                _ => None,
            })
            .collect()
    };
    let table_exists = |h: &RdbHarness, db_id: u32, schema: &str, table: &str| -> bool {
        h.engine
            .catalog()
            .get_table(db_id, schema, table)
            .unwrap()
            .is_some()
    };

    // 1. Default and explicit RESTRICT reject DROP/TRUNCATE on populated AND empty children,
    //    even with IF EXISTS and RESTART IDENTITY, preserving rows, index reads, FK metadata,
    //    and sequence state before and after reopen.
    h.exec_all(
        &s,
        &[
            "CREATE TABLE p (id SERIAL PRIMARY KEY, label TEXT NOT NULL)",
            "CREATE INDEX idx_p_label ON p (label)",
            "INSERT INTO p (label) VALUES ('one'), ('two')",
            "CREATE TABLE c_pop (id INT PRIMARY KEY, pid INT REFERENCES p(id))",
            "INSERT INTO c_pop (id, pid) VALUES (10, 1)",
            "CREATE TABLE p_empty (id SERIAL PRIMARY KEY, label TEXT NOT NULL)",
            "CREATE INDEX idx_pe_label ON p_empty (label)",
            "INSERT INTO p_empty (label) VALUES ('e1')",
            "CREATE TABLE c_empty (id INT PRIMARY KEY, pid INT REFERENCES p_empty(id))",
            // Renamed parent + cross-schema child referencing public.p_ren.
            "CREATE TABLE p_orig (id INT PRIMARY KEY, label TEXT NOT NULL)",
            "CREATE INDEX idx_pr_label ON p_orig (label)",
            "INSERT INTO p_orig (id, label) VALUES (1, 'r1')",
            "CREATE SCHEMA alt",
            "CREATE TABLE alt.c_cross (id INT PRIMARY KEY, pid INT REFERENCES p_orig(id))",
            "INSERT INTO alt.c_cross (id, pid) VALUES (1, 1)",
            // Cross-schema parent referenced from public.
            "CREATE TABLE alt.p_x (id INT PRIMARY KEY, label TEXT NOT NULL)",
            "INSERT INTO alt.p_x (id, label) VALUES (5, 'x1')",
            "CREATE TABLE c_from_pub (id INT PRIMARY KEY, pid INT REFERENCES alt.p_x(id))",
            // Self-only, unrelated, and unreferenced serial tables.
            "CREATE TABLE self_t (id SERIAL PRIMARY KEY, parent_id INT REFERENCES self_t(id))",
            "INSERT INTO self_t (parent_id) VALUES (NULL), (1)",
            "CREATE TABLE unrelated (id INT PRIMARY KEY, label TEXT NOT NULL)",
            "INSERT INTO unrelated (id, label) VALUES (1, 'u1')",
            "CREATE TABLE seq_ctrl (id SERIAL PRIMARY KEY, label TEXT NOT NULL)",
            "INSERT INTO seq_ctrl (label) VALUES ('a'), ('b')",
        ],
    )
    .await;
    h.exec(&s, "ALTER TABLE p_orig RENAME TO p_ren").await;
    let db_id = h.db_id(&s);

    let p_fks_before = fk_names(&h, db_id, "public", "c_pop");
    let pe_fks_before = fk_names(&h, db_id, "public", "c_empty");
    let pr_fks_before = fk_names(&h, db_id, "alt", "c_cross");
    let px_fks_before = fk_names(&h, db_id, "public", "c_from_pub");
    assert!(!p_fks_before.is_empty());
    assert!(!pe_fks_before.is_empty());
    assert!(!pr_fks_before.is_empty());
    assert!(!px_fks_before.is_empty());

    // Reject DROP TABLE (default, RESTRICT, IF EXISTS).
    for drop_sql in [
        "DROP TABLE p",
        "DROP TABLE p RESTRICT",
        "DROP TABLE IF EXISTS p",
        "DROP TABLE IF EXISTS p RESTRICT",
        "DROP TABLE p_empty",
        "DROP TABLE p_empty RESTRICT",
        "DROP TABLE p_ren",
        "DROP TABLE p_ren RESTRICT",
        "DROP TABLE alt.p_x",
        "DROP TABLE alt.p_x RESTRICT",
    ] {
        h.assert_err_state(
            &s,
            drop_sql,
            RdbErrorCode::DependentObjectsStillExist,
            "2BP01",
        )
        .await;
    }

    // Reject TRUNCATE TABLE (default, RESTRICT, CASCADE, RESTART IDENTITY).
    for trunc_sql in [
        "TRUNCATE TABLE p",
        "TRUNCATE TABLE p RESTRICT",
        "TRUNCATE TABLE p CASCADE",
        "TRUNCATE TABLE p RESTART IDENTITY",
        "TRUNCATE TABLE p RESTART IDENTITY RESTRICT",
        "TRUNCATE TABLE p RESTART IDENTITY CASCADE",
        "TRUNCATE TABLE p_empty",
        "TRUNCATE TABLE p_empty RESTRICT",
        "TRUNCATE TABLE p_empty CASCADE",
        "TRUNCATE TABLE p_ren",
        "TRUNCATE TABLE p_ren RESTRICT",
        "TRUNCATE TABLE p_ren CASCADE",
        "TRUNCATE TABLE alt.p_x",
        "TRUNCATE TABLE alt.p_x RESTRICT",
        "TRUNCATE TABLE alt.p_x CASCADE",
    ] {
        h.assert_err_state(&s, trunc_sql, RdbErrorCode::FeatureNotSupported, "0A000")
            .await;
    }

    // Contradictory options must fail syntax validation.
    for bad_syntax in [
        "DROP TABLE p RESTRICT CASCADE",
        "DROP TABLE p CASCADE RESTRICT",
        "TRUNCATE TABLE p CASCADE RESTRICT",
        "TRUNCATE TABLE p RESTRICT CASCADE",
        "TRUNCATE TABLE p RESTART IDENTITY CONTINUE IDENTITY",
    ] {
        h.assert_err_code(&s, bad_syntax, RdbErrorCode::SyntaxError)
            .await;
    }

    // Verify zero mutation before AND after reopen.
    let assert_rejected_intact = async |h: &RdbHarness| {
        assert_eq!(
            h.rows(&s, "SELECT id, label FROM p ORDER BY id").await,
            vec![vec![I4(1), t("one")], vec![I4(2), t("two")]]
        );
        assert_eq!(
            h.exec(&s, "SELECT id FROM p WHERE label = 'two'")
                .await
                .rows[0]
                .values,
            vec![I4(2)]
        );
        assert_eq!(
            h.rows(&s, "SELECT id, pid FROM c_pop ORDER BY id").await,
            vec![vec![I4(10), I4(1)]]
        );
        assert_eq!(
            h.exec(&s, "SELECT id FROM p_empty WHERE label = 'e1'")
                .await
                .rows[0]
                .values,
            vec![I4(1)]
        );
        assert_eq!(
            h.exec(&s, "SELECT id FROM p_ren WHERE label = 'r1'")
                .await
                .rows[0]
                .values,
            vec![I4(1)]
        );
        assert_eq!(
            h.exec(&s, "SELECT id, pid FROM alt.c_cross").await.rows[0].values,
            vec![I4(1), I4(1)]
        );
        assert_eq!(
            h.exec(&s, "SELECT id, label FROM alt.p_x").await.rows[0].values,
            vec![I4(5), t("x1")]
        );
        assert_eq!(fk_names(h, db_id, "public", "c_pop"), p_fks_before);
        assert_eq!(fk_names(h, db_id, "public", "c_empty"), pe_fks_before);
        assert_eq!(fk_names(h, db_id, "alt", "c_cross"), pr_fks_before);
        assert_eq!(fk_names(h, db_id, "public", "c_from_pub"), px_fks_before);
    };
    assert_rejected_intact(&h).await;
    let h = h.reopen();
    assert_rejected_intact(&h).await;

    // Verify RESTART IDENTITY sequence was NOT reset after rejected TRUNCATE.
    let next_p = h
        .exec(&s, "INSERT INTO p (label) VALUES ('three') RETURNING id")
        .await;
    assert_eq!(next_p.rows[0].values, vec![I4(3)]);
    let next_pe = h
        .exec(&s, "INSERT INTO p_empty (label) VALUES ('e2') RETURNING id")
        .await;
    assert_eq!(next_pe.rows[0].values, vec![I4(2)]);

    // 2. Controls: IF EXISTS missing, self-only ref, unrelated table, identity options.
    for ok_sql in [
        "DROP TABLE IF EXISTS missing_tbl",
        "DROP TABLE IF EXISTS missing_tbl RESTRICT",
        "DROP TABLE IF EXISTS missing_tbl CASCADE",
        "TRUNCATE TABLE unrelated",
        "DROP TABLE unrelated",
        "TRUNCATE TABLE seq_ctrl CONTINUE IDENTITY",
        "TRUNCATE TABLE seq_ctrl RESTART IDENTITY",
        "TRUNCATE TABLE self_t RESTRICT",
    ] {
        h.exec(&s, ok_sql).await;
    }
    let after_restart = h
        .exec(
            &s,
            "INSERT INTO seq_ctrl (label) VALUES ('fresh') RETURNING id",
        )
        .await;
    assert_eq!(after_restart.rows[0].values, vec![I4(1)]);
    assert_eq!(h.exec(&s, "SELECT id FROM self_t").await.rows.len(), 0);
    h.exec(&s, "DROP TABLE self_t RESTRICT").await;
    assert!(!table_exists(&h, db_id, "public", "self_t"));

    // 3. Simulated concurrent catalog update (stale cached payload) causes DROP TABLE CASCADE
    //    to fail 40001 with ZERO reclamation or dependent FK removal.
    let expected_ver = h.bump_table_version_raw(db_id, "public", "p", 10);
    h.assert_err_state(
        &s,
        "DROP TABLE p CASCADE",
        RdbErrorCode::SerializationFailure,
        "40001",
    )
    .await;
    let h = h.reopen();
    assert_eq!(h.table(db_id, "public", "p").schema_version, expected_ver);
    assert_eq!(
        h.exec(&s, "SELECT id FROM p WHERE label = 'three'")
            .await
            .rows[0]
            .values,
        vec![I4(3)]
    );
    assert_eq!(fk_names(&h, db_id, "public", "c_pop"), p_fks_before);

    // 4. Explicit DROP TABLE CASCADE drops parent & its indexes, removes only dependent FK
    //    constraints referencing that parent, retains child tables & rows, and survives reopen.
    h.exec(&s, "DROP TABLE p_ren CASCADE").await;
    assert!(!table_exists(&h, db_id, "public", "p_ren"));
    assert!(
        h.exec(
            &s,
            "SELECT relname FROM pg_catalog.pg_class WHERE relname = 'idx_pr_label'"
        )
        .await
        .rows
        .is_empty(),
        "dropped parent index must be removed from pg_class"
    );
    assert!(table_exists(&h, db_id, "alt", "c_cross"));
    assert!(fk_names(&h, db_id, "alt", "c_cross").is_empty());
    assert_eq!(
        h.exec(&s, "SELECT id, pid FROM alt.c_cross").await.rows[0].values,
        vec![I4(1), I4(1)]
    );
    // Recreating old name does not hijack former child.
    h.exec(&s, "CREATE TABLE p_ren (id INT PRIMARY KEY)").await;
    h.exec(&s, "INSERT INTO alt.c_cross (id, pid) VALUES (2, 999)")
        .await;

    // Multi-FK child referencing both p and alt.p_x: dropping alt.p_x CASCADE preserves FK to p.
    h.exec(
        &s,
        "CREATE TABLE multi_c (id INT PRIMARY KEY, pid INT REFERENCES p(id), xid INT REFERENCES alt.p_x(id))",
    )
    .await;
    h.exec(&s, "DROP TABLE alt.p_x CASCADE").await;
    let multi_meta = h.table(db_id, "public", "multi_c");
    assert_eq!(multi_meta.constraints.len(), 1);
    assert!(matches!(
        &multi_meta.constraints[0],
        TableConstraint::ForeignKey {
            ref_schema,
            ref_table,
            ..
        } if ref_schema.eq_ignore_ascii_case("public") && ref_table.eq_ignore_ascii_case("p")
    ));

    // Concurrent TRUNCATE TABLE p vs DROP TABLE c_pop: multi_c still references p so TRUNCATE
    // must reject with 0A000 and never partially mutate p or c_pop's drop.
    let e1 = h.engine.clone();
    let e2 = h.engine.clone();
    let s1 = s.clone();
    let s2 = s.clone();
    let t1 = tokio::spawn(async move { e1.execute_statement(&s1, "TRUNCATE TABLE p", &[]).await });
    let t2 = tokio::spawn(async move { e2.execute_statement(&s2, "DROP TABLE c_pop", &[]).await });
    let (r1, r2) = tokio::join!(t1, t2);
    assert_eq!(
        r1.unwrap().unwrap_err().code,
        RdbErrorCode::FeatureNotSupported
    );
    assert!(r2.unwrap().is_ok());

    // Live dependency bypass check: a child inserted directly into _gamja.rdb.tables without
    // bumping schema_epoch must still block DROP/TRUNCATE on an otherwise unreferenced parent.
    h.exec(&s, "CREATE TABLE live_p (id INT PRIMARY KEY)").await;
    h.exec(&s, "INSERT INTO live_p (id) VALUES (1)").await;
    {
        let mut fake_child = h.table(db_id, "public", "live_p");
        fake_child.table_oid = fake_child.table_oid.saturating_add(500);
        fake_child.name = "live_c_direct".into();
        fake_child.constraints.push(TableConstraint::ForeignKey {
            name: "fk_live_direct".into(),
            columns: vec!["id".into()],
            ref_schema: "public".into(),
            ref_table: "live_p".into(),
            ref_columns: vec!["id".into()],
        });
        h.put_catalog_item(
            3,
            db_id,
            "table_key",
            "public.live_c_direct",
            &CatalogRecord::Table(fake_child),
        );
    }
    h.assert_err_code(
        &s,
        "DROP TABLE live_p",
        RdbErrorCode::DependentObjectsStillExist,
    )
    .await;
    h.assert_err_code(
        &s,
        "TRUNCATE TABLE live_p",
        RdbErrorCode::FeatureNotSupported,
    )
    .await;
    assert_eq!(
        h.exec(&s, "SELECT id FROM live_p").await.rows[0].values,
        vec![I4(1)]
    );

    let h = h.reopen();
    assert!(!table_exists(&h, db_id, "public", "c_pop"));
    assert!(!table_exists(&h, db_id, "alt", "p_x"));
    assert_eq!(
        h.rows(&s, "SELECT id, pid FROM alt.c_cross ORDER BY id")
            .await,
        vec![vec![I4(1), I4(1)], vec![I4(2), I4(999)]]
    );
    // p still has multi_c referencing it, so TRUNCATE p stays rejected after reopen.
    h.assert_err_code(&s, "TRUNCATE TABLE p", RdbErrorCode::FeatureNotSupported)
        .await;
    assert_eq!(
        h.exec(&s, "SELECT id FROM p WHERE label = 'one'")
            .await
            .rows[0]
            .values,
        vec![I4(1)]
    );
    assert_eq!(
        h.exec(&s, "SELECT id FROM live_p").await.rows[0].values,
        vec![I4(1)]
    );
}

#[tokio::test]
async fn add_constraint_validates_existing_rows_and_rejects_bad_defs() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();
    // 1. Exact issue #3056 fixture: both ALTERs must fail independently with 23514 / 23503.
    h.exec(&s, "CREATE TABLE p (id INT PRIMARY KEY)").await;
    h.exec(&s, "CREATE TABLE c (id INT PRIMARY KEY, v INT)")
        .await;
    h.exec(&s, "CREATE INDEX c_v_idx ON c (v)").await;
    h.exec(&s, "INSERT INTO c VALUES (1, -1)").await;
    let db_id = h.db_id(&s);

    let c_before = h.table(db_id, "public", "c");
    let c_raw_before = h.raw_rows(db_id, c_before.table_oid);
    let c_idx_before = h
        .engine
        .catalog()
        .list_indexes_for_table(db_id, c_before.table_oid)
        .unwrap();

    h.assert_err_state(
        &s,
        "ALTER TABLE c ADD CONSTRAINT nonnegative CHECK (v >= 0)",
        RdbErrorCode::CheckViolation,
        "23514",
    )
    .await;
    h.assert_err_state(
        &s,
        "ALTER TABLE c ADD CONSTRAINT parent_ref FOREIGN KEY (v) REFERENCES p(id)",
        RdbErrorCode::ForeignKeyViolation,
        "23503",
    )
    .await;

    // Unchanged rows, catalog, schema_version, and indexes before and after reopen.
    let c_after_reject = h.table(db_id, "public", "c");
    assert_eq!(c_after_reject.constraints, c_before.constraints);
    assert_eq!(c_after_reject.schema_version, c_before.schema_version);
    assert_eq!(h.raw_rows(db_id, c_before.table_oid), c_raw_before);
    assert_eq!(
        h.engine
            .catalog()
            .list_indexes_for_table(db_id, c_before.table_oid)
            .unwrap(),
        c_idx_before
    );
    let h = h.reopen();
    let c_reopened = h.table(db_id, "public", "c");
    assert_eq!(c_reopened.constraints, c_before.constraints);
    assert_eq!(c_reopened.schema_version, c_before.schema_version);
    assert_eq!(h.raw_rows(db_id, c_before.table_oid), c_raw_before);
    assert_eq!(
        h.engine
            .catalog()
            .list_indexes_for_table(db_id, c_before.table_oid)
            .unwrap(),
        c_idx_before
    );
    assert_eq!(
        h.exec(&s, "SELECT id, v FROM c ORDER BY id").await.rows[0].values,
        vec![I4(1), I4(-1)]
    );

    // 2. Repair data, include NULL, install both constraints (incl. table-qualified CHECK),
    //    reopen, and verify enforcement on later writes.
    h.exec(&s, "INSERT INTO p VALUES (1)").await;
    h.exec(&s, "UPDATE c SET v = 1 WHERE id = 1").await;
    h.exec(&s, "INSERT INTO c VALUES (2, NULL)").await;
    h.exec(
        &s,
        "ALTER TABLE c ADD CONSTRAINT nonnegative CHECK (v >= 0)",
    )
    .await;
    h.exec(
        &s,
        "ALTER TABLE c ADD CONSTRAINT qual_check CHECK (c.v IS NULL OR c.v < 100)",
    )
    .await;
    h.exec(
        &s,
        "ALTER TABLE c ADD CONSTRAINT parent_ref FOREIGN KEY (v) REFERENCES p(id)",
    )
    .await;
    let h = h.reopen();
    let c_installed = h.table(db_id, "public", "c");
    assert!(c_installed.schema_version > c_before.schema_version);
    assert_eq!(c_installed.constraints.len(), 3);
    // Later NULL write passes both CHECK and FK.
    h.exec(&s, "INSERT INTO c VALUES (3, NULL)").await;
    // Later CHECK violations fail 23514.
    for bad in [
        "INSERT INTO c VALUES (4, -5)",
        "UPDATE c SET v = -2 WHERE id = 1",
        "INSERT INTO c VALUES (4, 150)",
    ] {
        h.assert_err_state(&s, bad, RdbErrorCode::CheckViolation, "23514")
            .await;
    }
    // Later FK violations fail 23503.
    for bad in [
        "INSERT INTO c VALUES (4, 99)",
        "UPDATE c SET v = 99 WHERE id = 1",
    ] {
        h.assert_err_state(&s, bad, RdbErrorCode::ForeignKeyViolation, "23503")
            .await;
    }
    // Newly installed FK also blocks parent DELETE with 23503.
    h.assert_err_state(
        &s,
        "DELETE FROM p WHERE id = 1",
        RdbErrorCode::ForeignKeyViolation,
        "23503",
    )
    .await;

    // 3. Empty table with invalid CHECK / FK definitions must fail at bind time.
    h.exec(&s, "CREATE TABLE empty_c (id INT PRIMARY KEY, v INT)")
        .await;
    h.exec(&s, "CREATE TABLE no_pk (x INT)").await;
    let empty_before = h.table(db_id, "public", "empty_c");
    for (bad, expected_code) in [
        (
            "ALTER TABLE empty_c ADD CONSTRAINT bad_col CHECK (missing_col >= 0)",
            RdbErrorCode::UndefinedColumn,
        ),
        (
            "ALTER TABLE empty_c ADD CONSTRAINT bad_qual CHECK (other.v >= 0)",
            RdbErrorCode::UndefinedColumn,
        ),
        (
            "ALTER TABLE empty_c ADD CONSTRAINT bad_param CHECK (v > $1)",
            RdbErrorCode::FeatureNotSupported,
        ),
        (
            "ALTER TABLE empty_c ADD CONSTRAINT bad_agg CHECK (count(*) > 0)",
            RdbErrorCode::FeatureNotSupported,
        ),
        (
            "ALTER TABLE empty_c ADD CONSTRAINT bad_fk_tbl FOREIGN KEY (v) REFERENCES missing_p(id)",
            RdbErrorCode::UndefinedTable,
        ),
        (
            "ALTER TABLE empty_c ADD CONSTRAINT bad_fk_child FOREIGN KEY (missing_c) REFERENCES p(id)",
            RdbErrorCode::UndefinedColumn,
        ),
        (
            "ALTER TABLE empty_c ADD CONSTRAINT bad_fk_ref FOREIGN KEY (v) REFERENCES p(missing_p)",
            RdbErrorCode::UndefinedColumn,
        ),
        (
            "ALTER TABLE empty_c ADD CONSTRAINT bad_fk_nopk FOREIGN KEY (v) REFERENCES no_pk",
            RdbErrorCode::SyntaxError,
        ),
        (
            "ALTER TABLE empty_c ADD CONSTRAINT bad_fk_arity FOREIGN KEY (id, v) REFERENCES p(id)",
            RdbErrorCode::SyntaxError,
        ),
    ] {
        let e = h.err(&s, bad).await;
        assert_eq!(e.code, expected_code, "unexpected error for {bad}: {e:?}");
    }
    let empty_after = h.table(db_id, "public", "empty_c");
    assert!(empty_after.constraints.is_empty());
    assert_eq!(empty_after.schema_version, empty_before.schema_version);

    // 4. Composite FK with MATCH SIMPLE NULL semantics.
    h.exec(&s, "CREATE TABLE cp (a INT, b INT, PRIMARY KEY (a, b))")
        .await;
    h.exec(&s, "CREATE TABLE cc (id INT PRIMARY KEY, pa INT, pb INT)")
        .await;
    h.exec(&s, "INSERT INTO cp VALUES (1, 10)").await;
    h.exec(&s, "INSERT INTO cc VALUES (1, 1, NULL)").await;
    h.exec(&s, "INSERT INTO cc VALUES (2, 1, 99)").await;
    h.assert_err_state(
        &s,
        "ALTER TABLE cc ADD CONSTRAINT cc_fk FOREIGN KEY (pa, pb) REFERENCES cp(a, b)",
        RdbErrorCode::ForeignKeyViolation,
        "23503",
    )
    .await;
    h.exec(&s, "UPDATE cc SET pb = 10 WHERE id = 2").await;
    h.exec(
        &s,
        "ALTER TABLE cc ADD CONSTRAINT cc_fk FOREIGN KEY (pa, pb) REFERENCES cp(a, b)",
    )
    .await;
    assert_eq!(
        h.err(&s, "INSERT INTO cc VALUES (3, 1, 99)")
            .await
            .sqlstate(),
        "23503"
    );
    h.exec(&s, "INSERT INTO cc VALUES (4, NULL, 99)").await;

    // 5. Self-referencing FK.
    h.exec(
        &s,
        "CREATE TABLE self_t (id INT PRIMARY KEY, parent_id INT)",
    )
    .await;
    h.exec(&s, "INSERT INTO self_t VALUES (1, 99)").await;
    assert_eq!(
        h.err(
            &s,
            "ALTER TABLE self_t ADD CONSTRAINT self_fk FOREIGN KEY (parent_id) REFERENCES self_t(id)"
        )
        .await
        .sqlstate(),
        "23503"
    );
    h.exec(&s, "UPDATE self_t SET parent_id = NULL WHERE id = 1")
        .await;
    h.exec(&s, "INSERT INTO self_t VALUES (2, 1)").await;
    h.exec(
        &s,
        "ALTER TABLE self_t ADD CONSTRAINT self_fk FOREIGN KEY (parent_id) REFERENCES self_t(id)",
    )
    .await;
    assert_eq!(
        h.err(&s, "INSERT INTO self_t VALUES (3, 99)")
            .await
            .sqlstate(),
        "23503"
    );
}

#[tokio::test]
async fn add_constraint_fences_concurrent_writes_and_cas() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();
    let db_id = h.db_id(&s);
    h.exec_all(
        &s,
        &[
            "CREATE TABLE self_t (id INT PRIMARY KEY, parent_id INT)",
            "INSERT INTO self_t VALUES (1, NULL), (2, 1)",
            "CREATE TABLE empty_c (id INT PRIMARY KEY, v INT)",
        ],
    )
    .await;
    // 6. Concurrent writes, parent DELETE fence, and stale CAS at publication.
    h.exec(&s, "CREATE TABLE fp (id INT PRIMARY KEY)").await;
    h.exec(&s, "CREATE TABLE fc (id INT PRIMARY KEY, v INT)")
        .await;
    h.exec(&s, "INSERT INTO fp VALUES (1), (2)").await;
    h.exec(&s, "INSERT INTO fc VALUES (1, 1)").await;

    // 6a. Active child INSERT blocks ADD CONSTRAINT CHECK with 40001.
    let (tx_ins, id_ins) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&tx_ins, "INSERT INTO fc VALUES (2, -5)").await;
    assert_eq!(
        h.err(&s, "ALTER TABLE fc ADD CONSTRAINT fc_pos CHECK (v >= 0)")
            .await
            .sqlstate(),
        "40001"
    );
    h.engine.rollback_tx(&tx_ins, id_ins).await.unwrap();

    // 6b. Active parent DELETE blocks ADD CONSTRAINT FK and inline ADD COLUMN FK with 40001.
    let (tx_del, id_del) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&tx_del, "DELETE FROM fp WHERE id = 1").await;
    assert_eq!(
        h.err(
            &s,
            "ALTER TABLE fc ADD CONSTRAINT fc_fk FOREIGN KEY (v) REFERENCES fp(id)"
        )
        .await
        .sqlstate(),
        "40001"
    );
    let tbl = |n| h.table(db_id, "public", n);
    let add_pid = "ALTER TABLE fc ADD COLUMN pid INT DEFAULT 1 REFERENCES fp(id)";
    let (fc_pre, fp_pre) = (tbl("fc"), tbl("fp"));
    assert_eq!(h.err(&s, add_pid).await.sqlstate(), "40001");
    let (fc_post, fp_post) = (tbl("fc"), tbl("fp"));
    assert_eq!(
        (
            fc_post.columns.len(),
            fc_post.schema_version,
            fp_post.schema_version
        ),
        (
            fc_pre.columns.len(),
            fc_pre.schema_version,
            fp_pre.schema_version
        )
    );
    h.engine.rollback_tx(&tx_del, id_del).await.unwrap();

    // 6c. Stale catalog CAS at publication aborts 40001 with no partial constraint.
    let bumped_ver = h.bump_table_version_raw(db_id, "public", "fc", 10);
    assert_eq!(
        h.err(&s, "ALTER TABLE fc ADD CONSTRAINT fc_pos CHECK (v >= 0)")
            .await
            .sqlstate(),
        "40001"
    );
    let h = h.reopen();
    let fc_after_cas = h.table(db_id, "public", "fc");
    assert_eq!(fc_after_cas.schema_version, bumped_ver);
    assert!(fc_after_cas.constraints.is_empty());

    // 6d. Stale-schema-version child write staged after publication fails 40001 at commit.
    let fp_meta = h.table(db_id, "public", "fp");
    let old_fc_ver = fc_after_cas.schema_version;
    let old_fp_ver = fp_meta.schema_version;
    let (tx_stale_c, _id_stale_c) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    let (tx_stale_p, _id_stale_p) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&s, "ALTER TABLE fc ADD CONSTRAINT fc_pos CHECK (v >= 0)")
        .await;
    h.exec(
        &s,
        "ALTER TABLE fc ADD CONSTRAINT fc_fk FOREIGN KEY (v) REFERENCES fp(id)",
    )
    .await;
    let int4 = contracts::rdb::RdbColumnType::Int4;
    let stale_c_key = RdbHarness::pk_key(db_id, fc_after_cas.table_oid, &[I4(99)]);
    let stale_p_key = RdbHarness::pk_key(db_id, fp_meta.table_oid, &[I4(1)]);
    h.assert_stale_stage_rejected(
        &tx_stale_c,
        tx_stale_c.tx_id.unwrap(),
        stale_c_key.clone(),
        old_fc_ver,
        &[int4.clone(), int4.clone()],
        &[I4(99), I4(-1)],
    )
    .await;
    h.assert_stale_stage_rejected(
        &tx_stale_p,
        tx_stale_p.tx_id.unwrap(),
        stale_p_key.clone(),
        old_fp_ver,
        std::slice::from_ref(&int4),
        &[I4(1)],
    )
    .await;
    assert_eq!(
        h.rows(&s, "SELECT id, v FROM fc ORDER BY id").await,
        vec![vec![I4(1), I4(1)]]
    );
    assert_eq!(
        h.exec(&s, "SELECT id FROM fp ORDER BY id").await.rows.len(),
        2
    );

    // 6e. Inline ADD COLUMN FK fences child/parent, rejects stale versions, and deduplicates self-ref.
    let tbl = |n| h.table(db_id, "public", n);
    let add_pid = "ALTER TABLE fc ADD COLUMN pid INT DEFAULT 1 REFERENCES fp(id)";
    let add_self = "ALTER TABLE self_t ADD COLUMN self_ref INT DEFAULT 1 REFERENCES self_t(id)";
    let fc_raw_before = h.raw_rows(db_id, fc_after_cas.table_oid);
    let (fc_v, fp_v) = (tbl("fc").schema_version, tbl("fp").schema_version);
    let (tx_c, id_c) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&tx_c, "INSERT INTO fc VALUES (2, 1)").await;
    assert_eq!(h.err(&s, add_pid).await.sqlstate(), "40001");
    h.engine.rollback_tx(&tx_c, id_c).await.unwrap();
    let (tx_sp, id_sp) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    let (tx_sc, id_sc) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&s, add_pid).await;
    assert_eq!(
        (tbl("fc").schema_version, tbl("fp").schema_version),
        (fc_v + 1, fp_v + 1)
    );
    assert_eq!(h.raw_rows(db_id, fc_after_cas.table_oid), fc_raw_before);
    assert_eq!(
        h.rows(&s, "SELECT id, v, pid FROM fc").await,
        vec![vec![I4(1), I4(1), I4(1)]]
    );
    for (tx, id, key, ver, types, vals) in [
        (
            &tx_sp,
            id_sp,
            stale_p_key,
            fp_v,
            vec![int4.clone()],
            vec![I4(1)],
        ),
        (
            &tx_sc,
            id_sc,
            stale_c_key,
            fc_v,
            vec![int4.clone(), int4],
            vec![I4(99), I4(1)],
        ),
    ] {
        h.assert_stale_stage_rejected(tx, id, key, ver, &types, &vals)
            .await;
    }
    let (tx_self, id_self) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&tx_self, "DELETE FROM self_t WHERE id = 2").await;
    assert_eq!(h.err(&s, add_self).await.sqlstate(), "40001");
    h.engine.rollback_tx(&tx_self, id_self).await.unwrap();
    h.exec(&s, add_self).await;
    assert_eq!(
        h.exec(&s, "SELECT self_ref FROM self_t").await.rows.len(),
        2
    );
    let add_empty_uniq =
        "ALTER TABLE empty_c ADD COLUMN pid INT UNIQUE DEFAULT 1 REFERENCES fp(id)";
    let (ec_pre, fp_pre) = (tbl("empty_c"), tbl("fp"));
    let (tx_ud, id_ud) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&tx_ud, "DELETE FROM fp WHERE id = 2").await;
    assert_eq!(h.err(&s, add_empty_uniq).await.sqlstate(), "40001");
    let (ec_post, fp_post) = (tbl("empty_c"), tbl("fp"));
    assert_eq!(
        (
            ec_post.columns.len(),
            ec_post.schema_version,
            fp_post.schema_version
        ),
        (
            ec_pre.columns.len(),
            ec_pre.schema_version,
            fp_pre.schema_version
        )
    );
    h.engine.rollback_tx(&tx_ud, id_ud).await.unwrap();
    h.exec(&s, add_empty_uniq).await;
    assert_eq!(
        (tbl("empty_c").schema_version, tbl("fp").schema_version),
        (ec_pre.schema_version + 1, fp_pre.schema_version + 1)
    );
}

#[tokio::test]
async fn create_table_binds_constraints_and_resolves_schemas() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();
    let db_id = h.db_id(&s);
    h.exec_all(
        &s,
        &[
            "CREATE TABLE p (id INT PRIMARY KEY)",
            "INSERT INTO p VALUES (1)",
            "CREATE TABLE no_pk (x INT)",
            "CREATE TABLE cp (a INT, b INT, PRIMARY KEY (a, b))",
            "INSERT INTO cp VALUES (1, 10)",
        ],
    )
    .await;
    // 7. CREATE TABLE binds CHECK and FOREIGN KEY definitions (including inline forms)
    //    before publishing the table or any backing unique indexes, while allowing self-refs.
    let idx_names_before: Vec<String> = h
        .engine
        .catalog()
        .list_indexes(db_id)
        .unwrap()
        .into_iter()
        .map(|ix| ix.name)
        .collect();
    for (bad, expected_code) in [
        (
            "CREATE TABLE bad_c (id INT PRIMARY KEY, CHECK (missing_col >= 0))",
            RdbErrorCode::UndefinedColumn,
        ),
        (
            "CREATE TABLE bad_c (id INT PRIMARY KEY, code TEXT UNIQUE, CHECK (missing_col >= 0))",
            RdbErrorCode::UndefinedColumn,
        ),
        (
            "CREATE TABLE bad_c (id INT PRIMARY KEY, v INT CHECK (missing_col >= 0))",
            RdbErrorCode::UndefinedColumn,
        ),
        (
            "CREATE TABLE bad_c (id INT PRIMARY KEY, v INT CHECK (other.v >= 0))",
            RdbErrorCode::UndefinedColumn,
        ),
        (
            "CREATE TABLE bad_c (id INT PRIMARY KEY, v INT CHECK (v > $1))",
            RdbErrorCode::FeatureNotSupported,
        ),
        (
            "CREATE TABLE bad_c (id INT PRIMARY KEY, v INT CHECK (count(*) > 0))",
            RdbErrorCode::FeatureNotSupported,
        ),
        (
            "CREATE TABLE bad_f (id INT PRIMARY KEY, v INT REFERENCES public.missing_p(id))",
            RdbErrorCode::UndefinedTable,
        ),
        (
            "CREATE TABLE bad_f (id INT PRIMARY KEY, code TEXT UNIQUE, v INT REFERENCES public.missing_p(id))",
            RdbErrorCode::UndefinedTable,
        ),
        (
            "CREATE TABLE bad_f (id INT PRIMARY KEY, v INT, FOREIGN KEY (missing_c) REFERENCES p(id))",
            RdbErrorCode::UndefinedColumn,
        ),
        (
            "CREATE TABLE bad_f (id INT PRIMARY KEY, v INT REFERENCES p(missing_p))",
            RdbErrorCode::UndefinedColumn,
        ),
        (
            "CREATE TABLE bad_f (id INT PRIMARY KEY, v INT REFERENCES no_pk)",
            RdbErrorCode::SyntaxError,
        ),
        (
            "CREATE TABLE bad_f (id INT PRIMARY KEY, v INT, FOREIGN KEY (id, v) REFERENCES p(id))",
            RdbErrorCode::SyntaxError,
        ),
        (
            "CREATE TABLE bad_self_nopk (id INT, parent_id INT REFERENCES bad_self_nopk)",
            RdbErrorCode::SyntaxError,
        ),
        (
            "CREATE TABLE bad_self_col (id INT PRIMARY KEY, parent_id INT REFERENCES bad_self_col(missing_col))",
            RdbErrorCode::UndefinedColumn,
        ),
        (
            "CREATE TABLE bad_self_schema (id INT PRIMARY KEY, parent_id INT REFERENCES other_s.bad_self_schema(id))",
            RdbErrorCode::UndefinedTable,
        ),
    ] {
        let e = h.err(&s, bad).await;
        assert_eq!(e.code, expected_code, "unexpected error for {bad}: {e:?}");
    }
    for tail in [
        "NOT NULL NULL",
        "NULL NOT NULL",
        "DEFAULT 1 NOT NULL DEFAULT 2",
        "DEFAULT 1 DEFAULT 2",
        "DEFAULT NULL NOT NULL NULL",
    ] {
        let sql = format!("CREATE TABLE bad_col (id INT PRIMARY KEY, v INT {tail})");
        assert_eq!(h.err(&s, &sql).await.sqlstate(), "42601", "{tail}");
    }
    for absent in [
        "bad_c",
        "bad_f",
        "bad_self_nopk",
        "bad_self_col",
        "bad_self_schema",
        "bad_col",
    ] {
        assert!(
            h.engine
                .catalog()
                .get_table(db_id, "public", absent)
                .unwrap()
                .is_none(),
            "rejected table {absent} must not be published"
        );
    }
    let idx_names_after: Vec<String> = h
        .engine
        .catalog()
        .list_indexes(db_id)
        .unwrap()
        .into_iter()
        .map(|ix| ix.name)
        .collect();
    assert_eq!(idx_names_after, idx_names_before);

    // Corrected CREATE with the same names succeeds, IF NOT EXISTS still short-circuits,
    // and valid CHECK / FK definitions enforce on subsequent DML.
    h.exec(
        &s,
        "CREATE TABLE bad_c (id INT PRIMARY KEY, code TEXT UNIQUE, v INT CHECK (bad_c.v >= 0))",
    )
    .await;
    h.exec(
        &s,
        "CREATE TABLE IF NOT EXISTS bad_c (id INT PRIMARY KEY, CHECK (missing_col >= 0))",
    )
    .await;
    assert_eq!(
        h.err(&s, "INSERT INTO bad_c VALUES (1, 'a', -1)")
            .await
            .sqlstate(),
        "23514"
    );
    h.exec(&s, "INSERT INTO bad_c VALUES (1, 'a', 0)").await;
    h.exec_all(&s, &["CREATE TABLE ok_col (id INT PRIMARY KEY, dn INT DEFAULT NULL, d1 INT DEFAULT 1 NOT NULL, d2 INT NOT NULL DEFAULT (1 + 1))", "INSERT INTO ok_col (id) VALUES (1)"]).await;
    assert_eq!(
        h.exec(&s, "SELECT dn, d1, d2 FROM ok_col").await.rows[0].values,
        vec![Null, I4(1), I4(2)]
    );
    for bad in [
        "INSERT INTO ok_col (id, d1) VALUES (2, NULL)",
        "INSERT INTO ok_col (id) VALUES (NULL)",
    ] {
        h.assert_err_code(&s, bad, RdbErrorCode::NotNullViolation)
            .await;
    }

    h.exec(
        &s,
        "CREATE TABLE bad_f (id INT PRIMARY KEY, code TEXT UNIQUE, v INT REFERENCES p(id))",
    )
    .await;
    assert_eq!(
        h.err(&s, "INSERT INTO bad_f VALUES (1, 'a', 999)")
            .await
            .sqlstate(),
        "23503"
    );
    h.exec(&s, "INSERT INTO bad_f VALUES (1, 'a', 1)").await;

    // Valid self-referencing and composite foreign keys on CREATE TABLE.
    h.exec(
        &s,
        "CREATE TABLE create_self (id INT PRIMARY KEY, parent_id INT REFERENCES create_self(id))",
    )
    .await;
    assert_eq!(
        h.err(&s, "INSERT INTO create_self VALUES (1, 99)")
            .await
            .sqlstate(),
        "23503"
    );
    h.exec(&s, "INSERT INTO create_self VALUES (1, NULL)").await;
    h.exec(&s, "INSERT INTO create_self VALUES (2, 1)").await;
    h.exec(
        &s,
        "CREATE TABLE create_self_pk (id INT PRIMARY KEY, parent_id INT REFERENCES create_self_pk)",
    )
    .await;
    h.exec(
        &s,
        "CREATE TABLE create_cc (id INT PRIMARY KEY, pa INT, pb INT, FOREIGN KEY (pa, pb) REFERENCES cp(a, b))",
    )
    .await;
    assert_eq!(
        h.err(&s, "INSERT INTO create_cc VALUES (1, 1, 99)")
            .await
            .sqlstate(),
        "23503"
    );
    h.exec(&s, "INSERT INTO create_cc VALUES (1, 1, 10)").await;
    h.exec(
        &s,
        "CREATE TABLE create_self_cc (a INT, b INT, pa INT, pb INT, PRIMARY KEY (a, b), FOREIGN KEY (pa, pb) REFERENCES create_self_cc(a, b))",
    )
    .await;
    assert_eq!(
        h.err(&s, "INSERT INTO create_self_cc VALUES (1, 1, 1, 99)")
            .await
            .sqlstate(),
        "23503"
    );
    h.exec(&s, "INSERT INTO create_self_cc VALUES (1, 1, NULL, NULL)")
        .await;
    h.exec(&s, "INSERT INTO create_self_cc VALUES (2, 1, 1, 1)")
        .await;

    // 8. Unqualified REFERENCES resolve against the active session schema across inline,
    //    table-level, and ALTER TABLE declarations; explicit schemas stay pinned, later
    //    session schema changes cannot retarget existing FKs, and inbound restrictions
    //    hit the resolved parent.
    let mut tenant_s = s.clone();
    tenant_s.schema = "tenant".into();
    tenant_s.search_path = vec!["tenant".into()];
    let mut other_s = s.clone();
    other_s.schema = "other".into();
    other_s.search_path = vec!["other".into()];
    h.exec(&s, "CREATE SCHEMA tenant").await;
    h.exec(&s, "CREATE SCHEMA other").await;
    h.exec(&s, "CREATE TABLE public.p_s (id INT PRIMARY KEY)")
        .await;
    h.exec(&s, "INSERT INTO public.p_s VALUES (1)").await;
    h.exec(&s, "CREATE TABLE tenant.p_s (id INT PRIMARY KEY)")
        .await;
    h.exec(&s, "INSERT INTO tenant.p_s VALUES (2)").await;

    let cases = [
        (
            &s,
            "public",
            "pub_inline",
            "CREATE TABLE pub_inline (id INT PRIMARY KEY, pid INT REFERENCES p_s(id))",
            None,
            "public",
            1,
            2,
        ),
        (
            &tenant_s,
            "tenant",
            "t_inline_omit",
            "CREATE TABLE t_inline_omit (id INT PRIMARY KEY, pid INT REFERENCES p_s(id))",
            None,
            "tenant",
            2,
            1,
        ),
        (
            &tenant_s,
            "tenant",
            "t_tbl_omit",
            "CREATE TABLE t_tbl_omit (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES p_s(id))",
            None,
            "tenant",
            2,
            1,
        ),
        (
            &tenant_s,
            "tenant",
            "t_alt_omit",
            "CREATE TABLE t_alt_omit (id INT PRIMARY KEY, pid INT)",
            Some("ALTER TABLE t_alt_omit ADD CONSTRAINT fk FOREIGN KEY (pid) REFERENCES p_s(id)"),
            "tenant",
            2,
            1,
        ),
        (
            &tenant_s,
            "tenant",
            "t_addcol_omit",
            "CREATE TABLE t_addcol_omit (id INT PRIMARY KEY)",
            Some("ALTER TABLE t_addcol_omit ADD COLUMN pid INT REFERENCES p_s(id)"),
            "tenant",
            2,
            1,
        ),
        (
            &tenant_s,
            "tenant",
            "t_inline_ten",
            "CREATE TABLE t_inline_ten (id INT PRIMARY KEY, pid INT REFERENCES tenant.p_s(id))",
            None,
            "tenant",
            2,
            1,
        ),
        (
            &tenant_s,
            "tenant",
            "t_tbl_ten",
            "CREATE TABLE t_tbl_ten (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES tenant.p_s(id))",
            None,
            "tenant",
            2,
            1,
        ),
        (
            &tenant_s,
            "tenant",
            "t_alt_ten",
            "CREATE TABLE t_alt_ten (id INT PRIMARY KEY, pid INT)",
            Some(
                "ALTER TABLE t_alt_ten ADD CONSTRAINT fk FOREIGN KEY (pid) REFERENCES tenant.p_s(id)",
            ),
            "tenant",
            2,
            1,
        ),
        (
            &tenant_s,
            "tenant",
            "t_inline_pub",
            "CREATE TABLE t_inline_pub (id INT PRIMARY KEY, pid INT REFERENCES public.p_s(id))",
            None,
            "public",
            1,
            2,
        ),
        (
            &tenant_s,
            "tenant",
            "t_tbl_pub",
            "CREATE TABLE t_tbl_pub (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES public.p_s(id))",
            None,
            "public",
            1,
            2,
        ),
        (
            &tenant_s,
            "tenant",
            "t_alt_pub",
            "CREATE TABLE t_alt_pub (id INT PRIMARY KEY, pid INT)",
            Some(
                "ALTER TABLE t_alt_pub ADD CONSTRAINT fk FOREIGN KEY (pid) REFERENCES public.p_s(id)",
            ),
            "public",
            1,
            2,
        ),
    ];
    for (sess, child_schema, child_name, create_sql, alter_sql, want_ref_schema, ok_key, bad_key) in
        cases
    {
        h.exec(sess, create_sql).await;
        if let Some(sql) = alter_sql {
            h.exec(sess, sql).await;
        }
        let meta = h.table(db_id, child_schema, child_name);
        assert!(
            meta.constraints.iter().any(|c| matches!(
                c,
                rdb::catalog::TableConstraint::ForeignKey {
                    ref_schema,
                    ref_table,
                    ..
                } if ref_schema == want_ref_schema && ref_table == "p_s"
            )),
            "expected {child_schema}.{child_name} FK -> {want_ref_schema}.p_s, got {:?}",
            meta.constraints
        );
        h.exec(
            sess,
            &format!("INSERT INTO {child_schema}.{child_name} VALUES (10, {ok_key})"),
        )
        .await;
        assert_eq!(
            h.err(
                sess,
                &format!("INSERT INTO {child_schema}.{child_name} VALUES (11, {bad_key})")
            )
            .await
            .sqlstate(),
            "23503",
            "wrong FK target for {child_schema}.{child_name}"
        );
    }

    // Reopen and verify later session schema changes cannot retarget existing FKs.
    let h = h.reopen();
    for (sess, child_schema, child_name, ok_key, bad_key) in [
        (&tenant_s, "public", "pub_inline", 1, 2),
        (&s, "tenant", "t_inline_omit", 2, 1),
        (&other_s, "tenant", "t_tbl_omit", 2, 1),
        (&s, "tenant", "t_alt_omit", 2, 1),
        (&other_s, "tenant", "t_addcol_omit", 2, 1),
        (&s, "tenant", "t_inline_pub", 1, 2),
        (&other_s, "tenant", "t_alt_pub", 1, 2),
    ] {
        h.exec(
            sess,
            &format!("INSERT INTO {child_schema}.{child_name} VALUES (20, {ok_key})"),
        )
        .await;
        assert_eq!(
            h.err(
                sess,
                &format!("INSERT INTO {child_schema}.{child_name} VALUES (21, {bad_key})")
            )
            .await
            .sqlstate(),
            "23503",
            "retargeted FK for {child_schema}.{child_name}"
        );
    }

    // Inbound restrictions hit the resolved parent (and leave the unrelated same-named table free).
    h.exec(&s, "CREATE TABLE public.p_inb (id INT PRIMARY KEY)")
        .await;
    h.exec(&s, "INSERT INTO public.p_inb VALUES (1)").await;
    h.exec(&s, "CREATE TABLE tenant.p_inb (id INT PRIMARY KEY)")
        .await;
    h.exec(&s, "INSERT INTO tenant.p_inb VALUES (2)").await;
    h.exec(
        &tenant_s,
        "CREATE TABLE c_inb (id INT PRIMARY KEY, pid INT REFERENCES p_inb(id))",
    )
    .await;
    h.exec(&tenant_s, "INSERT INTO c_inb VALUES (1, 2)").await;
    assert_eq!(
        h.err(&tenant_s, "DELETE FROM tenant.p_inb WHERE id = 2")
            .await
            .sqlstate(),
        "23503"
    );
    h.assert_err_code(
        &tenant_s,
        "DROP TABLE tenant.p_inb",
        RdbErrorCode::DependentObjectsStillExist,
    )
    .await;
    h.exec(&s, "DELETE FROM public.p_inb WHERE id = 1").await;
    h.exec(&s, "DROP TABLE public.p_inb").await;

    // Valid self-reference in non-public schema.
    h.exec(
        &tenant_s,
        "CREATE TABLE t_self (id INT PRIMARY KEY, pid INT REFERENCES t_self(id))",
    )
    .await;
    assert_eq!(
        h.err(&tenant_s, "INSERT INTO t_self VALUES (1, 99)")
            .await
            .sqlstate(),
        "23503"
    );
    h.exec(&tenant_s, "INSERT INTO t_self VALUES (1, NULL)")
        .await;
    h.exec(&tenant_s, "INSERT INTO t_self VALUES (2, 1)").await;

    // No fallback to public when the parent only exists in public.
    h.exec(&s, "CREATE TABLE public.p_pub_only (id INT PRIMARY KEY)")
        .await;
    h.assert_err_code(
        &tenant_s,
        "CREATE TABLE t_no_fallback (id INT PRIMARY KEY, pid INT REFERENCES p_pub_only(id))",
        RdbErrorCode::UndefinedTable,
    )
    .await;

    // Signed-zero identity in vector unique/PK B-tree keys.
    h.exec_all(
        &s,
        &[
            "CREATE TABLE vz (id INT PRIMARY KEY, v vector(1) UNIQUE)",
            "INSERT INTO vz VALUES (1, '[-0.0]'), (2, '[0.0]')",
            "CREATE TABLE vp (v vector(1) PRIMARY KEY, tag TEXT)",
            "INSERT INTO vp VALUES ('[-0.0]', 'neg'), ('[0.0]', 'pos')",
            "CREATE TABLE vb (id INT PRIMARY KEY, v vector(1))",
            "INSERT INTO vb VALUES (1, '[-0.0]'), (2, '[0.0]')",
            "CREATE UNIQUE INDEX idx_vb_v ON vb (v)",
            "CREATE TABLE vl (id INT PRIMARY KEY, v vector)",
            "INSERT INTO vl VALUES (1, '[1,2,3]'), (2, '[2]')",
        ],
    )
    .await;
    for bad in [
        "INSERT INTO vz VALUES (3, '[-0.0]')",
        "INSERT INTO vz VALUES (4, '[0.0]')",
        "INSERT INTO vp VALUES ('[-0.0]', 'dup')",
        "INSERT INTO vp VALUES ('[0.0]', 'dup')",
        "INSERT INTO vb VALUES (3, '[-0.0]')",
        "INSERT INTO vb VALUES (4, '[0.0]')",
    ] {
        assert_eq!(h.err(&s, bad).await.sqlstate(), "23505", "{bad}");
    }
    h.exec_all(
        &s,
        &[
            "UPDATE vz SET v = '[1.5]' WHERE id = 2",
            "DELETE FROM vz WHERE id = 2",
            "INSERT INTO vz VALUES (2, '[0.0]')",
            "UPDATE vp SET tag = 'neg2' WHERE v = '[-0.0]'::vector",
        ],
    )
    .await;
    let (h, v) = (h.reopen(), |x: f32| RdbValue::Vector(vec![x]));
    assert_eq!(
        h.rows(&s, "SELECT id, v FROM vz ORDER BY id").await,
        [[I4(1), v(-0.0)], [I4(2), v(0.0)]]
    );
    assert_eq!(
        h.rows(&s, "SELECT tag, v FROM vp ORDER BY tag").await,
        [[t("neg2"), v(-0.0)], [t("pos"), v(0.0)]]
    );
    assert_eq!(
        h.rows(&s, "SELECT id FROM vl ORDER BY v LIMIT 1").await,
        [[I4(1)]]
    );
    for (x, want) in [
        (-0.0, 0x7fff_ffff_ffff_ffffu64),
        (0.0, 0x8000_0000_0000_0000u64),
        (1.5, contracts::table::ordered_f64(1.5)),
        (-1.5, contracts::table::ordered_f64(-1.5)),
    ] {
        assert_eq!(
            rdb::storage::keys::encode_order_key(&[v(x)]),
            [&[0x09, 0, 0, 0, 1][..], &want.to_be_bytes()].concat()
        );
    }

    // Sequence counter width, exhaustion, corruption, and rollback.
    use volume::{DEFAULT_KV_COMMIT_TIMEOUT as T, KvOp::Put};
    let (db, mb, tb) = (h.db_id(&s), i64::MAX.to_be_bytes(), 2i64.to_be_bytes());
    let sk = |x, i| rdb::storage::keys::sequence_key(db, h.table(db, "public", x).table_oid, i);
    let ss = "INSERT INTO sq_s(v) VALUES(0)";
    let sr = "INSERT INTO sq_r VALUES(0)";
    let put = |k: &[u8], b: &[u8]| h.store.commit_kv_ops(&[Put(k, b)], T).unwrap();
    let ddl = [
        "CREATE TABLE sq_s(id BIGSERIAL PRIMARY KEY,v INT)",
        "CREATE TABLE sq_r(v INT)",
        "CREATE TABLE sq_i(id SERIAL PRIMARY KEY,v INT)",
    ];
    h.exec_all(&s, &ddl).await;
    for (t, w) in [("sq_i", I4(1)), ("sq_s", RdbValue::Int8(1))] {
        let q = format!("INSERT INTO {t}(v) VALUES(0) RETURNING id");
        assert_eq!(h.rows(&s, &q).await, [[w]]);
    }
    h.exec_all(&s, &[ss, "INSERT INTO sq_r VALUES(1),(2)"])
        .await;
    let (txs, tid) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
    h.exec_all(&txs, &[ss, sr]).await;
    h.engine.rollback_tx(&txs, tid).await.unwrap();
    let ts = [
        (sk("sq_s", 0), ss, "sq_s"),
        (sk("sq_r", u16::MAX), sr, "sq_r"),
    ];
    for (k, ins, t) in ts {
        let q = format!("SELECT COUNT(*) FROM {t}");
        assert_eq!(h.store.get(&k).unwrap().as_deref(), Some(&tb[..]));
        put(&k, &(i64::MAX - 1).to_be_bytes());
        h.exec(&s, ins).await;
        let n = h.rows(&s, &q).await;
        for b in [&mb[..], &[], &[0; 7], &[0; 9]] {
            put(&k, b);
            let st = if b.len() == 8 { "22003" } else { "XX000" };
            assert_eq!(h.err(&s, ins).await.sqlstate(), st);
            assert_eq!(h.store.get(&k).unwrap().as_deref(), Some(b));
            assert_eq!(h.rows(&s, &q).await, n);
        }
    }
    // Exact NUMERIC identity/order and fail-closed persisted key-format admission (#4126).
    let nu = |x: &str| RdbValue::Numeric(x.into());
    let enc = rdb::storage::keys::encode_order_key;
    let nv = "VALUES(1,'10'),(2,'2'),(3,'-2'),(4,'-10'),(5,'-1.2'),(6,'-1.23'),(7,'0.0'),(8,'1e309'),(9,'1e308'),(10,'-1e309'),(11,'9007199254740993'),(12,'9007199254740992'),(13,'10000000000000000000000000000000000000002'),(14,'10000000000000000000000000000000000000001')";
    let ddl = format!(
        "CREATE TABLE n_uq(id INT PRIMARY KEY,n NUMERIC UNIQUE);INSERT INTO n_uq VALUES(1,'1.00'),(2,'-0');CREATE TABLE n_pk(n NUMERIC PRIMARY KEY,tag TEXT);INSERT INTO n_pk VALUES('1','one'),('0.00','zero'),('1e2','hun'),('1.5','half'),('5','five');CREATE TABLE n_dup(id INT PRIMARY KEY,n NUMERIC);INSERT INTO n_dup VALUES(1,'1'),(2,'1.0');CREATE TABLE n_cmp(id INT PRIMARY KEY,a NUMERIC,b TEXT,UNIQUE(a,b));INSERT INTO n_cmp VALUES(1,'1',NULL),(2,'1.0',NULL),(3,'1','x');CREATE TABLE n_c(id INT PRIMARY KEY,pid NUMERIC REFERENCES n_pk(n));CREATE TABLE n_ci(id INT PRIMARY KEY,pid NUMERIC REFERENCES n_pk(n));CREATE INDEX idx_n_ci ON n_ci(pid);CREATE TABLE n_cm(id INT PRIMARY KEY,pid INT REFERENCES n_pk(n));CREATE TABLE n_pi(id INT PRIMARY KEY);INSERT INTO n_pi VALUES(2);CREATE TABLE n_cn(id INT PRIMARY KEY,pid NUMERIC REFERENCES n_pi(id));CREATE TABLE n_oi(id INT PRIMARY KEY,n NUMERIC);CREATE INDEX idx_n_o ON n_oi(n);CREATE TABLE n_os(id INT PRIMARY KEY,n NUMERIC);INSERT INTO n_oi {nv};INSERT INTO n_os {nv}"
    );
    h.exec_all(&s, &ddl.split(';').collect::<Vec<_>>()).await;
    for q in "INSERT INTO n_uq VALUES(3,'1.0');INSERT INTO n_uq VALUES(3,'1');INSERT INTO n_uq VALUES(3,'10e-1');INSERT INTO n_uq VALUES(3,'0.1e1');INSERT INTO n_uq VALUES(3,'0.00');UPDATE n_uq SET n='1.0' WHERE id=2;INSERT INTO n_pk VALUES('1.0','dup');INSERT INTO n_pk VALUES('-0','dup');CREATE UNIQUE INDEX idx_n_dup ON n_dup(n);INSERT INTO n_cmp VALUES(4,'1.0','x')".split(';') { assert_eq!(h.err(&s, q).await.sqlstate(), "23505", "{q}"); }
    h.exec_all(&s, &"INSERT INTO n_c VALUES(1,'1.0'),(2,'0.00'),(3,'100'),(4,NULL);INSERT INTO n_ci VALUES(1,'10e-1'),(2,'0.0');INSERT INTO n_cm VALUES(1,1);INSERT INTO n_cn VALUES(1,'2.0');UPDATE n_uq SET n='1.000' WHERE id=1;DELETE FROM n_pk WHERE n=1.5".split(';').collect::<Vec<_>>()).await;
    for q in "INSERT INTO n_cm VALUES(2,2);DELETE FROM n_pk WHERE n=1;DELETE FROM n_pk WHERE n='-0'::numeric;DELETE FROM n_pk WHERE n=100;DELETE FROM n_pi WHERE id=2".split(';') { assert_eq!(h.err(&s, q).await.sqlstate(), "23503", "{q}"); }
    for r in "INSERT INTO n_uq VALUES(4,'1e2')|INSERT INTO n_uq VALUES(5,'100')|23505|23505;DELETE FROM n_pk WHERE n=5|INSERT INTO n_c VALUES(9,'5.0')|40001|23503".split(';') {
        let p: Vec<_> = r.split('|').collect();
        let (t1, i1) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        let (t2, i2) = h.begin(&s, RdbIsolationLevel::ReadCommitted).await;
        h.exec(&t1, p[0]).await;
        assert_eq!(h.err(&t2, p[1]).await.sqlstate(), p[2]);
        h.engine.commit_tx(&t1, i1).await.unwrap();
        assert_eq!(h.err(&t2, p[1]).await.sqlstate(), p[3]);
        h.engine.rollback_tx(&t2, i2).await.unwrap();
    }
    let h = h.reopen();
    let uq = [[I4(1), nu("1.000")], [I4(2), nu("-0")], [I4(4), nu("1e2")]];
    assert_eq!(h.rows(&s, "SELECT id,n FROM n_uq ORDER BY id").await, uq);
    for q in "DELETE FROM n_pk WHERE n=1;DELETE FROM n_pi WHERE id=2".split(';') {
        assert_eq!(h.err(&s, q).await.sqlstate(), "23503");
    }
    let ord = h.rows(&s, "SELECT id FROM n_oi ORDER BY n").await;
    assert_eq!(ord, h.rows(&s, "SELECT id FROM n_os ORDER BY n").await);
    let w0 = [10, 4, 3, 6, 5, 7, 2, 1, 12, 11, 14, 13, 9, 8];
    assert_eq!(ord, w0.map(|x| vec![I4(x)]));
    for r in "1 1.0 10e-1 0.1e1 +1.0e+0=1;-0 0 0.00 +0e999=0;-1.20=-1.2".split(';') {
        let (xs, d) = r.split_once('=').unwrap();
        assert!(xs.split(' ').all(|a| enc(&[nu(a)]) == enc(&[nu(d)])));
    }
    for w in "-1e309 -1e308 -10 -2 -1.23 -1.20001 -1.2 1.2 1.20001 1.23 2 10 10000000000000000000000000000000000000001 10000000000000000000000000000000000000002".split(' ').collect::<Vec<_>>().windows(2) { assert!(enc(&[nu(w[0])]) < enc(&[nu(w[1])])); }
    assert!(enc(&[nu("1"), t("z")]) < enc(&[nu("1.1"), t("a")]));
    assert!(enc(&[nu("-1.23"), t("z")]) < enc(&[nu("-1.2"), t("a")]));
    assert_ne!(enc(&[nu("NaN")]), enc(&[nu("nan")]));
    assert_ne!(RdbValue::Float8(-0.0), RdbValue::Float8(0.0));
    use crate::support::{new_platform_client as npc, open_store as os};
    use rdb::storage::{key_format as kf, keys as rk};
    use {branch::keys as bk, rdb::SingleStoreRouter as Sr, std::sync::Arc, volume::KvOp};
    let mk = kf::RDB_NUMERIC_KEY_FORMAT_KEY;
    let mv = &kf::RDB_NUMERIC_KEY_FORMAT_VALUE;
    assert_eq!(h.store.get(mk).unwrap().as_deref(), Some(&mv[..]));
    let bid = contracts::branch::BranchId::parse("rdb/b1").unwrap();
    let lg = b"\x041.0\0\0";
    let z: &[u8] = &[];
    let tr = |p: &[u8]| rk::table_row_key(1, 1, p);
    let lr = tr(lg);
    let cr = tr(&enc(&[nu("1.0")]));
    let e0 = bk::encode_live_value(z).unwrap();
    let hi = bk::branch_hist_key(&lr, 2).unwrap();
    let vk: &[u8] = b"\x83rdb/v\0\0\0\x01\0\0\0\x02k\0\0\0\0\0\0\0\x01";
    let vv: &[u8] = b"\x01\0\0\0\0\0\0\0\0\x01\0\0\0\x06\x041.0\0\0";
    let td = tempfile::tempdir().unwrap();
    let sl = Arc::clone(&h.slab) as Arc<dyn contracts::slab::SlabPort>;
    let lt = "CREATE TABLE lt(id INT PRIMARY KEY,n NUMERIC)";
    let ohk = bk::branch_ohist_key;
    let hgk = bk::HistoryChangeKind::Put.encode();
    let ab = bk::encode_absent();
    let ixk = rk::index_entry_key;
    let hgk2 = bk::branch_hist_gen_key;
    let op = |st: &Arc<_>, r| {
        rdb::RdbEngine::open(r, sl.clone(), npc(st, &h.slab), None, Default::default())
    };
    struct L(Arc<volume::Store>);
    impl rdb::RdbStoreRouter for L {
        fn store_for_shard(&self, _: &[u8]) -> model::Result<Arc<volume::Store>> {
            Ok(Arc::clone(&self.0))
        }
    }
    let kv = |k: &[u8], v: &[u8]| (k.to_vec(), v.to_vec());
    let ws = ["", "legacy", "mixed", "undeterminable"];
    let to = volume::DEFAULT_KV_COMMIT_TIMEOUT;
    for (i, wi) in [0, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 3, 3, 1]
        .into_iter()
        .enumerate()
    {
        let p = td.path().join(format!("{i}.img"));
        let st = os(&p, 16 << 20, true);
        let es = match i {
            0 => vec![kv(&tr(&enc(&[I4(1), t("\x041\0\0")])), z)],
            1 => vec![kv(&lr, z)],
            2 => vec![kv(&tr(&[enc(&[t("k")]).as_slice(), lg].concat()), z)],
            3 => vec![kv(&ixk(1, 1, 2, lg, Some(&enc(&[I4(1)]))), z)],
            4 => vec![kv(vk, vv)],
            5 => vec![kv(&bk::branch_overlay_key(&bid, &lr).unwrap(), &e0)],
            6 => vec![kv(&hi, &e0)],
            7 => vec![kv(&ohk(&bid, &lr, 2).unwrap(), &ab)],
            8 => vec![kv(&hgk2(2, &lr).unwrap(), &hgk)],
            9 => vec![kv(mk, mv), kv(&cr, z), kv(&lr, z)],
            10 => vec![kv(&cr, z), kv(&hi, &bk::encode_tombstone())],
            11 => vec![kv(&tr(&[4, 2, 1, 0, 0]), z)],
            12 => vec![kv(mk, &[0, 2])],
            _ => {
                let le = op(&st, Arc::new(Sr::new(st.clone()))).unwrap();
                le.execute_statement(&s, lt, &[]).await.unwrap();
                vec![kv(&lr, z)]
            }
        };
        let ops: Vec<_> = es.iter().map(|(k, v)| KvOp::Put(k, v)).collect();
        st.commit_kv_ops(&ops, to).unwrap();
        drop(st);
        let bf = model::fs::read_bounded(&p, 32 << 20).unwrap();
        let st = os(&p, 16 << 20, false);
        let r = if i == 13 {
            let le = op(&st, Arc::new(L(st.clone()))).unwrap();
            le.execute_statement(&s, "SELECT * FROM lt", &[])
                .await
                .map(drop)
        } else {
            op(&st, Arc::new(Sr::new(st.clone()))).map(drop)
        };
        let (w, m) = (ws[wi], r.as_ref().err().map_or("", |x| &x.message));
        let ok = !w.is_empty() || r.is_ok() && st.get(mk).unwrap().is_none();
        assert!(m.contains(w) && ok, "{i}");
        drop((r, st));
        assert_eq!(bf, model::fs::read_bounded(&p, 32 << 20).unwrap(), "{i}");
    }
}
