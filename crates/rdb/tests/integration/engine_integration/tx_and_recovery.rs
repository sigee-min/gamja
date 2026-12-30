use crate::support::{RdbHarness, t};
use RdbValue::{Int4 as I4, Text};
use contracts::rdb::{RdbErrorCode, RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue};

#[tokio::test]
async fn slab_toast_offloads_large_columns_and_releases_on_update_and_delete() {
    let h = RdbHarness::new();
    let s = RdbSessionContext::default();
    h.exec(&s, "CREATE TABLE blobs (id INT4 PRIMARY KEY, body TEXT)")
        .await;
    let (big1, big2) = ("X".repeat(12_000), "Y".repeat(10_000));
    h.exec_p(
        &s,
        "INSERT INTO blobs (id, body) VALUES (1, $1)",
        &[Text(big1.clone())],
    )
    .await;
    assert_eq!(h.slab.live_refcounts(), 1);
    assert_eq!(
        h.exec(&s, "SELECT body FROM blobs WHERE id = 1").await.rows[0].values[0],
        Text(big1)
    );
    h.exec_p(
        &s,
        "UPDATE blobs SET body = $1 WHERE id = 1",
        &[Text(big2.clone())],
    )
    .await;
    assert_eq!(h.slab.live_refcounts(), 1);
    assert_eq!(
        h.exec(&s, "SELECT body FROM blobs WHERE id = 1").await.rows[0].values[0],
        Text(big2)
    );
    h.exec(&s, "DELETE FROM blobs WHERE id = 1").await;
    assert_eq!(h.slab.live_refcounts(), 0);
}

#[tokio::test]
async fn interactive_mvcc_savepoint_for_update_and_ssi_40001_conflicts() {
    let h = RdbHarness::new();
    let base = RdbSessionContext::default();
    h.exec(
        &base,
        "CREATE TABLE accounts (id INT4 PRIMARY KEY, bal INT4 NOT NULL)",
    )
    .await;
    h.exec(
        &base,
        "INSERT INTO accounts (id, bal) VALUES (1, 100), (2, 100)",
    )
    .await;

    // 1. SAVEPOINT + ROLLBACK TO SAVEPOINT + COMMIT.
    let (s1, tx1) = h.begin(&base, RdbIsolationLevel::RepeatableRead).await;
    for stmt in [
        "UPDATE accounts SET bal = 200 WHERE id = 1",
        "SAVEPOINT sp1",
        "UPDATE accounts SET bal = 999 WHERE id = 2",
        "ROLLBACK TO SAVEPOINT sp1",
    ] {
        h.exec(&s1, stmt).await;
    }
    h.engine.commit_tx(&s1, tx1).await.unwrap();
    let after = h
        .exec(&base, "SELECT id, bal FROM accounts ORDER BY id")
        .await;
    assert_eq!(
        (&after.rows[0].values[1], &after.rows[1].values[1]),
        (&I4(200), &I4(100))
    );

    // 2. SELECT ... FOR UPDATE row lock conflict -> 40001.
    let (sl1, tl1) = h.begin(&base, RdbIsolationLevel::ReadCommitted).await;
    let (sl2, tl2) = h.begin(&base, RdbIsolationLevel::ReadCommitted).await;
    h.exec(&sl1, "SELECT * FROM accounts WHERE id = 1 FOR UPDATE")
        .await;
    h.assert_err_state(
        &sl2,
        "SELECT * FROM accounts WHERE id = 1 FOR UPDATE",
        RdbErrorCode::SerializationFailure,
        "40001",
    )
    .await;
    h.engine.rollback_tx(&sl1, tl1).await.unwrap();
    h.engine.rollback_tx(&sl2, tl2).await.unwrap();

    // 2b. Locking joins protect contributing physical rows on both sides.
    let (rc, ser) = (
        RdbIsolationLevel::ReadCommitted,
        RdbErrorCode::SerializationFailure,
    );
    for q in "CREATE TABLE a(id INT PRIMARY KEY,k INT);CREATE TABLE b(id INT PRIMARY KEY,aid INT,k INT);INSERT INTO a VALUES(1,10),(2,20);INSERT INTO b VALUES(10,1,10),(11,1,10),(20,2,20)".split(';') { h.exec(&base, q).await; }
    for (i, (q, held, free)) in [
        (
            "b ON b.id=a.k WHERE a.id=1 FOR UPDATE",
            "a1 b10",
            "a2 b11 b20",
        ),
        (
            "b ON b.aid=a.id WHERE b.k=10 FOR UPDATE",
            "a1 b10 b11",
            "a2 b20",
        ),
        ("b ON b.id=a.k WHERE a.id=1 FOR SHARE", "a1 b10", "a2 b20"),
        (
            "b ON b.aid=a.id JOIN a c ON c.id=b.aid WHERE a.id=1 ORDER BY b.id LIMIT 1 FOR UPDATE",
            "a1 b10",
            "a2 b11 b20",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (sa, ta) = h.begin(&base, rc).await;
        let (sb, tb) = h.begin(&base, rc).await;
        h.exec(&sa, &format!("SELECT a.id FROM a JOIN {q}")).await;
        let (shared, clash) = (
            q.ends_with("SHARE"),
            if q.ends_with("SHARE") || i % 2 == 1 {
                "UPDATE"
            } else {
                "SHARE"
            },
        );
        for r in held.split(' ') {
            let p = format!("SELECT 1 FROM {} WHERE id={}", &r[..1], &r[1..]);
            h.assert_err_state(&sb, &format!("{p} FOR {clash}"), ser, "40001")
                .await;
            if shared {
                h.exec(&sb, &format!("{p} FOR SHARE")).await;
            }
        }
        for r in free.split(' ') {
            h.exec(
                &sb,
                &format!("SELECT 1 FROM {} WHERE id={} FOR UPDATE", &r[..1], &r[1..]),
            )
            .await;
        }
        if i % 2 == 0 {
            h.engine.rollback_tx(&sa, ta).await.unwrap();
        } else {
            h.engine.commit_tx(&sa, ta).await.unwrap();
        }
        h.engine.rollback_tx(&sb, tb).await.unwrap();
        let (sc, tc) = h.begin(&base, rc).await;
        for r in held.split(' ') {
            h.exec(
                &sc,
                &format!("SELECT 1 FROM {} WHERE id={} FOR UPDATE", &r[..1], &r[1..]),
            )
            .await;
        }
        h.engine.rollback_tx(&sc, tc).await.unwrap();
    }
    let (sx, tx) = h.begin(&base, rc).await;
    for bad in [
        "a.id FROM a LEFT JOIN b ON b.aid=a.id FOR UPDATE",
        "a.id FROM a RIGHT JOIN b ON b.aid=a.id FOR SHARE",
        "a.id FROM a JOIN b ON b.aid=a.id GROUP BY a.id FOR UPDATE",
        "DISTINCT a.id FROM a JOIN b ON b.aid=a.id FOR UPDATE",
    ] {
        h.assert_err_state(
            &sx,
            &format!("SELECT {bad}"),
            RdbErrorCode::FeatureNotSupported,
            "0A000",
        )
        .await;
    }
    h.engine.rollback_tx(&sx, tx).await.unwrap();

    // 2c. Savepoint row-lock ownership: release, downgrade, RELEASE merge, repeated rollback.
    let (sa, ta) = h.begin(&base, rc).await;
    let (sb, tb) = h.begin(&base, rc).await;
    h.exec(&sb, "SELECT id FROM b WHERE id = 10 FOR SHARE")
        .await;
    for q in "SELECT id FROM a WHERE id = 1 FOR UPDATE;SELECT id FROM accounts WHERE id = 2 FOR SHARE;SAVEPOINT s1;SELECT id FROM a WHERE id = 1 FOR SHARE;SELECT id FROM accounts WHERE id = 1 FOR UPDATE;SELECT id FROM b WHERE id = 10 FOR SHARE;SAVEPOINT s2;SELECT id FROM accounts WHERE id = 2 FOR UPDATE;SELECT id FROM a WHERE id = 2 FOR UPDATE".split(';') {
        h.exec(&sa, q).await;
    }
    for (cmds, probes) in [
        ("", "accounts:2:S!"),
        (
            "ROLLBACK TO SAVEPOINT s2",
            "a:2:U accounts:2:S accounts:2:U! accounts:1:S!",
        ),
        (
            "SELECT id FROM a WHERE id = 2 FOR UPDATE;RELEASE SAVEPOINT s2",
            "a:2:U!",
        ),
        (
            "ROLLBACK TO SAVEPOINT s1",
            "accounts:1:U a:2:U a:1:S! accounts:2:S accounts:2:U! b:10:U!",
        ),
        (
            "SELECT id FROM accounts WHERE id = 1 FOR UPDATE;ROLLBACK TO SAVEPOINT s1",
            "accounts:1:U",
        ),
        // Case-distinct quoted savepoints must not collide with folded unquoted names.
        (
            "SAVEPOINT \"S\";SELECT id FROM a WHERE id = 2 FOR UPDATE;SAVEPOINT s;ROLLBACK TO SAVEPOINT \"S\"",
            "a:2:U",
        ),
        (
            "SAVEPOINT \"S\";SELECT id FROM a WHERE id = 2 FOR UPDATE;SAVEPOINT \"S\";SELECT id FROM accounts WHERE id = 1 FOR UPDATE;SAVEPOINT s;RELEASE SAVEPOINT \"S\"",
            "a:2:U! accounts:1:U!",
        ),
        ("ROLLBACK TO SAVEPOINT \"S\"", "a:2:U accounts:1:U"),
        (
            "SAVEPOINT Foo;SELECT id FROM a WHERE id = 2 FOR UPDATE;ROLLBACK TO SAVEPOINT fOO;RELEASE SAVEPOINT \"foo\"",
            "a:2:U",
        ),
    ] {
        for q in cmds.split(';').filter(|q| !q.is_empty()) {
            h.exec(&sa, q).await;
        }
        for spec in probes.split(' ') {
            let clash = spec.ends_with('!');
            let mut parts = spec.trim_end_matches('!').split(':');
            let (t, id, m) = (
                parts.next().unwrap(),
                parts.next().unwrap(),
                if parts.next() == Some("U") {
                    "UPDATE"
                } else {
                    "SHARE"
                },
            );
            let q = format!("SELECT id FROM {t} WHERE id = {id} FOR {m}");
            let (sc, tc) = h.begin(&base, rc).await;
            if clash {
                h.assert_err_state(&sc, &q, ser, "40001").await;
            } else {
                h.exec(&sc, &q).await;
            }
            h.engine.rollback_tx(&sc, tc).await.unwrap();
        }
    }
    assert_eq!(h.engine.tx_manager().active_lock_count(), 3);
    h.engine.rollback_tx(&sa, ta).await.unwrap();
    h.engine.rollback_tx(&sb, tb).await.unwrap();
    assert_eq!(h.engine.tx_manager().active_lock_count(), 0);

    // 3. SSI write-skew conflict -> 40001.
    let (sx1, ts1) = h.begin(&base, RdbIsolationLevel::Serializable).await;
    let (sx2, ts2) = h.begin(&base, RdbIsolationLevel::Serializable).await;
    h.exec(&sx1, "SELECT SUM(bal) FROM accounts").await;
    h.exec(&sx2, "SELECT SUM(bal) FROM accounts").await;
    h.exec(&sx1, "UPDATE accounts SET bal = 0 WHERE id = 1")
        .await;
    h.exec(&sx2, "UPDATE accounts SET bal = 0 WHERE id = 2")
        .await;
    h.engine.commit_tx(&sx1, ts1).await.unwrap();
    let skew = h.engine.commit_tx(&sx2, ts2).await.unwrap_err();
    assert_eq!(
        (skew.code, skew.sqlstate()),
        (RdbErrorCode::SerializationFailure, "40001")
    );

    // 4. Staged checkpoint/savepoint boundaries (outbox, vector, TOAST, reservations, schema, settings, commit & reopen).
    let q = "https://sqs.us-east-1.gamja.local/q";
    let b = Text("A".repeat(12_000));
    for s in "CREATE TABLE spx(id INT4 PRIMARY KEY,body TEXT,v VECTOR(2));CREATE INDEX spx_v ON spx USING hnsw(v vector_l2_ops);CREATE TABLE st(id INT4 PRIMARY KEY)".split(';') { h.exec(&base, s).await; }
    let r0 = h.slab.live_refcounts();
    let (sx, _) = h.begin(&base, rc).await;
    let ins = "INSERT INTO spx VALUES($1,$2,$3)";
    let (v1, v2) = (
        RdbValue::Vector(vec![1.0, 0.0]),
        RdbValue::Vector(vec![0.0, 1.0]),
    );
    h.exec_p(&sx, ins, &[I4(1), b.clone(), v1]).await;
    for s in format!("SELECT aws_sqs.send_message('{q}','pre');UPDATE accounts SET bal=101 WHERE id=2;SET search_path=public;SAVEPOINT sp;DELETE FROM accounts WHERE id=2").split(';') { h.exec(&sx, s).await; }
    h.exec_p(&sx, ins, &[I4(2), b.clone(), v2.clone()]).await;
    for s in format!("SELECT aws_sqs.send_message('{q}','post');INSERT INTO st VALUES(1);SET LOCAL statement_timeout=123;SET search_path=other;SET TRANSACTION READ ONLY").split(';') { h.exec(&sx, s).await; }
    assert_eq!(h.slab.live_refcounts(), r0 + 2);
    let ro = h.err_p(&sx, ins, &[I4(99), t("x"), v2]).await;
    assert_eq!(ro.sqlstate(), "25006");
    let up = "UPDATE accounts SET bal=102 WHERE id=2";
    for (clash, ok) in [(up, ""), ("DELETE FROM accounts WHERE id=2", up)] {
        let (sc, tc) = h.begin(&base, rc).await;
        assert_eq!(h.err(&sc, clash).await.sqlstate(), "40001");
        if !ok.is_empty() {
            h.exec(&sc, ok).await;
        }
        h.engine.rollback_tx(&sc, tc).await.unwrap();
        if ok.is_empty() {
            h.exec(&sx, "ROLLBACK TO SAVEPOINT sp").await;
        }
    }
    assert_eq!(h.slab.live_refcounts(), r0 + 1);
    assert_eq!(h.rows(&sx, "SHOW statement_timeout").await, [[t("0")]]);
    h.exec(&base, "ALTER TABLE st ADD COLUMN x INT4 NOT NULL")
        .await;
    let f = format!(
        "INSERT INTO spx VALUES(3,$1,'[0,1]'),(1,aws_sqs.send_message('{q}','fail'),'[0,1]')"
    );
    let fe = h.err_p(&sx, &f, std::slice::from_ref(&b)).await;
    assert_eq!(fe.code, RdbErrorCode::UniqueViolation);
    let tag = h.exec(&sx, "COMMIT").await.command_tag;
    let want = [("search_path".into(), vec!["public".into()])].into();
    assert_eq!(tag, contracts::rdb::RdbCommandTag::CommitWithSettings(want));
    let m = h.sqs.messages();
    assert_eq!((m.len(), m[0].message_body.as_str()), (1, "pre"));
    let h = h.reopen();
    assert_eq!(h.slab.live_refcounts(), r0 + 1);
    let qv = "SELECT id,body FROM spx ORDER BY v<->'[0,1]'";
    assert_eq!(h.rows(&base, qv).await, [[I4(1), b.clone()]]);
    let qa = "SELECT bal FROM accounts WHERE id=2";
    assert_eq!(h.rows(&base, qa).await, [[I4(101)]]);

    // 5. Tuple codec enforces declared VECTOR(n) dims, finite nonempty vectors, and array bounds.
    use RdbValue::{Array as Ar, Bytea as By, Float4 as F4, Float8 as F8, Null, Vector as V};
    use contracts::{rdb::RdbColumnType as Ct, slab::SlabPort};
    use model::{
        ErrorKind as Ek,
        binary::{Endian, seal_versioned_frame},
    };
    use rdb::storage::tuple::{RDB_TUPLE_MAGIC, decode_tuple, encode_tuple};
    let (v, ar) = (Ct::Vector, |t| Ct::Array(Box::new(t)));
    let (a, by) = (|d| ar(v(d)), Ct::Bytea);
    let (ai, aa, aab) = (ar(Ct::Int4), ar(a(Some(2))), ar(ar(by.clone())));
    let (d1, d2, big) = (V(vec![1.0]), V(vec![1.0, 0.0]), V(vec![1.0; 1024]));
    let mut bad_big = vec![1.0; 1024];
    bad_big[1023] = f32::NAN;
    let vraw = |xs: &[f32]| {
        By((xs.len() as u32)
            .to_be_bytes()
            .into_iter()
            .chain(xs.iter().flat_map(|x| x.to_be_bytes()))
            .collect())
    };
    let (nan, inf, ninf) = (f32::NAN, f32::INFINITY, f32::NEG_INFINITY);
    let (sl, r_live) = (h.slab.as_ref(), h.slab.live_refcounts());
    let (corr, inv) = (Some(Ek::Corruption), Some(Ek::InvalidArgument));
    for (p, et, dt, val, want) in [
        (true, v(Some(2)), v(Some(2)), d2.clone(), None),
        (false, v(None), v(None), d1.clone(), None),
        (false, v(Some(2)), v(Some(2)), Null, None),
        (false, a(Some(2)), a(Some(2)), Ar(vec![d2, Null]), None),
        (false, ai.clone(), ai.clone(), Ar(vec![Null; 65_536]), None),
        (true, v(Some(1)), v(Some(2)), d1.clone(), corr),
        (false, a(Some(1)), a(Some(2)), Ar(vec![d1.clone()]), corr),
        (false, v(Some(1024)), v(Some(2)), big.clone(), corr),
        (false, by.clone(), v(None), vraw(&[]), corr),
        (false, by.clone(), v(Some(2)), vraw(&[1.0, nan]), corr),
        (false, by.clone(), v(Some(2)), vraw(&[1.0, inf]), corr),
        (false, by, v(Some(1024)), vraw(&bad_big), corr),
        (
            false,
            aab,
            aa.clone(),
            Ar(vec![Ar(vec![vraw(&[1.0, ninf])])]),
            corr,
        ),
        (true, v(Some(2)), v(Some(2)), d1.clone(), inv),
        (false, v(Some(2)), v(Some(2)), big.clone(), inv),
        (false, a(Some(1024)), a(Some(1024)), Ar(vec![big, d1]), inv),
        (true, ai.clone(), ai.clone(), Ar(vec![Null; 65_537]), inv),
        (true, v(None), v(None), V(vec![]), inv),
        (true, v(Some(2)), v(Some(2)), V(vec![1.0, nan]), inv),
        (false, v(Some(2)), v(Some(2)), V(vec![1.0, inf]), inv),
        (false, v(Some(1024)), v(Some(1024)), V(bad_big), inv),
        (false, Ct::Bool, Ct::Bool, RdbValue::Bool(false), None),
        (false, Ct::Bool, Ct::Bool, RdbValue::Bool(true), None),
        (false, Ct::Bool, Ct::Bool, Null, None),
        (
            false,
            aa.clone(),
            aa,
            Ar(vec![Ar(vec![V(vec![1.0, ninf])])]),
            inv,
        ),
    ] {
        let (mut ec, mut dc, mut row) = (vec![et], vec![dt], vec![val]);
        if p {
            ec.splice(0..0, [Ct::Int4, Ct::Text]);
            dc.splice(0..0, [Ct::Int4, Ct::Text]);
            row.splice(0..0, [I4(1), b.clone()]);
        }
        let enc = encode_tuple(1, &ec, &row, sl);
        if want == inv {
            assert_eq!(enc.unwrap_err().kind(), Ek::InvalidArgument);
            continue;
        }
        let enc = enc.unwrap();
        let dec = decode_tuple(&enc.bytes, &dc, &[], sl);
        match want {
            None => assert_eq!(dec.unwrap(), row),
            Some(k) => assert_eq!(dec.unwrap_err().kind(), k),
        }
        sl.release_batch(&enc.allocated_toast_ptrs).unwrap();
    }
    let hdr = [0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0];
    for (ty, tail) in [
        (ai, &[0, 1, 0, 1][..]),
        (Ct::Bool, &[2]),
        (ar(ar(Ct::Bool)), &[0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 2]),
    ] {
        let frame = seal_versioned_frame(RDB_TUPLE_MAGIC, 1, Endian::Big, 24, |w| {
            w.write_bytes(&hdr);
            w.write_bytes(tail);
            Ok(())
        });
        assert_eq!(
            decode_tuple(&frame.unwrap(), &[ty], &[], sl)
                .unwrap_err()
                .kind(),
            Ek::Corruption
        );
    }
    let (mut c65, mut r65) = (vec![Ct::Bool; 65_536], vec![Null; 65_536]);
    let max = encode_tuple(1, &c65[..65_535], &r65[..65_535], sl).unwrap();
    assert_eq!(
        decode_tuple(&max.bytes, &c65[..65_535], &[], sl).unwrap(),
        r65[..65_535]
    );
    assert_eq!(
        encode_tuple(1, &c65, &r65, sl).unwrap_err().kind(),
        Ek::InvalidArgument
    );
    (c65[0], r65[0]) = (Ct::Text, b.clone());
    let no_slab = &contracts_test_support::InlineOnly;
    assert_eq!(
        encode_tuple(1, &c65, &r65, no_slab).unwrap_err().kind(),
        Ek::InvalidArgument
    );
    let nz_t = [v(Some(1)), Ct::Float4, Ct::Float8];
    let nz = encode_tuple(1, &nz_t, &[V(vec![-0.0]), F4(nan), F8(f64::INFINITY)], sl).unwrap();
    let nz_d = decode_tuple(&nz.bytes, &nz_t, &[], sl).unwrap();
    assert!(matches!(&nz_d[0], V(x) if x[0].to_bits() == (-0.0f32).to_bits()));
    assert!(
        matches!(&nz_d[1], F4(x) if x.is_nan()) && matches!(&nz_d[2], F8(x) if *x == f64::INFINITY)
    );
    assert_eq!(sl.live_refcounts(), r_live);
}

#[tokio::test]
async fn zero_copy_cow_sql_branching_time_travel_pg_catalog_and_rds_iam_roles() {
    let h = RdbHarness::new();
    let mut prod = RdbSessionContext::default();
    h.exec(&prod, "CREATE DATABASE prod").await;
    prod.database = "prod".into();
    h.exec(&prod, "CREATE TABLE items (id INT4 PRIMARY KEY, name TEXT)")
        .await;
    h.exec(
        &prod,
        "INSERT INTO items (id, name) VALUES (1, 'v1-original')",
    )
    .await;
    let gen_v1 = h.engine.pin_time_travel("rdb/pin_v1").unwrap();
    assert_eq!(gen_v1, h.engine.current_commit_seq());

    h.exec(&prod, "UPDATE items SET name = 'v2-updated' WHERE id = 1")
        .await;
    assert_eq!(
        h.exec(
            &prod,
            &format!("SELECT name FROM items AS OF SYSTEM TIME {gen_v1} WHERE id = 1")
        )
        .await
        .rows[0]
            .values[0],
        t("v1-original")
    );

    h.exec(&prod, "CREATE DATABASE pr_123 TEMPLATE prod").await;
    let mut br = prod.clone();
    br.database = "pr_123".into();
    assert_eq!(
        h.exec(&br, "SELECT name FROM items WHERE id = 1")
            .await
            .rows[0]
            .values[0],
        t("v2-updated")
    );
    h.exec(&br, "UPDATE items SET name = 'branch-only' WHERE id = 1")
        .await;
    h.exec(
        &br,
        "INSERT INTO items (id, name) VALUES (2, 'branch-extra')",
    )
    .await;

    let pc = h
        .exec(&prod, "SELECT id, name FROM items ORDER BY id")
        .await;
    let bc = h.exec(&br, "SELECT id, name FROM items ORDER BY id").await;
    assert_eq!(
        (
            pc.rows.len(),
            &pc.rows[0].values[1],
            bc.rows.len(),
            &bc.rows[0].values[1]
        ),
        (1, &t("v2-updated"), 2, &t("branch-only"))
    );

    assert_eq!(
        h.exec(
            &prod,
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
        )
        .await
        .rows[0]
            .values[0],
        t("items")
    );
    assert_eq!(
        h.exec(
            &prod,
            "SELECT relname FROM pg_catalog.pg_class WHERE relkind = 'r'"
        )
        .await
        .rows[0]
            .values[0],
        t("items")
    );
    let mut prod_snap = prod.clone();
    prod_snap.as_of = Some(contracts::branch::AsOfPoint::Generation(gen_v1));
    for (sess, sql) in [
        (
            &prod,
            format!(
                "WITH hist AS (SELECT name FROM items AS OF SYSTEM TIME {gen_v1} WHERE id = 1) SELECT name FROM hist"
            ),
        ),
        (
            &prod_snap,
            "WITH q AS (SELECT name FROM items WHERE id = 1) SELECT name FROM q".into(),
        ),
    ] {
        assert_eq!(h.exec(sess, &sql).await.rows[0].values[0], t("v1-original"));
    }
    for sql in [
        "SELECT table_name FROM information_schema.tables AS OF SYSTEM TIME 'bogus'",
        "WITH q AS (SELECT 1 AS n) SELECT n FROM q AS OF SYSTEM TIME 1",
        "WITH q AS (SELECT 1 AS n) SELECT a.n FROM q a AS OF SYSTEM TIME 1",
        "WITH q AS (SELECT 1 AS n) SELECT i.id FROM items i JOIN q AS OF SYSTEM TIME 1 ON q.n = i.id",
        "SELECT i.id FROM items i JOIN information_schema.tables t AS OF SYSTEM TIME 'bogus' ON t.table_name = 'items'",
    ] {
        h.assert_err_state(&prod, sql, RdbErrorCode::FeatureNotSupported, "0A000")
            .await;
    }
    let seq0 = h.engine.current_commit_seq();
    let items_sql = "SELECT id, name FROM items ORDER BY id";
    let rows0 = h.rows(&prod, items_sql).await;
    for sql in [
        "SELECT * FROM wave37_missing",
        "SELECT * FROM public.wave37_missing",
        "SELECT * FROM pg_catalog.wave37_missing",
        "SELECT * FROM public.pg_class",
        "WITH q AS (SELECT 1 AS n) SELECT * FROM public.q",
    ] {
        let u = RdbErrorCode::UndefinedTable;
        let sel = h.assert_err_state(&prod, sql, u, "42P01").await;
        let esql = format!("EXPLAIN {sql}");
        let exp = h.assert_err_state(&prod, &esql, u, "42P01").await;
        assert_eq!(exp.message, sel.message, "{esql}");
    }
    for (sql, want) in [
        ("SELECT 1", "GamjaRdbPlan:"),
        ("SELECT name FROM items WHERE id = 1", "PkPoint on items"),
        (
            "UPDATE items SET name = 'nope' WHERE id = 1",
            "Update via PkPoint on items",
        ),
        (
            "DELETE FROM items WHERE id > 1",
            "Delete via PkRange on items",
        ),
        ("WITH q AS (SELECT 1 AS n) SELECT n FROM q", "GamjaRdbPlan:"),
        ("SELECT relname FROM pg_catalog.pg_class", "GamjaRdbPlan:"),
        ("SELECT relname FROM pg_class", "GamjaRdbPlan:"),
        (
            "SELECT table_name FROM information_schema.tables",
            "GamjaRdbPlan:",
        ),
        (
            "INSERT INTO items (id, name) VALUES (99, 'nope')",
            "GamjaRdbPlan:",
        ),
    ] {
        let plan = h.explain(&prod, sql).await;
        assert!(plan.contains(want), "EXPLAIN {sql}: {plan}");
    }
    let cte = "WITH items AS (SELECT 1 AS n) SELECT n FROM items";
    let plan = h.explain(&prod, cte).await;
    assert!(!plan.contains(" on items"), "EXPLAIN {cte}: {plan}");
    assert_eq!(h.engine.current_commit_seq(), seq0);
    assert_eq!(h.rows(&prod, items_sql).await, rows0);

    h.exec(
        &prod,
        "CREATE ROLE app_user WITH LOGIN PASSWORD 'super-secret'",
    )
    .await;
    h.exec(&prod, "GRANT rds_iam TO app_user").await;
    let auth = h
        .engine
        .get_role_auth_info("default", "app_user")
        .await
        .unwrap();
    assert!(
        auth.can_login
            && auth.has_rds_iam
            && auth
                .scram_verifier
                .as_deref()
                .is_some_and(|v| v.starts_with("SCRAM-SHA-256$4096:"))
    );
}
