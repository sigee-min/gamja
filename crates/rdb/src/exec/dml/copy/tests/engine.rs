use super::super::RdbEngine;
use contracts::rdb::{RdbErrorCode, RdbPort, RdbSessionContext, RdbValue};
use std::sync::Arc;

#[tokio::test]
async fn copy_rejects_malformed_delimiter_without_writing_or_emitting() {
    let dir = tempfile::tempdir().unwrap();
    let group =
        volume::device::Group::create_image(dir.path().join("copy-delim.img"), 32 << 20).unwrap();
    let store = Arc::new(volume::Store::new(group, volume::Limits::default()).unwrap());
    let slab = Arc::new(contracts_test_support::MemSlab::default());
    let tbl = Arc::new(table::engine::TableEngine::new(
        Arc::clone(&store),
        Arc::clone(&slab) as Arc<dyn contracts::slab::SlabPort>,
    ));
    let platform = contracts::table::PlatformTableClient::new(
        Arc::clone(&tbl) as Arc<dyn contracts::table::TablePort>,
        tbl as Arc<dyn contracts::table::PlatformTableEnsurePort>,
    );
    let engine = RdbEngine::open(
        Arc::new(crate::SingleStoreRouter::new(store)),
        slab as Arc<dyn contracts::slab::SlabPort>,
        platform,
        None,
        crate::RdbConfig::default(),
    )
    .unwrap();
    let s = RdbSessionContext::default();
    let q = |sql, p| engine.execute_statement_capped(&s, sql, p, None);

    q("CREATE TABLE t (id INT4 PRIMARY KEY, name TEXT)", &[])
        .await
        .unwrap();

    for (sql, payload) in [
        ("COPY t FROM STDIN WITH (FORMAT csv, DELIMITER '')", "1,a\n"),
        ("COPY t FROM STDIN WITH (FORMAT csv, DELIMITER 7)", "2,b\n"),
        (
            "COPY t FROM STDIN WITH (FORMAT csv, DELIMITER '||')",
            "3|c\n",
        ),
        (
            "COPY t FROM STDIN WITH (DELIMITER '', FORMAT text)",
            "4\td\n",
        ),
        (
            "COPY t FROM STDIN WITH (DELIMITER 'n', FORMAT text)",
            "5na\n",
        ),
        (
            "COPY t FROM STDIN WITH (FORMAT text, DELIMITER '\\')",
            "6\\a\n",
        ),
        (
            "COPY t FROM STDIN WITH (FORMAT text, DELIMITER '.')",
            "7.a\n",
        ),
        (
            "COPY t FROM STDIN WITH (FORMAT text, DELIMITER 'N')",
            "8Na\n",
        ),
        (
            "COPY t FROM STDIN WITH (FORMAT text, DELIMITER 't')",
            "9ta\n",
        ),
        (
            "COPY t FROM STDIN WITH (FORMAT text, DELIMITER 'r')",
            "10ra\n",
        ),
        (
            "COPY t FROM STDIN WITH (FORMAT text, DELIMITER E'\\n')",
            "11\na\n",
        ),
        (
            "COPY t FROM STDIN WITH (FORMAT text, DELIMITER E'\\r')",
            "12\ra\n",
        ),
        (
            "COPY t FROM STDIN WITH (FORMAT csv, FORMAT text, HEADER TRUE, HEADER FALSE)",
            "13,a\n",
        ),
    ] {
        assert_eq!(
            engine
                .copy_in(&s, sql, payload.as_bytes())
                .await
                .unwrap_err()
                .code,
            RdbErrorCode::SyntaxError,
            "input: {sql}"
        );
    }
    for lit in ["'N'", r"'\'", "E'\\\\'"] {
        for o in [
            format!("FORMAT csv, DELIMITER {lit}"),
            format!("DELIMITER {lit}, FORMAT csv"),
        ] {
            let sql = format!("COPY t FROM STDIN WITH ({o})");
            let e = engine.copy_in(&s, &sql, b"1N\\N\n").await.unwrap_err();
            assert!(
                e.sqlstate() == "42601" && e.message.contains("invalid CSV COPY delimiter"),
                "{sql}: {}",
                e.message
            );
        }
    }
    for (sql, payload) in [
        ("COPY t FROM STDIN WITH (FORMAT csv)", "1,a\n\"unterminated"),
        ("COPY t FROM STDIN WITH (FORMAT text)", "1\tok\n2\tbad\\x\n"),
    ] {
        assert_eq!(
            engine
                .copy_in(&s, sql, payload.as_bytes())
                .await
                .unwrap_err()
                .code,
            RdbErrorCode::InvalidTextRepresentation,
            "input: {sql}"
        );
    }
    for populated in [false, true] {
        if populated {
            assert_eq!(
                engine
                    .copy_in(&s, "COPY t FROM STDIN WITH (FORMAT csv)", b"1,a\n")
                    .await
                    .unwrap()
                    .rows_affected,
                1
            );
        }
        for (sql, payload, state) in [
            ("COPY t () FROM STDIN", Some(""), "42601"),
            ("COPY t (id, id) FROM STDIN", Some("2,2\n"), "42601"),
            ("COPY t (id, \"id\") FROM STDIN", Some("2,2\n"), "42601"),
            ("COPY t (id, \"ID\") FROM STDIN", Some("2,2\n"), "42703"),
            ("COPY t (id, nope) FROM STDIN", Some("2,x\n"), "42703"),
            ("COPY t () TO STDOUT", None, "42601"),
            ("COPY t () TO STDOUT WITH (HEADER)", None, "42601"),
            ("COPY t (id, id) TO STDOUT", None, "42601"),
            ("COPY t (id, \"id\") TO STDOUT WITH (HEADER)", None, "42601"),
            ("COPY t (id, \"ID\") TO STDOUT WITH (HEADER)", None, "42703"),
            ("COPY t (nope) TO STDOUT", None, "42703"),
        ] {
            let e = match payload {
                Some(p) => engine.copy_in(&s, sql, p.as_bytes()).await.unwrap_err(),
                None => engine.copy_out(&s, sql).await.unwrap_err(),
            };
            assert_eq!(e.sqlstate(), state, "{populated} {sql}");
        }
        let rows = q("SELECT id, name FROM t", &[]).await.unwrap().rows;
        assert_eq!(rows.len(), usize::from(populated));
        assert!(
            rows.iter()
                .all(|r| r.values == [RdbValue::Int4(1), RdbValue::Text("a".into())])
        );
    }
    for sql in [
        "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER '')",
        "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER 'N')",
        "COPY t TO STDOUT WITH (DELIMITER 'N', FORMAT csv)",
        "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER '\\')",
        "COPY t TO STDOUT WITH (DELIMITER '\\', FORMAT csv)",
        "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER E'\\\\')",
        "COPY t TO STDOUT WITH (DELIMITER E'\\\\', FORMAT csv)",
        "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER 7)",
        "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER '||')",
        "COPY t TO STDOUT WITH (DELIMITER '||', FORMAT text)",
        "COPY t TO STDOUT WITH (DELIMITER 'n', FORMAT text)",
        "COPY t TO STDOUT WITH (FORMAT text, DELIMITER '\\')",
        "COPY t TO STDOUT WITH (FORMAT text, DELIMITER '.')",
        "COPY t TO STDOUT WITH (FORMAT text, DELIMITER 'N')",
        "COPY t TO STDOUT WITH (FORMAT text, DELIMITER 't')",
        "COPY t TO STDOUT WITH (FORMAT text, DELIMITER 'r')",
        "COPY t TO STDOUT WITH (FORMAT text, DELIMITER E'\\n')",
        "COPY t TO STDOUT WITH (FORMAT text, DELIMITER E'\\r')",
        "COPY t TO STDOUT WITH (CSV, FORMAT text)",
        "COPY t TO STDOUT WITH (FORMAT csv,)",
    ] {
        let e = engine.copy_out(&s, sql).await.unwrap_err();
        assert!(
            e.sqlstate() == "42601" && e.message.contains("COPY"),
            "{sql}: {}",
            e.message
        );
    }
    for (sql, exp) in [
        (
            "COPY t TO STDOUT WITH (FORMAT csv, DELIMITER '|')",
            &b"1|a\n"[..],
        ),
        (
            "COPY t (name, id) TO STDOUT WITH (HEADER)",
            b"name\tid\na\t1\n",
        ),
        (
            "COPY t (name, id) TO STDOUT WITH (FORMAT csv, HEADER)",
            b"name,id\na,1\n",
        ),
    ] {
        let ok = engine.copy_out(&s, sql).await.unwrap();
        assert_eq!((ok.rows_exported, ok.payload.as_slice()), (1, exp), "{sql}");
    }

    // Text COPY OUT -> COPY IN preserves markers, escapes, multibyte delimiter, and empty strings.
    let vals = [
        RdbValue::Null,
        RdbValue::Text("\\N".into()),
        RdbValue::Text("\\.".into()),
        RdbValue::Text(String::new()),
        RdbValue::Text("a\tb\nc\rd\\e§f".into()),
    ];
    q("DELETE FROM t", &[]).await.unwrap();
    q(
        "INSERT INTO t VALUES (0,$1),(1,$2),(2,$3),(3,$4),(4,$5)",
        &vals,
    )
    .await
    .unwrap();
    let copy_out = "COPY t TO STDOUT WITH (HEADER, DELIMITER '§')";
    let copy_in = "COPY t FROM STDIN WITH (HEADER, DELIMITER '§')";
    let p = engine.copy_out(&s, copy_out).await.unwrap().payload;
    assert_eq!(
        std::str::from_utf8(&p).unwrap(),
        "id§name\n0§\\N\n1§\\\\N\n2§\\\\.\n3§\n4§a\\tb\\nc\\rd\\\\e\\§f\n"
    );
    q("DELETE FROM t", &[]).await.unwrap();
    let n = engine.copy_in(&s, copy_in, &p).await.unwrap().rows_affected;
    let got = q("SELECT id, name FROM t ORDER BY id", &[]).await.unwrap();
    let got_vals: Vec<_> = got.rows.iter().map(|r| &r.values[1]).collect();
    assert_eq!((n, got_vals), (5, vals.iter().collect()));

    // One-column CSV COPY FROM stops at an unquoted end marker with the exact prefix count.
    q("CREATE TABLE c1 (v TEXT)", &[]).await.unwrap();
    let csv_in = "COPY c1 FROM STDIN WITH (FORMAT csv)";
    for (p, exp) in [
        (b"1\n\\.\n2\n".as_slice(), &["1"][..]),
        (b"1\r\n\\.\r\n\"unterminated".as_slice(), &["1"]),
        (
            b"\"\\.\"\n\"a\n\\.\nb\"\n\\.".as_slice(),
            &["\\.", "a\n\\.\nb"],
        ),
    ] {
        q("DELETE FROM c1", &[]).await.unwrap();
        let n = engine.copy_in(&s, csv_in, p).await.unwrap().rows_affected;
        let got = q("SELECT v FROM c1 ORDER BY v", &[]).await.unwrap();
        let vals: Vec<_> = got.rows.iter().map(|r| &r.values[0]).collect();
        let exp: Vec<_> = exp.iter().map(|&v| RdbValue::Text(v.into())).collect();
        assert_eq!((n, vals), (exp.len() as u64, exp.iter().collect()));
    }
    // Safe CSV delimiters round-trip NULL, literal \N, and "" with HEADER.
    let cv = [vals[0].clone(), vals[1].clone(), vals[3].clone()];
    let c1e = [cv[2].clone(), cv[1].clone(), cv[0].clone()];
    for d in [',', 'n', '§'] {
        let o = format!("WITH (FORMAT csv, HEADER, DELIMITER '{d}')");
        let h = if d == 'n' { "\"name\"" } else { "name" };
        let tw = format!("id{d}{h}\n0{d}\\N\n1{d}\"\\N\"\n2{d}\"\"\n");
        for (t, w, e) in [
            ("t", tw.as_str(), &cv),
            ("c1", "v\n\\N\n\"\\N\"\n\"\"\n", &c1e),
        ] {
            let (del, ins, sel) = match t {
                "t" => (
                    "DELETE FROM t",
                    "INSERT INTO t VALUES (0,$1),(1,$2),(2,$3)",
                    "SELECT name FROM t ORDER BY id",
                ),
                _ => (
                    "DELETE FROM c1",
                    "INSERT INTO c1 VALUES ($1),($2),($3)",
                    "SELECT v FROM c1 ORDER BY v",
                ),
            };
            let (os, is) = (
                format!("COPY {t} TO STDOUT {o}"),
                format!("COPY {t} FROM STDIN {o}"),
            );
            q(del, &[]).await.unwrap();
            q(ins, &cv).await.unwrap();
            let p = engine.copy_out(&s, &os).await.unwrap().payload;
            assert_eq!(p, w.as_bytes(), "{t} {d:?}");
            q(del, &[]).await.unwrap();
            let n = engine.copy_in(&s, &is, &p).await.unwrap().rows_affected;
            let got: Vec<_> = q(sel, &[])
                .await
                .unwrap()
                .rows
                .into_iter()
                .map(|r| r.values[0].clone())
                .collect();
            assert_eq!((n, got.as_slice()), (3, e.as_slice()), "{t} {d:?}");
        }
    }
}
