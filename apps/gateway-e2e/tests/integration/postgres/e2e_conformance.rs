//! End-to-end conformance suite for `gamja-gw-rdb`:
//! 1. `:5432` PostgreSQL v3 `SCRAM-SHA-256` & TLS + AWS `rds-db:connect` (`ASIA...` STS + `AKIA...`)
//! 2. Simple & Extended Query (`$1, $2`), `pg_catalog` / `information_schema`, interactive MVCC
//!    (`BEGIN`/`SAVEPOINT`/`ROLLBACK TO`/`COMMIT`), `pgvector` (`vector(3)` + `<->`/`<=>` + `USING hnsw`),
//!    `aws_sqs.send_message(...)` outbox, `0ms` COW SQL branching + `AS OF SYSTEM TIME`, and `COPY IN/OUT`
//! 3. `:8086` AWS RDS Data API (`RDSDataService`) SigV4 `"rds-data"` transactions, batch, JSON formatting, and IAM Authz
//! 4. Config & environment validation
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common;

use bytes::{BufMut, BytesMut};
use common::{
    DataApiClient, LiveRdbStack, PgTestClient, generate_rds_auth_token, mint_akia_key,
    mint_asia_sts_creds, send_rds_data_request,
};
use contracts::sqs::{CreateQueueReq, ReceiveMessageReq};
use gamja_gateway::rdb::pgwire::sql_util::{CopyDirection, classify_copy};
use pki::now_secs;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use serde_json::json;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

#[tokio::test]
async fn pgwire_auth_extended_mvcc_pgvector_outbox_branch_and_copy() {
    let stack = LiveRdbStack::start().await;
    let pg_addr = stack.gw.pg_addr();
    let connect_tls = async |user: &str, pw: Option<&str>| {
        PgTestClient::connect_tls(
            pg_addr,
            &stack.ca_pem,
            &stack.edge_cert_pem,
            &stack.edge_key_pem,
            user,
            "postgres",
            pw,
        )
        .await
    };

    // 0. Plaintext startup & passwordless loopback fail closed; SCRAM-SHA-256 + RDS IAM Auth.
    assert_eq!(
        PgTestClient::connect_plain(pg_addr, "postgres", "postgres", None)
            .await
            .err()
            .expect("plaintext startup must fail closed in edge_mtls mode")
            .0,
        "28000"
    );
    assert_eq!(
        connect_tls("postgres", None)
            .await
            .err()
            .expect("passwordless loopback postgres login must fail closed")
            .0,
        "28P01"
    );

    let mut client = stack.connect_postgres_iam("postgres").await;
    client
        .query_ok(
            "CREATE ROLE scram_user WITH LOGIN PASSWORD 'super-secret-pw'; \
             CREATE ROLE iam_user WITH LOGIN; \
             GRANT rds_iam TO iam_user;",
        )
        .await;
    let mut scram_ok = connect_tls("scram_user", Some("super-secret-pw"))
        .await
        .expect("SCRAM-SHA-256 valid login");
    assert_eq!(
        scram_ok.query_ok("SELECT 42 AS answer").await.rows,
        vec![vec![Some("42".into())]]
    );
    assert_eq!(
        connect_tls("scram_user", Some("wrong-pw"))
            .await
            .err()
            .expect("wrong SCRAM password must fail")
            .0,
        "28P01"
    );

    let authority = stack.authority();
    let allow_connect_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"rds-db:connect","Resource":"arn:aws:rds-db:us-east-1:root:dbuser:default/iam_user"}]}"#;
    let (akia, akia_secret) = mint_akia_key(&authority, "rds-iam-akia", allow_connect_policy).await;
    let host_port = format!("127.0.0.1:{}", pg_addr.port());
    let now = now_secs();
    let akia_tok = generate_rds_auth_token(
        &host_port,
        "us-east-1",
        "iam_user",
        &akia,
        &akia_secret,
        None,
        now,
        900,
    );
    let mut iam_akia = connect_tls("iam_user", Some(&akia_tok))
        .await
        .expect("AKIA rds-db:connect over TLS must succeed");
    assert_eq!(
        iam_akia.query_ok("SELECT 7 AS lucky").await.rows,
        vec![vec![Some("7".into())]]
    );

    let gamja_connect_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"rds-db:connect","Resource":"arn:gamja:rds-db:us-east-1:000000000000:dbuser:default/iam_user"}]}"#;
    let (asia, asia_secret, asia_session_tok) =
        mint_asia_sts_creds(&authority, "rds-iam-sts-role", gamja_connect_policy).await;
    stack.sync_gw_authz();
    let asia_tok = generate_rds_auth_token(
        &host_port,
        "us-east-1",
        "iam_user",
        &asia,
        &asia_secret,
        Some(&asia_session_tok),
        now,
        600,
    );
    let mut iam_asia = connect_tls("iam_user", Some(&asia_tok))
        .await
        .expect("ASIA STS rds-db:connect over TLS must succeed");
    assert_eq!(
        iam_asia.query_ok("SELECT 'sts-ok'").await.rows,
        vec![vec![Some("sts-ok".into())]]
    );

    let mut tampered = akia_tok.clone();
    tampered.pop();
    tampered.push(if akia_tok.ends_with('a') { 'b' } else { 'a' });
    let deny_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#;
    let (denied_ak, denied_sk) = mint_akia_key(&authority, "rds-iam-denied", deny_policy).await;
    for (tok, want) in [
        (
            generate_rds_auth_token(
                &host_port,
                "us-east-1",
                "iam_user",
                &akia,
                &akia_secret,
                None,
                now,
                901,
            ),
            "28P01",
        ),
        (
            generate_rds_auth_token(
                &host_port,
                "us-east-1",
                "iam_user",
                &akia,
                &akia_secret,
                None,
                now.saturating_sub(1200),
                300,
            ),
            "28P01",
        ),
        (
            generate_rds_auth_token(
                &host_port,
                "us-east-1",
                "other_user",
                &akia,
                &akia_secret,
                None,
                now,
                300,
            ),
            "28P01",
        ),
        (tampered, "28P01"),
        (
            generate_rds_auth_token(
                &host_port,
                "us-east-1",
                "iam_user",
                &denied_ak,
                &denied_sk,
                None,
                now,
                300,
            ),
            "28000",
        ),
    ] {
        assert_eq!(
            connect_tls("iam_user", Some(&tok)).await.err().unwrap().0,
            want
        );
    }

    // 1. Create database, extensions, table, and pgvector HNSW index.
    client
        .query_ok("CREATE DATABASE prod; CREATE EXTENSION IF NOT EXISTS vector; CREATE EXTENSION IF NOT EXISTS aws_sqs;")
        .await;
    let mut prod = stack.connect_postgres_iam("prod").await;
    prod.query_ok("CREATE TABLE items (id INT PRIMARY KEY, label TEXT NOT NULL, emb vector(3)); CREATE INDEX items_emb_hnsw ON items USING hnsw (emb vector_l2_ops);")
        .await;

    // 2. pg_catalog & information_schema introspection.
    assert_eq!(
        prod.query_ok("SELECT relname FROM pg_catalog.pg_class WHERE relname = 'items'")
            .await
            .rows,
        vec![vec![Some("items".into())]]
    );
    assert_eq!(
        prod.query_ok(
            "SELECT table_name FROM information_schema.tables WHERE table_name = 'items'"
        )
        .await
        .rows,
        vec![vec![Some("items".into())]]
    );
    assert!(
        prod.query_ok(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'items'"
        )
        .await
        .rows
        .len()
            >= 3
    );

    // 3. Extended Query (Parse/Bind/Describe/Execute/Sync) with $1, $2 parameters + binary int4!
    let id1 = 1i32.to_be_bytes();
    assert!(
        prod.extended_query(
            "INSERT INTO items (id, label, emb) VALUES ($1, $2, '[1.0, 0.0, 0.0]'::vector(3))",
            &[23, 25],
            &[Some(&id1), Some(b"alpha")],
            &[1, 0],
            &[0]
        )
        .await
        .error_sqlstate
        .is_none()
    );
    let ext_sel = prod
        .extended_query(
            "SELECT id, label FROM items WHERE id = $1",
            &[23],
            &[Some(b"1")],
            &[0],
            &[0],
        )
        .await;
    assert_eq!(
        (ext_sel.error_sqlstate, ext_sel.rows),
        (None, vec![vec![Some("1".into()), Some("alpha".into())]])
    );

    // 4. Interactive MVCC (BEGIN / SAVEPOINT / ROLLBACK TO / COMMIT) + aws_sqs outbox!
    let sqs = stack.sqs_client();
    let q = sqs
        .create_queue(&CreateQueueReq {
            queue_name: "pgwire-outbox-q".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(prod.query_ok("BEGIN").await.tx_status, b'T');
    for sql in [
        "INSERT INTO items (id, label, emb) VALUES (2, 'beta', '[0.0, 1.0, 0.0]'::vector(3))".to_owned(),
        "SAVEPOINT sp1".to_owned(),
        "INSERT INTO items (id, label, emb) VALUES (99, 'rolled-back', '[0.0, 0.0, 1.0]'::vector(3))".to_owned(),
        "ROLLBACK TO SAVEPOINT sp1".to_owned(),
        format!("SELECT aws_sqs.send_message('{}', 'pgwire-tx-event')", q.queue_url),
    ] {
        prod.query_ok(&sql).await;
    }
    assert_eq!(prod.query_ok("COMMIT").await.tx_status, b'I');

    let recv = sqs
        .receive_message(&ReceiveMessageReq {
            queue_url: q.queue_url.clone(),
            max_number_of_messages: Some(5),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        (recv.messages.len(), recv.messages[0].body.as_str()),
        (1, "pgwire-tx-event")
    );
    assert_eq!(
        prod.query_ok("SELECT id, label FROM items ORDER BY id ASC")
            .await
            .rows,
        vec![
            vec![Some("1".into()), Some("alpha".into())],
            vec![Some("2".into()), Some("beta".into())]
        ]
    );

    // 5. pgvector `<->` (L2) and `<=>` (cosine) nearest-neighbor ordering.
    let nn = prod.query_ok("SELECT id, emb <-> '[0.9, 0.1, 0.0]'::vector(3) AS l2, emb <=> '[0.9, 0.1, 0.0]'::vector(3) AS cos FROM items ORDER BY emb <-> '[0.9, 0.1, 0.0]'::vector(3) ASC LIMIT 1").await;
    assert_eq!(nn.rows[0][0], Some("1".into()));

    // 6. 0ms COW SQL branching (`CREATE DATABASE pr_123 TEMPLATE prod`) + AS OF SYSTEM TIME!
    prod.query_ok("CREATE DATABASE pr_123 TEMPLATE prod").await;
    let mut pr_branch = stack.connect_postgres_iam("pr_123").await;
    pr_branch.query_ok("INSERT INTO items (id, label, emb) VALUES (3, 'branch-only', '[0.0, 0.0, 1.0]'::vector(3))").await;
    assert_eq!(
        pr_branch
            .query_ok("SELECT id FROM items ORDER BY id ASC")
            .await
            .rows
            .len(),
        3
    );
    assert_eq!(
        prod.query_ok("SELECT id FROM items ORDER BY id ASC")
            .await
            .rows
            .len(),
        2
    );
    prod.query_ok("SELECT id FROM items AS OF SYSTEM TIME 1000000")
        .await;

    // 7. COPY IN / COPY OUT full PostgreSQL wire round-trip.
    let copy_in = prod
        .copy_in(
            "COPY items (id, label) FROM STDIN",
            b"10\tgamma\n11\tdelta\n\\.\n",
        )
        .await;
    assert_eq!(
        (copy_in.error_sqlstate, copy_in.tags),
        (None, vec!["COPY 2".to_owned()])
    );
    let (copy_out_bytes, copy_out_resp) = prod.copy_out("COPY items (id, label) TO STDOUT").await;
    assert_eq!(
        (copy_out_resp.error_sqlstate, copy_out_resp.tags),
        (None, vec!["COPY 4".to_owned()])
    );
    let exported = String::from_utf8(copy_out_bytes).unwrap();
    assert!(exported.contains("10\tgamma\n") && exported.contains("11\tdelta\n"));

    // 8. COPY HEADER on import and projected export (empty, header-only, TRUE/bare/FALSE/omitted).
    prod.query_ok("CREATE TABLE copy_hdr (a TEXT, b TEXT)")
        .await;
    for (opts, want) in [
        ("WITH (FORMAT csv, HEADER TRUE)", "b,a\n"),
        ("WITH (FORMAT csv, HEADER)", "b,a\n"),
        ("WITH (FORMAT csv, HEADER FALSE)", ""),
        ("WITH (FORMAT csv)", ""),
    ] {
        let (bytes, resp) = prod
            .copy_out(&format!("COPY copy_hdr (b, a) TO STDOUT {opts}"))
            .await;
        assert_eq!(
            (
                resp.error_sqlstate,
                resp.tags,
                String::from_utf8(bytes).unwrap()
            ),
            (None, vec!["COPY 0".to_owned()], want.to_owned()),
            "empty export with {opts}"
        );
    }
    for (opts, payload) in [
        ("WITH (FORMAT csv, HEADER TRUE)", b"a,b\n".as_slice()),
        ("WITH (FORMAT csv, HEADER)", b"a,b\n\\.\n".as_slice()),
    ] {
        let resp = prod
            .copy_in(&format!("COPY copy_hdr FROM STDIN {opts}"), payload)
            .await;
        assert_eq!(
            (resp.error_sqlstate, resp.tags),
            (None, vec!["COPY 0".to_owned()]),
            "header-only import with {opts}"
        );
    }
    assert!(
        prod.query_ok("SELECT a, b FROM copy_hdr")
            .await
            .rows
            .is_empty()
    );
    let hdr_in = prod
        .copy_in(
            "COPY copy_hdr FROM STDIN WITH (FORMAT csv, HEADER TRUE)",
            b"a,b\nx,y\n",
        )
        .await;
    assert_eq!(
        (hdr_in.error_sqlstate, hdr_in.tags),
        (None, vec!["COPY 1".to_owned()])
    );
    assert_eq!(
        prod.query_ok("SELECT a, b FROM copy_hdr").await.rows,
        vec![vec![Some("x".into()), Some("y".into())]]
    );
    for (opts, want) in [
        ("WITH (FORMAT csv, HEADER TRUE)", "b,a\ny,x\n"),
        ("WITH (FORMAT csv, HEADER)", "b,a\ny,x\n"),
        ("WITH (FORMAT csv, HEADER FALSE)", "y,x\n"),
        ("WITH (FORMAT csv)", "y,x\n"),
        ("WITH (DELIMITER '|', HEADER)", "b|a\ny|x\n"),
    ] {
        let (bytes, resp) = prod
            .copy_out(&format!("COPY copy_hdr (b, a) TO STDOUT {opts}"))
            .await;
        assert_eq!(
            (
                resp.error_sqlstate,
                resp.tags,
                String::from_utf8(bytes).unwrap()
            ),
            (None, vec!["COPY 1".to_owned()], want.to_owned()),
            "projected export with {opts}"
        );
    }
    let bare_in = prod
        .copy_in(
            "COPY copy_hdr (b, a) FROM STDIN WITH (FORMAT csv, HEADER)",
            b"b,a\n\\N,z\n",
        )
        .await;
    let false_in = prod
        .copy_in(
            "COPY copy_hdr FROM STDIN WITH (FORMAT csv, HEADER FALSE)",
            b"h1,h2\n",
        )
        .await;
    assert_eq!(
        (
            bare_in.error_sqlstate,
            bare_in.tags,
            false_in.error_sqlstate,
            false_in.tags
        ),
        (
            None,
            vec!["COPY 1".to_owned()],
            None,
            vec!["COPY 1".to_owned()]
        )
    );
    assert_eq!(
        prod.query_ok("SELECT a, b FROM copy_hdr ORDER BY a ASC")
            .await
            .rows,
        vec![
            vec![Some("h1".into()), Some("h2".into())],
            vec![Some("x".into()), Some("y".into())],
            vec![Some("z".into()), None],
        ]
    );

    // 9. COPY CSV quoting, record boundaries, delimiter order, text control, and malformed input.
    prod.query_ok("CREATE TABLE copy_csv (a TEXT, b TEXT)")
        .await;
    prod.query_ok(
        "INSERT INTO copy_csv VALUES ('x,y', 'z'), ('x', 'y,z'), ('a\"b', E'l1\\nl2'), ('\\N', NULL)",
    )
    .await;
    let (csv_bytes, csv_resp) = prod
        .copy_out("COPY copy_csv (b, a) TO STDOUT WITH (FORMAT csv, HEADER TRUE)")
        .await;
    assert_eq!(
        (csv_resp.error_sqlstate, csv_resp.tags),
        (None, vec!["COPY 4".to_owned()])
    );
    let csv_text = String::from_utf8(csv_bytes).unwrap();
    assert_eq!(csv_text.matches("b,a\n").count(), 1);
    assert!(csv_text.starts_with("b,a\n"), "csv header: {csv_text:?}");
    assert!(csv_text.contains("z,\"x,y\"\n"), "csv row 1: {csv_text:?}");
    assert!(csv_text.contains("\"y,z\",x\n"), "csv row 2: {csv_text:?}");
    assert!(
        csv_text.contains("\"l1\nl2\",\"a\"\"b\"\n"),
        "csv row 3: {csv_text:?}"
    );
    assert!(
        csv_text.contains("\\N,\"\\N\"\n"),
        "csv row 4: {csv_text:?}"
    );

    prod.query_ok("CREATE TABLE copy_csv_rt (a TEXT, b TEXT)")
        .await;
    let rt_in = prod
        .copy_in(
            "COPY copy_csv_rt (b, a) FROM STDIN WITH (FORMAT csv, HEADER TRUE)",
            csv_text.as_bytes(),
        )
        .await;
    assert_eq!(
        (rt_in.error_sqlstate, rt_in.tags),
        (None, vec!["COPY 4".to_owned()])
    );
    assert_eq!(
        prod.query_ok("SELECT a, b FROM copy_csv_rt ORDER BY a ASC")
            .await
            .rows,
        vec![
            vec![Some("\\N".into()), None],
            vec![Some("a\"b".into()), Some("l1\nl2".into())],
            vec![Some("x".into()), Some("y,z".into())],
            vec![Some("x,y".into()), Some("z".into())],
        ]
    );

    let bad_csv = prod
        .copy_in(
            "COPY copy_csv_rt (a, b) FROM STDIN WITH (FORMAT csv, HEADER TRUE)",
            b"a,b\n\"unterminated,z\n",
        )
        .await;
    assert_eq!(bad_csv.error_sqlstate.as_deref(), Some("22P02"));
    assert_eq!(
        prod.query_ok("SELECT a, b FROM copy_csv_rt")
            .await
            .rows
            .len(),
        4
    );

    let hdr_nl = prod
        .copy_in(
            "COPY copy_hdr FROM STDIN WITH (FORMAT csv, HEADER TRUE)",
            b"\"a\nb\",c\n",
        )
        .await;
    assert_eq!(
        (hdr_nl.error_sqlstate, hdr_nl.tags),
        (None, vec!["COPY 0".to_owned()])
    );

    for opts in [
        "WITH (DELIMITER '|', FORMAT csv, HEADER TRUE)",
        "WITH (FORMAT csv, DELIMITER '|', HEADER TRUE)",
    ] {
        let (bytes, resp) = prod
            .copy_out(&format!("COPY copy_csv (a, b) TO STDOUT {opts}"))
            .await;
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(
            (resp.error_sqlstate, resp.tags),
            (None, vec!["COPY 4".to_owned()]),
            "{opts}"
        );
        assert!(text.starts_with("a|b\n"), "{opts}: {text:?}");
        assert!(text.contains("x,y|z\n"), "{opts}: {text:?}");
        assert!(text.contains("\"a\"\"b\"|\"l1\nl2\"\n"), "{opts}: {text:?}");
    }
    let (text_bytes, text_resp) = prod
        .copy_out("COPY copy_csv (a, b) TO STDOUT WITH (FORMAT text, DELIMITER ',')")
        .await;
    let text_out = String::from_utf8(text_bytes).unwrap();
    assert_eq!(
        (text_resp.error_sqlstate, text_resp.tags),
        (None, vec!["COPY 4".to_owned()])
    );
    assert_eq!(text_out.matches("x,y,z\n").count(), 2, "{text_out:?}");
    assert!(
        !text_out.contains("\"x,y\""),
        "text mode must not quote: {text_out:?}"
    );
    assert!(
        text_out.contains("\\N,\\N\n"),
        "text mode must keep raw \\N: {text_out:?}"
    );

    // 10. Lexical COPY routing across simple and extended portal dispatch with bounded timeouts.
    let copy_cases: &[(&str, Option<CopyDirection>)] = &[
        // Three base failures from #3113:
        ("COPY t TO\nSTDOUT", Some(CopyDirection::ToStdout)),
        ("COPY t FROM  STDIN", Some(CopyDirection::FromStdin)),
        (
            "COPY \"x FROM STDIN\" TO STDOUT",
            Some(CopyDirection::ToStdout),
        ),
        // Whitespace and options:
        ("COPY t FROM STDIN", Some(CopyDirection::FromStdin)),
        ("COPY t TO STDOUT", Some(CopyDirection::ToStdout)),
        ("COPY\r\nt\tTO\r\nSTDOUT", Some(CopyDirection::ToStdout)),
        (
            "  copy  public.t ( a , b )  from\tstdin  ",
            Some(CopyDirection::FromStdin),
        ),
        (
            "COPY t FROM STDIN\nWITH (FORMAT csv)",
            Some(CopyDirection::FromStdin),
        ),
        (
            "COPY t FROM STDIN (FORMAT csv)",
            Some(CopyDirection::FromStdin),
        ),
        (
            "COPY t FROM STDIN DELIMITER ','",
            Some(CopyDirection::FromStdin),
        ),
        ("COPY t FROM STDIN;", Some(CopyDirection::FromStdin)),
        ("COPY t FROM STDIN;;", Some(CopyDirection::FromStdin)),
        (
            "COPY t FROM STDIN WITH (FORMAT bogus)",
            Some(CopyDirection::FromStdin),
        ),
        (
            "COPY t TO STDOUT WITH (FORMAT bogus)",
            Some(CopyDirection::ToStdout),
        ),
        (
            "COPY t FROM STDIN WITH (DELIMITER ';')",
            Some(CopyDirection::FromStdin),
        ),
        (
            "COPY t FROM STDIN WITH (DELIMITER E'\\'')",
            Some(CopyDirection::FromStdin),
        ),
        (
            "COPY t FROM STDIN WITH (DELIMITER $tag$;$tag$)",
            Some(CopyDirection::FromStdin),
        ),
        (
            "COPY t TO STDOUT WITH (DELIMITER ' FROM STDIN')",
            Some(CopyDirection::ToStdout),
        ),
        // Quoted identifiers:
        (
            "COPY \"x TO STDOUT\" FROM STDIN",
            Some(CopyDirection::FromStdin),
        ),
        (
            "COPY \"from stdin\".\"to stdout\" (\"FROM STDIN\", \"TO STDOUT\") TO STDOUT",
            Some(CopyDirection::ToStdout),
        ),
        (
            "COPY \"a\"\"b FROM STDIN\" TO STDOUT",
            Some(CopyDirection::ToStdout),
        ),
        ("COPY \"FROM\" TO STDOUT", Some(CopyDirection::ToStdout)),
        ("COPY t (\"FROM\") TO STDOUT", Some(CopyDirection::ToStdout)),
        ("COPY \"COPY\" TO STDOUT", Some(CopyDirection::ToStdout)),
        ("\"COPY\" t TO STDOUT", None),
        ("COPY t FROM \"STDIN\"", None),
        ("COPY t TO \"STDOUT\"", None),
        // Comments:
        (
            "-- leading\nCOPY t TO STDOUT",
            Some(CopyDirection::ToStdout),
        ),
        (
            "/* FROM STDIN */ COPY t TO STDOUT",
            Some(CopyDirection::ToStdout),
        ),
        (
            "/* outer /* nested */ */ COPY /* c1 */ t /* c2 */ TO /* FROM STDIN */ STDOUT",
            Some(CopyDirection::ToStdout),
        ),
        (
            "COPY t -- FROM STDIN\nTO STDOUT",
            Some(CopyDirection::ToStdout),
        ),
        (
            "COPY/*c*/t/*c*/TO/*c*/STDOUT",
            Some(CopyDirection::ToStdout),
        ),
        (
            "COPY t FROM /* TO STDOUT */ STDIN WITH (FORMAT csv, HEADER TRUE); /* tail */",
            Some(CopyDirection::FromStdin),
        ),
        // Malformed and non-COPY controls:
        ("COPY", None),
        ("COPY t", None),
        ("COPY t FROM", None),
        ("COPY t TO", None),
        ("COPY t FROM STDOUT", None),
        ("COPY t TO STDIN", None),
        ("COPY t FROM '/tmp/x'", None),
        ("COPY t TO 'STDOUT'", None),
        ("COPY t FROM 'x' WITH (DELIMITER ' FROM STDIN')", None),
        ("COPY t (a, b FROM STDIN", None),
        ("COPY t (a,) FROM STDIN", None),
        ("COPY t (a b) FROM STDIN", None),
        ("COPY a.b.c FROM STDIN", None),
        ("COPY a. FROM STDIN", None),
        ("COPY .a FROM STDIN", None),
        ("COPY (SELECT 1) TO STDOUT", None),
        ("COPY t FROM STDIN garbage", None),
        ("COPY t FROM STDIN; SELECT 1", None),
        ("COPY t FROM STDIN WITH (FORMAT csv); SELECT 1", None),
        ("COPY t FROM STDIN WITH (unclosed", None),
        ("COPY t FROM STDIN WITH (FORMAT csv) extra", None),
        ("COPY t /* unclosed", None),
        ("COPY \"unterminated FROM STDIN", None),
        ("COPY t FROM STDIN WITH (DELIMITER E'\\'", None),
        ("COPY t FROM STDIN WITH (DELIMITER $$ FROM STDIN", None),
        ("SELECT 'COPY t FROM STDIN'", None),
        ("SELECT \"COPY t TO STDOUT\"", None),
        ("/* COPY t FROM STDIN */ SELECT 1", None),
        ("COPY_TABLE t FROM STDIN", None),
        ("EXPLAIN COPY t TO STDOUT", None),
    ];
    let mismatches: Vec<String> = copy_cases
        .iter()
        .filter_map(|&(sql, want)| {
            let got = classify_copy(sql);
            (got != want).then(|| format!("{sql:?}: got {got:?}, want {want:?}"))
        })
        .collect();
    assert!(
        mismatches.is_empty(),
        "classify_copy mismatches:\n{}",
        mismatches.join("\n")
    );

    let mut copy_wire = CopyWireClient::connect_tls_iam(
        pg_addr,
        &stack.ca_pem,
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        "iam_user",
        "postgres",
        &akia_tok,
    )
    .await;
    copy_wire
        .expect_no_copy(false, "CREATE TABLE \"x FROM STDIN\" (id INT, label TEXT)")
        .await;
    for (extended, mode) in [(false, "simple"), (true, "portal")] {
        let import_sql = format!(
            "COPY \"x FROM STDIN\" (id, label) FROM  STDIN{}",
            if extended { ";" } else { "" }
        );
        let payload: &[u8] = if extended {
            b"2\tbeta\n"
        } else {
            b"1\talpha\n"
        };
        let import_tags = copy_wire.copy_in(extended, &import_sql, payload).await;
        assert_eq!(import_tags, vec!["COPY 1".to_owned()], "{mode} import tag");
        let want_rows = if extended { "2" } else { "1" };
        let want_payload = if extended {
            "1\talpha\n2\tbeta\n"
        } else {
            "1\talpha\n"
        };
        for export_sql in [
            "COPY \"x FROM STDIN\" (id, label) TO STDOUT",
            "COPY \"x FROM STDIN\" (id, label) TO\nSTDOUT",
            "/* FROM STDIN */ COPY \"x FROM STDIN\" /* c */ (id, label) TO -- FROM STDIN\nSTDOUT",
        ] {
            let (out, tags) = copy_wire.copy_out(extended, export_sql).await;
            assert_eq!(
                (tags, String::from_utf8(out).unwrap()),
                (vec![format!("COPY {want_rows}")], want_payload.to_owned()),
                "{mode} export for {export_sql:?}"
            );
        }
        let (csv_out, csv_tags) = copy_wire
            .copy_out(
                extended,
                "COPY \"x FROM STDIN\" (id, label) TO STDOUT WITH (FORMAT csv, HEADER TRUE)",
            )
            .await;
        assert_eq!(
            (csv_tags, String::from_utf8(csv_out).unwrap()),
            (
                vec![format!("COPY {want_rows}")],
                format!("id,label\n{}", want_payload.replace('\t', ","))
            ),
            "{mode} csv export"
        );
        // Backend validation error must still route through copy_out, not execute_statement.
        let (err_code, err_msg, _) = copy_wire
            .expect_no_copy(
                extended,
                "COPY \"x FROM STDIN\" TO STDOUT WITH (FORMAT bogus)",
            )
            .await;
        assert_eq!(err_code.as_deref(), Some("0A000"), "{mode}: {err_msg:?}");
        assert!(
            err_msg
                .as_deref()
                .is_some_and(|m| m.contains("unsupported COPY format 'bogus'")),
            "{mode}: {err_msg:?}"
        );
        // Malformed and non-COPY controls must never initiate CopyInResponse or CopyOutResponse.
        for (bad_sql, want_code, want_rows) in [
            ("COPY \"x FROM STDIN\" FROM STDOUT", Some("42601"), 0),
            ("COPY \"x FROM STDIN\" FROM STDIN garbage", Some("42601"), 0),
            ("SELECT 'COPY t FROM STDIN'", None, 1),
        ] {
            let (code, _, rows) = copy_wire.expect_no_copy(extended, bad_sql).await;
            assert_eq!(
                (code.as_deref(), rows),
                (want_code, want_rows),
                "{mode}: {bad_sql:?}"
            );
        }
        if extended {
            // Simple query splits on `;` before dispatch, whereas extended portal executes raw SQL.
            let (code, _, rows) = copy_wire
                .expect_no_copy(true, "COPY \"x FROM STDIN\" FROM STDIN; SELECT 1")
                .await;
            assert_eq!((code.as_deref(), rows), (Some("42601"), 0));
        }
        let (follow_err, _, follow_rows) = copy_wire
            .expect_no_copy(
                extended,
                "SELECT id, label FROM \"x FROM STDIN\" ORDER BY id ASC",
            )
            .await;
        assert_eq!(follow_err, None, "{mode} follow-up query");
        assert_eq!(follow_rows, want_rows.parse::<usize>().unwrap());
    }
    copy_wire.terminate().await;

    // Unqualified REFERENCES resolve against active pgwire search_path.
    for sql in [
        "CREATE SCHEMA tenant",
        "CREATE TABLE public.p_sp (id INT PRIMARY KEY)",
        "INSERT INTO public.p_sp VALUES (1)",
        "CREATE TABLE tenant.p_sp (id INT PRIMARY KEY)",
        "INSERT INTO tenant.p_sp VALUES (2)",
        "SET search_path TO tenant",
        "CREATE TABLE c_sp (id INT PRIMARY KEY, pid INT REFERENCES p_sp(id))",
        "INSERT INTO c_sp VALUES (10, 2)",
    ] {
        let r = prod.simple_query(sql).await;
        assert_eq!(r.error_sqlstate, None, "unexpected error for {sql}: {r:?}");
    }
    assert_eq!(
        prod.simple_query("INSERT INTO c_sp VALUES (11, 1)")
            .await
            .error_sqlstate
            .as_deref(),
        Some("23503")
    );
    assert_eq!(
        prod.simple_query("SET search_path TO public")
            .await
            .error_sqlstate,
        None
    );
    assert_eq!(
        prod.simple_query("INSERT INTO tenant.c_sp VALUES (12, 1)")
            .await
            .error_sqlstate
            .as_deref(),
        Some("23503")
    );
    assert_eq!(
        prod.simple_query("INSERT INTO tenant.c_sp VALUES (13, 2)")
            .await
            .error_sqlstate,
        None
    );

    stack.shutdown().await;
}

#[tokio::test]
async fn rds_data_api_sigv4_transactions_batch_and_authz() {
    let stack =
        LiveRdbStack::data_api(1, "arn:aws:secretsmanager:us-east-1:root:secret:db-creds").await;
    let authority = stack.authority();

    let resource_arn = "arn:aws:rds:us-east-1:root:cluster:default";
    let secret_arn = "arn:aws:secretsmanager:us-east-1:root:secret:db-creds";
    let allow_data_policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"rds-data:*","Resource":"{resource_arn}"}},{{"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"{secret_arn}"}}]}}"#
    );
    let (akia, akia_sk) = mint_akia_key(&authority, "rds-data-akia", &allow_data_policy).await;
    let (asia, asia_sk, asia_tok) =
        mint_asia_sts_creds(&authority, "rds-data-sts-role", &allow_data_policy).await;
    stack.sync_gw_authz();

    let akia_cli = DataApiClient::new(&stack, resource_arn, secret_arn, &akia, &akia_sk, None);
    let asia_cli = DataApiClient::new(
        &stack,
        resource_arn,
        secret_arn,
        &asia,
        &asia_sk,
        Some(&asia_tok),
    );

    // 1. Create table via ExecuteStatement.
    akia_cli
        .exec_ok(
            "CREATE TABLE accounts (id INT PRIMARY KEY, owner TEXT NOT NULL, balance INT NOT NULL)",
        )
        .await;

    // 2. BeginTransaction -> ExecuteStatement (named params) -> BatchExecuteStatement -> CommitTransaction.
    let (st, _, begin_json) = asia_cli.begin_tx().await;
    assert_eq!(st, 200);
    let tx_id = begin_json["transactionId"].as_str().unwrap().to_owned();
    assert!(tx_id.starts_with("tx-"));

    let (st, _, ins_json) = asia_cli
        .execute(
            "INSERT INTO accounts (id, owner, balance) VALUES (:id, :owner, :bal)",
            json!({
                "transactionId": tx_id,
                "parameters": [
                    {"name": "id", "value": {"longValue": 1}},
                    {"name": "owner", "value": {"stringValue": "alice"}},
                    {"name": "bal", "value": {"longValue": 500}}
                ]
            }),
        )
        .await;
    assert_eq!((st, &ins_json["numberOfRecordsUpdated"]), (200, &json!(1)));

    let (st, _, batch_json) = asia_cli
        .call(
            "/BatchExecute",
            &json!({
                "resourceArn": resource_arn, "secretArn": secret_arn, "database": "postgres",
                "transactionId": tx_id,
                "sql": "INSERT INTO accounts (id, owner, balance) VALUES (:id, :owner, :bal)",
                "parameterSets": [
                    [{"name": "id", "value": {"longValue": 2}}, {"name": "owner", "value": {"stringValue": "bob"}}, {"name": "bal", "value": {"longValue": 300}}],
                    [{"name": "id", "value": {"longValue": 3}}, {"name": "owner", "value": {"stringValue": "carol"}}, {"name": "bal", "value": {"longValue": 700}}]
                ]
            }),
        )
        .await;
    assert_eq!(
        (st, batch_json["updateResults"].as_array().unwrap().len()),
        (200, 2)
    );

    let (st, _, commit_json) = asia_cli.finish_tx("/CommitTransaction", &tx_id).await;
    assert_eq!(
        (st, &commit_json["transactionStatus"]),
        (200, &json!("Transaction Committed"))
    );

    // 3. Query with includeResultMetadata + AWS Field records AND formatRecordsAs: "JSON".
    let (st, _, sel_records) = akia_cli
        .execute(
            "SELECT id, owner, balance FROM accounts WHERE balance >= :min_bal ORDER BY id ASC",
            json!({"includeResultMetadata": true, "parameters": [{"name": "min_bal", "value": {"longValue": 500}}]}),
        )
        .await;
    assert_eq!(
        (st, sel_records["columnMetadata"].as_array().unwrap().len()),
        (200, 3)
    );
    let recs = sel_records["records"].as_array().unwrap();
    assert_eq!(
        (
            recs.len(),
            &recs[0][1]["stringValue"],
            &recs[1][1]["stringValue"]
        ),
        (2, &json!("alice"), &json!("carol"))
    );

    let (st, _, sel_json_fmt) = akia_cli
        .execute(
            "SELECT id, owner, balance FROM accounts ORDER BY id ASC",
            json!({"formatRecordsAs": "JSON"}),
        )
        .await;
    assert_eq!(st, 200);
    let parsed_rows: serde_json::Value =
        serde_json::from_str(sel_json_fmt["formattedRecords"].as_str().unwrap()).unwrap();
    assert_eq!(
        (
            parsed_rows.as_array().unwrap().len(),
            &parsed_rows[1]["owner"],
            &parsed_rows[1]["balance"]
        ),
        (3, &json!("bob"), &json!(300))
    );

    // 4. BeginTransaction -> INSERT -> RollbackTransaction verifies rollback.
    let (st, _, rb_begin) = akia_cli.begin_tx().await;
    assert_eq!(st, 200);
    let rb_tx = rb_begin["transactionId"].as_str().unwrap();
    assert_eq!(
        akia_cli
            .execute(
                "INSERT INTO accounts (id, owner, balance) VALUES (99, 'ghost', 0)",
                json!({"transactionId": rb_tx})
            )
            .await
            .0,
        200
    );
    let (st, _, rb_done) = akia_cli.finish_tx("/RollbackTransaction", rb_tx).await;
    assert_eq!(
        (st, &rb_done["transactionStatus"]),
        (200, &json!("Rollback Complete"))
    );
    let (st, _, after_rb) = akia_cli
        .execute(
            "SELECT id FROM accounts WHERE id = 99",
            json!({"formatRecordsAs": "JSON"}),
        )
        .await;
    assert_eq!((st, &after_rb["formattedRecords"]), (200, &json!("[]")));

    // 5. Missing rds-data:* IAM permission fails closed with HTTP 403 AccessDeniedException.
    let deny_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#;
    let (denied_ak, denied_sk) = mint_akia_key(&authority, "rds-data-denied", deny_policy).await;
    stack.sync_gw_authz();
    let denied_cli = DataApiClient::new(
        &stack,
        resource_arn,
        secret_arn,
        &denied_ak,
        &denied_sk,
        None,
    );
    let (st, err_type, _) = denied_cli.execute("SELECT 1", json!({})).await;
    assert_eq!(
        (st, err_type.as_deref()),
        (403, Some("AccessDeniedException"))
    );

    use gateway_kit::http::{
        ClusterTlsReloader,
        test_support::{
            SignedCall, assert_authorizer_request_id, attach_edge_request_id, h2_send,
            signed_h2_request,
        },
    };
    let edge = ClusterTlsReloader::new()
        .install_material(&stack.edge_cert_pem, &stack.edge_key_pem, &stack.ca_pem)
        .unwrap();
    let addr = stack.gw.data_api_addr();
    let body = json!({
        "resourceArn": resource_arn,
        "secretArn": secret_arn,
        "database": "postgres",
        "sql": "SELECT 1"
    })
    .to_string();
    let call = SignedCall {
        method: http::Method::POST,
        path: "/Execute",
        service: "rds-data",
        region: "us-east-1",
        headers: &[("content-type", "application/json")],
        body: body.as_bytes(),
    };
    let mut denied = signed_h2_request(addr.port(), &denied_ak, &denied_sk, &call);
    let id = attach_edge_request_id(&mut denied);
    let capture = model::log::LogCapture::new(model::log::LogLevel::Debug);
    let response = h2_send(&edge, addr, denied).await;
    assert_eq!(
        response.status(),
        http::StatusCode::FORBIDDEN,
        "{response:?}"
    );
    assert_eq!(
        response.headers()["x-amzn-errortype"],
        "AccessDeniedException"
    );
    assert_eq!(response.headers()["x-amzn-requestid"], id.as_str());
    let denied_json: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(denied_json["RequestId"], id);
    assert_authorizer_request_id(&capture, &id, "rds-data:ExecuteStatement", None);
    drop(capture);

    // 6. Missing or invalid secretArn fails closed with HTTP 400 BadRequestException.
    for (path, payload) in [
        (
            "/Execute",
            json!({"resourceArn": resource_arn, "database": "postgres", "sql": "SELECT 1"}),
        ),
        (
            "/Execute",
            json!({"resourceArn": resource_arn, "secretArn": "arn:aws:s3:::not-a-secret", "database": "postgres", "sql": "SELECT 1"}),
        ),
        (
            "/BatchExecute",
            json!({"resourceArn": resource_arn, "database": "postgres", "sql": "SELECT 1", "parameterSets": []}),
        ),
        (
            "/BeginTransaction",
            json!({"resourceArn": resource_arn, "database": "postgres"}),
        ),
    ] {
        let (st, err_type, _) = send_rds_data_request(
            &stack,
            stack.gw.data_api_addr(),
            path,
            &payload,
            &akia,
            &akia_sk,
            None,
        )
        .await;
        assert_eq!(st, 400, "expected 400 for {path} with {payload}");
        assert_eq!(err_type.as_deref(), Some("BadRequestException"));
    }

    // 7. Caller with rds-data:* ONLY (no secretsmanager:GetSecretValue on secretArn) fails closed with 403.
    let no_secret_policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"rds-data:*","Resource":"{resource_arn}"}}]}}"#
    );
    let (no_sec_ak, no_sec_sk) =
        mint_akia_key(&authority, "rds-data-no-secret", &no_secret_policy).await;
    let (st, err_type, _) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "sql": "SELECT 1"
        }),
        &no_sec_ak,
        &no_sec_sk,
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));

    stack.shutdown().await;
}

const COPY_WIRE_TIMEOUT: Duration = Duration::from_secs(5);

struct CopyWireClient {
    stream: TlsStream<TcpStream>,
}

impl CopyWireClient {
    async fn connect_tls_iam(
        addr: SocketAddr,
        ca_pem: &[u8],
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
        user: &str,
        database: &str,
        token: &str,
    ) -> Self {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let mut ssl_req = BytesMut::with_capacity(8);
        ssl_req.put_i32(8);
        ssl_req.put_i32(80_877_103);
        tcp.write_all(&ssl_req).await.unwrap();
        let mut reply = [0u8; 1];
        tcp.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], b'S');

        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem) {
            roots.add(cert.unwrap()).unwrap();
        }
        let certs = pki::tls::parse_cert_chain(client_cert_pem).unwrap();
        let key = PrivateKeyDer::from_pem_slice(client_key_pem).unwrap();
        let cfg = ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(certs, key)
            .unwrap();
        let stream = TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let mut client = Self { stream };

        let mut startup = BytesMut::new();
        startup.put_i32(0);
        startup.put_i32(196_608);
        for (k, v) in [("user", user), ("database", database)] {
            startup.put_slice(k.as_bytes());
            startup.put_u8(0);
            startup.put_slice(v.as_bytes());
            startup.put_u8(0);
        }
        startup.put_u8(0);
        let len = startup.len() as i32;
        startup[0..4].copy_from_slice(&len.to_be_bytes());
        client.stream.write_all(&startup).await.unwrap();
        client.stream.flush().await.unwrap();

        loop {
            let (tag, body) = client.read_frame().await;
            match tag {
                b'R' => {
                    let kind = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                    if kind == 3 {
                        let mut pw = token.as_bytes().to_vec();
                        pw.push(0);
                        client.write_frame(b'p', &pw).await;
                    } else if kind != 0 {
                        panic!("unexpected auth kind {kind}");
                    }
                }
                b'S' | b'K' => {}
                b'Z' => return client,
                other => panic!("unexpected startup frame 0x{other:02x}"),
            }
        }
    }

    async fn send_sql(&mut self, extended: bool, sql: &str, flush_only: bool) {
        if !extended {
            let mut q = sql.as_bytes().to_vec();
            q.push(0);
            self.write_frame(b'Q', &q).await;
            return;
        }
        let mut parse = BytesMut::new();
        parse.put_slice(b"copy_s\0");
        parse.put_slice(sql.as_bytes());
        parse.put_u8(0);
        parse.put_i16(0);
        self.write_frame(b'P', &parse).await;

        let mut bind = BytesMut::new();
        bind.put_slice(b"copy_p\0copy_s\0");
        bind.put_i16(0);
        bind.put_i16(0);
        bind.put_i16(0);
        self.write_frame(b'B', &bind).await;

        self.write_frame(b'D', b"Pcopy_p\0").await;

        let mut exec = BytesMut::new();
        exec.put_slice(b"copy_p\0");
        exec.put_i32(0);
        self.write_frame(b'E', &exec).await;

        if flush_only {
            self.write_frame(b'H', &[]).await;
        } else {
            self.write_frame(b'C', b"Scopy_s\0").await;
            self.write_frame(b'S', &[]).await;
        }
    }

    async fn copy_in(&mut self, extended: bool, sql: &str, payload: &[u8]) -> Vec<String> {
        self.send_sql(extended, sql, extended).await;
        loop {
            let (tag, body) = self.read_frame().await;
            match tag {
                b'G' => break,
                b'1' | b'2' | b'3' | b'n' => {}
                b'E' => panic!("unexpected error before CopyInResponse for {sql:?}: {body:?}"),
                other => panic!("expected CopyInResponse for {sql:?}, got 0x{other:02x}"),
            }
        }
        self.write_frame(b'd', payload).await;
        self.write_frame(b'c', &[]).await;
        if extended {
            self.write_frame(b'C', b"Scopy_s\0").await;
            self.write_frame(b'S', &[]).await;
        }
        let mut tags = Vec::new();
        loop {
            let (tag, body) = self.read_frame().await;
            match tag {
                b'C' => tags.push(
                    std::str::from_utf8(&body[..body.len() - 1])
                        .unwrap()
                        .to_owned(),
                ),
                b'Z' => return tags,
                b'3' => {}
                b'E' => panic!("unexpected error during COPY IN for {sql:?}: {body:?}"),
                other => panic!("unexpected COPY IN frame 0x{other:02x} for {sql:?}"),
            }
        }
    }

    async fn copy_out(&mut self, extended: bool, sql: &str) -> (Vec<u8>, Vec<String>) {
        self.send_sql(extended, sql, false).await;
        let mut saw_copy_out = false;
        let mut out = Vec::new();
        let mut tags = Vec::new();
        loop {
            let (tag, body) = self.read_frame().await;
            match tag {
                b'G' => panic!("false CopyInResponse emitted for export {sql:?}"),
                b'H' => saw_copy_out = true,
                b'd' => out.extend_from_slice(&body),
                b'c' => {}
                b'C' => tags.push(
                    std::str::from_utf8(&body[..body.len() - 1])
                        .unwrap()
                        .to_owned(),
                ),
                b'1' | b'2' | b'3' | b'n' => {}
                b'Z' => {
                    assert!(saw_copy_out, "missing CopyOutResponse for {sql:?}");
                    return (out, tags);
                }
                b'E' => panic!("unexpected error during COPY OUT for {sql:?}: {body:?}"),
                other => panic!("unexpected COPY OUT frame 0x{other:02x} for {sql:?}"),
            }
        }
    }

    async fn expect_no_copy(
        &mut self,
        extended: bool,
        sql: &str,
    ) -> (Option<String>, Option<String>, usize) {
        self.send_sql(extended, sql, false).await;
        let mut err_code = None;
        let mut err_msg = None;
        let mut rows = 0usize;
        loop {
            let (tag, body) = self.read_frame().await;
            match tag {
                b'G' | b'H' => panic!("unexpected COPY handshake 0x{tag:02x} for {sql:?}"),
                b'D' => rows += 1,
                b'E' => {
                    let mut pos = 0;
                    while pos < body.len() && body[pos] != 0 {
                        let kind = body[pos];
                        pos += 1;
                        let nul = body[pos..].iter().position(|&b| b == 0).unwrap();
                        let val = std::str::from_utf8(&body[pos..pos + nul]).unwrap();
                        pos += nul + 1;
                        if kind == b'C' {
                            err_code = Some(val.to_owned());
                        } else if kind == b'M' {
                            err_msg = Some(val.to_owned());
                        }
                    }
                }
                b'Z' => return (err_code, err_msg, rows),
                _ => {}
            }
        }
    }

    async fn terminate(mut self) {
        self.write_frame(b'X', &[]).await;
    }

    async fn write_frame(&mut self, tag: u8, payload: &[u8]) {
        let mut frame = BytesMut::with_capacity(5 + payload.len());
        frame.put_u8(tag);
        frame.put_i32((4 + payload.len()) as i32);
        frame.put_slice(payload);
        timeout(COPY_WIRE_TIMEOUT, self.stream.write_all(&frame))
            .await
            .unwrap()
            .unwrap();
        timeout(COPY_WIRE_TIMEOUT, self.stream.flush())
            .await
            .unwrap()
            .unwrap();
    }

    async fn read_frame(&mut self) -> (u8, Vec<u8>) {
        timeout(COPY_WIRE_TIMEOUT, async {
            let tag = self.stream.read_u8().await.unwrap();
            let len = self.stream.read_i32().await.unwrap() as usize;
            let mut body = vec![0u8; len - 4];
            if !body.is_empty() {
                self.stream.read_exact(&mut body).await.unwrap();
            }
            (tag, body)
        })
        .await
        .expect("timed out waiting for pgwire frame")
    }
}
