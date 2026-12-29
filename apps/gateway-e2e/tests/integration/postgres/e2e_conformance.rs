//! End-to-end conformance suite for `gamja-gw-rdb`:
//! 1. `:5432` PostgreSQL v3 `SCRAM-SHA-256` & TLS + AWS `rds-db:connect` (`ASIA...` STS + `AKIA...`)
//! 2. Simple & Extended Query (`$1, $2`), `pg_catalog` / `information_schema`, interactive MVCC
//!    (`BEGIN`/`SAVEPOINT`/`ROLLBACK TO`/`COMMIT`), `pgvector` (`vector(3)` + `<->`/`<=>` + `USING hnsw`),
//!    `aws_sqs.send_message(...)` outbox, `0ms` COW SQL branching + `AS OF SYSTEM TIME`, and `COPY IN/OUT`
//! 3. `:8086` AWS RDS Data API (`RDSDataService`) SigV4 `"rds-data"` transactions, batch, JSON formatting, and IAM Authz
//! 4. Config & environment validation
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common;
use crate::console_e2e::ConsoleCluster;

use common::{
    DataApiClient, LiveRdbStack, PgTestClient, generate_rds_auth_token, mint_akia_key,
    mint_asia_sts_creds, parse_error_fields, send_rds_data_request,
};
use contracts::{
    controller::PeerRole,
    rdb::{RdbPort, RdbSessionContext, RdbValue},
    sqs::{CreateQueueReq, GetQueueAttributesReq, ReceiveMessageReq, SqsPort},
};
use gamja_agent::AgentNode;
use gamja_gateway::rdb::pgwire::sql_util::{CopyDirection, classify_copy, split_sql_statements};
use pki::now_secs;
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;
use transport::{AgentEndpoint, AgentPool, AgentPoolConfig};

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
    // 3b. Binary vector (16385), numeric (1700), and JSONB (3802) validation before binding.
    prod.query_ok("CREATE TABLE bytea_t (v bytea)").await;
    let (e22, sub) = (Err("22P02"), format!("[1.5,-0,{}]", f32::from_bits(1)));
    let (nj, nu): (&[u8], &[u8]) = (br#"{"a":[null,"x\n\"y\u0041"]}"#, b"\x01{\"a\":null}");
    let (mut bad, hx) = (Vec::new(), |s: &str| model::hex::decode_vec(s).unwrap());
    let mut rt = async |sql: &str, oid: u32, pf: i16, ps: &[Option<&[u8]>], rf: &[i16]| {
        let mut p = [
            b"\0",
            sql.as_bytes(),
            b"\0",
            &(ps.len() as i16).to_be_bytes()[..],
        ]
        .concat();
        p.extend(oid.to_be_bytes().repeat(ps.len()));
        let mut b = [
            b"\0\0\0\x01\0".as_slice(),
            &[pf as u8],
            &(ps.len() as i16).to_be_bytes(),
        ]
        .concat();
        for v in ps {
            b.extend(v.map_or(-1, |x| x.len() as i32).to_be_bytes());
            b.extend(v.unwrap_or(&[]));
        }
        b.extend((rf.len() as i16).to_be_bytes());
        b.extend(rf.iter().flat_map(|x| x.to_be_bytes()));
        for (t, d) in [
            (b'P', &p[..]),
            (b'B', &b),
            (b'D', b"P\0"),
            (b'E', b"\0\0\0\0\0"),
            (b'C', b"S\0"),
            (b'S', &[]),
        ] {
            prod.write_frame(t, d).await;
        }
        let (mut bound, mut err, mut row) = (false, None, Vec::new());
        loop {
            match prod.read_frame().await {
                (b'2', _) => bound = true,
                (b'E', d) => err = Some(parse_error_fields(&d).0),
                (b'D', d) => {
                    let mut pos = 2;
                    for _ in 0..i16::from_be_bytes([d[0], d[1]]) {
                        let l = i32::from_be_bytes(d[pos..pos + 4].try_into().unwrap());
                        row.push((l >= 0).then(|| d[pos + 4..pos + 4 + l as usize].to_vec()));
                        pos += 4 + l.max(0) as usize;
                    }
                }
                (b'Z', z) => break (err.map_or_else(|| Ok(row), Err), bound, z),
                _ => {}
            }
        }
    };
    for (oid, fmt, raw, want) in [
        (16385, 1, Some(&[0, 0, 0][..]), e22),
        (16385, 1, Some(&[0, 0, 0, 0][..]), e22),
        (16385, 1, Some(&[0, 0, 0, 0, 0][..]), e22),
        (16385, 1, Some(&[0, 1, 0, 1, 0x3f, 0x80, 0, 0][..]), e22),
        (16385, 1, Some(&[0, 1, 1, 0, 0x3f, 0x80, 0, 0][..]), e22),
        (16385, 1, Some(&[0, 1, 255, 255, 0x3f, 0x80, 0, 0][..]), e22),
        (
            16385,
            1,
            Some(&[0, 1, 0, 0, 0x3f, 0x80, 0, 0][..]),
            Ok(Some(b"[1]".as_slice())),
        ),
        (16385, 1, Some(&[0, 1, 0, 0, 0x7f, 0xc0, 0, 0][..]), e22),
        (16385, 1, Some(&[0, 1, 0, 0, 0x7f, 0x80, 0, 0][..]), e22),
        (16385, 1, Some(&[0, 1, 0, 0, 0xff, 0x80, 0, 0][..]), e22),
        (
            16385,
            1,
            Some(&[0, 3, 0, 0, 0x3f, 0xc0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 1][..]),
            Ok(Some(sub.as_bytes())),
        ),
        (16385, 1, None, Ok(None)),
        (1700, 0, Some(b"1e+"), e22),
        (
            1700,
            0,
            Some(b"1e999999999999999999999999999999999999999"),
            e22,
        ),
        (
            1700,
            0,
            Some(b"9007199254740993.1234567890"),
            Ok(Some(b"9007199254740993.1234567890")),
        ),
        (1700, 0, None, Ok(None)),
        (1700, 1, None, Ok(None)),
        (3802, 0, Some(b"{"), e22),
        (
            3802,
            0,
            Some(nj),
            Ok(Some(br#"{"a":[null,"x\n\"y\u0041"]}"#)),
        ),
        (3802, 0, Some(b"null"), Ok(Some(b"null"))),
        (3802, 0, None, Ok(None)),
        (3802, 1, Some(b"\x01{"), e22),
        (3802, 1, Some(b"\x02{}"), e22),
        (3802, 1, Some(b"\x01\xff"), e22),
        (3802, 1, Some(nu), Ok(Some(br#"{"a":null}"#))),
        (25, 0, Some(b"{"), Ok(Some(b"{"))),
        (25, 0, Some(b"1e+"), Ok(Some(b"1e+"))),
    ] {
        let exp = (
            want.map(|c| vec![c.map(<[u8]>::to_vec)])
                .map_err(str::to_owned),
            want.is_ok(),
            b"I".to_vec(),
        );
        if rt("SELECT $1", oid, fmt, &[raw], &[0]).await != exp {
            bad.push(format!("oid={oid} {raw:?}"));
        }
    }
    let refs = [
        ("0", "0000000000000000"),
        ("1", "00010000000000000001"),
        ("-12.345", "0002000040000003000c0d7a"),
        ("1.20", "0002000000000002000107d0"),
        ("0.00", "0000000000000002"),
        (
            "9007199254740993.1234567890",
            "000700030000000a232f07c8156203e104d2162e2328",
        ),
    ]
    .map(|(t, h)| (t, hx(h)));
    let ok = |vs: &[Option<&[u8]>]| {
        (
            Ok(vs.iter().map(|c| c.map(<[u8]>::to_vec)).collect()),
            true,
            b"I".to_vec(),
        )
    };
    for (t, w) in &refs {
        assert_eq!(
            rt("SELECT $1", 1700, 1, &[Some(w)], &[0]).await,
            ok(&[Some(t.as_bytes())])
        );
        for (pf, r) in [(1, w.as_slice()), (0, t.as_bytes())] {
            assert_eq!(
                rt("SELECT $1", 1700, pf, &[Some(r)], &[1]).await,
                ok(&[Some(w)])
            );
        }
    }
    for s in "000000 00000000000000000000 000100000000000000 ffff000000000000 1002000000000000 00010000000000002710 0001000000000000ffff 0000000000010000 00000000c0000000 00000000d0000000 00000000f0000000 0000000000004000 000000000000ffff 0001ffff000000001388 00011000000000000001".split(' ') {
        let code = if s.starts_with("000110") { "22003" } else { "22P02" };
        assert_eq!(rt("SELECT $1", 1700, 1, &[Some(&hx(s))], &[0]).await, (Err(code.into()), false, b"I".to_vec()));
    }
    assert_eq!(rt("SELECT $1", 1700, 1, &[None], &[1]).await, ok(&[None]));
    assert_eq!(
        rt("SELECT $1", 1700, 0, &[Some(b"1e16384")], &[1]).await,
        (Err("22003".into()), true, b"I".to_vec())
    );
    let ((t1, w1), (t2, w2)) = (&refs[1], &refs[2]);
    for (rf, w) in [
        (&[1i16][..], [w1.as_slice(), w2]),
        (&[0, 1], [t1.as_bytes(), w2]),
        (&[1, 0], [w1, t2.as_bytes()]),
    ] {
        assert_eq!(
            rt("SELECT $1, $2", 1700, 1, &[Some(w1), Some(w2)], rf).await,
            ok(&w.map(Some))
        );
    }
    let e_b = (Err("22P02".into()), false, b"I".to_vec());
    let bytea_specs =
        "\\x41:41 \\X41:41 \\xaB0f:ab0f \\X00Ff:00ff \\x: \\X: : abc:616263 \\x0 \\X0 \\xgg \\Xgg";
    for spec in bytea_specs.split(' ') {
        let mut it = spec.split(':');
        let (raw, hex_w) = (it.next().unwrap(), it.next());
        let (cast, b_raw) = (format!("SELECT '{raw}'::bytea"), Some(raw.as_bytes()));
        if let Some(h) = hex_w {
            let (wb, wt) = (hx(h), format!("\\x{h}").into_bytes());
            for (rf, exp) in [(0, wt.as_slice()), (1, wb.as_slice())] {
                let w = ok(&[Some(exp)]);
                assert_eq!(rt("SELECT $1", 17, 0, &[b_raw], &[rf]).await, w, "{raw}");
                assert_eq!(rt(&cast, 25, 0, &[], &[rf]).await, w, "{raw}");
            }
        } else {
            let ec = (Err("22P02".into()), true, b"I".to_vec());
            let ins = "INSERT INTO bytea_t (v) VALUES ($1)";
            assert_eq!(rt("SELECT $1", 17, 0, &[b_raw], &[0]).await, e_b, "{raw}");
            assert_eq!(rt(ins, 17, 0, &[b_raw], &[0]).await, e_b, "{raw}");
            assert_eq!(rt(&cast, 25, 0, &[], &[0]).await, ec, "{raw}");
        }
    }
    for raw in [&b"\\X41"[..], b"\\Xgg", b"\\X0"] {
        assert_eq!(
            rt("SELECT $1", 17, 1, &[Some(raw)], &[1]).await,
            ok(&[Some(raw)])
        );
    }
    let n0 = rt("SELECT $1", 17, 0, &[None], &[0]).await;
    assert_eq!(
        (n0, rt("SELECT $1", 17, 1, &[None], &[1]).await),
        (ok(&[None]), ok(&[None]))
    );
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    let cnt = prod.query_ok("SELECT COUNT(*) FROM bytea_t").await;
    assert_eq!(cnt.rows[0][0].as_deref(), Some("0"));
    for raw in ["\\xgg", "\\Xgg"] {
        let b = prod
            .extended_query("SELECT $1", &[17], &[Some(raw.as_bytes())], &[0], &[0])
            .await;
        let c = prod.simple_query(&format!("SELECT '{raw}'::bytea")).await;
        assert_eq!(
            (b.error_sqlstate.as_deref(), b.error_message.as_deref()),
            (Some("22P02"), Some("invalid hex bytea parameter"))
        );
        assert_eq!(
            (c.error_sqlstate.as_deref(), c.error_message.as_deref()),
            (Some("22P02"), Some("invalid bytea hex literal"))
        );
    }

    // 3c. Checked text parsing for int2/int4/int8/float4/float8: Bind vs CAST parity.
    let e03 = Err("22003");
    let mut rows = vec![
        (21, "int2", "32768", e03),
        (21, "int2", "-32769", e03),
        (23, "int4", "2147483648", e03),
        (23, "int4", "-2147483649", e03),
        (20, "int8", "9223372036854775808", e03),
        (20, "int8", "-9223372036854775809", e03),
        (700, "float4", "1e50", e03),
        (700, "float4", "-1e50", e03),
        (700, "float4", "1e-60", e03),
        (701, "float8", "1e400", e03),
        (701, "float8", "-1e400", e03),
        (701, "float8", "1e-400", e03),
    ];
    for (s, w) in [("NaN", "NaN"), ("Infinity", "inf"), ("-Infinity", "-inf")] {
        rows.push((700, "float4", s, Ok(Some(w))));
        rows.push((701, "float8", s, Ok(Some(w))));
    }
    for (oid, ty, raw, want) in rows {
        let b = prod
            .extended_query("SELECT $1", &[oid], &[Some(raw.as_bytes())], &[0], &[0])
            .await;
        for r in [b, prod.simple_query(&format!("SELECT '{raw}'::{ty}")).await] {
            let got = r
                .error_sqlstate
                .as_deref()
                .map_or_else(|| Ok(r.rows[0][0].as_deref()), Err);
            assert_eq!(got, want, "oid={oid} {raw}");
        }
    }

    // 3d. Bind preflight validates format counts, codes (0|1), and NULL (-1) before reservation.
    {
        use gamja_gateway::rdb::pgwire::codec::{
            FrontendMessage::{Bind, CopyFail, Execute, Query, Sync},
            PgFrameReader as R,
        };
        use gateway_kit::ByteBudget as B;
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let fr = |t: u8, b: &[u8]| [&[t], &((4 + b.len()) as i32).to_be_bytes()[..], b].concat();
        let bad: [&[u8]; 6] = [
            b"\0bs\0\0\x02\0\0\0\x01\0\x01\0\0\0\x011\0\0",
            b"\0bs\0\0\x01\0\x02\0\x01\0\0\0\x011\0\0",
            b"\0bs\0\0\0\0\x01\0\0\0\x011\0\x01\0\x02",
            b"\0bs\0\0\0\0\x01\xff\xff\xff\xfe\0\0",
            b"\0bs\0\0\0\0\x02\xff\xff\xff\xff\0\0\0\0\0\x02\0\0\0\x01\0",
            b"\0bs\0\0\0\0\0\0\0\x7f",
        ];
        let (ec, ek, ca) = (&stack.edge_cert_pem, &stack.edge_key_pem, &stack.ca_pem);
        let mat = pki::tls::ClusterPeerMaterial::from_pem(ec, ek, ca).unwrap();
        let conn = tokio_rustls::TlsConnector::from(mat.client_config().unwrap());
        let sn = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let st = b"\0\0\0\x25\0\x03\0\0user\0iam_user\0database\0prod\0\0";
        let pw = fr(b'p', &[akia_tok.as_bytes(), b"\0"].concat());
        let ps_req = [fr(b'P', b"bs\0SELECT $1\0\0\x01\0\0\0\x17"), fr(b'H', &[])].concat();
        let (mut gr, mut gw) = (vec![], vec![]);
        for body in bad {
            let bdg = Arc::new(B::new(body.len()));
            let mut r = R::new(65536, Duration::from_secs(1), bdg.clone());
            let mut rd = fr(b'B', body);
            gr.push(r.read_message(&mut &rd[..]).await.unwrap_err().sqlstate());
            drop(r);
            assert_eq!(bdg.used(), 0);
            let mut tcp = tokio::net::TcpStream::connect(pg_addr).await.unwrap();
            tcp.write_all(&[0, 0, 0, 8, 4, 210, 22, 47]).await.unwrap();
            assert_eq!(tcp.read_u8().await.unwrap(), b'S');
            let mut tls = conn.connect(sn.clone(), tcp).await.unwrap();
            tls.write_all(st).await.unwrap();
            loop {
                let tag = tls.read_u8().await.unwrap();
                let n = tls.read_i32().await.unwrap() as usize - 4;
                tls.read_exact(&mut vec![0u8; n]).await.unwrap();
                match tag {
                    b'R' => tls.write_all(&pw).await.unwrap(),
                    b'Z' => break,
                    _ => {}
                }
            }
            tls.write_all(&ps_req).await.unwrap();
            let h = (tls.read_u8().await.unwrap(), tls.read_i32().await.unwrap());
            assert_eq!(h, (b'1', 4));
            rd.extend(fr(b'S', &[]));
            tls.write_all(&rd).await.unwrap();
            gw.push(tls.read_u8().await.ok());
        }
        assert_eq!(
            (gr.as_slice(), gw.as_slice()),
            (&["42601"; 6][..], &[None; 6][..])
        );
        let (b1, b2) = (1i32.to_be_bytes(), 2i32.to_be_bytes());
        let ok = b"\0bs\0\0\0\0\x02\xff\xff\xff\xff\0\0\0\0\0\x02\0\0\0\x01";
        let (tb, bdg, okf) = (
            Arc::new(B::new(ok.len())),
            Arc::new(B::new(1024)),
            fr(b'B', ok),
        );
        let mut r = R::new(65536, Duration::from_secs(1), tb.clone());
        let e = r.read_message(&mut &okf[..]).await.unwrap_err();
        assert_eq!((e.sqlstate(), drop(r), tb.used()), ("53200", (), 0));
        let mut r = R::new(65536, Duration::from_secs(1), bdg.clone());
        let ok_sync = [okf.as_slice(), &fr(b'E', b"a\0\0\0\0\0"), &fr(b'S', &[])].concat();
        let mut cur = &ok_sync[..];
        let f = r.read_message(&mut cur).await.unwrap().unwrap();
        assert!(
            f.leased_bytes() > 0
                && matches!(&f.message, Bind { params, result_formats, .. } if *params == [None, Some(vec![])] && *result_formats == [0, 1])
        );
        let ex = r.read_message(&mut cur).await.unwrap().unwrap();
        let s = r.read_message(&mut cur).await.unwrap().unwrap();
        assert!(matches!(&ex.message, Execute { portal, max_rows: 0 } if portal == "a"));
        assert!(matches!(s.message, Sync));
        drop((f, ex, s, r));
        assert_eq!(bdg.used(), 0);
        let (big, mut tr) = (vec![b'a'; 65537], vec![]);
        let mut cs = vec![(b'P', &b"p\0s\0\0\0\0"[..], 1), (b'E', b"a\0\0\0\0\0\0", 1)];
        cs.extend((*b"DC").map(|t| (t, &b"Sa\0\0"[..], 1)));
        cs.extend((*b"HScX").map(|t| (t, &b"\0"[..], 1)));
        for t in *b"Qf" {
            cs.extend([(t, &b"a"[..], 2), (t, b"a", 1), (t, &big, 2)]);
        }
        for (t, raw, m) in cs {
            let qf = matches!(t, b'Q' | b'f');
            let b = [raw, &b"\0x"[..usize::from(qf) * 2]].concat();
            let (bg, rd) = (Arc::new(B::new(b.len() * m)), fr(t, &b));
            let mut r = R::new(131072, Duration::from_secs(1), bg.clone());
            let e = r.read_message(&mut &rd[..]).await;
            tr.push((e.err().map_or("ok", |e| e.sqlstate()), drop(r), bg.used()));
            if qf {
                let ok = [fr(t, &[raw, b"\0"].concat()), fr(b'S', &[])].concat();
                let (bg, mut c) = (Arc::new(B::new(b.len() * m)), &ok[..]);
                let mut r = R::new(131072, Duration::from_secs(1), bg.clone());
                let f = r.read_message(&mut c).await.unwrap().unwrap();
                let s = r.read_message(&mut c).await.unwrap().unwrap();
                let ok_m = matches!((t, &f.message, &s.message), (b'Q', Query(v), Sync) | (b'f', CopyFail(v), Sync) if v.as_bytes() == raw);
                assert!(ok_m && f.leased_bytes() > 0 && bg.used() > 0);
                assert_eq!((drop((f, s, r)), bg.used()), ((), 0));
            }
        }
        assert_eq!(tr, [("42601", (), 0); 14]);
        let (n, em, o1, s1, s2): (Option<&[u8]>, _, _, _, _) = (
            None,
            Some(&b""[..]),
            Some(&b"1"[..]),
            Some(&b1[..]),
            Some(&b2[..]),
        );
        for (oids, pf, ps, want) in [
            (&[25u32, 25][..], &[][..], &[n, em][..], [None, Some("")]),
            (&[25, 25], &[0], &[o1, em], [Some("1"), Some("")]),
            (&[23, 23], &[1], &[s1, s2], [Some("1"), Some("2")]),
            (
                &[25, 23],
                &[0, 1],
                &[Some(&b"a"[..]), s2],
                [Some("a"), Some("2")],
            ),
        ] {
            let q = prod
                .extended_query("SELECT $1, $2", oids, ps, pf, &[0, 0])
                .await;
            assert_eq!(
                (q.error_sqlstate, &q.rows[0][..]),
                (None, &want.map(|s| s.map(str::to_owned))[..])
            );
        }
    }

    // 3e. Close accepts only S/P; invalid target returns 42601, skips until Sync, preserves state.
    {
        let mut round = async |frames: &[(u8, &[u8])]| {
            for &(t, b) in frames {
                prod.write_frame(t, b).await;
            }
            prod.write_frame(b'S', &[]).await;
            let mut tags = Vec::new();
            loop {
                let (t, b) = prod.read_frame().await;
                let v = (t == b'E').then(|| parse_error_fields(&b).0);
                let d = (t == b'D').then(|| b.get(6..)).flatten();
                tags.push((t, v.or(d.map(|s| String::from_utf8_lossy(s).into()))));
                if t == b'Z' {
                    break (tags, b);
                }
            }
        };
        let (p, b) = (&b"cs\0SELECT 1\0\0\0"[..], &b"cp\0cs\0\0\0\0\0\0\0"[..]);
        let (t, z) = round(&[(b'P', p), (b'B', b), (b'D', b"Pcp\0")]).await;
        assert!(z == *b"I" && t.iter().all(|x| x.0 != b'E'));
        let (t, z) = round(&[(b'C', b"Xcs\0"), (b'E', b"cp\0\0\0\0\0")]).await;
        assert_eq!(t, [(b'E', Some("42601".into())), (b'Z', None)]);
        assert_eq!(z, [b'I']);
        let (t, _) = round(&[(b'D', b"Scs\0"), (b'E', b"cp\0\0\0\0\0")]).await;
        assert!(t.iter().any(|x| x.0 == b'D') && t.iter().all(|x| x.0 != b'E'));
        let c1 = &[(b'C', &b"Sno\0"[..]), (b'C', b"Pno\0")][..];
        let c2 = &[
            (b'B', b),
            (b'D', b"Pcp\0"),
            (b'C', b"Pcp\0"),
            (b'C', b"Scs\0"),
        ];
        let (ok, _) = round(&[c1, c2].concat()).await;
        assert!(ok.iter().filter(|x| x.0 == b'3').count() == 4 && ok.iter().all(|x| x.0 != b'E'));
        for d in [&b"Pcp\0"[..], b"Scs\0"] {
            assert_eq!(round(&[(b'D', d)]).await.0[0].1.as_deref(), Some("42704"));
        }
        // Duplicate live names fail with 42P05/42P03 without replacing state (#3644).
        let (p1, p2) = (b"s\0SELECT 1\0\0\0", b"s\0SELECT 2\0\0\0");
        let (pa, bp) = (&b"a\0SELECT $1\0\0\0"[..], &b"p\0s\0\0\0\0\0\0\0"[..]);
        let b1 = b"p\0a\0\0\0\0\x01\0\0\0\x011\0\0";
        let b2 = b"p\0a\0\0\0\0\x01\0\0\0\x012\0\0";
        let (ep, cp) = (&b"p\0\0\0\0\0"[..], &b"Pp\0"[..]);
        let s1 = &[(b'P', &p1[..]), (b'P', p2), (b'B', bp)][..];
        let r1 = &[(b'B', bp), (b'E', ep), (b'C', cp)][..];
        let s2 = &[(b'B', &b1[..]), (b'B', b2), (b'E', ep)][..];
        let r2 = &[(b'E', ep), (b'C', cp), (b'C', b"Ss\0"), (b'C', b"Sa\0")][..];
        assert_eq!(round(&[(b'P', pa)]).await.0, [(b'1', None), (b'Z', None)]);
        for (seq, ok, code, rec, nc) in [(s1, b'1', "42P05", r1, 1), (s2, b'2', "42P03", r2, 3)] {
            let ((t, z), (rt, _)) = (round(seq).await, round(rec).await);
            assert!(t == [(ok, None), (b'E', Some(code.into())), (b'Z', None)] && z == *b"I");
            assert!(rt.contains(&(b'D', Some("1".into()))) && rt.iter().all(|x| x.0 != b'E'));
            assert_eq!(rt.iter().filter(|x| x.0 == b'3').count(), nc);
        }
        // Invalid Close preserves buffered portal bytes; valid Close P releases them.
        use contracts::rdb::{RdbCommandTag::Select, RdbQueryResult, RdbRow, RdbValue::Null};
        let mut st = gamja_gateway::rdb::pgwire::extended::ExtendedState::with_limits(2, 2, 32);
        let row = RdbQueryResult {
            rows: vec![RdbRow { values: vec![Null] }],
            ..RdbQueryResult::empty(Select(1), None)
        };
        st.parse("s".into(), "SELECT 1".into(), vec![]).unwrap();
        for n in ["p1", "p2"] {
            st.bind(n.into(), "s", &[], &[], vec![]).unwrap();
        }
        st.set_portal_buffered("p1", row.clone()).unwrap();
        assert_eq!(st.close(b'X', "p1").unwrap_err().sqlstate(), "42601");
        let e = st.set_portal_buffered("p2", row.clone()).unwrap_err();
        assert_eq!(e.sqlstate(), "53200");
        st.close(b'P', "p1").unwrap();
        st.set_portal_buffered("p2", row.clone()).unwrap();
        // Duplicate live names fail at capacity; preserve state, charge, namespaces & reuse (#3644).
        use contracts::rdb::RdbValue::Text;
        st.parse("p2".into(), "SELECT $1".into(), vec![25]).unwrap();
        let e1 = st.parse("s".into(), "SELECT 2".into(), vec![]).unwrap_err();
        let mut p = st.take_portal("p2").unwrap();
        (p.params, p.cursor) = (vec![Text("a".into())], 7);
        st.put_portal("p2".into(), p).unwrap();
        let (x, b) = ([Some(b"x".to_vec())], [Some(b"b".to_vec())]);
        st.bind("s".into(), "p2", &[], &x, vec![]).unwrap();
        let e2 = st.bind("p2".into(), "p2", &[], &b, vec![]).unwrap_err();
        let p = st.get_portal("p2").unwrap();
        let (gs, ps) = (st.get_stmt("s").unwrap().sql.as_str(), p.sql.as_str());
        assert_eq!((e1.sqlstate(), e2.sqlstate()), ("42P05", "42P03"));
        assert!((gs, ps, p.cursor, p.buffered_bytes) == ("SELECT 1", "SELECT 1", 7, 32));
        assert_eq!(p.params, [Text("a".into())]);
        let r1 = st.set_portal_buffered("s", row.clone());
        st.close(b'P', "p2").unwrap();
        st.set_portal_buffered("s", row.clone()).unwrap();
        st.close(b'P', "p2").unwrap();
        st.bind("p2".into(), "s", &[], &[], vec![]).unwrap();
        let r2 = st.set_portal_buffered("p2", row);
        assert!([r1, r2].map(|r| r.unwrap_err().sqlstate()) == ["53200"; 2]);
        let _ = [(b'S', "s"), (b'S', "p2"), (b'P', "p2")].map(|(k, n)| st.close(k, n).unwrap());
        for (n, q) in [("s", "SELECT 9"), ("", "SELECT 1"), ("", "SELECT $1")] {
            st.parse(n.into(), q.into(), vec![]).unwrap();
        }
        let _ = [&x, &b].map(|v| st.bind("".into(), "", &[], v, vec![]).unwrap());
        assert_eq!(st.get_stmt("s").unwrap().sql, "SELECT 9");
        assert_eq!(st.get_stmt("").unwrap().sql, "SELECT $1");
        assert_eq!(st.get_portal("").unwrap().params, [Text("b".into())]);
    }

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

    let mut rr = ReceiveMessageReq {
        wait_time_seconds: Some(5),
        queue_url: q.queue_url.clone(),
        max_number_of_messages: Some(10),
        ..Default::default()
    };
    let recv = sqs.receive_message(&rr).await.unwrap();
    rr.wait_time_seconds = None;
    assert_eq!(recv.messages.len(), 1);
    assert_eq!(recv.messages[0].body, "pgwire-tx-event");
    assert_eq!(
        prod.query_ok("SELECT id, label FROM items ORDER BY id ASC")
            .await
            .rows,
        vec![
            vec![Some("1".into()), Some("alpha".into())],
            vec![Some("2".into()), Some("beta".into())]
        ]
    );

    // 4b. DML RETURNING zero-row RowDescription + transactional outbox staging.
    let (rq, t0) = (&q.queue_url, "pgwire-tx-event");
    let rx = async || sqs.receive_message(&rr).await.unwrap().messages;
    let z = prod
        .query_ok("DELETE FROM items WHERE id=-1 RETURNING id,label")
        .await;
    assert_eq!(z.columns, [("id".into(), 23), ("label".into(), 25)]);
    assert_eq!(
        (z.rows.len(), z.tags.as_slice()),
        (0, ["DELETE 0".into()].as_slice())
    );
    for (sql, want_rows) in [
        (
            "UPDATE items SET label=label WHERE false RETURNING id::bigint AS v",
            0,
        ),
        (
            "UPDATE items SET label=label WHERE id=1 RETURNING id::bigint AS v",
            1,
        ),
    ] {
        prod.write_frame(b'Q', &[sql.as_bytes(), b"\0"].concat())
            .await;
        let (mut cols, mut rows) = (vec![], 0);
        loop {
            match prod.read_frame().await {
                (b'T', b) => {
                    let nul = b[2..].iter().position(|&x| x == 0).unwrap();
                    let p = 3 + nul + 6;
                    let oid = u32::from_be_bytes(b[p..p + 4].try_into().unwrap());
                    let sz = i16::from_be_bytes(b[p + 4..p + 6].try_into().unwrap());
                    cols.push((String::from_utf8(b[2..2 + nul].to_vec()).unwrap(), oid, sz));
                }
                (b'D', _) => rows += 1,
                (b'Z', _) => break,
                (b'E', b) => panic!("{sql}: {:?}", parse_error_fields(&b)),
                _ => {}
            }
        }
        assert_eq!(
            (cols.as_slice(), rows),
            ([("v".into(), 20, 8)].as_slice(), want_rows),
            "{sql}"
        );
    }
    let ret = |d| format!("{d} RETURNING aws_sqs.send_message('{rq}',label)");
    let s1 = "INSERT INTO items(id,label) VALUES(50,'skip') ON CONFLICT(id) DO NOTHING";
    let s2 =
        "INSERT INTO items(id,label) VALUES(50,'x') ON CONFLICT(id) DO UPDATE SET label='r1-c'";
    let b0 = "INSERT INTO items(id,label) VALUES(53,'bad') RETURNING aws_sqs.send_message('arn:invalid',label)";
    prod.query_ok("BEGIN").await;
    for (dml, n) in [
        ("INSERT INTO items(id,label) VALUES(50,'r1'),(51,'r2')", 2),
        (s1, 0),
        (s2, 1),
        ("UPDATE items SET label='r1-u' WHERE id=50", 1),
        ("DELETE FROM items WHERE id IN(50,51)", 2),
    ] {
        assert_eq!(prod.query_ok(&ret(dml)).await.rows.len(), n, "{dml}");
    }
    assert!(rx().await.iter().all(|m| m.body == t0));
    prod.query_ok("COMMIT").await;
    let mut got: Vec<_> = rx().await.into_iter().map(|m| m.body).collect();
    got.retain(|b| b != t0);
    got.sort();
    assert_eq!(got, ["r1", "r1-c", "r1-u", "r1-u", "r2", "r2"]);
    prod.query_ok("BEGIN").await;
    prod.query_ok(&ret("INSERT INTO items(id,label) VALUES(52,'rb')"))
        .await;
    prod.query_ok("ROLLBACK").await;
    let b = prod.simple_query(b0).await;
    let r = prod
        .query_ok("SELECT id FROM items WHERE id IN(52,53)")
        .await;
    assert_eq!(b.error_sqlstate.as_deref(), Some("22P02"));
    assert!(rx().await.iter().all(|m| m.body == t0) && r.rows.is_empty());

    // 4c. Describe is metadata-only: no execution or outbox delivery (#3639).
    {
        let q = CreateQueueReq {
            queue_name: "pgwire-desc-q".into(),
            ..Default::default()
        };
        let dq = sqs.create_queue(&q).await.unwrap().queue_url;
        let dr = ReceiveMessageReq {
            queue_url: dq.clone(),
            ..rr.clone()
        };
        type Xf = (Vec<u8>, Vec<Vec<(String, u32, i16)>>, Vec<Vec<u8>>, Vec<u8>);
        async fn xf<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
            c: &mut PgTestClient<S>,
            fs: &[(u8, &[u8])],
        ) -> Xf {
            for &(t, b) in fs {
                c.write_frame(t, b).await;
            }
            c.write_frame(b'S', &[]).await;
            let (mut tg, mut ts, mut ds, mut pd) = (vec![], vec![], vec![], vec![]);
            loop {
                let (t, b) = c.read_frame().await;
                if t == b'T' {
                    let (mut p, mut cs) = (2, vec![]);
                    for _ in 0..i16::from_be_bytes([b[0], b[1]]) {
                        let n = b[p..].iter().position(|&x| x == 0).unwrap();
                        let s = String::from_utf8(b[p..p + n].to_vec()).unwrap();
                        let o = u32::from_be_bytes([
                            b[p + n + 7],
                            b[p + n + 8],
                            b[p + n + 9],
                            b[p + n + 10],
                        ]);
                        let f = i16::from_be_bytes([b[p + n + 17], b[p + n + 18]]);
                        cs.push((s, o, f));
                        p += n + 19;
                    }
                    ts.push(cs);
                } else if t == b'D' {
                    ds.push(b);
                } else if t == b't' {
                    pd = b;
                }
                tg.push(t);
                if t == b'Z' {
                    return (tg, ts, ds, pd);
                }
            }
        }
        let ds = format!("ds\0SELECT aws_sqs.send_message('{dq}','d')\0\0\0");
        let (p, dp, s, d) = (ds.as_bytes(), b"dp\0ds\0\0\0\0\0\0\0", b"Sds\0", b"Pdp\0");
        let (t1, s1, _, _) = xf(&mut prod, &[(b'P', p), (b'D', s), (b'D', s)]).await;
        let (t2, s2, _, _) = xf(&mut prod, &[(b'B', dp), (b'D', d), (b'D', d), (b'C', d)]).await;
        assert!(!t1.contains(&b'E') && !t2.contains(&b'E') && s1.len() == 2 && s2.len() == 2);
        let want_sm = &[("send_message".into(), 25, 0)];
        assert!(s1.iter().chain(&s2).all(|c| c == want_sm));
        assert!(sqs.receive_message(&dr).await.unwrap().messages.is_empty());
        for (ex, cm, want) in [(false, true, 0), (true, true, 1), (true, false, 0)] {
            prod.query_ok("BEGIN").await;
            let tl = if ex {
                (b'E', &b"dp\0\0\0\0\0"[..])
            } else {
                (b'C', &d[..])
            };
            let (tg, ts, _, _) = xf(
                &mut prod,
                &[(b'D', s), (b'B', dp), (b'D', d), (b'D', d), tl],
            )
            .await;
            assert!(!tg.contains(&b'E') && ts.len() == 3);
            prod.query_ok(if cm { "COMMIT" } else { "ROLLBACK" }).await;
            assert_eq!(sqs.receive_message(&dr).await.unwrap().messages.len(), want);
        }
        let (b0, ir, lr) = (
            &b"m\0m\0\0\0\0\0\0\0"[..],
            ("id", 23u32, 0i16),
            ("label", 25, 0),
        );
        let p1 = b"m\0SELECT id,label FROM items WHERE id=$1\0\0\x01\0\0\0\x17";
        let b1 = &b"m\0m\0\0\0\0\x01\0\0\0\x011\0\x02\0\x01\0\0"[..];
        let agg = &[("count", 20, 0), ("min", 23, 0), ("avg", 701, 0)][..];
        let (ret, cte) = (&[ir, ("length", 23, 0)][..], &[ir, lr][..]);
        let sqls = [
            ("/*c*/SELECT id FROM items WHERE id=1", &[ir][..], 1),
            ("--c\nSELECT 1", &[("?column?", 20, 0)], 1),
            (
                "WITH c AS(SELECT id,label FROM items)SELECT id,label FROM c",
                cte,
                2,
            ),
            ("SELECT id,label FROM items WHERE false", cte, 0),
            (
                "SELECT count(*),min(id),avg(id) FROM items WHERE false",
                agg,
                1,
            ),
            (
                "DELETE FROM items WHERE false RETURNING id,length(label)",
                ret,
                0,
            ),
        ];
        let (ct, cf) = (
            &b"m\0SELECT CASE WHEN TRUE THEN 1::int4 ELSE 2::int8 END\0\0\0"[..],
            &b"m\0SELECT CASE WHEN FALSE THEN 1::int4 ELSE 2::int8 END\0\0\0"[..],
        );
        let bb = &b"m\0m\0\0\0\0\0\0\x01\0\x01"[..];
        let mut cases = vec![
            (p1.to_vec(), b1, vec![("id", 23, 1), lr], 1),
            (ct.to_vec(), bb, vec![("?column?", 20, 1)], 1),
            (cf.to_vec(), bb, vec![("?column?", 20, 1)], 1),
        ];
        cases.extend(
            sqls.into_iter()
                .map(|(q, w, n)| (format!("m\0{q}\0\0\0").into_bytes(), b0, w.to_vec(), n)),
        );
        for (ps, bs, w, nr) in cases {
            let (ta, sa, _, pd) = xf(&mut prod, &[(b'P', &ps), (b'D', b"Sm\0")]).await;
            let (d, e, c) = (&b"Pm\0"[..], &b"m\0\0\0\0\0"[..], &b"Sm\0"[..]);
            let f = [(b'B', bs), (b'D', d), (b'E', e), (b'C', c)];
            let (tb, sb, ds, _) = xf(&mut prod, &f).await;
            let sw: Vec<_> = w.iter().map(|&(n, o, _)| (n.into(), o, 0)).collect();
            let pw: Vec<_> = w.iter().map(|&(n, o, f)| (n.into(), o, f)).collect();
            assert!(!ta.contains(&b'E') && !tb.contains(&b'E') && ds.len() == nr);
            assert!(sa == [sw] && sb == [pw]);
            if ps == p1 {
                assert_eq!(
                    (&pd[..], &ds[0][6..10]),
                    (&[0, 1, 0, 0, 0, 23][..], &[0, 0, 0, 1][..])
                );
            } else if ps == ct || ps == cf {
                let want = if ps == ct { 1i64 } else { 2i64 };
                assert_eq!(
                    &ds[0][2..],
                    &[&[0, 0, 0, 8][..], &want.to_be_bytes()].concat()
                );
            }
        }
        let sc = b"sc\0SELECT id FROM items ORDER BY id\0\0\0";
        xf(&mut prod, &[(b'P', sc), (b'B', b"sc\0sc\0\0\0\0\0\0\0")]).await;
        let (t1, _, d1, _) = xf(&mut prod, &[(b'D', b"Psc\0"), (b'E', b"sc\0\0\0\0\x01")]).await;
        let (t2, _, d2, _) = xf(&mut prod, &[(b'D', b"Psc\0"), (b'E', b"sc\0\0\0\0\x01")]).await;
        assert!(
            t1.contains(&b's') && t2.contains(&b'C') && d1[0][6..] == *b"1" && d2[0][6..] == *b"2"
        );
        // 4c2. Suspended-page admission runs before emitting DataRow/PortalSuspended (#3825).
        prod.query_ok("CREATE TABLE pb (id INT PRIMARY KEY, p TEXT NOT NULL)")
            .await;
        for (id, n) in [(1, 700_000), (2, 700_000), (3, 694_157), (4, 694_158)] {
            let sql = format!("INSERT INTO pb VALUES ({id}, '{}')", "x".repeat(n));
            prod.query_ok(&sql).await;
        }
        let ex_f = async |c: &mut PgTestClient<_>, t: u8, b: &[u8]| {
            c.write_frame(t, b).await;
            c.write_frame(b'S', &[]).await;
            let (mut ts, mut ids, mut err) = (vec![], vec![], None);
            loop {
                let (ft, fb) = c.read_frame().await;
                ts.push(ft);
                match ft {
                    b'D' => ids.push(fb[6]),
                    b'E' => err = Some(parse_error_fields(&fb).0),
                    b'Z' => break (ts, ids, err, fb[0]),
                    _ => {}
                }
            }
        };
        let p_b = |p: &str, s: &str| format!("{p}\0{s}\0\0\0\0\0\0\0").into_bytes();
        let e_b = |p: &str| [p.as_bytes(), b"\0\0\0\0\x01"].concat();
        for (s, x, w) in [
            ("b12", "", "(1, 2)"),
            ("b13", "||CASE WHEN id=3 THEN 'xxx' ELSE '' END", "(1, 3)"),
            ("b14", "", "(1, 4)"),
        ] {
            let q = format!(
                "{s}\0SELECT id, p||p||p||p{x} AS p FROM pb WHERE id IN {w} ORDER BY id\0\0\0"
            );
            assert_eq!(ex_f(&mut prod, b'P', q.as_bytes()).await.2, None);
        }
        let ok_s = Some((vec![b'D', b's', b'Z'], vec![b'1'], None, b'T'));
        let ok_c = |id| Some((vec![b'D', b'C', b'Z'], vec![id], None, b'T'));
        let ok_x = Some((vec![b'E', b'Z'], vec![], Some("53200".into()), b'E'));
        let ok_3 = Some((vec![b'3', b'Z'], vec![], None, b'T'));
        for (end_cmd, ops) in [
            (
                "ROLLBACK",
                vec![
                    (b'B', p_b("q1", "b12"), None),
                    (b'B', p_b("q2", "b12"), None),
                    (b'B', p_b("q4", "b14"), None),
                    (b'E', e_b("q1"), ok_s.clone()),
                    (b'E', e_b("q2"), ok_s.clone()),
                    (b'E', e_b("q4"), ok_x),
                ],
            ),
            (
                "COMMIT",
                vec![
                    (b'B', p_b("q3", "b13"), None),
                    (b'E', e_b("q3"), ok_s.clone()),
                    (b'E', e_b("q1"), ok_c(b'2')),
                    (b'C', b"Pq2\0".to_vec(), ok_3),
                    (b'B', p_b("q4", "b14"), None),
                    (b'E', e_b("q4"), ok_s),
                    (b'E', e_b("q4"), ok_c(b'4')),
                    (b'C', b"Pq3\0".to_vec(), None),
                ],
            ),
        ] {
            prod.query_ok("BEGIN").await;
            for (t, b, want) in ops {
                let got = ex_f(&mut prod, t, &b).await;
                assert_eq!(want.as_ref().map(|_| &got), want.as_ref());
                assert!(want.is_some() || got.2.is_none());
            }
            assert_eq!(prod.query_ok(end_cmd).await.tx_status, b'I');
        }
        // 4d. Bind result format count (#3788) and prepared param arity (#3810).
        let mk_p = |q: &str, oids: &[u32]| {
            let mut b = [b"\0", q.as_bytes(), b"\0"].concat();
            b.extend((oids.len() as i16).to_be_bytes());
            oids.iter().for_each(|o| b.extend(o.to_be_bytes()));
            b
        };
        let mk_b = |p: &str, n: usize, rf: &[i16]| {
            let mut b = [p.as_bytes(), b"\0\0\0\0"].concat();
            b.extend((n as i16).to_be_bytes());
            b.resize(b.len() + n * 4, 0xff);
            b.extend((rf.len() as i16).to_be_bytes());
            rf.iter().for_each(|c| b.extend(c.to_be_bytes()));
            b
        };
        let (side, ins) = (
            format!("SELECT aws_sqs.send_message('{dq}','rf')"),
            "INSERT INTO items(id,label) VALUES(77,'rf')",
        );
        let base_b = mk_b("", 0, &[]);
        xf(
            &mut prod,
            &[
                (b'P', b"\0SELECT id FROM items ORDER BY id\0\0\0"),
                (b'B', &base_b),
                (b'E', b"\0\0\0\0\x01"),
            ],
        )
        .await;
        for (p, q, oids, n, rf) in [
            ("rp", "SELECT 1, 2, 3", &[][..], 0, &[1i16, 1][..]),
            ("rp", "SELECT 1", &[], 0, &[0, 1]),
            ("", side.as_str(), &[], 0, &[0, 1]),
            ("rp", ins, &[], 0, &[0, 1]),
            ("rp", "SELECT $1", &[], 0, &[]),
            ("rp", "SELECT $1", &[], 2, &[]),
            ("rp", "SELECT 1", &[], 1, &[]),
            ("rp", "SELECT $1", &[23], 0, &[0]),
            ("rp", "SELECT $1", &[23], 2, &[0, 1]),
            ("rp", "SELECT 1", &[23], 0, &[0, 1]),
            ("rp", "SELECT $1,$1", &[], 0, &[0]),
            ("rp", "SELECT $1,$1", &[], 2, &[0, 1]),
            ("", ins, &[], 1, &[0, 1]),
        ] {
            let pf = mk_p(q, oids);
            let bf = mk_b(p, n, rf);
            let df = [b"P", p.as_bytes(), b"\0"].concat();
            let ef = [p.as_bytes(), b"\0\0\0\0\0"].concat();
            for (t, b) in [(b'P', &pf), (b'B', &bf), (b'D', &df), (b'E', &ef)] {
                prod.write_frame(t, b).await;
            }
            prod.write_frame(b'S', &[]).await;
            let mut got = Vec::new();
            loop {
                let (t, b) = prod.read_frame().await;
                let s = (t == b'E').then(|| {
                    let (c, m) = parse_error_fields(&b);
                    assert!(!m.contains("SELECT") && !m.contains("rf"), "{m}");
                    c
                });
                got.push((
                    t,
                    s.or((t == b'Z').then(|| String::from_utf8_lossy(&b).into())),
                ));
                if t == b'Z' {
                    break;
                }
            }
            let want = [
                (b'1', None),
                (b'E', Some("08P01".into())),
                (b'Z', Some("I".into())),
            ];
            assert_eq!(got, want, "{q} {oids:?} {n} {rf:?}");
            if !p.is_empty() {
                prod.write_frame(b'D', b"Prp\0").await;
                prod.write_frame(b'S', &[]).await;
                let ((t1, b1), (t2, _)) = (prod.read_frame().await, prod.read_frame().await);
                assert_eq!(
                    (t1, parse_error_fields(&b1).0.as_str(), t2),
                    (b'E', "42704", b'Z')
                );
            }
        }
        let (tg, _, ds, _) = xf(&mut prod, &[(b'E', b"\0\0\0\0\0")]).await;
        assert!(!tg.contains(&b'E') && ds[0][6..] == *b"2");
        assert!(sqs.receive_message(&dr).await.unwrap().messages.is_empty());
        assert!(
            prod.query_ok("SELECT id FROM items WHERE id=77")
                .await
                .rows
                .is_empty()
        );
        for (q, oids, n, rf, wf, wb) in [
            (
                "SELECT 1::int4,'ok'",
                &[][..],
                0,
                &[1i16, 0][..],
                &[1i16, 0][..],
                &b"\0\x02\0\0\0\x04\0\0\0\x01\0\0\0\x02ok"[..],
            ),
            (
                "SELECT 1::int4,2::int4",
                &[],
                0,
                &[1],
                &[1, 1],
                b"\0\x02\0\0\0\x04\0\0\0\x01\0\0\0\x04\0\0\0\x02",
            ),
            (
                "SELECT 1::int4,2::int4",
                &[],
                0,
                &[],
                &[0, 0],
                b"\0\x02\0\0\0\x011\0\0\0\x012",
            ),
            ("SELECT $1", &[], 1, &[], &[0], b"\0\x01\xff\xff\xff\xff"),
            ("SELECT $1", &[23], 1, &[0], &[0], b"\0\x01\xff\xff\xff\xff"),
            (
                "SELECT $1,$1",
                &[],
                1,
                &[0],
                &[0, 0],
                b"\0\x02\xff\xff\xff\xff\xff\xff\xff\xff",
            ),
        ] {
            let pf = mk_p(q, oids);
            let bf = mk_b("rv", n, rf);
            let fs = [
                (b'P', pf.as_slice()),
                (b'B', &bf),
                (b'D', b"Prv\0"),
                (b'E', b"rv\0\0\0\0\0"),
            ];
            let (tg, ts, ds, _) = xf(&mut prod, &fs).await;
            assert!(!tg.contains(&b'E') && ts[0].iter().map(|c| c.2).eq(wf.iter().copied()));
            assert_eq!(ds, [wb], "{q} {oids:?} {n} {rf:?}");
        }
        // 4d2. pgwire text/binary array output codec (#3853).
        let dec = |b: &[u8], n: i32| {
            let (mut p, mut o) = (0usize, vec![]);
            for _ in 0..n {
                let l = i32::from_be_bytes(b[p..p + 4].try_into().unwrap());
                o.push((l >= 0).then(|| b[p + 4..p + 4 + l as usize].to_vec()));
                p += 4 + l.max(0) as usize;
            }
            assert_eq!(p, b.len());
            o
        };
        let dr = |d: &[u8]| dec(&d[2..], i16::from_be_bytes([d[0], d[1]]).into());
        let da = |b: &[u8]| {
            let w = |i| i32::from_be_bytes(b[i..i + 4].try_into().unwrap());
            let (nd, dm) = (w(0), (w(0) > 0).then(|| (w(12), w(16))));
            let es = dec(&b[12 + (nd > 0) as usize * 8..], dm.map_or(0, |d| d.0));
            (nd, w(4), w(8) as u32, dm, es)
        };
        let ab = |eo, s: &str| {
            let f = |x| (x != "-").then(|| hx(x));
            let es = if s.is_empty() {
                vec![]
            } else {
                s.split(',').map(f).collect()
            };
            let (d, h) = (
                (!es.is_empty()).then_some((es.len() as i32, 1)),
                es.iter().any(Option::is_none),
            );
            (i32::from(d.is_some()), i32::from(h), eo, d, es)
        };
        let q = r#"ARRAY['a"b','c\d','{e}','f g','null']"#;
        let t = r#"{"a\"b","c\\d","{e}","f g","null"}"#;
        let (nm, nw) = ("ARRAY['1.20'::numeric,NULL]", "0002000000000002000107d0,-");
        let (ni, iw) = ("ARRAY[1::int4,NULL,3::int4]", "00000001,-,00000003");
        let cases = [
            ("ARRAY['a,b']", 1009, r#"{"a,b"}"#, Some((25, "612c62"))),
            ("ARRAY['a','b']", 1009, "{a,b}", Some((25, "61,62"))),
            ("ARRAY[NULL]", 1009, "{NULL}", Some((25, "-"))),
            ("ARRAY['NULL']", 1009, r#"{"NULL"}"#, Some((25, "4e554c4c"))),
            ("ARRAY[]", 1009, "{}", Some((25, ""))),
            ("ARRAY[]::int4[]", 1007, "{}", Some((23, ""))),
            ("ARRAY[NULL::int4]", 1007, "{NULL}", Some((23, "-"))),
            ("ARRAY['','a']", 1009, r#"{"",a}"#, Some((25, ",61"))),
            (
                q,
                1009,
                t,
                Some((25, "612262,635c64,7b657d,662067,6e756c6c")),
            ),
            (ni, 1007, "{1,NULL,3}", Some((23, iw))),
            (nm, 2277, "{1.20,NULL}", Some((1700, nw))),
            ("NULL::text[]", 1009, "", None),
        ];
        let mut qx = async |s: &str, rf: &[i16], lim: u8| {
            let p = mk_p(s, &[]);
            let (b, e) = (
                mk_b("ar", 0, rf),
                [b"ar\0\0\0\0".as_slice(), &[lim]].concat(),
            );
            xf(
                &mut prod,
                &[(b'P', &p), (b'B', &b), (b'D', b"Par\0"), (b'E', &e)],
            )
            .await
        };
        for (expr, oid, wtxt, wbin) in cases {
            for f in [0i16, 1] {
                let (tg, ts, ds, _) = qx(&format!("SELECT {expr}"), &[f], 0).await;
                let c = dr(&ds[0])[0].clone();
                assert!(!tg.contains(&b'E') && (ts[0][0].1, ts[0][0].2) == (oid, f));
                match (wbin, f) {
                    (None, _) => assert_eq!(c, None, "{expr}"),
                    (Some(_), 0) => assert_eq!(c.as_deref(), Some(wtxt.as_bytes()), "{expr}"),
                    (Some((eo, s)), 1) => assert_eq!(da(&c.unwrap()), ab(eo, s), "{expr}"),
                    _ => unreachable!(),
                }
            }
        }
        let (tg, ts, ds, _) = qx("SELECT ARRAY['a,b'],ARRAY[1::int4,2::int4]", &[1, 0], 0).await;
        let (mc, ab1) = (dr(&ds[0]), ab(25, "612c62"));
        assert!(!tg.contains(&b'E') && ts[0].iter().map(|c| (c.1, c.2)).eq([(1009, 1), (1007, 0)]));
        assert!(da(mc[0].as_deref().unwrap()) == ab1 && mc[1].as_deref() == Some(b"{1,2}"));
        let pq = "SELECT id,CASE WHEN id=1 THEN ARRAY['a,b'] ELSE ARRAY[NULL] END FROM items ORDER BY id";
        let (t1, s1, d1, _) = qx(pq, &[0, 1], 1).await;
        let (t2, _, d2, _) = xf(&mut prod, &[(b'E', b"ar\0\0\0\0\x01")]).await;
        let (r1, r2) = (dr(&d1[0])[1].clone(), dr(&d2[0])[1].clone());
        assert!(t1.contains(&b's') && t2.contains(&b'C') && (s1[0][1].1, s1[0][1].2) == (1009, 1));
        assert!(da(&r1.unwrap()) == ab1 && da(&r2.unwrap()) == ab(25, "-"));
        // 4d3. Binary array Bind parameters (#3872).
        let bp = |p: &str, pf: &[i16], ps: &[Option<&[u8]>], rf: &[i16]| {
            let mut b = [p.as_bytes(), b"\0\0"].concat();
            b.extend((pf.len() as i16).to_be_bytes());
            pf.iter().for_each(|x| b.extend(x.to_be_bytes()));
            b.extend((ps.len() as i16).to_be_bytes());
            for v in ps {
                b.extend(v.map_or(-1, |x| x.len() as i32).to_be_bytes());
                b.extend(v.unwrap_or(&[]));
            }
            b.extend((rf.len() as i16).to_be_bytes());
            rf.iter().for_each(|x| b.extend(x.to_be_bytes()));
            b
        };
        let ea = |eo: u32, s: &str| {
            let w = ab(eo, s);
            let mut o = [w.0, w.1, eo as i32].map(i32::to_be_bytes).concat();
            if let Some((d, l)) = w.3 {
                o.extend([d, l].map(i32::to_be_bytes).concat());
            }
            for e in &w.4 {
                o.extend(e.as_ref().map_or(-1, |x| x.len() as i32).to_be_bytes());
                o.extend(e.as_deref().unwrap_or(&[]));
            }
            (w, o)
        };
        let ok_a = async |c: &mut PgTestClient<_>, q: &str, o: &[u32], b: &[u8]| {
            let p = mk_p(q, o);
            let f = [
                (b'P', &p[..]),
                (b'B', b),
                (b'D', b"Pap\0"),
                (b'E', b"ap\0\0\0\0\0"),
            ];
            let (tg, ts, ds, _) = xf(c, &f).await;
            assert!(!tg.contains(&b'E'), "{q}");
            (ts[0].clone(), dr(&ds[0]))
        };
        for (oid, eo, csv, wt) in [
            (1007u32, 23u32, "00000001", "{1}"),
            (1007, 23, "ffffffff", "{-1}"),
            (1007, 23, "", "{}"),
            (1007, 23, "00000001,-,00000003", "{1,NULL,3}"),
            (1000, 16, "01,-", "{t,NULL}"),
            (1005, 21, "0007,-", "{7,NULL}"),
            (1016, 20, "0000000000000009,-", "{9,NULL}"),
            (1021, 700, "3fc00000,-", "{1.5,NULL}"),
            (1022, 701, "4004000000000000,-", "{2.5,NULL}"),
            (1009, 25, "612c62,,4e554c4c,-", r#"{"a,b","","NULL",NULL}"#),
        ] {
            let (wb, wire) = ea(eo, csv);
            for rf in [0i16, 1] {
                let b = bp("ap", &[1], &[Some(&wire)], &[rf]);
                let (ts, row) = ok_a(&mut prod, "SELECT $1", &[oid], &b).await;
                let c = row[0].as_deref().unwrap();
                let same = if rf == 0 {
                    c == wt.as_bytes()
                } else {
                    da(c) == wb
                };
                assert!(same && (ts[0].1, ts[0].2) == (oid, rf));
            }
        }
        let i1 = ea(23, "00000001").1;
        let b1 = bp("ap", &[1, 1, 0], &[Some(&i1), None, Some(b"2")], &[0]);
        let b2 = bp("ap", &[0, 1], &[Some(b"2"), Some(&i1)], &[0]);
        let (tm, rm) = ok_a(&mut prod, "SELECT $1,$2,$3", &[1007, 1007, 23], &b1).await;
        let (tp, rp) = ok_a(&mut prod, "SELECT $1,$2", &[23, 1007], &b2).await;
        let m_ok = tm.iter().map(|c| c.1).eq([1007, 1007, 23]);
        assert!(m_ok && tp.iter().map(|c| c.1).eq([23, 1007]));
        assert_eq!(rm, [Some(b"{1}".to_vec()), None, Some(b"2".to_vec())]);
        assert_eq!(rp, [Some(b"2".to_vec()), Some(b"{1}".to_vec())]);
        // H expands to (ndim=1, flags=0, elem_oid=23); fail before portal publication + recover.
        let bad = "1007:22P02: 1007:22P02:0000000000000000 1007:22P02:H00000001 \
                   1007:22P02:00000000000000000000001700 1007:22P02:H000003e700000001 \
                   1007:22P02:00000001000000000000001900000001000000010000000400000001 \
                   1007:22P02:H00000001000000010000000500000001 \
                   1007:22P02:00000001000000020000001700000001000000010000000400000001 \
                   1007:22P02:ffffffff0000000000000017 1007:22P02:Hffffffff00000001 \
                   1007:22P02:H0000000100000001fffffffe 1007:22P02:H0000000100000001000000020001 \
                   1007:22P02:H0000000100000001000000040000000100 \
                   1009:22P02:000000010000000000000019000000010000000100000001ff \
                   1007:0A000:000000020000000000000017000000010000000100000001000000010000000400000001 \
                   1007:0A000:H00000001000000020000000400000001 \
                   2277:0A000:H00000001000000010000000400000001 \
                   1001:0A000:000000000000000000000011 \
                   1115:0A000:00000000000000000000045a \
                   1185:0A000: 1231:0A000: 2951:0A000: 3807:0A000:";
        for spec in bad.split_whitespace() {
            let p: Vec<_> = spec.split(':').collect();
            let raw = hx(&p[2].replace('H', "000000010000000000000017"));
            let pf = mk_p("SELECT $1", &[p[0].parse().unwrap()]);
            assert!(!xf(&mut prod, &[(b'P', &pf)]).await.0.contains(&b'E'));
            let b = ex_f(&mut prod, b'B', &bp("bp", &[1], &[Some(&raw)], &[0])).await;
            let d = ex_f(&mut prod, b'D', b"Pbp\0").await;
            let got = (b.2.as_deref(), b.3, d.2.as_deref(), d.3);
            assert_eq!(got, (Some(p[1]), b'I', Some("42704"), b'I'), "{spec}");
        }
        let r1 = prod.query_ok("SELECT 1").await.rows;
        assert_eq!(r1[0][0].as_deref(), Some("1"));
        let ep = mk_p("SELECT ARRAY[ARRAY[1],ARRAY[2]]", &[]);
        prod.write_frame(b'P', &ep).await;
        prod.write_frame(b'B', &mk_b("ae", 0, &[1])).await;
        prod.write_frame(b'D', b"Pae\0").await;
        let er = ex_f(&mut prod, b'E', b"ae\0\0\0\0\0").await;
        assert!(!er.0.contains(&b'D') && er.2.as_deref() == Some("0A000") && er.3 == b'I');
        assert_eq!(
            prod.query_ok("SELECT ARRAY['a,b']").await.rows[0][0].as_deref(),
            Some(r#"{"a,b"}"#)
        );
        prod.query_ok("BEGIN").await;
        let (pf, bf) = (mk_p("SELECT $1", &[23]), mk_b("rp", 0, &[]));
        for (t, b) in [(b'P', &pf[..]), (b'B', &bf[..]), (b'S', &[])] {
            prod.write_frame(t, b).await;
        }
        let (f1, f2, f3) = (
            prod.read_frame().await,
            prod.read_frame().await,
            prod.read_frame().await,
        );
        assert_eq!(
            (f1.0, f2.0, parse_error_fields(&f2.1).0.as_str(), f3),
            (b'1', b'E', "08P01", (b'Z', b"E".to_vec()))
        );
        assert_eq!(prod.query_ok("ROLLBACK").await.tx_status, b'I');
    }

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

    // 7b. LIMIT/OFFSET NULL and negative pagination rules (PG 2201W / 2201X) + SQLSTATE round-trip.
    use contracts::rdb::RdbErrorCode as E;
    for (c, s) in [
        (E::InvalidRowCountInLimitClause, "2201W"),
        (E::InvalidRowCountInResultOffsetClause, "2201X"),
    ] {
        assert_eq!((c.sqlstate(), E::from_sqlstate(s)), (s, Some(c)));
    }
    let (all, ord, grp) = (
        Ok(vec!["1", "2", "10", "11"]),
        "SELECT id FROM items ORDER BY id ASC",
        "SELECT id FROM items GROUP BY id ORDER BY id ASC",
    );
    let vec_q = "SELECT id FROM items ORDER BY emb <-> '[0.9, 0.1, 0.0]'::vector(3) ASC";
    for (sql, want) in [
        (format!("{ord} LIMIT NULL"), all.clone()),
        (format!("{ord} OFFSET NULL"), all.clone()),
        (format!("{ord} LIMIT 0"), Ok(vec![])),
        (format!("{ord} LIMIT 1 OFFSET 1"), Ok(vec!["2"])),
        (format!("{ord} LIMIT -1"), Err("2201W")),
        (format!("{ord} OFFSET -1"), Err("2201X")),
        (format!("{ord} LIMIT -1 OFFSET -1"), Err("2201W")),
        (format!("{grp} LIMIT NULL OFFSET NULL"), all.clone()),
        (format!("{grp} LIMIT -1"), Err("2201W")),
        (format!("{grp} OFFSET -1"), Err("2201X")),
        (format!("{vec_q} LIMIT NULL OFFSET NULL"), all.clone()),
        (format!("{vec_q} LIMIT 1 OFFSET 0"), Ok(vec!["1"])),
        (format!("{vec_q} LIMIT -1"), Err("2201W")),
        (format!("{vec_q} OFFSET -1"), Err("2201X")),
        (format!("{vec_q} LIMIT 0 OFFSET -1"), Err("2201X")),
        (format!("EXPLAIN {vec_q} LIMIT -1"), Err("2201W")),
        (format!("EXPLAIN {vec_q} OFFSET -1"), Err("2201X")),
        (
            format!("EXPLAIN {vec_q} LIMIT NULL OFFSET -1"),
            Err("2201X"),
        ),
    ] {
        let r = prod.simple_query(&sql).await;
        let got = r.error_sqlstate.as_deref().map_or_else(
            || Ok(r.rows.iter().filter_map(|x| x[0].as_deref()).collect()),
            Err,
        );
        assert_eq!(got, want, "{sql}");
    }
    for (tail, want_plan) in [
        ("LIMIT NULL OFFSET NULL", "StreamingSeqScan"),
        ("LIMIT 1", "VectorTopK(oid="),
    ] {
        let sql = format!("EXPLAIN {vec_q} {tail}");
        let plan = prod.query_ok(&sql).await.rows[0][0].clone().unwrap();
        assert!(plan.contains(want_plan), "{sql}: {plan}");
    }
    for (p, want) in [
        ([None, None], all),
        ([Some(&b"1"[..]), Some(&b"1"[..])], Ok(vec!["2"])),
        ([Some(&b"0"[..]), Some(&b"0"[..])], Ok(vec![])),
        ([Some(&b"-1"[..]), Some(&b"0"[..])], Err("2201W")),
        ([Some(&b"1"[..]), Some(&b"-1"[..])], Err("2201X")),
    ] {
        let q = format!("{ord} LIMIT $1 OFFSET $2");
        let r = prod.extended_query(&q, &[23, 23], &p, &[0, 0], &[0]).await;
        let got = r.error_sqlstate.as_deref().map_or_else(
            || Ok(r.rows.iter().filter_map(|x| x[0].as_deref()).collect()),
            Err,
        );
        assert_eq!(got, want, "param {p:?}");
    }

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
    assert_eq!(
        text_out, "x\\,y,z\nx,y\\,z\na\"b,l1\\nl2\n\\\\N,\\N\n",
        "text mode must escape delimiters, newlines, and backslashes"
    );
    assert!(
        !text_out.contains("\"x,y\""),
        "text mode must not quote: {text_out:?}"
    );
    assert!(
        text_out.contains("\\N,\\N\n"),
        "text mode must keep raw \\N: {text_out:?}"
    );

    // 10. Lexical COPY routing across simple and extended portal dispatch with bounded timeouts.
    use CopyDirection::{FromStdin as In, ToStdout as Out};
    for (sql, want) in [
        ("COPY t TO\nSTDOUT", Some(Out)),
        ("COPY t FROM  STDIN", Some(In)),
        ("COPY \"x FROM STDIN\" TO STDOUT", Some(Out)),
        ("COPY \"a\"\"b\" TO STDOUT", Some(Out)),
        ("COPY public.\"t\" (a, \"b\") FROM STDIN", Some(In)),
        ("/* /* FROM STDIN */ */ COPY t -- x\nTO STDOUT", Some(Out)),
        ("COPY t FROM STDIN WITH (DELIMITER E'\\';');;", None),
        ("COPY t FROM STDIN (DELIMITER $t$;$t$)", None),
        ("COPY t FROM STDIN WITH (DELIMITER E';')", Some(In)),
        ("COPY t FROM STDIN (DELIMITER $$;$$)", Some(In)),
        ("COPY t FROM STDIN DELIMITER ','", Some(In)),
        ("COPY t FROM STDIN WITH", None),
        ("COPY t FROM STDIN WITH ;", None),
        ("COPY t FROM STDIN WITH (FORMAT csv, DELIMITER 'N')", None),
        ("COPY t FROM STDIN WITH (DELIMITER 't', FORMAT text)", None),
        ("COPY t FROM 'x' WITH (DELIMITER ' FROM STDIN')", None),
        ("COPY t FROM \"STDIN\"", None),
        ("COPY t FROM STDOUT", None),
        ("COPY (SELECT 1) TO STDOUT", None),
        ("COPY t (a,) FROM STDIN", None),
        ("COPY a.b.c FROM STDIN", None),
        ("COPY t FROM STDIN; SELECT 1", None),
        ("COPY t FROM STDIN garbage", None),
        ("COPY t FROM STDIN WITH (unclosed", None),
        ("COPY t /* unclosed", None),
        ("COPY \"unterminated FROM STDIN", None),
        ("SELECT 'COPY t FROM STDIN'", None),
        ("COPY \"\" FROM STDIN", None),
        ("COPY t (\"\") FROM STDIN", None),
        ("COPY \"\".\"ok\" TO STDOUT", None),
        ("COPY \"\"\"\" TO STDOUT", Some(Out)),
        ("COPY \" \" TO STDOUT", Some(Out)),
        ("COPY \"한글\" TO STDOUT", Some(Out)),
        ("COPY \"AbC\" TO STDOUT", Some(Out)),
    ] {
        assert_eq!(classify_copy(sql), want, "{sql:?}");
    }
    for sql in [
        "COPY t FROM STDIN WITH (DELIMITER E'\\';');;",
        "COPY t FROM STDIN (DELIMITER $t$;$t$)",
    ] {
        assert_eq!(
            split_sql_statements(sql),
            vec![sql.trim_end_matches(';')],
            "{sql:?}"
        );
    }

    let mut wire = connect_tls("iam_user", Some(&akia_tok)).await.unwrap();
    let tbl = "CREATE TABLE \"x FROM STDIN\" (id INT, label TEXT)";
    copy_wire(&mut wire, false, tbl, None, false).await;
    let mut want = String::new();
    for (ext, n, body) in [(false, 1, "1\talpha\n"), (true, 2, "2\tbeta\n")] {
        want.push_str(body);
        let in_sql = "COPY \"x FROM STDIN\" (id, label) FROM  STDIN;";
        let r = copy_wire(&mut wire, ext, in_sql, Some(body.as_bytes()), false).await;
        assert_eq!((r.0, r.1), (None, vec!["COPY 1".into()]), "ext={ext}");
        let out_sql = "/* FROM STDIN */ COPY \"x FROM STDIN\" (id, label) TO\nSTDOUT";
        let r = copy_wire(&mut wire, ext, out_sql, None, true).await;
        let tag = vec![format!("COPY {n}")];
        assert_eq!((r.0, r.1, r.2), (None, tag, want.as_bytes().into()));
        let bad = if ext {
            "COPY \"x FROM STDIN\" FROM STDIN; SELECT 1"
        } else {
            "COPY \"x FROM STDIN\" FROM STDIN garbage"
        };
        let (delim_e, delim_d) = (
            if ext {
                "COPY \"x FROM STDIN\" FROM STDIN WITH (DELIMITER E'\\';')"
            } else {
                "COPY \"x FROM STDIN\" FROM STDIN WITH (DELIMITER E'\\';');;"
            },
            "COPY \"x FROM STDIN\" FROM STDIN (DELIMITER $t$;$t$)",
        );
        for (sql, code) in [
            (
                "COPY \"x FROM STDIN\" TO STDOUT WITH (FORMAT bogus)",
                "0A000",
            ),
            (bad, "42601"),
            (delim_e, "42601"),
            (delim_d, "42601"),
            ("COPY \"x FROM STDIN\" FROM STDIN WITH", "42601"),
            ("COPY \"x FROM STDIN\" FROM STDIN WITH ()", "42601"),
            (
                "COPY \"x FROM STDIN\" FROM STDIN WITH (FORMAT csv, DELIMITER 'N')",
                "42601",
            ),
            (
                "COPY \"x FROM STDIN\" FROM STDIN WITH (DELIMITER 't', FORMAT text)",
                "42601",
            ),
            (
                "COPY \"x FROM STDIN\" FROM STDIN WITH (HEADER TRUE, HEADER FALSE)",
                "42601",
            ),
            (
                "COPY \"x FROM STDIN\" FROM STDIN WITH (FORMAT csv,)",
                "42601",
            ),
            ("COPY \"x FROM STDIN\" FROM STDIN DELIMITER '||'", "42601"),
            ("COPY \"\" FROM STDIN", "42601"),
            ("COPY \"x FROM STDIN\" (\"\") FROM STDIN", "42601"),
            ("COPY \"\".\"ok\" TO STDOUT", "42601"),
        ] {
            let r = copy_wire(&mut wire, ext, sql, None, false).await;
            assert_eq!(r.0.as_deref(), Some(code), "ext={ext}");
        }
        assert_eq!(
            copy_wire(&mut wire, ext, "SELECT ''", None, false).await.0,
            None,
            "ext={ext}"
        );
        let sel = "SELECT id FROM \"x FROM STDIN\" ORDER BY id";
        assert_eq!(copy_wire(&mut wire, ext, sel, None, false).await.3, n);
    }

    // 11. COPY IN ignores interleaved Flush/Sync and aborts on unexpected frontend messages.
    let ok_in = timeout(Duration::from_secs(5), async {
        let in_sql = "COPY \"x FROM STDIN\" (id, label) FROM STDIN";
        wire.write_frame(b'P', &[b"s_ok\0", in_sql.as_bytes(), b"\0\0\0"].concat())
            .await;
        wire.write_frame(b'B', b"p_ok\0s_ok\0\0\0\0\0\0\0").await;
        wire.write_frame(b'E', b"p_ok\0\0\0\0\0").await;
        wire.write_frame(b'H', &[]).await;
        while wire.read_frame().await.0 != b'G' {}
        wire.write_frame(b'd', b"3\tgamma\n").await;
        wire.write_frame(b'H', &[]).await;
        wire.write_frame(b'S', &[]).await;
        wire.write_frame(b'd', b"4\tdelta\n").await;
        wire.write_frame(b'c', &[]).await;
        wire.write_frame(b'C', b"Ss_ok\0").await;
        wire.write_frame(b'S', &[]).await;
        let (mut err, mut tags, mut saw_close) = (None, vec![], false);
        loop {
            match wire.read_frame().await {
                (b'C', b) => tags.push(String::from_utf8(b[..b.len() - 1].to_vec()).unwrap()),
                (b'3', _) => saw_close = true,
                (b'E', b) => err = Some(parse_error_fields(&b).0),
                (b'Z', b) => break (err, tags, saw_close, b),
                _ => {}
            }
        }
    })
    .await
    .expect("COPY IN Flush/Sync positive control timeout");
    assert_eq!(ok_in, (None, vec!["COPY 2".into()], true, vec![b'I']));

    let ext_abort = timeout(Duration::from_secs(5), async {
        let in_sql = "COPY \"x FROM STDIN\" (id, label) FROM STDIN";
        wire.write_frame(b'P', &[b"s_ab\0", in_sql.as_bytes(), b"\0\0\0"].concat())
            .await;
        wire.write_frame(b'B', b"p_ab\0s_ab\0\0\0\0\0\0\0").await;
        wire.write_frame(b'E', b"p_ab\0\0\0\0\0").await;
        wire.write_frame(b'H', &[]).await;
        while wire.read_frame().await.0 != b'G' {}
        wire.write_frame(b'd', b"5\taborted-ext\n").await;
        wire.write_frame(b'C', b"Ss_ab\0").await;
        wire.write_frame(b'c', &[]).await;
        wire.write_frame(b'S', &[]).await;
        let (mut err, mut tags, mut saw_close) = (None, vec![], false);
        loop {
            match wire.read_frame().await {
                (b'C', b) => tags.push(String::from_utf8(b[..b.len() - 1].to_vec()).unwrap()),
                (b'3', _) => saw_close = true,
                (b'E', b) => err = Some(parse_error_fields(&b).0),
                (b'Z', b) => break (err, tags, saw_close, b),
                _ => {}
            }
        }
    })
    .await
    .expect("extended COPY IN abort timeout");
    assert_eq!(ext_abort, (Some("42601".into()), vec![], false, vec![b'I']));

    // Unexpected Close must not have been queued or executed.
    let desc_after_abort = timeout(Duration::from_secs(5), async {
        wire.write_frame(b'D', b"Ss_ab\0").await;
        wire.write_frame(b'C', b"Ss_ab\0").await;
        wire.write_frame(b'S', &[]).await;
        let (mut err, mut saw_param_desc, mut saw_close) = (None, false, false);
        loop {
            match wire.read_frame().await {
                (b't', _) => saw_param_desc = true,
                (b'3', _) => saw_close = true,
                (b'E', b) => err = Some(parse_error_fields(&b).0),
                (b'Z', b) => break (err, saw_param_desc, saw_close, b),
                _ => {}
            }
        }
    })
    .await
    .expect("Describe after aborted COPY IN timeout");
    assert_eq!(desc_after_abort, (None, true, true, vec![b'I']));

    let simple_abort = timeout(Duration::from_secs(5), async {
        let in_sql = "COPY \"x FROM STDIN\" (id, label) FROM STDIN";
        wire.write_frame(b'Q', &[in_sql.as_bytes(), b"\0"].concat())
            .await;
        while wire.read_frame().await.0 != b'G' {}
        wire.write_frame(b'd', b"6\taborted-simple\n").await;
        wire.write_frame(
            b'Q',
            b"INSERT INTO \"x FROM STDIN\" VALUES (7, 'queued-simple')\0",
        )
        .await;
        wire.write_frame(b'c', &[]).await;
        let (mut err, mut tags) = (None, vec![]);
        loop {
            match wire.read_frame().await {
                (b'C', b) => tags.push(String::from_utf8(b[..b.len() - 1].to_vec()).unwrap()),
                (b'E', b) => err = Some(parse_error_fields(&b).0),
                (b'Z', b) => break (err, tags, b),
                _ => {}
            }
        }
    })
    .await
    .expect("simple COPY IN abort timeout");
    assert_eq!(simple_abort, (Some("42601".into()), vec![], vec![b'I']));

    let sel = "SELECT id FROM \"x FROM STDIN\" ORDER BY id";
    assert_eq!(copy_wire(&mut wire, true, sel, None, false).await.3, 4);
    assert_eq!(copy_wire(&mut wire, false, sel, None, false).await.3, 4);

    timeout(Duration::from_secs(5), wire.write_frame(b'X', &[]))
        .await
        .unwrap();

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
    for (ext, sql, want, id) in [
        (false, "SET SESSION search_path TO tenant", "tenant", "2"),
        (true, "SET\tSESSION\nsearch_path\t=\tpublic", "public", "1"),
        (true, "SET SESSION search_path TO tenant", "tenant", "2"),
        (false, "SET LOCAL search_path TO public", "tenant", "2"),
        (
            false,
            "SET search_path TO tenant, public",
            "tenant, public",
            "2",
        ),
        (false, "SET application_name TO 'a=b'", "a=b", ""),
        (true, "SET application_name = 'a=b'", "a=b", ""),
        (false, "SET application_name TO 'O''Brien'", "O'Brien", ""),
    ] {
        let r = if ext {
            prod.extended_query(sql, &[], &[], &[], &[]).await
        } else {
            prod.simple_query(sql).await
        };
        assert_eq!(
            (r.error_sqlstate.as_deref(), &r.tags[..]),
            (None, &["SET".into()][..]),
            "{sql}"
        );
        let key = if id.is_empty() {
            "application_name"
        } else {
            "search_path"
        };
        let got = prod.query_ok(&format!("SHOW {key}")).await;
        assert_eq!(got.rows[0][0].as_deref(), Some(want), "{sql}");
        if !id.is_empty() {
            assert_eq!(
                prod.query_ok("SELECT id FROM p_sp").await.rows[0][0].as_deref(),
                Some(id)
            );
        }
    }
    let bad = prod.simple_query("SET application_name = 1 2").await;
    assert_eq!(bad.error_sqlstate.as_deref(), Some("42601"));
    assert_eq!(
        prod.query_ok("SHOW application_name").await.rows[0][0].as_deref(),
        Some("O'Brien")
    );
    assert_eq!(
        client.query_ok("SHOW search_path").await.rows[0][0].as_deref(),
        Some("public")
    );
    for (steps, mt, es, et) in [
        ("SET LOCAL search_path TO tenant", true, "COMMIT", false),
        ("SET search_path TO tenant", true, "ROLLBACK", false),
        ("SET search_path TO tenant", true, "COMMIT", true),
        (
            "SET search_path TO tenant;SET LOCAL search_path TO public",
            false,
            "COMMIT",
            true,
        ),
        (
            "SAVEPOINT sp;SET search_path TO tenant;ROLLBACK TO SAVEPOINT sp",
            false,
            "COMMIT",
            false,
        ),
        (
            "SET search_path TO tenant;SAVEPOINT sp;SET LOCAL search_path TO public;ROLLBACK TO SAVEPOINT sp",
            true,
            "COMMIT",
            true,
        ),
    ] {
        for ext in [false, true] {
            prod.query_ok("SET search_path TO public; BEGIN").await;
            for sql in steps.split(';') {
                let r = if ext {
                    prod.extended_query(sql, &[], &[], &[], &[]).await
                } else {
                    prod.simple_query(sql).await
                };
                assert_eq!(r.error_sqlstate, None, "ext={ext} {sql}: {r:?}");
            }
            for (end, t) in [(false, mt), (true, et)] {
                if end {
                    prod.query_ok(es).await;
                }
                let (want_p, want_id) = if t { ("tenant", "2") } else { ("public", "1") };
                for (q, want) in [
                    ("SHOW search_path", want_p),
                    ("SELECT id FROM p_sp", want_id),
                ] {
                    let r = if ext && !end {
                        prod.extended_query(q, &[], &[], &[], &[]).await
                    } else {
                        prod.simple_query(q).await
                    };
                    assert_eq!(
                        r.rows.first().and_then(|w| w[0].as_deref()),
                        Some(want),
                        "ext={ext} end={end} {q} {steps}"
                    );
                }
            }
        }
    }
    prod.query_ok("SET as_of TO 42; SET search_path TO tenant")
        .await;
    for (sql, state, key, keep) in [
        ("SET as_of TO 'invalid'", "22P02", "as_of", "42"),
        ("SET as_of TO 1, 2", "22P02", "as_of", "42"),
        ("SET LOCAL as_of TO -1", "22P02", "as_of", "42"),
        ("SET search_path TO ''", "0A000", "search_path", "tenant"),
    ] {
        for ext in [false, true] {
            let r = if ext {
                prod.extended_query(sql, &[], &[], &[], &[]).await
            } else {
                prod.simple_query(sql).await
            };
            assert_eq!(
                (r.error_sqlstate.as_deref(), r.tags.contains(&"SET".into())),
                (Some(state), false),
                "ext={ext} {sql}"
            );
            assert_eq!(
                prod.query_ok(&format!("SHOW {key}")).await.rows[0][0].as_deref(),
                Some(keep),
                "ext={ext} {sql}"
            );
        }
    }
    let t = prod.query_ok("SET statement_timeout = '2s'; BEGIN; SET TRANSACTION READ ONLY; SET LOCAL statement_timeout = 0").await;
    assert_eq!(t.tags, ["SET", "BEGIN", "SET", "SET"]);
    assert_eq!(
        prod.query_ok("SHOW statement_timeout").await.rows[0][0].as_deref(),
        Some("0")
    );
    assert_eq!(
        prod.query_ok("COMMIT; SHOW statement_timeout").await.rows[0][0].as_deref(),
        Some("2000")
    );
    use contracts::rdb::{
        RdbCommandTag as Tag, RdbQueryResult, RdbResponse, RdbRow, RdbValue as V,
        decode_rdb_response, encode_rdb_response, rdb_query_result_frame_bytes,
    };
    let set = Tag::Set {
        name: "search_path".into(),
        values: vec!["a,b".into(), "tenant".into()],
        local: false,
    };
    let commit = Tag::CommitWithSettings(std::collections::BTreeMap::from([(
        "statement_timeout".into(),
        vec!["5".into()],
    )]));
    for (tag, want) in [(set, "SET"), (commit, "COMMIT")] {
        let rt = RdbResponse::Query(RdbQueryResult::empty(tag.clone(), None));
        assert_eq!(
            decode_rdb_response(&encode_rdb_response(&rt).unwrap()).unwrap(),
            rt
        );
        assert_eq!(tag.to_pg_tag(), want);
    }
    let mut q = RdbQueryResult::empty(Tag::Select(1), None);
    let row = RdbRow {
        values: vec![V::Float4(f32::from_bits(0xffc0_0001))],
    };
    q.rows.push(row);
    let f = encode_rdb_response(&RdbResponse::Query(q.clone())).unwrap();
    assert_eq!(rdb_query_result_frame_bytes(&q), f.len());
    let RdbResponse::Query(d) = decode_rdb_response(&f).unwrap() else {
        panic!()
    };
    assert!(matches!(d.rows[0].values[0], V::Float4(x) if x.to_bits() == 0xffc0_0001));
    assert!(serde_json::from_str::<V>(r#"{"Float4":"NaN:0x7fc00000"}"#).is_err());
    let di = contracts::branch::DiffImage::Rdb(vec![("f".into(), V::Float4(f32::NAN))]);
    assert!(matches!(
        di.bounded(),
        contracts::branch::DiffImage::Unavailable
    ));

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

    // 4b. Duplicate supplied names fail with BadRequest before dispatch;
    // repeated SQL references with one value remain valid (batch reuse is covered in step 2).
    let p = |k, v| json!({"name": k, "value": {"longValue": v}});
    let s = |k, v| json!({"name": k, "value": {"stringValue": v}});
    for params in [
        vec![p("bal", 999), p("id", 2), p("id", 3)],
        vec![p("bal", 888), p("id", 3), p("id", 2)],
        vec![p("bal", 777), p("id", 2), p("id", 2)],
    ] {
        let q = "UPDATE accounts SET balance = :bal WHERE id = :id";
        let (st, err, _) = akia_cli.execute(q, json!({"parameters": params})).await;
        assert_eq!((st, err.as_deref()), (400, Some("BadRequestException")));
    }
    let batch = json!({
        "resourceArn": resource_arn, "secretArn": secret_arn, "database": "postgres",
        "sql": "INSERT INTO accounts (id, owner, balance) VALUES (:id, :owner, :bal)",
        "parameterSets": [
            [p("id", 4), s("owner", "dave"), p("bal", 400)],
            [p("id", 5), p("id", 6), s("owner", "eve"), p("bal", 500)]
        ]
    });
    let (st, err, _) = akia_cli.call("/BatchExecute", &batch).await;
    assert_eq!((st, err.as_deref()), (400, Some("BadRequestException")));
    let (bad, sv) = (Some("BadRequestException"), |x| json!({"stringValue": x}));
    let (nested, dec) = (
        r#"{"a":[null,"x\n\"y\u0041"]}"#,
        "9007199254740993.1234567890",
    );
    for (q, val, hint, want) in [
        ("SELECT :v AS v", sv("{"), Some("JSON"), Err(bad)),
        ("SELECT $1 AS v", sv("{"), Some("JSON"), Err(bad)),
        ("SELECT :v AS v", sv("1e+"), Some("DECIMAL"), Err(bad)),
        ("SELECT $1 AS v", sv("1e+"), Some("DECIMAL"), Err(bad)),
        (
            "SELECT :v AS v",
            sv(nested),
            Some("JSON"),
            Ok(json!({"a": [null, "x\n\"yA"]})),
        ),
        (
            "SELECT :v IS NULL AS v",
            sv("null"),
            Some("JSON"),
            Ok(json!(false)),
        ),
        (
            "SELECT :v IS NULL AS v",
            json!({"isNull": true}),
            Some("JSON"),
            Ok(json!(true)),
        ),
        ("SELECT :v AS v", sv(dec), Some("DECIMAL"), Ok(json!(dec))),
        ("SELECT :v AS v", sv("{"), None, Ok(json!("{"))),
        ("SELECT $1 AS v", sv("1e+"), None, Ok(json!("1e+"))),
    ] {
        let mut param = json!({"name": "v", "value": val});
        if let Some(h) = hint {
            param["typeHint"] = json!(h);
        }
        let ex = json!({"formatRecordsAs": "JSON", "parameters": [param]});
        let (st, err, body) = akia_cli.execute(q, ex).await;
        match want {
            Err(e) => assert_eq!((st, err.as_deref()), (400, e), "{q} {hint:?}"),
            Ok(w) => {
                let rows: serde_json::Value =
                    serde_json::from_str(body["formattedRecords"].as_str().unwrap()).unwrap();
                assert_eq!((st, &rows[0]["v"]), (200, &w), "{q} {hint:?}");
            }
        }
    }
    let mut bad_batch = batch.clone();
    bad_batch["parameterSets"][1] =
        json!([p("id", 5), {"name": "owner", "value": sv("{"), "typeHint": "JSON"}, p("bal", 500)]);
    let (st, err, _) = akia_cli.call("/BatchExecute", &bad_batch).await;
    assert_eq!((st, err.as_deref()), (400, Some("BadRequestException")));
    let q = "SELECT id, balance FROM accounts WHERE id = :id OR id = :id ORDER BY id ASC";
    let (st, _, dup_ref) = akia_cli
        .execute(
            q,
            json!({"formatRecordsAs": "JSON", "parameters": [p("id", 2)]}),
        )
        .await;
    assert_eq!(
        (st, &dup_ref["formattedRecords"]),
        (200, &json!(r#"[{"balance":300,"id":2}]"#))
    );
    let q = "SELECT id, balance FROM accounts ORDER BY id ASC";
    let (st, _, rows) = akia_cli
        .execute(q, json!({"formatRecordsAs": "JSON"}))
        .await;
    let expect = json!(r#"[{"balance":500,"id":1},{"balance":300,"id":2},{"balance":700,"id":3}]"#);
    assert_eq!((st, &rows["formattedRecords"]), (200, &expect));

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

async fn copy_wire<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    c: &mut PgTestClient<S>,
    ext: bool,
    sql: &str,
    mut copy_in: Option<&[u8]>,
    expect_out: bool,
) -> (Option<String>, Vec<String>, Vec<u8>, usize) {
    timeout(Duration::from_secs(5), async {
        if !ext {
            c.write_frame(b'Q', &[sql.as_bytes(), b"\0"].concat()).await;
        } else {
            c.write_frame(b'P', &[b"\0", sql.as_bytes(), b"\0\0\0"].concat())
                .await;
            c.write_frame(b'B', b"\0\0\0\0\0\0\0\0").await;
            c.write_frame(b'D', b"P\0").await;
            c.write_frame(b'E', b"\0\0\0\0\0").await;
            if copy_in.is_some() {
                c.write_frame(b'H', &[]).await;
            } else {
                c.write_frame(b'C', b"S\0").await;
                c.write_frame(b'S', &[]).await;
            }
        }
        let (mut err, mut tags, mut out, mut rows, mut saw_out) = (None, vec![], vec![], 0, false);
        loop {
            match c.read_frame().await {
                (b'G', _) => {
                    let data = copy_in.take().expect("false CopyIn");
                    c.write_frame(b'd', data).await;
                    c.write_frame(b'c', &[]).await;
                    if ext {
                        c.write_frame(b'C', b"S\0").await;
                        c.write_frame(b'S', &[]).await;
                    }
                }
                (b'H', _) if expect_out => saw_out = true,
                (b'H', _) => panic!("unexpected CopyOut: {sql}"),
                (b'd', b) => out.extend_from_slice(&b),
                (b'D', _) => rows += 1,
                (b'C', b) => tags.push(String::from_utf8(b[..b.len() - 1].to_vec()).unwrap()),
                (b'E', b) => err = Some(parse_error_fields(&b).0),
                (b'Z', _) => {
                    assert!(copy_in.is_none() && (!expect_out || saw_out), "{sql}");
                    return (err, tags, out, rows);
                }
                _ => {}
            }
        }
    })
    .await
    .expect("pgwire COPY timeout")
}

#[tokio::test]
async fn enrolled_agent_answers_first_catalog_write_and_saturating_sends() {
    let mut config = None;
    let cluster = ConsoleCluster::start_with_agent_config("rdb-enrolled", 91, |cfg| {
        config = Some(cfg.clone());
    })
    .unwrap();
    let (cert, key) =
        ConsoleCluster::sign_leaf_bytes(&cluster.ca, 202, PeerRole::Agent, "rdb").unwrap();
    let mtls = AgentPoolConfig::mtls(cluster.ca.cert_pem().as_bytes(), &cert, &key).unwrap();
    let connect = |addr| AgentPool::direct(AgentEndpoint::direct(addr), mtls.clone()).unwrap();
    let pool = connect(cluster.agent.rpc_addr());
    let rdb = Arc::new(pool.rdb_client().unwrap());
    let sqs = pool.sqs_client().unwrap();
    let session = RdbSessionContext::default();
    // The first statement bootstraps the catalog and must answer without a retry.
    for sql in [
        "SELECT current_database()",
        "CREATE TABLE t (id INT8 PRIMARY KEY)",
        "INSERT INTO t VALUES (7)",
    ] {
        rdb.execute_statement(&session, sql, &[]).await.expect(sql);
    }

    let queue = CreateQueueReq {
        namespace: "rdb".into(),
        queue_name: "burst".into(),
        attributes: Default::default(),
        tags: Default::default(),
    };
    let queue_url = sqs.create_queue(&queue).await.unwrap().queue_url;
    let send = format!("SELECT aws_sqs.send_message('{queue_url}', 'body')");
    // Far more senders than node credits admit at once; every one must finish, once.
    let mut burst = tokio::task::JoinSet::new();
    for _ in 0..48 {
        let (rdb, session, send) = (rdb.clone(), session.clone(), send.clone());
        burst.spawn(async move { rdb.execute_statement(&session, &send, &[]).await });
    }
    for result in burst.join_all().await {
        result.unwrap();
    }
    let tx = rdb
        .begin_tx(&session, Default::default(), false)
        .await
        .unwrap()
        .tx_id;
    let in_tx = RdbSessionContext {
        tx_id: Some(tx),
        ..session.clone()
    };
    rdb.execute_statement(&in_tx, &send, &[]).await.unwrap();
    rdb.commit_tx(&in_tx, tx).await.unwrap();
    let depth = GetQueueAttributesReq {
        queue_url,
        attribute_names: vec!["All".into()],
    };
    let attributes = sqs.get_queue_attributes(&depth).await.unwrap().attributes;
    assert_eq!(attributes["ApproximateNumberOfMessages"], "49");

    cluster.agent.shutdown().unwrap();
    let agent = AgentNode::start(config.unwrap()).unwrap();
    let rdb = connect(agent.rpc_addr()).rdb_client().unwrap();
    let rows = rdb
        .execute_statement(&session, "SELECT id FROM t", &[])
        .await
        .unwrap()
        .rows;
    assert_eq!(rows[0].values, [RdbValue::Int8(7)]);
}
