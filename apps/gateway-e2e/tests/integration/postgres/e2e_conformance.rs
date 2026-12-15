//! End-to-end conformance suite for `gamja-gw-rdb`:
//! 1. `:5432` PostgreSQL v3 `SCRAM-SHA-256` & TLS + AWS `rds-db:connect` (`ASIA...` STS + `AKIA...`)
//! 2. Simple & Extended Query (`$1, $2`), `pg_catalog` / `information_schema`, interactive MVCC
//!    (`BEGIN`/`SAVEPOINT`/`ROLLBACK TO`/`COMMIT`), `pgvector` (`vector(3)` + `<->`/`<=>` + `USING hnsw`),
//!    `aws_sqs.send_message(...)` outbox, `0ms` COW SQL branching + `AS OF SYSTEM TIME`, and `COPY IN/OUT`
//! 3. `:8086` AWS RDS Data API (`RDSDataService`) SigV4 `"rds-data"` transactions, batch, JSON formatting, and IAM Authz
//! 4. Config & environment validation
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common;

use common::{
    LiveRdbStack, PgTestClient, generate_rds_auth_token, mint_akia_key, mint_asia_sts_creds,
    send_rds_data_request,
};
use contracts::sqs::{CreateQueueReq, ReceiveMessageReq};
use gamja_gw_rdb::{PgTlsMode, RdbGatewayConfig};
use pki::now_secs;
use serde_json::json;

#[test]
fn sql_markers_ignore_protected_text_across_protocols() {
    use gamja_gw_rdb::{
        data_api::params::rewrite_named_sql,
        pgwire::sql_util::{count_positional_params, split_sql_statements},
    };

    for protected in [
        "'한글'' :hidden $9 ;'",
        r#""字"" :hidden $9 ;""#,
        "-- :hidden $9 ;\n",
        "/* outer /* $8 */ :hidden $9 ; */",
        "$$:hidden $9 ; 漢字$$",
        "$tag_1$:hidden $9 ; $$ $Tag_1$ 🥔$tag_1$",
    ] {
        let first = format!("SELECT :z::text, {protected} :_a2, :z, x:=:z, $3");
        let sql = format!(" ; {first} ; ; SELECT :_a2; ");
        let (rewritten, names) = rewrite_named_sql(&sql);
        assert_eq!(names, ["z", "_a2"]);
        assert_eq!(
            rewritten,
            format!(" ; SELECT $1::text, {protected} $2, $1, x:=$1, $3 ; ; SELECT $2; ")
        );
        assert_eq!(count_positional_params(&sql).unwrap(), 3);
        assert_eq!(split_sql_statements(&sql), [first.as_str(), "SELECT :_a2"]);
    }

    for opener in ["'", "\"", "--", "/*", "/* nested /* */", "$$", "$tag$"] {
        for tail in ["한", ";"] {
            let sql = format!("SELECT {opener}:hidden $9 ; {tail}");
            assert_eq!(rewrite_named_sql(&sql), (sql.clone(), vec![]));
            assert_eq!(count_positional_params(&sql).unwrap(), 0);
            assert_eq!(split_sql_statements(&sql), [sql.as_str()]);
        }
    }
    for ident in ["a$b$", "a$1", "_a$2"] {
        let first = format!("SELECT {ident}, :param");
        let sql = format!("{first}; SELECT $1");
        assert_eq!(
            rewrite_named_sql(&sql),
            (
                format!("SELECT {ident}, $1; SELECT $1"),
                vec!["param".to_owned()]
            )
        );
        assert_eq!(count_positional_params(&first).unwrap(), 0);
        assert_eq!(count_positional_params(&sql).unwrap(), 1);
        assert_eq!(split_sql_statements(&sql), [first.as_str(), "SELECT $1"]);
    }
    assert!(split_sql_statements(" ; ; \n").is_empty());
}

#[test]
fn sql_markers_keep_binding_order_and_validate_before_parse_allocation() {
    use contracts::rdb::RdbValue;
    use gamja_gw_rdb::{
        data_api::{
            params::{bind_parameters, rewrite_named_sql},
            types::SqlParameter,
        },
        pgwire::{extended::ExtendedState, sql_util::count_positional_params},
    };
    let params: Vec<SqlParameter> = serde_json::from_value(json!([
        {"name":"b","value":{"longValue":2}},
        {"name":"a","value":{"longValue":1}}
    ]))
    .unwrap();
    let (_, names) = rewrite_named_sql("SELECT :a,:b,:a");
    assert_eq!(
        bind_parameters(&names, &params).unwrap(),
        [RdbValue::Int8(1), RdbValue::Int8(2)]
    );
    assert!(
        bind_parameters(&names, &params[..1])
            .unwrap_err()
            .message
            .contains(":a")
    );
    let (_, positional) = rewrite_named_sql("SELECT $1,$2");
    assert_eq!(
        bind_parameters(&positional, &params).unwrap(),
        [RdbValue::Int8(2), RdbValue::Int8(1)]
    );
    assert_eq!(count_positional_params("$32767").unwrap(), 32767);
    let mut state = ExtendedState::default();
    for bad in ["$0", "$32768", "$184467440737095516160"] {
        let sql = format!("SELECT $$ $9 $$, {bad}");
        assert!(count_positional_params(&sql).is_err());
        assert!(state.parse("stmt".into(), sql, vec![]).is_err());
        assert_eq!(state.statement_count(), 0);
    }
}

#[tokio::test]
async fn pgwire_scram_and_rds_iam_auth_conformance() {
    let stack = LiveRdbStack::start().await;
    let pg_addr = stack.gw.pg_addr();

    // 0a. Edge mTLS listener rejects plaintext startup before database authentication.
    let plain_err = PgTestClient::connect_plain(pg_addr, "postgres", "postgres", None)
        .await
        .err()
        .expect("plaintext startup must fail closed in edge_mtls mode");
    assert_eq!(plain_err.0, "28000");

    // 0b. Passwordless loopback bypass is permanently deleted: zero-password postgres MUST fail closed!
    let no_pw_err = PgTestClient::connect_tls(
        pg_addr,
        &stack.ca_pem,
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        "postgres",
        "postgres",
        None,
    )
    .await
    .err()
    .expect("passwordless loopback postgres login must fail closed");
    assert_eq!(no_pw_err.0, "28P01");

    // Bootstrap roles via authenticated IAM SigV4 `postgres` superuser over TLS.
    let mut admin = stack.connect_postgres_iam("postgres").await;
    let r1 = admin
        .simple_query(
            "CREATE ROLE scram_user WITH LOGIN PASSWORD 'super-secret-pw'; \
             CREATE ROLE iam_user WITH LOGIN; \
             GRANT rds_iam TO iam_user;",
        )
        .await;
    assert!(r1.error_sqlstate.is_none(), "setup failed: {r1:?}");

    // 1. SCRAM-SHA-256 valid password succeeds over Edge mTLS TCP :5432.
    let mut scram_ok = PgTestClient::connect_tls(
        pg_addr,
        &stack.ca_pem,
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        "scram_user",
        "postgres",
        Some("super-secret-pw"),
    )
    .await
    .expect("SCRAM-SHA-256 valid login");
    let ping = scram_ok.simple_query("SELECT 42 AS answer").await;
    assert_eq!(ping.rows, vec![vec![Some("42".into())]]);

    // 2. SCRAM-SHA-256 invalid password fails closed with SQLSTATE 28P01.
    let bad_pw = PgTestClient::connect_tls(
        pg_addr,
        &stack.ca_pem,
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        "scram_user",
        "postgres",
        Some("wrong-pw"),
    )
    .await
    .err()
    .expect("wrong SCRAM password must fail");
    assert_eq!(bad_pw.0, "28P01");

    // 3. AWS RDS IAM Auth (`rds-db:connect`) over TLS (`SSLRequest` -> 'S'):
    //    (a) AKIA... static IAM key authorized for rds-db:connect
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
    let mut iam_akia = PgTestClient::connect_tls(
        pg_addr,
        &stack.ca_pem,
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        "iam_user",
        "postgres",
        Some(&akia_tok),
    )
    .await
    .expect("AKIA rds-db:connect over TLS must succeed");
    let res = iam_akia.simple_query("SELECT 7 AS lucky").await;
    assert_eq!(res.rows, vec![vec![Some("7".into())]]);

    //    (b) ASIA... STS temporary credentials with X-Amz-Security-Token
    //        The role policy uses the canonical `arn:gamja:` spelling with the AWS account alias:
    //        the gateway authorizes the canonical `arn:gamja:rds-db:` resource for both spellings.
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
    let mut iam_asia = PgTestClient::connect_tls(
        pg_addr,
        &stack.ca_pem,
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        "iam_user",
        "postgres",
        Some(&asia_tok),
    )
    .await
    .expect("ASIA STS rds-db:connect over TLS must succeed");
    assert_eq!(
        iam_asia.simple_query("SELECT 'sts-ok'").await.rows,
        vec![vec![Some("sts-ok".into())]]
    );

    //    (c) Fail-closed checks: expires > 900s, already-expired token, wrong DBUser, invalid sig, denied IAM caller.
    let over_900 = generate_rds_auth_token(
        &host_port,
        "us-east-1",
        "iam_user",
        &akia,
        &akia_secret,
        None,
        now,
        901,
    );
    let err_over = PgTestClient::connect_tls(
        pg_addr,
        &stack.ca_pem,
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        "iam_user",
        "postgres",
        Some(&over_900),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err_over.0, "28P01");

    let expired = generate_rds_auth_token(
        &host_port,
        "us-east-1",
        "iam_user",
        &akia,
        &akia_secret,
        None,
        now.saturating_sub(1200),
        300,
    );
    let err_exp = PgTestClient::connect_tls(
        pg_addr,
        &stack.ca_pem,
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        "iam_user",
        "postgres",
        Some(&expired),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err_exp.0, "28P01");

    let wrong_user = generate_rds_auth_token(
        &host_port,
        "us-east-1",
        "other_user",
        &akia,
        &akia_secret,
        None,
        now,
        300,
    );
    let err_user = PgTestClient::connect_tls(
        pg_addr,
        &stack.ca_pem,
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        "iam_user",
        "postgres",
        Some(&wrong_user),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err_user.0, "28P01");

    let mut tampered = akia_tok.clone();
    tampered.pop();
    tampered.push(if akia_tok.ends_with('a') { 'b' } else { 'a' });
    let err_sig = PgTestClient::connect_tls(
        pg_addr,
        &stack.ca_pem,
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        "iam_user",
        "postgres",
        Some(&tampered),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err_sig.0, "28P01");

    let deny_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#;
    let (denied_ak, denied_sk) = mint_akia_key(&authority, "rds-iam-denied", deny_policy).await;
    let denied_tok = generate_rds_auth_token(
        &host_port,
        "us-east-1",
        "iam_user",
        &denied_ak,
        &denied_sk,
        None,
        now,
        300,
    );
    let err_authz = PgTestClient::connect_tls(
        pg_addr,
        &stack.ca_pem,
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        "iam_user",
        "postgres",
        Some(&denied_tok),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err_authz.0, "28000");

    stack.shutdown().await;
}

#[tokio::test]
async fn pgwire_extended_mvcc_pgvector_outbox_branch_and_copy() {
    let stack = LiveRdbStack::start().await;

    let mut client = stack.connect_postgres_iam("postgres").await;

    // 1. Create database, extensions, table, and pgvector HNSW index.
    let ddl = client
        .simple_query(
            "CREATE DATABASE prod; \
             CREATE EXTENSION IF NOT EXISTS vector; \
             CREATE EXTENSION IF NOT EXISTS aws_sqs;",
        )
        .await;
    assert!(ddl.error_sqlstate.is_none(), "{ddl:?}");

    let mut prod = stack.connect_postgres_iam("prod").await;
    let tbl = prod
        .simple_query(
            "CREATE TABLE items (id INT PRIMARY KEY, label TEXT NOT NULL, emb vector(3)); \
             CREATE INDEX items_emb_hnsw ON items USING hnsw (emb vector_l2_ops);",
        )
        .await;
    assert!(tbl.error_sqlstate.is_none(), "{tbl:?}");

    // 2. pg_catalog & information_schema introspection.
    let cat = prod
        .simple_query("SELECT relname FROM pg_catalog.pg_class WHERE relname = 'items'")
        .await;
    assert!(cat.error_sqlstate.is_none(), "{cat:?}");
    assert_eq!(cat.rows, vec![vec![Some("items".into())]]);

    let info_tbl = prod
        .simple_query("SELECT table_name FROM information_schema.tables WHERE table_name = 'items'")
        .await;
    assert!(info_tbl.error_sqlstate.is_none(), "{info_tbl:?}");
    assert_eq!(info_tbl.rows, vec![vec![Some("items".into())]]);

    let info = prod
        .simple_query(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'items'",
        )
        .await;
    assert!(info.error_sqlstate.is_none(), "{info:?}");
    assert!(info.rows.len() >= 3);

    // 3. Extended Query (Parse/Bind/Describe/Execute/Sync) with $1, $2 parameters + binary int4!
    let id1 = 1i32.to_be_bytes();
    let ext_ins = prod
        .extended_query(
            "INSERT INTO items (id, label, emb) VALUES ($1, $2, '[1.0, 0.0, 0.0]'::vector(3))",
            &[23, 25],
            &[Some(&id1), Some(b"alpha")],
            &[1, 0],
            &[0],
        )
        .await;
    assert!(ext_ins.error_sqlstate.is_none(), "{ext_ins:?}");

    let ext_sel = prod
        .extended_query(
            "SELECT id, label FROM items WHERE id = $1",
            &[23],
            &[Some(b"1")],
            &[0],
            &[0],
        )
        .await;
    assert!(ext_sel.error_sqlstate.is_none(), "{ext_sel:?}");
    assert_eq!(
        ext_sel.rows,
        vec![vec![Some("1".into()), Some("alpha".into())]]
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

    assert_eq!(prod.simple_query("BEGIN").await.tx_status, b'T');
    assert!(
        prod.simple_query(
            "INSERT INTO items (id, label, emb) VALUES (2, 'beta', '[0.0, 1.0, 0.0]'::vector(3))"
        )
        .await
        .error_sqlstate
        .is_none()
    );
    assert!(
        prod.simple_query("SAVEPOINT sp1")
            .await
            .error_sqlstate
            .is_none()
    );
    assert!(
        prod.simple_query(
            "INSERT INTO items (id, label, emb) VALUES (99, 'rolled-back', '[0.0, 0.0, 1.0]'::vector(3))"
        )
        .await
        .error_sqlstate
        .is_none()
    );
    assert!(
        prod.simple_query("ROLLBACK TO SAVEPOINT sp1")
            .await
            .error_sqlstate
            .is_none()
    );
    let outbox_sql = format!(
        "SELECT aws_sqs.send_message('{}', 'pgwire-tx-event')",
        q.queue_url
    );
    assert!(
        prod.simple_query(&outbox_sql)
            .await
            .error_sqlstate
            .is_none()
    );
    assert_eq!(prod.simple_query("COMMIT").await.tx_status, b'I');

    let recv = sqs
        .receive_message(&ReceiveMessageReq {
            queue_url: q.queue_url.clone(),
            max_number_of_messages: Some(5),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(recv.messages.len(), 1);
    assert_eq!(recv.messages[0].body, "pgwire-tx-event");

    // Verify rolled-back savepoint row 99 does NOT exist, while 1 and 2 DO exist.
    let all_rows = prod
        .simple_query("SELECT id, label FROM items ORDER BY id ASC")
        .await;
    assert_eq!(
        all_rows.rows,
        vec![
            vec![Some("1".into()), Some("alpha".into())],
            vec![Some("2".into()), Some("beta".into())],
        ]
    );

    // 5. pgvector `<->` (L2) and `<=>` (cosine) nearest-neighbor ordering.
    let nn = prod
        .simple_query(
            "SELECT id, emb <-> '[0.9, 0.1, 0.0]'::vector(3) AS l2, \
             emb <=> '[0.9, 0.1, 0.0]'::vector(3) AS cos \
             FROM items ORDER BY emb <-> '[0.9, 0.1, 0.0]'::vector(3) ASC LIMIT 1",
        )
        .await;
    assert!(nn.error_sqlstate.is_none(), "{nn:?}");
    assert_eq!(nn.rows[0][0], Some("1".into()));

    // 6. 0ms COW SQL branching (`CREATE DATABASE pr_123 TEMPLATE prod`) + AS OF SYSTEM TIME!
    let branch_ddl = prod
        .simple_query("CREATE DATABASE pr_123 TEMPLATE prod")
        .await;
    assert!(branch_ddl.error_sqlstate.is_none(), "{branch_ddl:?}");

    let mut pr_branch = stack.connect_postgres_iam("pr_123").await;
    assert!(
        pr_branch
            .simple_query(
                "INSERT INTO items (id, label, emb) VALUES (3, 'branch-only', '[0.0, 0.0, 1.0]'::vector(3))"
            )
            .await
            .error_sqlstate
            .is_none()
    );
    assert_eq!(
        pr_branch
            .simple_query("SELECT id FROM items ORDER BY id ASC")
            .await
            .rows
            .len(),
        3
    );
    // `prod` remains untouched (2 rows)!
    assert_eq!(
        prod.simple_query("SELECT id FROM items ORDER BY id ASC")
            .await
            .rows
            .len(),
        2
    );
    // Time-travel `AS OF SYSTEM TIME 0` syntax executes cleanly.
    let as_of = prod
        .simple_query("SELECT id FROM items AS OF SYSTEM TIME 1000000")
        .await;
    assert!(as_of.error_sqlstate.is_none(), "{as_of:?}");

    // 7. COPY IN / COPY OUT full PostgreSQL wire round-trip.
    let copy_in = prod
        .copy_in(
            "COPY items (id, label) FROM STDIN",
            b"10\tgamma\n11\tdelta\n\\.\n",
        )
        .await;
    assert!(copy_in.error_sqlstate.is_none(), "{copy_in:?}");
    assert_eq!(copy_in.tags, vec!["COPY 2".to_owned()]);

    let (copy_out_bytes, copy_out_resp) = prod.copy_out("COPY items (id, label) TO STDOUT").await;
    assert!(copy_out_resp.error_sqlstate.is_none(), "{copy_out_resp:?}");
    assert_eq!(copy_out_resp.tags, vec!["COPY 4".to_owned()]);
    let exported = String::from_utf8(copy_out_bytes).unwrap();
    assert!(exported.contains("10\tgamma\n"));
    assert!(exported.contains("11\tdelta\n"));

    stack.shutdown().await;
}

#[tokio::test]
async fn rds_data_api_sigv4_transactions_batch_and_authz() {
    let stack = LiveRdbStack::start().await;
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

    // 1. Create table via ExecuteStatement.
    let (st, _, _) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "sql": "CREATE TABLE accounts (id INT PRIMARY KEY, owner TEXT NOT NULL, balance INT NOT NULL)"
        }),
        &akia,
        &akia_sk,
        None,
    )
    .await;
    assert_eq!(st, 200);

    // 2. BeginTransaction -> ExecuteStatement (named params + includeResultMetadata) -> BatchExecuteStatement -> CommitTransaction.
    let (st, _, begin_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/BeginTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres"
        }),
        &asia,
        &asia_sk,
        Some(&asia_tok),
    )
    .await;
    assert_eq!(st, 200);
    let tx_id = begin_json["transactionId"].as_str().unwrap().to_owned();
    assert!(tx_id.starts_with("tx-"));

    let (st, _, ins_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": tx_id,
            "sql": "INSERT INTO accounts (id, owner, balance) VALUES (:id, :owner, :bal)",
            "parameters": [
                {"name": "id", "value": {"longValue": 1}},
                {"name": "owner", "value": {"stringValue": "alice"}},
                {"name": "bal", "value": {"longValue": 500}}
            ]
        }),
        &asia,
        &asia_sk,
        Some(&asia_tok),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(ins_json["numberOfRecordsUpdated"], 1);

    let (st, _, batch_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/BatchExecute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": tx_id,
            "sql": "INSERT INTO accounts (id, owner, balance) VALUES (:id, :owner, :bal)",
            "parameterSets": [
                [
                    {"name": "id", "value": {"longValue": 2}},
                    {"name": "owner", "value": {"stringValue": "bob"}},
                    {"name": "bal", "value": {"longValue": 300}}
                ],
                [
                    {"name": "id", "value": {"longValue": 3}},
                    {"name": "owner", "value": {"stringValue": "carol"}},
                    {"name": "bal", "value": {"longValue": 700}}
                ]
            ]
        }),
        &asia,
        &asia_sk,
        Some(&asia_tok),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(batch_json["updateResults"].as_array().unwrap().len(), 2);

    let (st, _, commit_json) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/CommitTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": tx_id
        }),
        &asia,
        &asia_sk,
        Some(&asia_tok),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(commit_json["transactionStatus"], "Transaction Committed");

    // 3. Query with includeResultMetadata + AWS Field records AND formatRecordsAs: "JSON".
    let (st, _, sel_records) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "includeResultMetadata": true,
            "sql": "SELECT id, owner, balance FROM accounts WHERE balance >= :min_bal ORDER BY id ASC",
            "parameters": [{"name": "min_bal", "value": {"longValue": 500}}]
        }),
        &akia,
        &akia_sk,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(sel_records["columnMetadata"].as_array().unwrap().len(), 3);
    let recs = sel_records["records"].as_array().unwrap();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0][1]["stringValue"], "alice");
    assert_eq!(recs[1][1]["stringValue"], "carol");

    let (st, _, sel_json_fmt) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "formatRecordsAs": "JSON",
            "sql": "SELECT id, owner, balance FROM accounts ORDER BY id ASC"
        }),
        &akia,
        &akia_sk,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let parsed_rows: serde_json::Value =
        serde_json::from_str(sel_json_fmt["formattedRecords"].as_str().unwrap()).unwrap();
    assert_eq!(parsed_rows.as_array().unwrap().len(), 3);
    assert_eq!(parsed_rows[1]["owner"], "bob");
    assert_eq!(parsed_rows[1]["balance"], 300);

    // 4. BeginTransaction -> INSERT -> RollbackTransaction verifies rollback.
    let (st, _, rb_begin) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/BeginTransaction",
        &json!({"resourceArn": resource_arn, "secretArn": secret_arn, "database": "postgres"}),
        &akia,
        &akia_sk,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let rb_tx = rb_begin["transactionId"].as_str().unwrap();
    let (st, _, _) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "transactionId": rb_tx,
            "sql": "INSERT INTO accounts (id, owner, balance) VALUES (99, 'ghost', 0)"
        }),
        &akia,
        &akia_sk,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, _, rb_done) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/RollbackTransaction",
        &json!({"resourceArn": resource_arn, "secretArn": secret_arn, "transactionId": rb_tx}),
        &akia,
        &akia_sk,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(rb_done["transactionStatus"], "Rollback Complete");

    let (st, _, after_rb) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "formatRecordsAs": "JSON",
            "sql": "SELECT id FROM accounts WHERE id = 99"
        }),
        &akia,
        &akia_sk,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(after_rb["formattedRecords"], "[]");

    // 5. Missing rds-data:* IAM permission fails closed with HTTP 403 AccessDeniedException.
    let deny_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#;
    let (denied_ak, denied_sk) = mint_akia_key(&authority, "rds-data-denied", deny_policy).await;
    stack.sync_gw_authz();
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
        &denied_ak,
        &denied_sk,
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));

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

#[tokio::test]
async fn rds_data_api_resolves_secret_arn_and_binds_db_user() {
    let good_secret_arn = "arn:gamja:secretsmanager:us-east-1:root:secret:app-db-creds";
    let bad_pw_secret_arn = "arn:gamja:secretsmanager:us-east-1:root:secret:app-db-bad-pw";

    // Mock id-vault Secrets Manager (`X-Amz-Target: secretsmanager.GetSecretValue`) on the
    // cluster mTLS listener gw-rdb dials as `PeerRole::GatewayRdb`.
    let sm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sm_port = sm_listener.local_addr().unwrap().port();
    let stack =
        LiveRdbStack::start_with_id_vault(Some(format!("https://localhost:{sm_port}"))).await;
    let sm_slot = gateway_kit::http::ClusterTlsReloader::new()
        .install_material(
            &stack.id_vault_cert_pem,
            &stack.id_vault_key_pem,
            &stack.ca_pem,
        )
        .unwrap();
    let sm_good_arn = good_secret_arn.to_owned();
    let sm_bad_arn = bad_pw_secret_arn.to_owned();
    let handler = move |req: http::Request<hyper::body::Incoming>, _| {
        let g_arn = sm_good_arn.clone();
        let b_arn = sm_bad_arn.clone();
        async move {
            use http_body_util::BodyExt;
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let parsed: serde_json::Value =
                serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
            let sid = parsed["SecretId"].as_str().unwrap_or("");
            let (status, resp_body) = if sid == g_arn {
                let inner =
                    json!({"username": "app_secret_user", "password": "Secret-Role-Password-123!"})
                        .to_string();
                (
                    http::StatusCode::OK,
                    json!({"ARN": g_arn, "SecretString": inner}).to_string(),
                )
            } else if sid == b_arn {
                let inner = json!({"username": "app_secret_user", "password": "wrong-password"})
                    .to_string();
                (
                    http::StatusCode::OK,
                    json!({"ARN": b_arn, "SecretString": inner}).to_string(),
                )
            } else {
                (
                    http::StatusCode::NOT_FOUND,
                    json!({"message": "secret not found"}).to_string(),
                )
            };
            let mut resp =
                http::Response::new(http_body_util::Full::new(bytes::Bytes::from(resp_body)));
            *resp.status_mut() = status;
            resp
        }
    };
    let (sm_stop, sm_stopping) = tokio::sync::watch::channel(false);
    let sm_task = tokio::spawn(gateway_kit::http::serve_api_http(
        sm_listener,
        Some(sm_slot),
        gateway_kit::http::HttpServerConfig::api(
            8,
            std::time::Duration::from_secs(5),
            std::time::Duration::from_millis(200),
        )
        .with_allowed_roles([gateway_kit::http::PeerRole::GatewayRdb]),
        sm_stopping,
        handler,
    ));

    let authority = stack.authority();

    // Create DB role `app_secret_user` with SCRAM-SHA-256 password via IAM-authenticated postgres superuser.
    let mut su = stack.connect_postgres_iam("postgres").await;
    let r = su
        .simple_query("CREATE ROLE app_secret_user LOGIN PASSWORD 'Secret-Role-Password-123!'")
        .await;
    assert!(r.error_sqlstate.is_none(), "{r:?}");

    let resource_arn = "arn:aws:rds:us-east-1:root:cluster:default";
    let policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"rds-data:*","Resource":"{resource_arn}"}},{{"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":["{good_secret_arn}","{bad_pw_secret_arn}"]}}]}}"#
    );
    let (ak, sk) = mint_akia_key(&authority, "rds-data-secret-resolver", &policy).await;
    stack.sync_gw_authz();

    // 1. Valid secret resolves DB credentials and binds RdbSessionContext.user = "app_secret_user".
    let (st, _, resp) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": good_secret_arn,
            "database": "postgres",
            "sql": "SELECT current_user"
        }),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "resp={resp}");
    assert_eq!(resp["records"][0][0]["stringValue"], "app_secret_user");

    // 2. Wrong password in secret fails closed with 403 AccessDeniedException.
    let (st, err_type, _) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": bad_pw_secret_arn,
            "database": "postgres",
            "sql": "SELECT current_user"
        }),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_type.as_deref(), Some("AccessDeniedException"));

    let _ = sm_stop.send(true);
    let _ = sm_task.await;
    stack.shutdown().await;
}

#[test]
fn config_env_overrides_and_validation_rules() {
    let cfg = RdbGatewayConfig::from_env_with(|k| match k {
        "GAMJA_RDB_BIND" => Some("0.0.0.0:5432".into()),
        "GAMJA_RDB_DATA_API_BIND" => Some("0.0.0.0:8086".into()),
        "GAMJA_METRICS_BIND" => Some("0.0.0.0:9090".into()),
        "GAMJA_RDB_REGION" => Some("ap-northeast-2".into()),
        "GAMJA_RDB_CLUSTER" => Some("prod-aurora".into()),
        "GAMJA_PUBLIC_ORIGIN" => Some("https://rdb.example.invalid".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(cfg.base.bind.port(), 5432);
    assert_eq!(cfg.data_api_bind.port(), 8086);
    assert_eq!(cfg.region, "ap-northeast-2");
    assert_eq!(cfg.cluster, "prod-aurora");

    // Edge-fronted gateways trust forwarded headers only from PeerRole::Edge mTLS peers.
    let proxy_ips = RdbGatewayConfig::from_env_with(|k| match k {
        "GAMJA_TRUSTED_PROXY_IPS" => Some("172.30.94.2".into()),
        _ => None,
    });
    assert!(proxy_ips.is_err());

    // Reject port collision between pgwire and data API.
    let bad_ports = RdbGatewayConfig::from_env_with(|k| match k {
        "GAMJA_RDB_BIND" => Some("127.0.0.1:5432".into()),
        "GAMJA_RDB_DATA_API_BIND" => Some("127.0.0.1:5432".into()),
        _ => None,
    });
    assert!(bad_ports.is_err());

    // Enrolled Edge mTLS is the default and accepts no separate PEM configuration.
    assert_eq!(cfg.pg_tls.mode, PgTlsMode::EdgeMtls);
    let edge_mtls = RdbGatewayConfig::from_env_with(|k| match k {
        model::env::RDB_TLS_MODE => Some("edge_mtls".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(edge_mtls.pg_tls.mode, PgTlsMode::EdgeMtls);
    for field in ["cert_file", "key_file", "ca_file"] {
        let raw = format!("[pg_tls]\nmode = \"edge_mtls\"\n{field} = \"/etc/gamja/old.pem\"\n");
        assert!(toml::from_str::<RdbGatewayConfig>(&raw).is_err());
    }

    // The only non-mTLS mode is an explicit loopback-only test mode.
    assert!(
        RdbGatewayConfig::from_env_with(|k| match k {
            model::env::RDB_TLS_MODE => Some("direct".into()),
            model::env::RDB_BIND => Some("0.0.0.0:5432".into()),
            _ => None,
        })
        .is_err()
    );

    // Reject unknown GAMJA_RDB_TLS_MODE values.
    let bad_mode = RdbGatewayConfig::from_env_with(|k| match k {
        model::env::RDB_TLS_MODE => Some("bogus".into()),
        _ => None,
    });
    assert!(bad_mode.is_err());
}

#[tokio::test]
async fn data_api_stateless_cross_pod_transaction_conformance() {
    let stack = LiveRdbStack::start_with_shards(None, 4).await;
    let gw_b = stack.start_replica_gw().await;
    let pod_a_addr = stack.gw.data_api_addr();
    let pod_b_addr = gw_b.data_api_addr();
    let authority = stack.authority();

    // Create a non-default database so cross-pod token recovery of `database` is proven!
    let mut su = stack.connect_postgres_iam("postgres").await;
    assert!(
        su.simple_query("CREATE DATABASE crosspod")
            .await
            .error_sqlstate
            .is_none()
    );
    let mut cp_conn = stack.connect_postgres_iam("crosspod").await;
    assert!(
        cp_conn
            .simple_query("CREATE TABLE ledger (id INT PRIMARY KEY, label TEXT NOT NULL)")
            .await
            .error_sqlstate
            .is_none()
    );

    let resource_arn = "arn:aws:rds:us-east-1:root:cluster:default";
    let secret_arn = "arn:aws:secretsmanager:us-east-1:root:secret:crosspod-secret";
    let policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"rds-data:*","Resource":"{resource_arn}"}},{{"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"{secret_arn}"}}]}}"#
    );
    let (ak, sk) = mint_akia_key(&authority, "rds-data-crosspod", &policy).await;
    stack.sync_gw_authz();
    if let Some(auth_b) = gw_b.authority() {
        let _ = auth_b.sync_authz_epoch();
        auth_b.authorizer().invalidate_cache();
        auth_b.authorizer().record_security_sync();
    }

    // 1. BeginTransaction on Pod A targeting `database = "crosspod"`.
    let (st, _, begin_json) = send_rds_data_request(
        &stack,
        pod_a_addr,
        "/BeginTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "crosspod"
        }),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "begin on Pod A failed: {begin_json}");
    let tx_token = begin_json["transactionId"].as_str().unwrap().to_owned();
    assert!(tx_token.starts_with("tx-"));

    // 2. ExecuteStatement on Pod B WITHOUT passing `database`: Pod B recovers `crosspod` from HMAC token!
    let (st, _, exec_json) = send_rds_data_request(
        &stack,
        pod_b_addr,
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": tx_token,
            "sql": "INSERT INTO ledger (id, label) VALUES (:id, :label)",
            "parameters": [
                {"name": "id", "value": {"longValue": 1}},
                {"name": "label", "value": {"stringValue": "via-pod-b"}}
            ]
        }),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "execute on Pod B failed: {exec_json}");

    // 3. BatchExecuteStatement on Pod B within the same cross-pod transaction.
    let (st, _, batch_json) = send_rds_data_request(
        &stack,
        pod_b_addr,
        "/BatchExecute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": tx_token,
            "sql": "INSERT INTO ledger (id, label) VALUES (:id, :label)",
            "parameterSets": [
                [{"name": "id", "value": {"longValue": 2}}, {"name": "label", "value": {"stringValue": "batch-b1"}}],
                [{"name": "id", "value": {"longValue": 3}}, {"name": "label", "value": {"stringValue": "batch-b2"}}]
            ]
        }),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "batch execute on Pod B failed: {batch_json}");

    // 4. CommitTransaction on Pod B!
    let (st, _, commit_json) = send_rds_data_request(
        &stack,
        pod_b_addr,
        "/CommitTransaction",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": tx_token
        }),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "commit on Pod B failed: {commit_json}");

    // Verify all 3 rows are durably visible on Pod A!
    let (st, _, sel_json) = send_rds_data_request(
        &stack,
        pod_a_addr,
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "crosspod",
            "sql": "SELECT id, label FROM ledger ORDER BY id ASC"
        }),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "select on Pod A failed: {sel_json}");
    assert_eq!(sel_json["records"].as_array().unwrap().len(), 3);

    // 5. Cross-pod rollback (Begin on Pod B -> Insert on Pod A -> Rollback on Pod A).
    let (st, _, rb_begin) = send_rds_data_request(
        &stack,
        pod_b_addr,
        "/BeginTransaction",
        &json!({"resourceArn": resource_arn, "secretArn": secret_arn, "database": "crosspod"}),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let rb_tok = rb_begin["transactionId"].as_str().unwrap();
    let (st, _, _) = send_rds_data_request(
        &stack,
        pod_a_addr,
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": rb_tok,
            "sql": "INSERT INTO ledger (id, label) VALUES (99, 'rolled-back')"
        }),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, _, _) = send_rds_data_request(
        &stack,
        pod_a_addr,
        "/RollbackTransaction",
        &json!({"resourceArn": resource_arn, "secretArn": secret_arn, "transactionId": rb_tok}),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(st, 200);

    // Engine-owned settings must follow the transactionId across stateless gateways.
    let (st, _, readonly_begin) = send_rds_data_request(
        &stack,
        pod_a_addr,
        "/BeginTransaction",
        &json!({"resourceArn": resource_arn, "secretArn": secret_arn, "database": "crosspod"}),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "{readonly_begin}");
    let readonly = readonly_begin["transactionId"].as_str().unwrap();
    for (addr, sql) in [
        (pod_a_addr, "SET TRANSACTION READ ONLY"),
        (pod_b_addr, "SET LOCAL statement_timeout = '1s'"),
    ] {
        let (st, _, response) = send_rds_data_request(
            &stack, addr, "/Execute",
            &json!({"resourceArn": resource_arn, "secretArn": secret_arn, "transactionId": readonly, "sql": sql}),
            &ak, &sk, None,
        ).await;
        assert_eq!(st, 200, "{sql}: {response}");
    }
    let (st, _, response) = send_rds_data_request(
        &stack, pod_a_addr, "/Execute",
        &json!({"resourceArn": resource_arn, "secretArn": secret_arn, "transactionId": readonly, "sql": "SHOW statement_timeout"}),
        &ak, &sk, None,
    ).await;
    assert_eq!(st, 200, "{response}");
    assert_eq!(response["records"][0][0]["stringValue"], "1000");
    let (st, kind, response) = send_rds_data_request(
        &stack, pod_b_addr, "/Execute",
        &json!({"resourceArn": resource_arn, "secretArn": secret_arn, "transactionId": readonly, "sql": "DELETE FROM ledger"}),
        &ak, &sk, None,
    ).await;
    assert_eq!(st, 400, "{response}");
    assert_eq!(kind.as_deref(), Some("DatabaseErrorException"));
    assert!(response.to_string().contains("25006"), "{response}");
    let (st, _, response) = send_rds_data_request(
        &stack,
        pod_b_addr,
        "/RollbackTransaction",
        &json!({"resourceArn": resource_arn, "secretArn": secret_arn, "transactionId": readonly}),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(st, 200, "{response}");
    let read = cp_conn.simple_query("SELECT count(*) FROM ledger").await;
    assert_eq!(read.rows, vec![vec![Some("3".into())]]);

    // PG wire applies only the engine's validated connection setting; LOCAL is not
    // leaked into the connection and a plain SET in a rolled-back transaction is discarded.
    let res = cp_conn.simple_query("SET statement_timeout = '2s'; BEGIN; SET LOCAL statement_timeout = 0; SHOW statement_timeout").await;
    assert_eq!(res.rows, vec![vec![Some("0".into())]], "{res:?}");
    let res = cp_conn
        .simple_query("ROLLBACK; SHOW statement_timeout")
        .await;
    assert_eq!(res.rows, vec![vec![Some("2000".into())]], "{res:?}");
    let res = cp_conn
        .simple_query("BEGIN; SET statement_timeout = '3s'; COMMIT; SHOW statement_timeout")
        .await;
    assert_eq!(res.rows, vec![vec![Some("3000".into())]], "{res:?}");
    let res = cp_conn
        .simple_query("BEGIN; SET statement_timeout = '4s'; ROLLBACK; SHOW statement_timeout")
        .await;
    assert_eq!(res.rows, vec![vec![Some("3000".into())]], "{res:?}");

    // Tampered transactionId MUST fail closed with 400 BadRequestException.
    let mut tampered = tx_token.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'a' { 'b' } else { 'a' });
    let (st, err_type, _) = send_rds_data_request(
        &stack,
        pod_b_addr,
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "transactionId": tampered,
            "sql": "SELECT 1"
        }),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(err_type.as_deref(), Some("BadRequestException"));

    gw_b.shutdown().await.unwrap();
    stack.shutdown().await;
}

#[tokio::test]
async fn pgwire_statement_describe_cancellation_enters_failed_transaction() {
    let stack = LiveRdbStack::start_with_shards(None, 4).await;
    let mut client = stack.connect_postgres_iam("postgres").await;
    let ddl = client
        .simple_query("CREATE TABLE cancellation_docs (id INT PRIMARY KEY)")
        .await;
    assert!(ddl.error_sqlstate.is_none(), "{ddl:?}");
    let values = (1..=512)
        .map(|id| format!("({id})"))
        .collect::<Vec<_>>()
        .join(",");
    let insert = client
        .simple_query(&format!("INSERT INTO cancellation_docs VALUES {values}"))
        .await;
    assert!(insert.error_sqlstate.is_none(), "{insert:?}");
    let begin = client
        .simple_query(
            "BEGIN; INSERT INTO cancellation_docs VALUES (999); SET LOCAL statement_timeout = 1",
        )
        .await;
    assert!(begin.error_sqlstate.is_none(), "{begin:?}");
    assert_eq!(begin.tx_status, b'T');

    // No pair can satisfy the non-indexable predicate. Its quadratic
    // candidate evaluation crosses the 1 ms deadline without large output.
    let canceled = client
        .describe_statement_pipeline(
            "SELECT a.id FROM cancellation_docs a JOIN cancellation_docs b ON a.id + b.id = 0",
        )
        .await;
    assert_eq!(
        canceled.error_sqlstate.as_deref(),
        Some("57014"),
        "{canceled:?}"
    );
    assert_eq!(canceled.tx_status, b'E');
    assert!(canceled.columns.is_empty() && canceled.rows.is_empty() && canceled.tags.is_empty());
    let failed = client.extended_query("SELECT 1", &[], &[], &[], &[]).await;
    assert_eq!(
        failed.error_sqlstate.as_deref(),
        Some("25P02"),
        "{failed:?}"
    );
    assert_eq!(failed.tx_status, b'E');
    let rolled_back = client.simple_query("ROLLBACK").await;
    assert!(rolled_back.error_sqlstate.is_none(), "{rolled_back:?}");
    assert_eq!(rolled_back.tx_status, b'I');
    let recovered = client
        .simple_query("SELECT count(*) FROM cancellation_docs")
        .await;
    assert!(recovered.error_sqlstate.is_none(), "{recovered:?}");
    assert_eq!(recovered.rows, vec![vec![Some("512".into())]]);
    assert_eq!(recovered.tx_status, b'I');
    let dropped = client.simple_query("DROP TABLE cancellation_docs").await;
    assert!(dropped.error_sqlstate.is_none(), "{dropped:?}");
    drop(client);
    stack.shutdown().await;
}

#[tokio::test]
async fn pg_tls_gateway_uses_bootstrapped_identity_and_admits_only_edge() {
    let stack = LiveRdbStack::start().await;
    let edge_gw = stack.start_replica_gw().await;
    let edge_addr = edge_gw.pg_addr();
    let edge_tok = stack.superuser_iam_token(edge_addr.port());
    let mut edge_client = PgTestClient::connect_tls(
        edge_addr,
        &stack.ca_pem,
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        "postgres",
        "postgres",
        Some(&edge_tok),
    )
    .await
    .expect("PeerRole::Edge client must authenticate");
    let resp = edge_client.simple_query("SELECT 1").await;
    assert!(resp.error_message.is_none(), "{resp:?}");
    assert_eq!(resp.rows, vec![vec![Some("1".to_string())]]);
    drop(edge_client);

    assert!(
        PgTestClient::try_ssl_upgrade(edge_addr, &stack.ca_pem, None)
            .await
            .is_err(),
        "edge_mtls gateway must reject direct TLS client without client cert"
    );
    let (wrong_cert, wrong_key) = stack.wrong_role_client_pems();
    assert!(
        PgTestClient::try_ssl_upgrade(edge_addr, &stack.ca_pem, Some((&wrong_cert, &wrong_key)),)
            .await
            .is_err(),
        "edge_mtls gateway must reject non-Edge client certificate"
    );

    edge_gw.shutdown().await.unwrap();
    stack.shutdown().await;
}
