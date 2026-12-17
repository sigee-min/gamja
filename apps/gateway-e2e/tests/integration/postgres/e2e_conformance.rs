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
    DataApiClient, LiveRdbStack, PgTestClient, generate_rds_auth_token, mint_akia_key,
    mint_asia_sts_creds, send_rds_data_request,
};
use contracts::sqs::{CreateQueueReq, ReceiveMessageReq};
use gamja_gateway::rdb::{PgTlsMode, RdbGatewayConfig};
use pki::now_secs;
use serde_json::json;

#[test]
fn sql_markers_ignore_protected_text_across_protocols() {
    use gamja_gateway::rdb::{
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
        assert!(rewrite_named_sql(&sql).is_err());
        let named_sql =
            format!(" ; SELECT :z::text, {protected} :_a2, :z, x:=:z ; ; SELECT :_a2; ");
        let (rewritten, names) = rewrite_named_sql(&named_sql).unwrap();
        assert_eq!(names, ["z", "_a2"]);
        assert_eq!(
            rewritten,
            format!(" ; SELECT $1::text, {protected} $2, $1, x:=$1 ; ; SELECT $2; ")
        );
        assert_eq!(count_positional_params(&sql).unwrap(), 3);
        assert_eq!(split_sql_statements(&sql), [first.as_str(), "SELECT :_a2"]);
    }

    for opener in ["'", "\"", "--", "/*", "/* nested /* */", "$$", "$tag$"] {
        for tail in ["한", ";"] {
            let sql = format!("SELECT {opener}:hidden $9 ; {tail}");
            assert_eq!(rewrite_named_sql(&sql).unwrap(), (sql.clone(), vec![]));
            assert_eq!(count_positional_params(&sql).unwrap(), 0);
            assert_eq!(split_sql_statements(&sql), [sql.as_str()]);
        }
    }
    for ident in ["a$b$", "a$1", "_a$2"] {
        let first = format!("SELECT {ident}, :param");
        let sql = format!("{first}; SELECT $1");
        assert_eq!(
            rewrite_named_sql(&first).unwrap(),
            (format!("SELECT {ident}, $1"), vec!["param".to_owned()])
        );
        assert!(rewrite_named_sql(&sql).is_err());
        assert_eq!(count_positional_params(&first).unwrap(), 0);
        assert_eq!(count_positional_params(&sql).unwrap(), 1);
        assert_eq!(split_sql_statements(&sql), [first.as_str(), "SELECT $1"]);
    }
    assert!(split_sql_statements(" ; ; \n").is_empty());
}

#[test]
fn sql_markers_keep_binding_order_and_validate_before_parse_allocation() {
    use contracts::rdb::RdbValue;
    use gamja_gateway::rdb::{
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
    let (_, names) = rewrite_named_sql("SELECT :a,:b,:a").unwrap();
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
    let (_, positional) = rewrite_named_sql("SELECT $1,$2").unwrap();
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

#[tokio::test]
async fn rds_data_api_resolves_secret_arn_and_binds_db_user() {
    let good_secret_arn = "arn:gamja:secretsmanager:us-east-1:root:secret:app-db-creds";
    let bad_pw_secret_arn = "arn:gamja:secretsmanager:us-east-1:root:secret:app-db-bad-pw";

    let stack = LiveRdbStack::with_secrets(
        1,
        None,
        None,
        vec![
            (
                good_secret_arn,
                "app_secret_user",
                "Secret-Role-Password-123!",
            ),
            (bad_pw_secret_arn, "app_secret_user", "wrong-password"),
        ],
    )
    .await;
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

    stack.shutdown().await;
}

#[test]
fn config_env_overrides_and_validation_rules() {
    use gateway_kit::GatewayConfigSpec as _;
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
    let stack = LiveRdbStack::data_api(
        4,
        "arn:aws:secretsmanager:us-east-1:root:secret:crosspod-secret",
    )
    .await;
    let gw_b = stack.start_replica_gw().await;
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

    let mut pod_a = DataApiClient::new(&stack, resource_arn, secret_arn, &ak, &sk, None);
    pod_a.database = "crosspod";
    let mut pod_b = DataApiClient::new(&stack, resource_arn, secret_arn, &ak, &sk, None);
    pod_b.addr = pod_b_addr;
    pod_b.database = "crosspod";

    // 1. BeginTransaction on Pod A -> Execute/Batch/Commit on Pod B without passing `database`.
    let (st, _, begin_json) = pod_a.begin_tx().await;
    assert_eq!(st, 200, "begin on Pod A failed: {begin_json}");
    let tx_token = begin_json["transactionId"].as_str().unwrap().to_owned();
    assert!(tx_token.starts_with("tx-"));

    let (st, _, exec_json) = pod_b
        .call(
            "/Execute",
            &json!({
                "resourceArn": resource_arn, "secretArn": secret_arn, "transactionId": tx_token,
                "sql": "INSERT INTO ledger (id, label) VALUES (:id, :label)",
                "parameters": [{"name":"id","value":{"longValue":1}},{"name":"label","value":{"stringValue":"via-pod-b"}}]
            }),
        )
        .await;
    assert_eq!(st, 200, "execute on Pod B failed: {exec_json}");
    let (st, _, batch_json) = pod_b
        .call(
            "/BatchExecute",
            &json!({
                "resourceArn": resource_arn, "secretArn": secret_arn, "transactionId": tx_token,
                "sql": "INSERT INTO ledger (id, label) VALUES (:id, :label)",
                "parameterSets": [
                    [{"name":"id","value":{"longValue":2}},{"name":"label","value":{"stringValue":"batch-b1"}}],
                    [{"name":"id","value":{"longValue":3}},{"name":"label","value":{"stringValue":"batch-b2"}}]
                ]
            }),
        )
        .await;
    assert_eq!(st, 200, "batch execute on Pod B failed: {batch_json}");
    assert_eq!(
        pod_b.finish_tx("/CommitTransaction", &tx_token).await.0,
        200
    );
    let sel_json = pod_a
        .exec_ok("SELECT id, label FROM ledger ORDER BY id ASC")
        .await;
    assert_eq!(sel_json["records"].as_array().unwrap().len(), 3);

    // 2. Cross-pod rollback (Begin on Pod B -> Insert & Rollback on Pod A).
    let (st, _, rb_begin) = pod_b.begin_tx().await;
    assert_eq!(st, 200);
    let rb_tok = rb_begin["transactionId"].as_str().unwrap();
    assert_eq!(
        pod_a.call("/Execute", &json!({"resourceArn":resource_arn,"secretArn":secret_arn,"transactionId":rb_tok,"sql":"INSERT INTO ledger (id, label) VALUES (99, 'rolled-back')"})).await.0,
        200
    );
    assert_eq!(pod_a.finish_tx("/RollbackTransaction", rb_tok).await.0, 200);

    // 3. Engine-owned settings follow transactionId across stateless gateways.
    let (st, _, readonly_begin) = pod_a.begin_tx().await;
    assert_eq!(st, 200, "{readonly_begin}");
    let readonly = readonly_begin["transactionId"].as_str().unwrap();
    for (cli, sql) in [
        (&pod_a, "SET TRANSACTION READ ONLY"),
        (&pod_b, "SET LOCAL statement_timeout = '1s'"),
    ] {
        let (st, _, resp) = cli.call("/Execute", &json!({"resourceArn":resource_arn,"secretArn":secret_arn,"transactionId":readonly,"sql":sql})).await;
        assert_eq!(st, 200, "{sql}: {resp}");
    }
    let (st, _, resp) = pod_a.call("/Execute", &json!({"resourceArn":resource_arn,"secretArn":secret_arn,"transactionId":readonly,"sql":"SHOW statement_timeout"})).await;
    assert_eq!(
        (st, &resp["records"][0][0]["stringValue"]),
        (200, &json!("1000"))
    );
    let (st, kind, resp) = pod_b.call("/Execute", &json!({"resourceArn":resource_arn,"secretArn":secret_arn,"transactionId":readonly,"sql":"DELETE FROM ledger"})).await;
    assert_eq!((st, kind.as_deref()), (400, Some("DatabaseErrorException")));
    assert!(resp.to_string().contains("25006"), "{resp}");
    assert_eq!(
        pod_b.finish_tx("/RollbackTransaction", readonly).await.0,
        200
    );
    assert_eq!(
        cp_conn
            .simple_query("SELECT count(*) FROM ledger")
            .await
            .rows,
        vec![vec![Some("3".into())]]
    );

    // 4. PG wire connection vs LOCAL setting scoping.
    for (sql, want) in [
        (
            "SET statement_timeout = '2s'; BEGIN; SET LOCAL statement_timeout = 0; SHOW statement_timeout",
            "0",
        ),
        ("ROLLBACK; SHOW statement_timeout", "2000"),
        (
            "BEGIN; SET statement_timeout = '3s'; COMMIT; SHOW statement_timeout",
            "3000",
        ),
        (
            "BEGIN; SET statement_timeout = '4s'; ROLLBACK; SHOW statement_timeout",
            "3000",
        ),
    ] {
        assert_eq!(
            cp_conn.simple_query(sql).await.rows,
            vec![vec![Some(want.into())]],
            "{sql}"
        );
    }

    // 5. Tampered transactionId fails closed with 400 BadRequestException.
    let mut tampered = tx_token.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'a' { 'b' } else { 'a' });
    let (st, err_type, _) = pod_b.call("/Execute", &json!({"resourceArn":resource_arn,"secretArn":secret_arn,"transactionId":tampered,"sql":"SELECT 1"})).await;
    assert_eq!(
        (st, err_type.as_deref()),
        (400, Some("BadRequestException"))
    );

    // 6. Statement describe cancellation enters failed transaction (57014 -> 25P02 -> ROLLBACK).
    assert!(
        su.simple_query("CREATE TABLE cancellation_docs (id INT PRIMARY KEY)")
            .await
            .error_sqlstate
            .is_none()
    );
    let values = (1..=512)
        .map(|id| format!("({id})"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(
        su.simple_query(&format!("INSERT INTO cancellation_docs VALUES {values}"))
            .await
            .error_sqlstate
            .is_none()
    );
    let begin = su
        .simple_query(
            "BEGIN; INSERT INTO cancellation_docs VALUES (999); SET LOCAL statement_timeout = 1",
        )
        .await;
    assert_eq!(
        (begin.error_sqlstate.as_deref(), begin.tx_status),
        (None, b'T')
    );
    let canceled = su
        .describe_statement_pipeline(
            "SELECT a.id FROM cancellation_docs a JOIN cancellation_docs b ON a.id + b.id = 0",
        )
        .await;
    assert_eq!(
        (canceled.error_sqlstate.as_deref(), canceled.tx_status),
        (Some("57014"), b'E')
    );
    assert!(canceled.columns.is_empty() && canceled.rows.is_empty() && canceled.tags.is_empty());
    let failed = su.extended_query("SELECT 1", &[], &[], &[], &[]).await;
    assert_eq!(
        (failed.error_sqlstate.as_deref(), failed.tx_status),
        (Some("25P02"), b'E')
    );
    assert_eq!(su.simple_query("ROLLBACK").await.tx_status, b'I');
    let recovered = su
        .simple_query("SELECT count(*) FROM cancellation_docs")
        .await;
    assert_eq!(
        (recovered.rows, recovered.tx_status),
        (vec![vec![Some("512".into())]], b'I')
    );
    assert!(
        su.simple_query("DROP TABLE cancellation_docs")
            .await
            .error_sqlstate
            .is_none()
    );
    drop((cp_conn, su));

    // 7. Edge mTLS gateway admits only PeerRole::Edge client certificates.
    let edge_addr = gw_b.pg_addr();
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
    assert_eq!(
        edge_client.simple_query("SELECT 1").await.rows,
        vec![vec![Some("1".into())]]
    );
    drop(edge_client);
    assert!(
        PgTestClient::try_ssl_upgrade(edge_addr, &stack.ca_pem, None)
            .await
            .is_err()
    );
    let (wrong_cert, wrong_key) = stack.wrong_role_client_pems();
    assert!(
        PgTestClient::try_ssl_upgrade(edge_addr, &stack.ca_pem, Some((&wrong_cert, &wrong_key)))
            .await
            .is_err()
    );

    gw_b.shutdown().await.unwrap();
    stack.shutdown().await;
}
