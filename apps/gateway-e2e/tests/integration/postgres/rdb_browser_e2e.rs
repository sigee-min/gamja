//! Live end-to-end tests for `dashboard::rdb::RdbBrowser` + `HttpRdsDataApiClient` over real
//! `gamja-agent` + `gamja-gw-rdb` (via the mTLS Edge boundary).
//!
//! Replaces the retired synthetic Data API server in `apps/console/src/user/rdb_tests.rs` and
//! `MockDataApi` SQL simulator in `crates/dashboard/src/rdb/tests.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common::{LiveRdbStack, mint_akia_key, send_rds_data_request};
use crate::portal::edge;
use contracts::iam_actions::{rds_data as rds, secretsmanager};
use dashboard::{
    data_source::{Collection, DataSource, ItemKey, MAX_PAGE_LIMIT, PageRequest, Value},
    rdb::{
        HttpRdsDataApiClient, HttpRdsDataApiConfig, NO_PRIMARY_KEY_NOTICE, RdbBrowser,
        RdbSigningCredential, RdbTarget,
    },
};
use serde_json::json;
use std::sync::Arc;

const CLUSTER: &str = "arn:aws:rds:us-east-1:000000000000:cluster:default";
const SECRET: &str = "arn:aws:secretsmanager:us-east-1:000000000000:secret:app-db";

fn build_browser(endpoint: &str, ak: &str, sk: &str) -> RdbBrowser {
    let mut cfg = HttpRdsDataApiConfig::new(endpoint, "us-east-1");
    cfg.allow_insecure_http = true;
    let client =
        Arc::new(HttpRdsDataApiClient::new(cfg, RdbSigningCredential::new(ak, sk, None)).unwrap());
    RdbBrowser::new(
        client,
        RdbTarget {
            resource_arn: CLUSTER.into(),
            secret_arn: SECRET.into(),
            database: "postgres".into(),
            schema: "public".into(),
        },
    )
}

async fn exec_seed(stack: &LiveRdbStack, ak: &str, sk: &str, sql: &str) {
    let (status, _, body) = send_rds_data_request(
        stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": CLUSTER,
            "secretArn": SECRET,
            "database": "postgres",
            "sql": sql,
        }),
        ak,
        sk,
        None,
    )
    .await;
    assert_eq!(status, 200, "seed SQL failed: {sql}\nresponse: {body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rdb_browser_live_paging_lookup_readonly_caps_keyless_and_iam_denials() {
    let stack = LiveRdbStack::data_api(1, SECRET).await;
    let authority = stack.authority();

    let full_policy = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                rds::EXECUTE_STATEMENT,
                rds::BEGIN_TRANSACTION,
                rds::ROLLBACK_TRANSACTION,
                secretsmanager::GET_SECRET_VALUE,
            ],
            "Resource": "*",
        }]
    })
    .to_string();
    let no_exec_policy = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [secretsmanager::GET_SECRET_VALUE],
            "Resource": "*",
        }]
    })
    .to_string();
    let no_secret_policy = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                rds::EXECUTE_STATEMENT,
                rds::BEGIN_TRANSACTION,
                rds::ROLLBACK_TRANSACTION,
            ],
            "Resource": "*",
        }]
    })
    .to_string();

    let (full_ak, full_sk) = mint_akia_key(&authority, "rdb-browser-full", &full_policy).await;
    let (no_exec_ak, no_exec_sk) =
        mint_akia_key(&authority, "rdb-browser-no-exec", &no_exec_policy).await;
    let (no_secret_ak, no_secret_sk) =
        mint_akia_key(&authority, "rdb-browser-no-secret", &no_secret_policy).await;
    stack.sync_gw_authz();

    // Seed single-PK (1,000 rows), composite-PK, wide-row (for 1 MiB cap), and keyless tables.
    exec_seed(
        &stack,
        &full_ak,
        &full_sk,
        "CREATE TABLE public.items (id BIGINT PRIMARY KEY, name TEXT NOT NULL)",
    )
    .await;
    let values = (1..=1_000)
        .map(|i| format!("({i}, 'row-{i}')"))
        .collect::<Vec<_>>()
        .join(",");
    exec_seed(
        &stack,
        &full_ak,
        &full_sk,
        &format!("INSERT INTO public.items (id, name) VALUES {values}"),
    )
    .await;
    exec_seed(
        &stack,
        &full_ak,
        &full_sk,
        "CREATE TABLE public.composite_items (tenant_id TEXT NOT NULL, id BIGINT NOT NULL, val TEXT, PRIMARY KEY (tenant_id, id))",
    )
    .await;
    exec_seed(
        &stack,
        &full_ak,
        &full_sk,
        "INSERT INTO public.composite_items (tenant_id, id, val) VALUES ('t1', 10, 'v10'), ('t1', 20, 'v20'), ('t2', 5, 'v5')",
    )
    .await;
    exec_seed(
        &stack,
        &full_ak,
        &full_sk,
        "CREATE TABLE public.no_pk_logs (ts BIGINT NOT NULL, msg TEXT)",
    )
    .await;
    exec_seed(
        &stack,
        &full_ak,
        &full_sk,
        "CREATE TABLE public.wide_rows (id BIGINT PRIMARY KEY, body TEXT NOT NULL)",
    )
    .await;
    let chunk = "x".repeat(150_000);
    for i in 1..=10 {
        exec_seed(
            &stack,
            &full_ak,
            &full_sk,
            &format!("INSERT INTO public.wide_rows (id, body) VALUES ({i}, '{chunk}')"),
        )
        .await;
    }

    let data_edge = edge(
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        &stack.ca_pem,
        stack.gw.data_api_addr(),
        Default::default(),
    )
    .await
    .unwrap();
    let browser = build_browser(&data_edge.url, &full_ak, &full_sk);

    // 1. Browse containers and collections.
    let containers = browser.list_containers().await.unwrap();
    assert!(
        containers
            .iter()
            .any(|c| c.kind == "cluster" && c.name == "default")
    );
    assert!(
        containers
            .iter()
            .any(|c| c.kind == "database" && c.name == "postgres")
    );
    let collections = browser.list_collections("postgres").await.unwrap();
    for expected in ["items", "composite_items", "no_pk_logs", "wide_rows"] {
        assert!(
            collections.iter().any(|c| c.name == expected),
            "missing collection {expected} in {collections:?}"
        );
    }

    // 2. Page through all 1,000 rows in 5 keyset pages of 200 and verify point lookups.
    let items_col = Collection {
        id: "public.items".into(),
        container_id: "postgres".into(),
        namespace: Some("public".into()),
        name: "items".into(),
        kind: "BASE TABLE".into(),
    };
    let mut cursor = None;
    let mut seen_ids = Vec::with_capacity(1_000);
    let mut pages = 0usize;
    loop {
        let p = browser
            .page(&PageRequest {
                collection: items_col.clone(),
                cursor: cursor.clone(),
                limit: MAX_PAGE_LIMIT,
            })
            .await
            .unwrap();
        pages += 1;
        for row in &p.rows {
            seen_ids.push(row[0].as_i64().unwrap());
        }
        cursor = p.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(pages, 5);
    assert_eq!(seen_ids, (1..=1_000).collect::<Vec<i64>>());

    let item = browser
        .get_item(
            &items_col,
            &ItemKey {
                values: vec![("id".into(), Value::Int(42))],
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(item[0], Value::Int(42));
    assert_eq!(item[1], Value::String("row-42".into()));

    // Composite PK point lookup (supplied in reverse order) and keyset paging.
    let comp_col = Collection {
        id: "public.composite_items".into(),
        container_id: "postgres".into(),
        namespace: Some("public".into()),
        name: "composite_items".into(),
        kind: "BASE TABLE".into(),
    };
    let comp_item = browser
        .get_item(
            &comp_col,
            &ItemKey {
                values: vec![
                    ("id".into(), Value::Int(10)),
                    ("tenant_id".into(), Value::String("t1".into())),
                ],
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(comp_item[0], Value::String("t1".into()));
    assert_eq!(comp_item[1], Value::Int(10));
    assert_eq!(comp_item[2], Value::String("v10".into()));

    let p1 = browser
        .page(&PageRequest {
            collection: comp_col.clone(),
            cursor: None,
            limit: 2,
        })
        .await
        .unwrap();
    assert_eq!(p1.rows.len(), 2);
    assert!(p1.next_cursor.is_some());
    let p2 = browser
        .page(&PageRequest {
            collection: comp_col,
            cursor: p1.next_cursor,
            limit: 2,
        })
        .await
        .unwrap();
    assert_eq!(p2.rows.len(), 1);
    assert_eq!(p2.rows[0][0], Value::String("t2".into()));
    assert_eq!(p2.rows[0][1], Value::Int(5));
    assert!(p2.next_cursor.is_none());

    // 3. Read-only SQL runner: SELECT count(*) succeeds; DELETE fails read-only with zero mutation.
    let count_res = browser
        .run_sql_readonly(
            Some("postgres"),
            Some("public"),
            "SELECT count(*) FROM public.items",
        )
        .await
        .unwrap();
    assert_eq!(count_res.rows[0][0].as_i64(), Some(1_000));
    assert!(!count_res.truncated);

    let del_err = browser
        .run_sql_readonly(Some("postgres"), Some("public"), "DELETE FROM public.items")
        .await
        .unwrap_err();
    assert_eq!(del_err.code(), "ReadOnlyTransaction");
    let count_after = browser
        .run_sql_readonly(
            Some("postgres"),
            Some("public"),
            "SELECT count(*) FROM public.items",
        )
        .await
        .unwrap();
    assert_eq!(count_after.rows[0][0].as_i64(), Some(1_000));

    // 4. Result truncation caps: 1,000-row cap and 1 MiB byte cap enforced by real gw-rdb + agent.
    let extra_values = (1_001..=1_100)
        .map(|i| format!("({i}, 'row-{i}')"))
        .collect::<Vec<_>>()
        .join(",");
    exec_seed(
        &stack,
        &full_ak,
        &full_sk,
        &format!("INSERT INTO public.items (id, name) VALUES {extra_values}"),
    )
    .await;
    let capped_rows = browser
        .run_sql_readonly(
            Some("postgres"),
            Some("public"),
            "SELECT id, name FROM public.items ORDER BY id",
        )
        .await
        .unwrap();
    assert!(capped_rows.truncated);
    assert_eq!(capped_rows.row_count, 1_000);
    assert!(capped_rows.truncation_notice.is_some());

    let capped_bytes = browser
        .run_sql_readonly(
            Some("postgres"),
            Some("public"),
            "SELECT id, body FROM public.wide_rows ORDER BY id",
        )
        .await
        .unwrap();
    assert!(capped_bytes.truncated);
    assert!(capped_bytes.row_count < 10);
    assert!(capped_bytes.truncation_notice.is_some());

    // 5. Keyless table shows columns + notice and rejects paging.
    let no_pk = Collection {
        id: "public.no_pk_logs".into(),
        container_id: "postgres".into(),
        namespace: Some("public".into()),
        name: "no_pk_logs".into(),
        kind: "BASE TABLE".into(),
    };
    let schema = browser.describe(&no_pk).await.unwrap();
    assert_eq!(schema.fields.len(), 2);
    assert!(!schema.paging_supported);
    assert_eq!(schema.notice.as_deref(), Some(NO_PRIMARY_KEY_NOTICE));
    let page_err = browser
        .page(&PageRequest {
            collection: no_pk,
            cursor: None,
            limit: 50,
        })
        .await
        .unwrap_err();
    assert_eq!(page_err.code(), "PagingUnavailable");

    // 6. Bearer IAM denials preserve Request ID for both missing ExecuteStatement and missing GetSecretValue.
    let no_exec_browser = build_browser(&data_edge.url, &no_exec_ak, &no_exec_sk);
    let denied_exec = no_exec_browser.list_containers().await.unwrap_err();
    assert_eq!(denied_exec.code(), "AccessDenied");
    assert!(
        denied_exec.request_id().is_some_and(|id| !id.is_empty()),
        "expected request_id on ExecuteStatement denial, got: {denied_exec:?}"
    );

    let no_secret_browser = build_browser(&data_edge.url, &no_secret_ak, &no_secret_sk);
    let denied_secret = no_secret_browser.list_containers().await.unwrap_err();
    assert_eq!(denied_secret.code(), "AccessDenied");
    assert!(
        denied_secret.request_id().is_some_and(|id| !id.is_empty()),
        "expected request_id on GetSecretValue denial, got: {denied_secret:?}"
    );

    drop(data_edge);
    stack.shutdown().await;
}
