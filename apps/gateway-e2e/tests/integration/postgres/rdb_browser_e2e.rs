//! Live end-to-end tests for `dashboard::rdb::RdbBrowser`, typed keyset seeking, and
//! User Portal cookie -> Edge mTLS -> `gw-rdb` role intersection on one shared `LiveRdbStack`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common::{DataApiClient, LiveRdbStack, mint_akia_key};
use crate::portal::{Result, Server, edge, set_role, start_idp};
use auth::{Authority, ConsoleSession, test_support::MockOidcIdp};
use contracts::iam_actions::{rds_data as rds, secretsmanager};
use dashboard::{
    data_source::{Collection, DataSource, ItemKey, MAX_PAGE_LIMIT, PageRequest, Value},
    rdb::{
        HttpRdsDataApiClient, HttpRdsDataApiConfig, NO_PRIMARY_KEY_NOTICE, RdbBrowser,
        RdbSigningCredential, RdbTarget,
    },
};
use parking_lot::Mutex;
use serde_json::{Value as Json, json};
use std::sync::Arc;
use transport::http_client::{HttpClient, HttpRequest};

const CLUSTER: &str = "arn:aws:rds:us-east-1:000000000000:cluster:default";
const SECRET: &str = "arn:aws:secretsmanager:us-east-1:000000000000:secret:app-db";

fn col(name: &str) -> Collection {
    Collection {
        id: format!("public.{name}"),
        container_id: "postgres".into(),
        namespace: Some("public".into()),
        name: name.into(),
        kind: "BASE TABLE".into(),
    }
}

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

async fn collect_pages(
    browser: &RdbBrowser,
    collection: &Collection,
    limit: u32,
) -> (usize, Vec<Vec<Value>>) {
    let (mut cursor, mut pages, mut rows) = (None, 0, Vec::new());
    loop {
        let p = browser
            .page(&PageRequest {
                collection: collection.clone(),
                cursor: cursor.clone(),
                limit,
            })
            .await
            .unwrap();
        pages += 1;
        rows.extend(p.rows);
        cursor = p.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    (pages, rows)
}

struct Portal {
    client: HttpClient,
    edge: Server,
    session: ConsoleSession,
}

impl Portal {
    async fn post(&self, path: &str, mut body: Json, status: u16) -> Result<Json> {
        if path.starts_with("rdb/") {
            body["resource_arn"] = json!(CLUSTER);
            body["secret_arn"] = json!(SECRET);
            body["database"] = json!("postgres");
        }
        let req = HttpRequest::post(format!("{}/console/api/user/{path}", self.edge.url))
            .header("origin", "http://localhost:8080")?
            .header("cookie", &format!("gamja_session={}", self.session.cookie))?
            .header("x-csrf-token", &self.session.csrf_token)?
            .json(&body)?;
        let response = self.client.send(req).await?;
        if path == "sts/credentials" {
            assert_eq!(response.status.as_u16(), status);
            return Ok(Json::Null);
        }
        let value: Json = response
            .json()
            .map_err(|e| format!("{path}: {} {e}", response.status))?;
        assert_eq!(response.status.as_u16(), status, "{path}: {value}");
        if status == 403 {
            assert_eq!(value["code"], "AccessDenied");
            assert!(
                value["request_id"]
                    .as_str()
                    .is_some_and(|id| !id.is_empty())
            );
        }
        Ok(value)
    }

    async fn browse(&self) -> Result<()> {
        let db = self.post("rdb/containers", json!({}), 200).await?;
        assert!(
            db["containers"]
                .as_array()
                .ok_or("containers")?
                .iter()
                .any(|c| c["id"] == "postgres")
        );
        let tables = self.post("rdb/collections", json!({}), 200).await?;
        assert!(
            tables["collections"]
                .as_array()
                .ok_or("collections")?
                .iter()
                .any(|c| c["name"] == "portal_items")
        );
        let (mut cursor, mut id) = (Json::Null, 0);
        for _ in 0..5 {
            let page = self
                .post(
                    "rdb/page",
                    json!({"table":"portal_items","limit":200,"cursor":cursor}),
                    200,
                )
                .await?;
            for row in page["rows"].as_array().ok_or("rows")? {
                id += 1;
                assert_eq!(row[0]["value"], id.to_string());
            }
            cursor = page["next_cursor"].clone();
        }
        assert_eq!(id, 1000);
        assert!(cursor.is_null());
        Ok(())
    }
}

fn configure_role(
    auth: &Authority,
    idp: &MockOidcIdp,
    actions: &[&str],
    secret: bool,
) -> Result<()> {
    let mut statements = if actions.is_empty() {
        vec![
            json!({"Effect":"Allow","Action":contracts::iam_actions::sts::ASSUME_ROLE,"Resource":"*"}),
        ]
    } else {
        vec![json!({"Effect":"Allow","Action":actions,"Resource":CLUSTER})]
    };
    if secret {
        statements.push(
            json!({"Effect":"Allow","Action":secretsmanager::GET_SECRET_VALUE,"Resource":SECRET}),
        );
    }
    set_role(auth, idp, statements)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rdb_browser_live_paging_typed_seek_iam_and_portal_cookie_intersection() -> Result<()> {
    let stack = LiveRdbStack::data_api(4, SECRET).await;
    let authority = stack.authority();

    let policy = |actions: &[&str]| {
        json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":actions,"Resource":"*"}]})
            .to_string()
    };
    let full_actions = [
        rds::EXECUTE_STATEMENT,
        rds::BEGIN_TRANSACTION,
        rds::ROLLBACK_TRANSACTION,
        secretsmanager::GET_SECRET_VALUE,
    ];
    let (full_ak, full_sk) =
        mint_akia_key(&authority, "rdb-browser-full", &policy(&full_actions)).await;
    let (no_exec_ak, no_exec_sk) = mint_akia_key(
        &authority,
        "rdb-browser-no-exec",
        &policy(&[secretsmanager::GET_SECRET_VALUE]),
    )
    .await;
    let (no_secret_ak, no_secret_sk) = mint_akia_key(
        &authority,
        "rdb-browser-no-secret",
        &policy(&full_actions[..3]),
    )
    .await;
    stack.sync_gw_authz();

    let api = DataApiClient::new(&stack, CLUSTER, SECRET, &full_ak, &full_sk, None);
    let values_1k = (1..=1_000)
        .map(|i| format!("({i}, 'row-{i}')"))
        .collect::<Vec<_>>()
        .join(",");
    let portal_1k = (1..=1_000)
        .map(|i| format!("({i})"))
        .collect::<Vec<_>>()
        .join(",");
    let expected_uuids = [
        "00000000-0000-0000-0000-000000000001",
        "00000000-0000-0000-0000-000000000002",
        "00000000-0000-0000-0000-000000000003",
        "00000000-0000-0000-0000-000000000004",
        "00000000-0000-0000-0000-000000000005",
    ];
    let expected_ts = [
        "2026-01-01T00:00:01Z",
        "2026-01-01T00:00:02Z",
        "2026-01-01T00:00:03Z",
        "2026-01-01T00:00:04Z",
        "2026-01-01T00:00:05Z",
    ];
    let comp_rows = [
        (expected_uuids[0], expected_ts[0], "c-0"),
        (expected_uuids[0], expected_ts[1], "c-1"),
        (expected_uuids[1], expected_ts[0], "c-2"),
        (expected_uuids[1], expected_ts[1], "c-3"),
    ];
    for sql in [
        "CREATE TABLE public.items (id BIGINT PRIMARY KEY, name TEXT NOT NULL)".to_owned(),
        format!("INSERT INTO public.items (id, name) VALUES {values_1k}"),
        "CREATE TABLE public.portal_items (id bigint PRIMARY KEY)".to_owned(),
        format!("INSERT INTO public.portal_items VALUES {portal_1k}"),
        "CREATE TABLE public.composite_items (tenant_id TEXT NOT NULL, id BIGINT NOT NULL, val TEXT, PRIMARY KEY (tenant_id, id))".to_owned(),
        "INSERT INTO public.composite_items (tenant_id, id, val) VALUES ('t1', 10, 'v10'), ('t1', 20, 'v20'), ('t2', 5, 'v5')".to_owned(),
        "CREATE TABLE public.no_pk_logs (ts BIGINT NOT NULL, msg TEXT)".to_owned(),
        "CREATE TABLE public.wide_rows (id BIGINT PRIMARY KEY, body TEXT NOT NULL)".to_owned(),
        "CREATE TABLE public.uuid_items (id uuid PRIMARY KEY, label text NOT NULL)".to_owned(),
        "CREATE TABLE public.ts_items (created_at timestamptz PRIMARY KEY, label text NOT NULL)".to_owned(),
        "CREATE TABLE public.composite_typed (tenant_id uuid NOT NULL, created_at timestamptz NOT NULL, label text NOT NULL, PRIMARY KEY (tenant_id, created_at))".to_owned(),
    ] {
        api.exec_ok(&sql).await;
    }
    let chunk = "x".repeat(150_000);
    for i in 1..=10 {
        api.exec_ok(&format!(
            "INSERT INTO public.wide_rows (id, body) VALUES ({i}, '{chunk}')"
        ))
        .await;
    }
    for &idx in &[3usize, 0, 4, 1, 2] {
        api.exec_ok(&format!(
            "INSERT INTO public.uuid_items (id, label) VALUES ('{}'::uuid, 'u-{idx}')",
            expected_uuids[idx]
        ))
        .await;
    }
    for &idx in &[4usize, 1, 0, 3, 2] {
        api.exec_ok(&format!(
            "INSERT INTO public.ts_items (created_at, label) VALUES ('{}'::timestamptz, 't-{idx}')",
            expected_ts[idx]
        ))
        .await;
    }
    for &(u, ts, label) in comp_rows.iter().rev() {
        api.exec_ok(&format!("INSERT INTO public.composite_typed (tenant_id, created_at, label) VALUES ('{u}'::uuid, '{ts}'::timestamptz, '{label}')")).await;
    }

    let paths = Arc::new(Mutex::new(Vec::new()));
    let data_edge = edge(
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        &stack.ca_pem,
        stack.gw.data_api_addr(),
        paths.clone(),
    )
    .await?;
    let browser = build_browser(&data_edge.url, &full_ak, &full_sk);

    // 1. Browse containers, collections, 1,000-row paging, point & composite PK lookups.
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
    for expected in [
        "items",
        "composite_items",
        "no_pk_logs",
        "wide_rows",
        "uuid_items",
        "ts_items",
        "composite_typed",
    ] {
        assert!(
            collections.iter().any(|c| c.name == expected),
            "missing {expected}"
        );
    }

    let items_col = col("items");
    let (pages, rows) = collect_pages(&browser, &items_col, MAX_PAGE_LIMIT).await;
    assert_eq!(pages, 5);
    assert_eq!(
        rows.iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect::<Vec<_>>(),
        (1..=1_000).collect::<Vec<i64>>()
    );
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
    assert_eq!(
        (&item[0], &item[1]),
        (&Value::Int(42), &Value::String("row-42".into()))
    );

    let comp_col = col("composite_items");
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
    assert_eq!(
        (&comp_item[0], &comp_item[1], &comp_item[2]),
        (
            &Value::String("t1".into()),
            &Value::Int(10),
            &Value::String("v10".into())
        )
    );
    let (cpages, crows) = collect_pages(&browser, &comp_col, 2).await;
    assert_eq!((cpages, crows.len()), (2, 3));
    assert_eq!(
        (&crows[2][0], &crows[2][1]),
        (&Value::String("t2".into()), &Value::Int(5))
    );

    // 2. Typed keyset cursor seeking (UUID, TIMESTAMPTZ, composite) + PkRange EXPLAIN plan.
    let (uuid_pages, uuid_rows) = collect_pages(&browser, &col("uuid_items"), 2).await;
    assert_eq!(uuid_pages, 3);
    assert_eq!(
        uuid_rows
            .iter()
            .map(|r| r[0].as_str().unwrap())
            .collect::<Vec<_>>(),
        expected_uuids
    );
    let (ts_pages, ts_rows) = collect_pages(&browser, &col("ts_items"), 2).await;
    assert_eq!(ts_pages, 3);
    assert_eq!(
        ts_rows
            .iter()
            .map(|r| r[0].as_str().unwrap())
            .collect::<Vec<_>>(),
        expected_ts
    );
    let comp_typed = col("composite_typed");
    let (_, ct_rows) = collect_pages(&browser, &comp_typed, 2).await;
    assert_eq!(
        ct_rows
            .iter()
            .map(|r| r[2].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["c-0", "c-1", "c-2", "c-3"]
    );
    let ct_item = browser
        .get_item(
            &comp_typed,
            &ItemKey {
                values: vec![
                    ("tenant_id".into(), Value::String(comp_rows[2].0.into())),
                    ("created_at".into(), Value::String(comp_rows[2].1.into())),
                ],
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ct_item[2], Value::String("c-2".into()));

    for (sql, val, hint) in [
        (
            "EXPLAIN SELECT \"id\", \"label\" FROM \"public\".\"uuid_items\" WHERE \"id\" > CAST(:pk0 AS uuid) ORDER BY \"id\" ASC LIMIT 3",
            expected_uuids[1],
            "UUID",
        ),
        (
            "EXPLAIN SELECT \"created_at\", \"label\" FROM \"public\".\"ts_items\" WHERE \"created_at\" > CAST(:pk0 AS timestamptz) ORDER BY \"created_at\" ASC LIMIT 3",
            expected_ts[1],
            "TIMESTAMP",
        ),
    ] {
        let (st, _, explain) = api
            .execute(
                sql,
                json!({"parameters":[{"name":"pk0","value":{"stringValue":val},"typeHint":hint}]}),
            )
            .await;
        assert_eq!(st, 200, "{explain}");
        assert!(
            explain.to_string().contains("PkRange"),
            "expected PkRange: {explain}"
        );
    }

    // 3. Read-only SQL runner, truncation caps (1,000 rows and 1 MiB bytes), keyless table, bearer IAM denials.
    let count_res = browser
        .run_sql_readonly(
            Some("postgres"),
            Some("public"),
            "SELECT count(*) FROM public.items",
        )
        .await
        .unwrap();
    assert_eq!(
        (count_res.rows[0][0].as_i64(), count_res.truncated),
        (Some(1_000), false)
    );
    assert_eq!(
        browser
            .run_sql_readonly(Some("postgres"), Some("public"), "DELETE FROM public.items")
            .await
            .unwrap_err()
            .code(),
        "ReadOnlyTransaction"
    );
    assert_eq!(
        browser
            .run_sql_readonly(
                Some("postgres"),
                Some("public"),
                "SELECT count(*) FROM public.items"
            )
            .await
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1_000)
    );
    let extra = (1_001..=1_100)
        .map(|i| format!("({i}, 'row-{i}')"))
        .collect::<Vec<_>>()
        .join(",");
    api.exec_ok(&format!(
        "INSERT INTO public.items (id, name) VALUES {extra}"
    ))
    .await;
    let capped_rows = browser
        .run_sql_readonly(
            Some("postgres"),
            Some("public"),
            "SELECT id, name FROM public.items ORDER BY id",
        )
        .await
        .unwrap();
    assert!(
        capped_rows.truncated
            && capped_rows.row_count == 1_000
            && capped_rows.truncation_notice.is_some()
    );
    let capped_bytes = browser
        .run_sql_readonly(
            Some("postgres"),
            Some("public"),
            "SELECT id, body FROM public.wide_rows ORDER BY id",
        )
        .await
        .unwrap();
    assert!(
        capped_bytes.truncated
            && capped_bytes.row_count < 10
            && capped_bytes.truncation_notice.is_some()
    );

    let no_pk = col("no_pk_logs");
    let schema = browser.describe(&no_pk).await.unwrap();
    assert_eq!(
        (
            schema.fields.len(),
            schema.paging_supported,
            schema.notice.as_deref()
        ),
        (2, false, Some(NO_PRIMARY_KEY_NOTICE))
    );
    assert_eq!(
        browser
            .page(&PageRequest {
                collection: no_pk,
                cursor: None,
                limit: 50
            })
            .await
            .unwrap_err()
            .code(),
        "PagingUnavailable"
    );

    for (ak, sk) in [(&no_exec_ak, &no_exec_sk), (&no_secret_ak, &no_secret_sk)] {
        let err = build_browser(&data_edge.url, ak, sk)
            .list_containers()
            .await
            .unwrap_err();
        assert_eq!(err.code(), "AccessDenied");
        assert!(err.request_id().is_some_and(|id| !id.is_empty()), "{err:?}");
    }

    // 4. User Portal cookie -> Edge mTLS -> gw-rdb role intersection & denied rollback slot release.
    let idp = start_idp().await;
    let console = stack
        .start_console(&idp.issuer, data_edge.url.clone())
        .await;
    let auth = console.authority().ok_or("console authority")?;
    let full = [
        rds::EXECUTE_STATEMENT,
        rds::BEGIN_TRANSACTION,
        rds::ROLLBACK_TRANSACTION,
    ];
    configure_role(auth, &idp, &[], false)?;
    stack.sync_gw_authz();
    let mut portal = Portal {
        client: HttpClient::new(Default::default())?,
        edge: edge(
            &stack.edge_cert_pem,
            &stack.edge_key_pem,
            &stack.ca_pem,
            console.http_addr(),
            Default::default(),
        )
        .await?,
        session: idp.login(auth).await?,
    };
    portal
        .post(
            "sts/credentials",
            json!({"duration_secs":900,"scope":"rds-data"}),
            400,
        )
        .await?;
    configure_role(auth, &idp, &full, true)?;
    stack.sync_gw_authz();
    portal.session = idp.login(auth).await?;
    portal.browse().await?;
    let query = json!({"sql":"SELECT COUNT(*) FROM public.portal_items"});
    assert_eq!(
        portal.post("rdb/query", query.clone(), 200).await?["rows"][0][0]["value"],
        "1000"
    );
    assert_eq!(
        portal
            .post(
                "rdb/query",
                json!({"sql":"DELETE FROM public.portal_items"}),
                400
            )
            .await?["code"],
        "ReadOnlyTransaction"
    );

    for (actions, secret) in [
        (&full[..1], true),
        (&full[1..], true),
        (&full[..], false),
        (&full[..2], true),
    ] {
        configure_role(auth, &idp, actions, secret)?;
        stack.sync_gw_authz();
        portal.session = idp.login(auth).await?;
        if actions.len() == 1 {
            portal.browse().await?;
        } else if !secret || !actions.contains(&rds::EXECUTE_STATEMENT) {
            portal.post("rdb/containers", json!({}), 403).await?;
        }
        paths.lock().clear();
        let denied = portal.post("rdb/query", query.clone(), 403).await?;
        if actions.len() == 1 {
            assert_eq!(*paths.lock(), ["/BeginTransaction"]);
        }
        if !actions.contains(&rds::ROLLBACK_TRANSACTION) && actions.len() == 2 {
            assert!(
                denied["error"]
                    .as_str()
                    .is_some_and(|e| e.contains("rollback failed"))
            );
            assert!(paths.lock().iter().any(|p| p == "/RollbackTransaction"));
            let creds = auth
                .issue_user_sts(auth::sts::IssueUserStsRequest {
                    cookie: &portal.session.cookie,
                    csrf: &portal.session.csrf_token,
                    duration_seconds: 900,
                    scope: auth::sts::UserStsScope::RdsData,
                    role_session_name: None,
                })
                .await?
                .credentials;
            let sts_api = DataApiClient::new(
                &stack,
                CLUSTER,
                SECRET,
                &creds.access_key_id,
                creds.secret_access_key.expose_secret(),
                Some(&creds.session_token),
            );
            let (st, _, tx) = sts_api.begin_tx().await;
            assert_eq!(st, 200);
            let tx_id = tx["transactionId"].as_str().unwrap();
            assert_eq!(
                sts_api.finish_tx("/RollbackTransaction", tx_id).await.0,
                403
            );
            let (st, _, res) = sts_api
                .execute("SELECT 1", json!({"transactionId": tx_id}))
                .await;
            assert_eq!(st, 400);
            assert!(
                res["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("is not active"))
            );
        }
    }

    drop(portal);
    console.shutdown().await?;
    drop(data_edge);
    stack.shutdown().await;
    Ok(())
}
