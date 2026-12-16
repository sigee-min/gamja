//! Integration test verifying `dashboard::rdb::RdbBrowser` typed keyset seeking over live
//! `gamja-gw-rdb` Data API + `gamja-agent` (`crates/rdb`) for UUID, TIMESTAMPTZ, and composite
//! `(uuid, timestamptz)` primary keys.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common;

use async_trait::async_trait;
use common::{LiveRdbStack, mint_akia_key, send_rds_data_request};
use dashboard::{
    data_source::{Collection, DataSource, DataSourceError, ItemKey, PageRequest, Value},
    rdb::{
        DataApiBatchExecuteRequest, DataApiBatchExecuteResponse, DataApiBeginTxRequest,
        DataApiBeginTxResponse, DataApiExecuteRequest, DataApiExecuteResponse,
        DataApiRollbackTxRequest, DataApiRollbackTxResponse, RdbBrowser, RdbTarget,
        RdsDataApiTransport,
    },
};
use serde_json::json;
use std::sync::Arc;

struct LiveGwRdbTransport {
    stack: Arc<LiveRdbStack>,
    access_key: String,
    secret_key: String,
}

#[async_trait]
impl RdsDataApiTransport for LiveGwRdbTransport {
    async fn execute_statement(
        &self,
        req: &DataApiExecuteRequest,
    ) -> Result<DataApiExecuteResponse, DataSourceError> {
        let body = serde_json::to_value(req).unwrap();
        let (status, req_id, json) = send_rds_data_request(
            &self.stack,
            self.stack.gw.data_api_addr(),
            "/Execute",
            &body,
            &self.access_key,
            &self.secret_key,
            None,
        )
        .await;
        if status != 200 {
            return Err(DataSourceError::Backend {
                message: format!("gw-rdb /Execute failed ({status}): {json}"),
                request_id: req_id,
            });
        }
        let mut resp: DataApiExecuteResponse = serde_json::from_value(json).unwrap();
        resp.request_id = req_id;
        Ok(resp)
    }

    async fn batch_execute_statement(
        &self,
        req: &DataApiBatchExecuteRequest,
    ) -> Result<DataApiBatchExecuteResponse, DataSourceError> {
        let body = serde_json::to_value(req).unwrap();
        let (status, req_id, json) = send_rds_data_request(
            &self.stack,
            self.stack.gw.data_api_addr(),
            "/BatchExecute",
            &body,
            &self.access_key,
            &self.secret_key,
            None,
        )
        .await;
        if status != 200 {
            return Err(DataSourceError::Backend {
                message: format!("gw-rdb /BatchExecute failed ({status}): {json}"),
                request_id: req_id,
            });
        }
        Ok(serde_json::from_value(json).unwrap())
    }

    async fn begin_transaction(
        &self,
        req: &DataApiBeginTxRequest,
    ) -> Result<DataApiBeginTxResponse, DataSourceError> {
        let body = serde_json::to_value(req).unwrap();
        let (status, req_id, json) = send_rds_data_request(
            &self.stack,
            self.stack.gw.data_api_addr(),
            "/BeginTransaction",
            &body,
            &self.access_key,
            &self.secret_key,
            None,
        )
        .await;
        if status != 200 {
            return Err(DataSourceError::Backend {
                message: format!("gw-rdb /BeginTransaction failed ({status}): {json}"),
                request_id: req_id,
            });
        }
        Ok(serde_json::from_value(json).unwrap())
    }

    async fn rollback_transaction(
        &self,
        req: &DataApiRollbackTxRequest,
    ) -> Result<DataApiRollbackTxResponse, DataSourceError> {
        let body = serde_json::to_value(req).unwrap();
        let (status, req_id, json) = send_rds_data_request(
            &self.stack,
            self.stack.gw.data_api_addr(),
            "/RollbackTransaction",
            &body,
            &self.access_key,
            &self.secret_key,
            None,
        )
        .await;
        if status != 200 {
            return Err(DataSourceError::Backend {
                message: format!("gw-rdb /RollbackTransaction failed ({status}): {json}"),
                request_id: req_id,
            });
        }
        Ok(serde_json::from_value(json).unwrap())
    }
}

async fn exec_ddl(
    stack: &LiveRdbStack,
    ak: &str,
    sk: &str,
    resource_arn: &str,
    secret_arn: &str,
    sql: &str,
) {
    let (status, _, body) = send_rds_data_request(
        stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "sql": sql,
        }),
        ak,
        sk,
        None,
    )
    .await;
    assert_eq!(status, 200, "SQL failed: {sql}\nresponse: {body}");
}

#[tokio::test]
async fn rdb_browser_typed_cursor_seeks_uuid_and_timestamp_pks_through_gw_rdb() {
    let stack = Arc::new(
        LiveRdbStack::data_api(
            1,
            "arn:aws:secretsmanager:us-east-1:000000000000:secret:rdb/postgres",
        )
        .await,
    );
    let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;
    let (ak, sk) = mint_akia_key(&stack.authority(), "rdb-typed-seek", policy).await;
    stack.sync_gw_authz();

    let resource_arn = "arn:aws:rds:us-east-1:000000000000:cluster:default";
    let secret_arn = "arn:aws:secretsmanager:us-east-1:000000000000:secret:rdb/postgres";

    // 1. UUID primary key table.
    exec_ddl(
        &stack,
        &ak,
        &sk,
        resource_arn,
        secret_arn,
        "CREATE TABLE public.uuid_items (id uuid PRIMARY KEY, label text NOT NULL)",
    )
    .await;
    let expected_uuids = [
        "00000000-0000-0000-0000-000000000001",
        "00000000-0000-0000-0000-000000000002",
        "00000000-0000-0000-0000-000000000003",
        "00000000-0000-0000-0000-000000000004",
        "00000000-0000-0000-0000-000000000005",
    ];
    // Insert out of order to prove ordered PK seek.
    for &idx in &[3usize, 0, 4, 1, 2] {
        let u = expected_uuids[idx];
        exec_ddl(
            &stack,
            &ak,
            &sk,
            resource_arn,
            secret_arn,
            &format!("INSERT INTO public.uuid_items (id, label) VALUES ('{u}'::uuid, 'u-{idx}')"),
        )
        .await;
    }

    // 2. TIMESTAMPTZ primary key table.
    exec_ddl(
        &stack,
        &ak,
        &sk,
        resource_arn,
        secret_arn,
        "CREATE TABLE public.ts_items (created_at timestamptz PRIMARY KEY, label text NOT NULL)",
    )
    .await;
    let expected_ts = [
        "2026-01-01T00:00:01Z",
        "2026-01-01T00:00:02Z",
        "2026-01-01T00:00:03Z",
        "2026-01-01T00:00:04Z",
        "2026-01-01T00:00:05Z",
    ];
    for &idx in &[4usize, 1, 0, 3, 2] {
        let ts = expected_ts[idx];
        exec_ddl(
            &stack,
            &ak,
            &sk,
            resource_arn,
            secret_arn,
            &format!(
                "INSERT INTO public.ts_items (created_at, label) VALUES ('{ts}'::timestamptz, 't-{idx}')"
            ),
        )
        .await;
    }

    // 3. Composite (uuid, timestamptz) primary key table.
    exec_ddl(
        &stack,
        &ak,
        &sk,
        resource_arn,
        secret_arn,
        "CREATE TABLE public.composite_typed (\
            tenant_id uuid NOT NULL, \
            created_at timestamptz NOT NULL, \
            label text NOT NULL, \
            PRIMARY KEY (tenant_id, created_at)\
         )",
    )
    .await;
    let comp_rows = [
        (
            "00000000-0000-0000-0000-000000000001",
            "2026-01-01T00:00:01Z",
            "c-0",
        ),
        (
            "00000000-0000-0000-0000-000000000001",
            "2026-01-01T00:00:02Z",
            "c-1",
        ),
        (
            "00000000-0000-0000-0000-000000000002",
            "2026-01-01T00:00:01Z",
            "c-2",
        ),
        (
            "00000000-0000-0000-0000-000000000002",
            "2026-01-01T00:00:02Z",
            "c-3",
        ),
    ];
    for &(u, ts, label) in comp_rows.iter().rev() {
        exec_ddl(
            &stack,
            &ak,
            &sk,
            resource_arn,
            secret_arn,
            &format!(
                "INSERT INTO public.composite_typed (tenant_id, created_at, label) \
                 VALUES ('{u}'::uuid, '{ts}'::timestamptz, '{label}')"
            ),
        )
        .await;
    }

    let transport = Arc::new(LiveGwRdbTransport {
        stack: Arc::clone(&stack),
        access_key: ak.clone(),
        secret_key: sk.clone(),
    });
    let browser = RdbBrowser::new(
        transport,
        RdbTarget {
            resource_arn: resource_arn.into(),
            secret_arn: secret_arn.into(),
            database: "postgres".into(),
            schema: "public".into(),
        },
    );

    // Page UUID table (2 rows per page -> 3 pages) and verify exact ascending order.
    let uuid_col = Collection {
        id: "public.uuid_items".into(),
        container_id: "postgres".into(),
        namespace: Some("public".into()),
        name: "uuid_items".into(),
        kind: "BASE TABLE".into(),
    };
    let mut cursor = None;
    let mut seen_uuids = Vec::new();
    let mut uuid_pages = 0;
    loop {
        let page = browser
            .page(&PageRequest {
                collection: uuid_col.clone(),
                cursor: cursor.clone(),
                limit: 2,
            })
            .await
            .unwrap();
        uuid_pages += 1;
        for row in &page.rows {
            seen_uuids.push(row[0].as_str().unwrap().to_owned());
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(uuid_pages, 3);
    assert_eq!(seen_uuids, expected_uuids);

    // Verify planner uses PkRange fast seek (not SeqScan) for UUID cursor predicate.
    let (status, _, explain_uuid) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "sql": "EXPLAIN SELECT \"id\", \"label\" FROM \"public\".\"uuid_items\" WHERE \"id\" > CAST(:pk0 AS uuid) ORDER BY \"id\" ASC LIMIT 3",
            "parameters": [{
                "name": "pk0",
                "value": { "stringValue": expected_uuids[1] },
                "typeHint": "UUID"
            }]
        }),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(status, 200, "EXPLAIN uuid failed: {explain_uuid}");
    let explain_text = explain_uuid.to_string();
    assert!(
        explain_text.contains("PkRange"),
        "expected PkRange seek plan for UUID cursor, got: {explain_text}"
    );

    // Page TIMESTAMPTZ table (2 rows per page -> 3 pages) and verify exact ascending order.
    let ts_col = Collection {
        id: "public.ts_items".into(),
        container_id: "postgres".into(),
        namespace: Some("public".into()),
        name: "ts_items".into(),
        kind: "BASE TABLE".into(),
    };
    let mut cursor = None;
    let mut seen_ts = Vec::new();
    let mut ts_pages = 0;
    loop {
        let page = browser
            .page(&PageRequest {
                collection: ts_col.clone(),
                cursor: cursor.clone(),
                limit: 2,
            })
            .await
            .unwrap();
        ts_pages += 1;
        for row in &page.rows {
            seen_ts.push(row[0].as_str().unwrap().to_owned());
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(ts_pages, 3);
    assert_eq!(seen_ts, expected_ts);

    // Verify planner uses PkRange fast seek for TIMESTAMPTZ cursor predicate.
    let (status, _, explain_ts) = send_rds_data_request(
        &stack,
        stack.gw.data_api_addr(),
        "/Execute",
        &json!({
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": "postgres",
            "sql": "EXPLAIN SELECT \"created_at\", \"label\" FROM \"public\".\"ts_items\" WHERE \"created_at\" > CAST(:pk0 AS timestamptz) ORDER BY \"created_at\" ASC LIMIT 3",
            "parameters": [{
                "name": "pk0",
                "value": { "stringValue": expected_ts[1] },
                "typeHint": "TIMESTAMP"
            }]
        }),
        &ak,
        &sk,
        None,
    )
    .await;
    assert_eq!(status, 200, "EXPLAIN timestamptz failed: {explain_ts}");
    assert!(
        explain_ts.to_string().contains("PkRange"),
        "expected PkRange seek plan for TIMESTAMPTZ cursor, got: {explain_ts}"
    );

    // Page composite (uuid, timestamptz) table and verify point lookup via get_item.
    let comp_col = Collection {
        id: "public.composite_typed".into(),
        container_id: "postgres".into(),
        namespace: Some("public".into()),
        name: "composite_typed".into(),
        kind: "BASE TABLE".into(),
    };
    let mut cursor = None;
    let mut seen_labels = Vec::new();
    loop {
        let page = browser
            .page(&PageRequest {
                collection: comp_col.clone(),
                cursor: cursor.clone(),
                limit: 2,
            })
            .await
            .unwrap();
        for row in &page.rows {
            seen_labels.push(row[2].as_str().unwrap().to_owned());
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen_labels, vec!["c-0", "c-1", "c-2", "c-3"]);

    let fetched = browser
        .get_item(
            &comp_col,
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
    assert_eq!(fetched[2], Value::String("c-2".into()));

    if let Ok(stack) = Arc::try_unwrap(stack) {
        stack.shutdown().await;
    }
}
