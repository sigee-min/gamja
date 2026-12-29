use gateway_kit::http::test_support::spawn_http;
use http_body_util::BodyExt;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

#[tokio::test]
#[ignore = "million-row local latency check"]
async fn browser_million_table_pages() -> Result<()> {
    let fx = TenantClusterFixture::start().await?;
    fx.a.post_j(
        "/console/api/user/tables",
        r#"{"name":"team_a_docs","partition_key":{"name":"pk","kind":"S"}}"#,
    )
    .await;
    {
        use contracts::table::{PartitionDirectoryPort, TableName, TablePort};
        let id =
            fx.h.tables
                .get_table_schema_by_name(&TableName::parse("team_a_docs")?)?
                .id;
        for i in 0..1_000_000 {
            let pk = AttributeValue::S(format!("row-{i:06}"));
            fx.h.tables.put_item(&PutItemReq {
                table_id: id,
                item: Item::from([("pk".into(), pk)]),
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }
    }
    let url = "/console/api/user/tables/team_a_docs/items/query?browser=table";
    let c = &fx
        .a
        .post_j(
            url,
            r#"{"operation":"collections","container":"team_a_docs"}"#,
        )
        .await["collections"][0];
    let mut cursor = serde_json::Value::Null;
    for i in 0..5 {
        let start = std::time::Instant::now();
        let page =
            fx.a.post_j(
                url,
                &json!({"operation":"page","request":{"collection":c,"cursor":cursor,"limit":25}})
                    .to_string(),
            )
            .await;
        let elapsed = start.elapsed();
        eprintln!("Table page {i} {elapsed:?}");
        assert!(elapsed < std::time::Duration::from_millis(300));
        assert_eq!(page["rows"][0][0]["value"], format!("row-{:06}", i * 25));
        cursor = page["next_cursor"].clone();
        assert!(cursor.is_string());
    }
    fx.shutdown().await
}

async fn kv_fixture() -> Result<(u16, tokio::task::JoinHandle<()>)> {
    use kvstore::{RespDecoder, RespValue as Resp};
    let (cert, key) = common::cluster_leaf(pki::PeerRole::Agent, "kv-test");
    let tls = pki::tls::server_with_client_auth(&cert, &key, &common::cluster_ca_pem(), true)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut conn = tls.accept(stream).await.unwrap();
            let mut decoder = RespDecoder::new();
            let mut buf = bytes::BytesMut::new();
            while conn.read_buf(&mut buf).await.unwrap_or(0) > 0 {
                let Some(Resp::Array(args)) = decoder.decode(&mut buf).unwrap() else {
                    continue;
                };
                let Resp::BulkString(cmd) = &args[0] else {
                    panic!()
                };
                let reply: &[u8] = match cmd.as_ref() {
                    b"AUTH" => {
                        assert_eq!(args.len(), 3);
                        b"+OK\r\n"
                    }
                    b"SELECT" => b"+OK\r\n",
                    b"SCAN" => b"*2\r\n$1\r\n0\r\n*1\r\n$3\r\nkey\r\n",
                    b"TYPE" => b"+string\r\n",
                    b"PTTL" => b":-1\r\n",
                    b"GET" => b"$5\r\nvalue\r\n",
                    _ => panic!("unexpected KV operation"),
                };
                conn.write_all(reply).await.unwrap();
            }
        }
    });
    Ok((port, task))
}

fn rdb_records(sql: &str) -> Value {
    if sql.contains("pg_catalog.pg_database") {
        json!([[{"stringValue":"appdb"}]])
    } else if sql.contains("information_schema.tables") {
        json!([[{"stringValue":"public"},{"stringValue":"items"},{"stringValue":"BASE TABLE"}]])
    } else if sql.contains("information_schema.columns") {
        json!([[{"stringValue":"id"},{"longValue":1},{"stringValue":"NO"},{"stringValue":"bigint"}]])
    } else if sql.contains("information_schema.key_column_usage") {
        json!([[{"stringValue":"id"},{"longValue":1}]])
    } else if sql.contains("\"public\".\"items\"") {
        json!([[{"longValue":42}]])
    } else if sql == "SELECT 1" {
        json!([[{"longValue":1}]])
    } else {
        json!([])
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn browser_five_stores_one_session() -> Result<()> {
    let (port, kv) = kv_fixture().await?;
    let (addr, rdb) = spawn_http(true, |_, _, req| async move {
        assert!(req.headers().contains_key("authorization"));
        let path = req.uri().path().to_owned();
        let payload: Value =
            serde_json::from_slice(&req.into_body().collect().await.unwrap().to_bytes()).unwrap();
        let sql = payload["sql"].as_str().unwrap_or_default();
        if path == "/Execute" && sql.starts_with("DELETE") {
            return common::json_http(
                400,
                json!({"message":"[25006] cannot execute DELETE in a read-only transaction"})
                    .to_string(),
            );
        }
        if path == "/Execute" && sql.contains("ORDER BY") && sql.contains("LIMIT ") {
            assert!(sql.ends_with("LIMIT 51"), "{sql}");
        }
        let response = match path.as_str() {
            "/BeginTransaction" => json!({"transactionId":"read"}),
            "/RollbackTransaction" => json!({"transactionStatus":"Rollback Complete"}),
            "/Execute" if sql == "SELECT 1" => json!({
                "columnMetadata":[{"name":"ok","label":"ok","typeName":"int4","nullable":0}],
                "records":rdb_records(sql),"numberOfRecordsUpdated":0
            }),
            "/Execute" => {
                let records = rdb_records(sql);
                json!({"records":records,"numberOfRecordsUpdated":0})
            }
            _ => panic!("unexpected RDB operation"),
        };
        common::json_http(200, response.to_string())
    })
    .await;
    let dir = tempfile::tempdir()?;
    let ca = dir.path().join("test-ca.pem");
    std::fs::write(&ca, common::cluster_ca_pem())?;
    let password = "browser-fixture-123";
    let h = TlsClusterHarness::start_configured(password, None, true, None, |cfg| {
        cfg.rdb_endpoint = Some(format!("http://{addr}"));
        cfg.kvstore = Some(gamja_console::config::KvConfig {
            host: "127.0.0.1".into(),
            port,
            region: "us-east-1".into(),
            clusters: vec!["cache".into()],
            ca_file: Some(ca),
        });
    })
    .await?;
    let admin = Session::login_local(&h.origin, password).await;
    let idp = start_tenant_idp().await;
    let auth = h.node.user.authority().unwrap();
    auth.reload_external_auth(auth::ExternalAuthState {
        oidc: Some(auth::OidcConfig::new(&idp.issuer, "console-client")),
        ..Default::default()
    })
    .await?;
    auth.publish_registration(1, &auth.active_external_auth())
        .await?;
    let policy = json!({"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":["storage:Status","registry:Catalog","tables-console:List","tables-console:Describe","tables-console:Query","s3:ListAllMyBuckets","rds-data:*","secretsmanager:GetSecretValue","kvstore:*"],"Resource":"*"},
        {"Effect":"Allow","Action":"registry:Pull","Resource":"arn:gamja:registry:us-east-1:root:repository/team-a/app"},
        {"Effect":"Allow","Action":["s3:ListBucket","s3:GetObject"],"Resource":["arn:aws:s3:::bucket-a","arn:aws:s3:::bucket-a/*"]}
    ]});
    let role = json!({
        "namespace":"root","name":"reader",
        "trust_policy_json":trust_oidc_tags_policy(),
        "inline_policy_json":policy.to_string(),
        "enabled":true,"max_session_secs":3600
    });
    admin
        .post_j("/auth/v1/authz/roles", &role.to_string())
        .await;
    auth.sync_authz_epoch()?;
    let a = Session::login_oidc(&h).await?;
    check_registry_usage(&h, &a).await?;
    let table = json!({
        "name":"team_a_docs","partition_key":{"name":"pk","kind":"S"},
        "vector_indexes":[{"name":"emb_idx","vector_attr":"emb","dimension":2,"metric":"cosine","quantization":"f32"}]
    });
    admin
        .post_j("/console/api/user/tables", &table.to_string())
        .await;
    admin
        .post_j(
            "/console/api/user/tables/team_a_docs/items/put",
            r#"{"item":{"pk":{"S":"first"},"emb":{"V":[3,4]}}}"#,
        )
        .await;
    for (service, resource, key) in [
        ("s3", "bucket-a", "hello.txt"),
        ("table", "team_a_docs", "first"),
        ("vector", "team_a_docs", "first"),
    ] {
        let url = if service == "s3" {
            "/console/api/user/catalog?browser=s3".to_owned()
        } else {
            format!("/console/api/user/tables/team_a_docs/items/query?browser={service}")
        };
        let containers = if service == "s3" {
            a.post_j(&url, r#"{"operation":"containers"}"#).await
        } else {
            a.get_j(&format!("/console/api/user/tables?browser={service}"))
                .await
        };
        assert_eq!(
            containers["containers"][0]["name"], resource,
            "{containers}"
        );
        let request = json!({"operation":"collections","container":resource}).to_string();
        let c = &a.post_j(&url, &request).await["collections"][0];
        let page = a
            .post_j(
                &url,
                &json!({"operation":"page","request":{"collection":c,"limit":25}}).to_string(),
            )
            .await;
        let row = &page["rows"][0];
        assert_eq!(row[0]["value"], key, "{page}");
        let item=json!({"operation":"item","collection":c,"key":{"values":[[page["schema"]["key_fields"][0],row[0]]]}}).to_string();
        let detail = a.post_j(&url, &item).await;
        match service {
            "s3" => assert_eq!(detail["item"][5]["value"], "s3-obj"),
            "vector" => {
                assert_eq!(detail["item"][1]["value"], "2");
                assert_eq!(detail["item"][2]["value"], 5.0);
            }
            _ => assert_eq!(detail["item"], *row),
        }
    }
    let denied = a
        .post(
            "/console/api/user/catalog?browser=s3",
            r#"{"operation":"collections","container":"bucket-b"}"#,
        )
        .await;
    assert_eq!(denied.status, 403);
    assert!(denied.json::<Value>().unwrap()["request_id"].is_string());
    let base = r#""resource_arn":"arn:gamja:rdb:us-east-1:root:cluster:orders","secret_arn":"arn:aws:secretsmanager:us-east-1:000000000000:secret:app-db""#;
    let tbl = format!(r#"{base},"database":"appdb","table":"items""#);
    for (op, body) in [
        ("containers", format!(r#"{{{base},"key":123}}"#)),
        ("collections", format!(r#"{{{base},"database":"appdb"}}"#)),
        ("describe", format!(r#"{{{tbl}}}"#)),
        ("page", format!(r#"{{{tbl},"cursor":null}}"#)),
        (
            "item",
            format!(r#"{{{tbl},"key":{{"values":[["id",{{"type":"int","value":"42"}}]]}}}}"#),
        ),
        ("query", format!(r#"{{{base},"sql":"SELECT 1"}}"#)),
    ] {
        let r = a
            .post_j(&format!("/console/api/user/rdb/{op}"), &body)
            .await;
        match op {
            "containers" => assert_eq!(r["containers"][1]["name"], "appdb"),
            "collections" => assert_eq!(r["collections"][0]["name"], "items"),
            "describe" => assert_eq!(r["key_fields"], json!(["id"])),
            "page" => assert_eq!(r["rows"][0][0]["value"], "42"),
            "item" => assert_eq!(r["item"][0]["value"], "42"),
            _ => assert_eq!(r["rows"][0][0]["value"], "1"),
        }
    }
    for (op, body, st, code) in [
        ("collections", format!(r#"{{{base}}}"#), 400, ""),
        (
            "describe",
            format!(r#"{{{base},"database":"appdb"}}"#),
            400,
            "",
        ),
        ("page", format!(r#"{{{tbl},"limit":null}}"#), 400, ""),
        (
            "page",
            format!(r#"{{{tbl},"cursor":"bad"}}"#),
            400,
            "InvalidArgument",
        ),
        ("item", format!(r#"{{{tbl}}}"#), 400, ""),
        ("query", format!(r#"{{{base}}}"#), 400, ""),
        (
            "containers",
            r#"{"resource_arn":"","secret_arn":"s"}"#.into(),
            400,
            "InvalidArgument",
        ),
        (
            "collections",
            format!(r#"{{{base},"database":"  "}}"#),
            400,
            "InvalidArgument",
        ),
        (
            "query",
            format!(r#"{{{base},"sql":"DELETE FROM items"}}"#),
            400,
            "ReadOnlyTransaction",
        ),
        ("nope", "{}".into(), 404, ""),
    ] {
        let r = a.post(&format!("/console/api/user/rdb/{op}"), &body).await;
        assert_eq!(r.status, st, "{op}: {:?}", r.body);
        if !code.is_empty() {
            assert_eq!(
                r.json::<Value>().unwrap()["code"],
                code,
                "{op}: {:?}",
                r.body
            );
        }
    }
    for (op, body) in [
        ("containers", json!({})),
        ("collections", json!({"cluster":"cache"})),
        (
            "page",
            json!({"cluster":"cache","db":0,"pattern":"*","limit":25}),
        ),
        (
            "item",
            json!({"cluster":"cache","db":0,"key":{"type":"string","value":"key"}}),
        ),
    ] {
        let response = a
            .post_j(&format!("/console/api/user/kv/{op}"), &body.to_string())
            .await;
        match op {
            "containers" => assert_eq!(response["containers"][0]["name"], "cache"),
            "collections" => assert_eq!(response["collections"][0]["id"], "0"),
            "page" => assert_eq!(response["rows"][0][0]["value"], "key"),
            _ => assert_eq!(response["item"][2]["value"][0]["value"], "value"),
        }
    }
    idp.shutdown().await;
    for task in [rdb, kv] {
        task.abort()
    }
    h.shutdown().await
}

async fn check_registry_usage(h: &TlsClusterHarness, reader: &Session) -> Result<()> {
    use registry::{Action, ClientPeer, Gateway, PersistentState};
    use sha2::{Digest, Sha256};
    use transport::http_client::HttpRequest;
    struct Writer;
    #[async_trait::async_trait]
    impl registry::Authorizer for Writer {
        async fn authorize(
            &self,
            _: &ClientPeer,
            _: &http::HeaderMap,
            _: Option<&str>,
            _: Action,
        ) -> Result<Option<String>> {
            Ok(Some("writer".into()))
        }
        fn challenge(&self, _: Option<&str>, _: Action) -> String {
            unreachable!()
        }
    }
    let tables = contracts::table::PlatformTableClient::from_unified(h.tables.clone());
    let gateway = Gateway::with_persistent_state(
        PersistentState::new(h.registry_objects.clone(), tables),
        registry::Config::stateless(model::DatasetId::SYSTEM),
        Arc::new(Writer),
    )?;
    let rc = gateway.console();
    let repo = "team-a/app";
    contracts::registry::Registry::create_repository(&rc, repo)?;
    contracts::registry::Registry::create_repository(&rc, "team-b/other")?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}/v2/{repo}", listener.local_addr()?);
    let (stop, rx) = tokio::sync::oneshot::channel();
    let srv =
        tokio::spawn(async move { gateway.serve(listener, None, async { _ = rx.await }).await });
    let client = transport::http_client::HttpClient::new(Default::default())?;
    let mut descriptors = Vec::new();
    for data in [
        br#"{"architecture":"amd64","os":"linux","created":"2026-11-14T00:00:00Z"}"#.as_slice(),
        b"layer-one",
    ] {
        let digest = format!("sha256:{}", model::hex::encode(&Sha256::digest(data)));
        let req = HttpRequest::post(format!("{base}/blobs/uploads/?digest={digest}"))
            .header("content-type", "application/octet-stream")
            .unwrap()
            .body(data);
        assert_eq!(client.send(req).await.unwrap().status, 201);
        descriptors.push(serde_json::json!({"digest":digest,"size":data.len(),"mediaType":"application/octet-stream"}));
    }
    let media = "application/vnd.oci.image.manifest.v1+json";
    let mut image = serde_json::json!({"schemaVersion":2,"mediaType":media,"config":descriptors[0],"layers":[descriptors[1]]});
    let mut total = 0;
    let url = "/console/api/user/usage";
    for (count, extra) in [0, 79, 70, 70, 0].into_iter().enumerate() {
        if count != 0 {
            if count == 3 {
                image["layers"] = serde_json::json!([]);
            }
            let mut body = format!("{image}{}", " ".repeat(count));
            if count == 4 {
                body.push_str(&" ".repeat(64 * 1024));
            }
            total += body.len() + extra;
            let req = HttpRequest::put(format!("{base}/manifests/tag-{count}"))
                .header("content-type", media)
                .unwrap()
                .body(body);
            assert_eq!(client.send(req).await.unwrap().status, 201);
        }
        let usage = reader.get_j(url).await;
        let space = usage["spaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == repo)
            .unwrap();
        assert_eq!(space["logical_bytes"], total);
        assert_eq!(space["item_count"], count);
        assert_eq!(space["truncated"], count == 4);
        assert_eq!(usage["summary"]["registry_count"], 1);
        assert_eq!(
            usage["summary"]["total_logical_bytes"],
            total + b"s3-obj".len()
        );
        assert_eq!(usage["summary"]["registry_logical_bytes"], total);
        assert_eq!(usage["summary"]["truncated"], count == 4);
    }
    let preview = contracts::registry::Registry::manifest(&rc, repo, "tag-4")?;
    assert!(preview.manifest_truncated && !preview.descriptors_truncated);
    stop.send(()).unwrap();
    srv.await.unwrap()?;
    Ok(())
}
