//! User Portal cookie -> role-scoped STS -> named TLS RESP sessions.
use super::common::{
    LiveKvStoreStack, PresignTokenParams, generate_kvstore_auth_token, mint_akia_key_in_ns,
};
use crate::portal::{Idp, Result, Server, edge, set_role};
use gamja_console::{ConsoleConfig, ConsoleUserNode, config::KvConfig};
use kvstore::RespValue;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use transport::{
    BootstrapSettings,
    http_client::{HttpClient, HttpRequest},
};

struct Portal {
    client: HttpClient,
    edge: Server,
    session: auth::ConsoleSession,
}
impl Portal {
    fn url(&self, path: &str) -> String {
        format!("{}/console/api/user/kv/{path}", self.edge.url)
    }
    async fn post(&self, path: &str, body: Value, status: u16) -> Result<Value> {
        let req = HttpRequest::post(self.url(path))
            .header("origin", "http://localhost:8080")?
            .header("cookie", &format!("gamja_session={}", self.session.cookie))?
            .header("x-csrf-token", &self.session.csrf_token)?
            .json(&body)?;
        let res = self.client.send(req).await?;
        let value: Value = res
            .json()
            .map_err(|e| format!("{path} {} {e}", res.status))?;
        for secret in [
            "ASIA",
            "X-Amz-",
            "secret_key",
            "session_token",
            &self.session.cookie,
        ] {
            assert!(!value.to_string().contains(secret));
        }
        assert_eq!(res.status.as_u16(), status, "{path} {value}");
        Ok(value)
    }
}
async fn start(stack: &LiveKvStoreStack, idp: &Idp) -> Result<ConsoleUserNode> {
    let dir = stack._dir.path();
    let ca = dir.join("kv-ca.pem");
    model::fs::atomic_write(&ca, &stack.ca_pem, None)?;
    let mut cfg = ConsoleConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: None,
            bootstrap: Some(BootstrapSettings {
                agent_addr: Some(stack.agent.rpc_addr().to_string()),
                tls_dir: Some(dir.join("console-pki")),
                ..Default::default()
            }),
            ..gateway_kit::BaseConfig::with_bind("127.0.0.1:0".parse()?)
        },
        public_origin: "http://localhost:8080".into(),
        allow_insecure_loopback: true,
        kvstore: Some(KvConfig {
            host: "localhost".into(),
            port: stack.public_resp_addr().port(),
            region: "us-east-1".into(),
            clusters: vec!["alpha".into(), "beta".into()],
            ca_file: Some(ca),
        }),
        ..Default::default()
    };
    cfg.auth.oidc = Some(serde_json::from_value(
        json!({"issuer":idp.server.url,"client_id":"console","allowed_algorithms":["EdDSA"]}),
    )?);
    Ok(ConsoleUserNode::start(cfg).await?)
}

async fn seed(stack: &LiveKvStoreStack, keys: usize) {
    let (ak,sk)=mint_akia_key_in_ns(&stack.id_authority,"root","kv-seed",&json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kvstore:Connect","Resource":"*"}]}).to_string()).await;
    stack.sync_all_pods_authz();
    for cluster in ["alpha", "beta"] {
        stack.create_cluster("root", cluster);
        let token = generate_kvstore_auth_token(&PresignTokenParams {
            host_port: cluster,
            region: "us-east-1",
            service: "kvstore",
            user: "seed",
            access_key: &ak,
            secret_key: &sk,
            session_token: None,
            epoch_secs: model::time::now_secs(),
            expires_secs: 900,
        });
        let mut client = stack.connect_pod_a_tls().await;
        assert_eq!(client.cmd(&["AUTH", "seed", &token]).await, RespValue::ok());
        assert_eq!(client.cmd(&["SET", "same", cluster]).await, RespValue::ok());
        if cluster == "beta" {
            continue;
        }
        for cmd in [
            vec!["HSET", "hash", "field", "v"],
            vec!["RPUSH", "list", "a", "b"],
            vec!["SADD", "set", "m"],
            vec!["ZADD", "zset", "5", "z"],
        ] {
            assert!(matches!(client.cmd(&cmd).await, RespValue::Integer(_)));
            assert_eq!(
                client.cmd(&["PEXPIRE", cmd[1], "600000"]).await,
                RespValue::integer(1)
            );
        }
        let large = "x".repeat(256 * 1024 + 1);
        assert_eq!(
            client.cmd(&["RPUSH", "large-list", &large]).await,
            RespValue::integer(1)
        );
        assert_eq!(
            client.cmd(&["HSET", "large-hash", "f", &large]).await,
            RespValue::integer(1)
        );
        let names: Vec<_> = (0..keys).map(|i| format!("user:{i}")).collect();
        for chunk in names.chunks(kvstore::engine::string::MAX_MSET_KEYS) {
            let mut args = vec!["MSET"];
            for name in chunk {
                args.extend([name.as_str(), "v"])
            }
            assert_eq!(client.cmd(&args).await, RespValue::ok());
        }
    }
}

fn item(cluster: &str, key: &str) -> Value {
    json!({"cluster":cluster,"db":0,"key":{"type":"string","value":key}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn portal_cookie_kv_browser() -> Result<()> {
    // One MSET, with a small enough page to resume within a stripe.
    browse(32, 2, 40).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "heavy: paginate 10,000 keys through the live portal"]
async fn portal_cookie_kv_browser_10k() -> Result<()> {
    browse(10_000, 200, 200).await
}

async fn browse(keys: usize, limit: usize, max_pages: usize) -> Result<()> {
    let stack = LiveKvStoreStack::start().await;
    let idp = Idp::start().await?;
    // The live fixture already has a workload issuer registry. Include the
    // portal issuer in that registry before creating any sessions.
    let mut issuers = stack.id_authority.list_workload_oidc_issuers().await?;
    issuers.push(contracts::ops::WorkloadOidcIssuerConfig {
        issuer_url: idp.server.url.clone(),
        name: "portal".into(),
        audiences: vec!["console".into()],
        allowed_algorithms: vec!["EdDSA".into()],
        enabled: true,
        ..Default::default()
    });
    stack
        .id_authority
        .replace_workload_oidc_issuers(issuers)
        .await?;
    seed(&stack, keys).await;
    let console = start(&stack, &idp).await?;
    let auth = console.authority().ok_or("console authority")?;
    let role = |hidden: &str| {
        set_role(
            auth,
            &idp,
            vec![
                json!({"Effect":"Allow","Action":"kvstore:Connect","Resource":"*"}),
                json!({"Effect":"Deny","Action":"kvstore:Connect","Resource":format!("arn:gamja:kvstore:us-east-1:root:cluster:{hidden}")}),
            ],
        )
    };
    role("beta")?;
    stack.sync_all_pods_authz();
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
    for path in ["containers", "collections", "page", "item"] {
        let res = portal
            .client
            .send(
                HttpRequest::post(portal.url(path))
                    .header("origin", "http://localhost:8080")?
                    .json(&json!({}))?,
            )
            .await?;
        assert!(matches!(res.status.as_u16(), 401 | 403));
    }
    let bad = HttpRequest::post(portal.url("containers"))
        .header("origin", "http://localhost:8080")?
        .header(
            "cookie",
            &format!("gamja_session={}", portal.session.cookie),
        )?
        .header("x-csrf-token", "bad")?
        .json(&json!({}))?;
    assert!(matches!(
        portal.client.send(bad).await?.status.as_u16(),
        401 | 403
    ));
    let visible = portal.post("containers", json!({}), 200).await?;
    assert_eq!(visible["containers"].as_array().unwrap().len(), 1);
    assert_eq!(visible["containers"][0]["id"], "alpha");
    portal.post("item", item("beta", "same"), 403).await?;
    let dbs = portal
        .post("collections", json!({"cluster":"alpha"}), 200)
        .await?;
    assert_eq!(dbs["collections"].as_array().unwrap().len(), 16);
    for (kind, expected) in [
        ("hash", vec!["field", "v"]),
        ("list", vec!["a", "b"]),
        ("set", vec!["m"]),
        ("zset", vec!["z", "5"]),
    ] {
        let res = portal.post("item", item("alpha", kind), 200).await?;
        let row = &res["item"];
        assert_eq!(row[0]["value"], kind);
        assert!((1..=600000).contains(&row[1]["value"].as_str().unwrap().parse::<i64>()?));
        assert_eq!(
            row[2]["value"],
            json!(
                expected
                    .iter()
                    .map(|v| json!({"type":"string","value":v}))
                    .collect::<Vec<_>>()
            )
        );
    }
    for name in ["large-list", "large-hash"] {
        let res = portal.post("item", item("alpha", name), 200).await?;
        let cells = res["item"][2]["value"].as_array().unwrap();
        assert_eq!(
            cells.last().unwrap()["value"].as_str().unwrap().len(),
            256 * 1024
        );
        assert_eq!(res["item"][4]["value"], true);
    }
    let mut page = json!({"cluster":"alpha","db":0,"pattern":"user:*","limit":201});
    portal.post("page", page.clone(), 400).await?;
    page["limit"] = json!(limit);
    let mut seen = BTreeSet::new();
    // SCAN visits one stripe per request, including empty MATCH pages.
    for _ in 0..max_pages {
        let res = portal.post("page", page.clone(), 200).await?;
        let rows = res["rows"].as_array().unwrap();
        assert!(rows.len() <= limit);
        for row in rows {
            assert!(seen.insert(row[0]["value"].as_str().unwrap().to_owned()))
        }
        page["cursor"] = res["next_cursor"].clone();
        if page["cursor"].is_null() {
            break;
        }
    }
    assert!(page["cursor"].is_null());
    assert_eq!(seen, (0..keys).map(|i| format!("user:{i}")).collect());
    let value = portal.post("item", item("alpha", "same"), 200).await?;
    assert_eq!(value["item"][2]["value"][0]["value"], "alpha");
    let mut other = item("alpha", "same");
    other["db"] = json!(1);
    assert!(portal.post("item", other, 200).await?["item"].is_null());
    role("alpha")?;
    stack.sync_all_pods_authz();
    portal.session = idp.login(auth).await?;
    portal.post("item", item("alpha", "same"), 403).await?;
    let value = portal.post("item", item("beta", "same"), 200).await?;
    assert_eq!(value["item"][2]["value"][0]["value"], "beta");
    drop(portal);
    console.shutdown().await?;
    stack.shutdown().await;
    Ok(())
}
