//! Real User Portal cookie requests through the Edge mTLS boundary to gw-rdb.
use super::common::{LiveRdbStack, mint_akia_key, send_rds_data_request};
use crate::portal::{Result, Server, edge, set_role, start_idp};
use auth::test_support::MockOidcIdp;
use auth::{Authority, ConsoleSession};
use contracts::iam_actions::{rds_data as rds, secretsmanager};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::sync::Arc;
use transport::http_client::{HttpClient, HttpRequest};
const CLUSTER: &str = "arn:aws:rds:us-east-1:000000000000:cluster:default";
const SECRET: &str = "arn:aws:secretsmanager:us-east-1:000000000000:secret:app-db";

struct Portal {
    client: HttpClient,
    edge: Server,
    session: ConsoleSession,
}
impl Portal {
    async fn post(&self, path: &str, mut body: Value, status: u16) -> Result<Value> {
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
            return Ok(Value::Null);
        }
        let value: Value = response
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
        let mut cursor = Value::Null;
        let mut id = 0;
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
    let mut statements = vec![json!({"Effect":"Allow","Action":actions,"Resource":CLUSTER})];
    if actions.is_empty() {
        statements = vec![
            json!({"Effect":"Allow","Action":contracts::iam_actions::sts::ASSUME_ROLE,"Resource":"*"}),
        ];
    }
    if secret {
        statements.push(
            json!({"Effect":"Allow","Action":secretsmanager::GET_SECRET_VALUE,"Resource":SECRET}),
        );
    }
    set_role(auth, idp, statements)
}

async fn seed(stack: &LiveRdbStack) {
    let policy = json!({"Version":"2012-10-17","Statement":[{
        "Effect":"Allow","Action":[rds::EXECUTE_STATEMENT,secretsmanager::GET_SECRET_VALUE],"Resource":"*"
    }]});
    let (ak, sk) = mint_akia_key(&stack.authority(), "portal-seed", &policy.to_string()).await;
    stack.sync_gw_authz();
    let values = (1..=1000)
        .map(|id| format!("({id})"))
        .collect::<Vec<_>>()
        .join(",");
    for sql in [
        "CREATE TABLE public.portal_items (id bigint PRIMARY KEY)",
        &format!("INSERT INTO public.portal_items VALUES {values}"),
    ] {
        let (status, _, body) = send_rds_data_request(
            stack,
            stack.gw.data_api_addr(),
            "/Execute",
            &json!({"resourceArn":CLUSTER,"secretArn":SECRET,"database":"postgres","sql":sql}),
            &ak,
            &sk,
            None,
        )
        .await;
        assert_eq!(status, 200, "seed: {body}");
    }
}

// The portal never exposes transaction IDs or credentials. Probe the same role
// directly with a separate transaction to verify the engine released its slot.
async fn check_denied_rollback(
    stack: &LiveRdbStack,
    auth: &Authority,
    session: &ConsoleSession,
) -> Result<()> {
    let creds = auth
        .issue_user_sts(auth::sts::IssueUserStsRequest {
            cookie: &session.cookie,
            csrf: &session.csrf_token,
            duration_seconds: 900,
            scope: auth::sts::UserStsScope::RdsData,
            role_session_name: None,
        })
        .await?
        .credentials;
    let call = async |path: &str, body: &Value| {
        send_rds_data_request(
            stack,
            stack.gw.data_api_addr(),
            path,
            body,
            &creds.access_key_id,
            creds.secret_access_key.expose_secret(),
            Some(&creds.session_token),
        )
        .await
    };
    let mut body = json!({"resourceArn":CLUSTER,"secretArn":SECRET,"database":"postgres"});
    let (status, _, tx) = call("/BeginTransaction", &body).await;
    assert_eq!(status, 200);
    body["transactionId"] = tx["transactionId"].clone();
    let (status, _, _) = call("/RollbackTransaction", &body).await;
    assert_eq!(status, 403);
    body["sql"] = json!("SELECT 1");
    let (status, _, result) = call("/Execute", &body).await;
    assert_eq!(status, 400);
    assert!(
        result["message"]
            .as_str()
            .is_some_and(|m| m.contains("is not active"))
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn portal_cookie_rdb_role_intersection() -> Result<()> {
    let stack = LiveRdbStack::data_api(4, SECRET).await;
    seed(&stack).await;
    let paths = Arc::new(Mutex::new(Vec::new()));
    let data = edge(
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        &stack.ca_pem,
        stack.gw.data_api_addr(),
        paths.clone(),
    )
    .await?;
    let idp = start_idp().await;
    let console = stack.start_console(&idp.issuer, data.url.clone()).await;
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
    let count = portal.post("rdb/query", query.clone(), 200).await?;
    assert_eq!(count["rows"][0][0]["value"], "1000");
    let denied = portal
        .post(
            "rdb/query",
            json!({"sql":"DELETE FROM public.portal_items"}),
            400,
        )
        .await?;
    assert_eq!(denied["code"], "ReadOnlyTransaction");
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
            check_denied_rollback(&stack, auth, &portal.session).await?;
        }
    }
    drop(portal);
    console.shutdown().await?;
    stack.shutdown().await;
    Ok(())
}
