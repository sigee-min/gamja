//! Live user and admin Console listeners with a cookie-authenticated object reader.
use crate::common::{Session, TlsClusterHarness};
use contracts::{ObjectService, iam_actions::s3};
use model::{DatasetId, Result};
use serde_json::{Value, json};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denied_download_replays_as_allow_after_admin_grant() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_url = format!("http://{}", listener.local_addr().unwrap());
    let password = "console-denials-pw-123";
    let h = TlsClusterHarness::start_configured(password, None, true, None, |cfg| {
        (cfg.s3_endpoint, cfg.allow_insecure_loopback) = (Some(s3_url), true);
    })
    .await?;
    let admin = Session::login_local(&h.origin, password).await;
    let idp = crate::start_tenant_idp().await;
    let auth = h.node.user.authority().unwrap();
    let (seen, unsup, st) = spawn_ai_mock(listener, auth.clone());
    auth.reload_external_auth(auth::ExternalAuthState {
        oidc: Some(auth::OidcConfig::new(&idp.issuer, "console-client")),
        ..Default::default()
    })
    .await?;
    auth.publish_registration(1, &auth.active_external_auth())
        .await?;

    let roles = "/auth/v1/authz/roles";
    let role = |statements: Vec<Value>| {
        json!({
            "namespace": "root", "name": "reader",
            "trust_policy_json": crate::trust_oidc_tags_policy(),
            "inline_policy_json": json!({"Version":"2012-10-17","Statement":statements}).to_string(),
            "enabled": true, "max_session_secs": 3600
        }).to_string()
    };
    let list = json!({"Effect":"Allow","Action":s3::LIST_BUCKET,"Resource":"*"});
    admin.post_j(roles, &role(vec![list.clone()])).await;
    auth.sync_authz_epoch()?;

    let reader = Session::login_oidc(&h).await?;
    let version = h.objects.head_object(DatasetId(11), "hello.txt")?.version;
    let download = format!(
        "/console/api/user/objects/download?share=bucket-a&path=hello.txt&version={version}"
    );
    let response = reader.get(&download).await;
    assert_eq!(response.status, 403);
    let error: Value = response.json().unwrap();
    assert_eq!(error["code"], "AccessDenied");
    let id = error["request_id"].as_str().unwrap();
    assert!(
        auth.denial_writer()
            .wait_drained(Duration::from_secs(5))
            .await
    );
    let path = format!("/auth/v1/denials/{id}");
    let detail = reader.get_j(&path).await;
    assert_eq!(detail["request_id"], id);
    assert_eq!(detail["is_owner"], true);
    assert_eq!(detail["deny_reason"], "implicit_deny");
    assert_eq!(detail["action"], s3::GET_OBJECT);
    assert_eq!(detail["resource"], "arn:gamja:s3:::bucket-a/hello.txt");
    let replay = format!("{path}/replay");
    assert!(
        reader.post_j(&replay, "").await["decision"]
            .get("deny")
            .is_some()
    );
    let base = "/console/api/user/autorag/bucket";
    let d = reader
        .post(&format!("{base}/get"), r#"{"bucket":"bucket-a"}"#)
        .await;
    let de: Value = d.json().unwrap();
    assert!(
        auth.denial_writer()
            .wait_drained(Duration::from_secs(5))
            .await
    );
    let dd = reader
        .get_j(&format!(
            "/auth/v1/denials/{}",
            de["request_id"].as_str().unwrap()
        ))
        .await;
    assert_eq!(
        (
            d.status.as_u16(),
            &de["code"],
            &dd["action"],
            &dd["resource"]
        ),
        (
            403,
            &json!("AccessDenied"),
            &json!(s3::GET_BUCKET_AUTO_INDEX),
            &json!("arn:gamja:s3:::bucket-a")
        )
    );

    // Apply exact-action, exact-resource grants through admin IAM only.
    let grant = json!({"Effect":"Allow","Action":detail["action"],"Resource":detail["resource"]});
    let ai_b = json!({"Effect":"Allow","Action":[s3::GET_BUCKET_AUTO_INDEX,s3::PUT_BUCKET_AUTO_INDEX],"Resource":"arn:gamja:s3:::bucket-a"});
    let ai_p = json!({"Effect":"Allow","Action":contracts::iam_actions::rag::GET,"Resource":"arn:gamja:rag:us-east-1:root:provider/det-v1"});
    admin
        .post_j(roles, &role(vec![list, grant, ai_b, ai_p]))
        .await;
    auth.sync_authz_epoch()?;
    assert_eq!(reader.post_j(&replay, "").await["decision"], "allow");
    assert_eq!(reader.get_j(&path).await["deny_reason"], "implicit_deny");
    assert_eq!(reader.get(&download).await.text().unwrap(), "s3-obj");
    for (op, body, status, exp) in [
        (
            "get",
            r#"{"bucket":"bucket-a"}"#,
            200,
            json!({"enabled":false,"target_table":"custom.rag_tbl","max_object_bytes":4096}),
        ),
        (
            "put",
            r#"{"bucket":"bucket-a","enabled":true,"provider_id":"det-v1","include_prefixes":["docs/"],"include_suffixes":[".md"]}"#,
            200,
            json!({"enabled":true,"state":"ready","target_table":"custom.rag_tbl","max_object_bytes":4096,"generation":1,"indexed":3}),
        ),
        (
            "reconcile",
            r#"{"bucket":"bucket-a"}"#,
            200,
            json!({"enqueued_missing_or_stale":1}),
        ),
        ("get", r#"{"bucket":"bucket-a"}"#, 200, json!({"indexed":4})),
        (
            "put",
            r#"{"bucket":"bucket-a","enabled":false}"#,
            200,
            json!({"enabled":false,"state":"disabled","indexed":4}),
        ),
        (
            "put",
            r#"{"bucket":"bucket-b","enabled":true}"#,
            403,
            json!({}),
        ),
        (
            "put",
            r#"{"bucket":"bucket-a","enabled":true,"provider_id":"forbidden-prov"}"#,
            403,
            json!({}),
        ),
    ] {
        let resp = reader.post(&format!("{base}/{op}"), body).await;
        assert_eq!(resp.status, status, "{op} {body}");
        crate::common::assert_subset(&resp.json().unwrap(), &exp);
    }
    assert_eq!(
        *seen.lock().unwrap(),
        ["GET", "PUT", "POST", "GET", "PUT"]
            .map(|m| format!("{m} /bucket-a?gamja-auto-index|root"))
    );
    unsup.store(true, std::sync::atomic::Ordering::SeqCst);
    let r = reader
        .post(&format!("{base}/get"), r#"{"bucket":"bucket-a"}"#)
        .await;
    assert_eq!(
        (
            r.status.as_u16(),
            r.json::<Value>().unwrap()["code"].as_str()
        ),
        (501, Some("AutoIndexUnsupportedTopology"))
    );
    let ilm = admin.get_j("/console/api/ops/ilm").await;
    assert_eq!(ilm["policies"][0]["policy_id"], "ilm-a");
    assert_eq!(ilm["storage_profiles"][0]["profile_id"], "cold-rf1");
    assert_eq!(ilm["bucket_bindings"][0]["bucket_name"], "bucket-a");
    assert_eq!(
        ilm["rf1_warnings"][0],
        json!({"profile_id": "cold-rf1", "revision": 1, "warning": contracts::ops::COLD_RF1_RISK_STATEMENT})
    );
    let q = admin.get_j("/console/api/ops/quotas").await;
    assert_eq!(q["quotas"][0]["tenant_id"], "bucket-a");
    assert_eq!(reader.get("/console/api/ops/ilm").await.status, 401);
    for (p, b) in [
        (
            "/console/api/ops/quotas",
            r#"{"tenant_id":"","soft_bytes":0,"hard_bytes":0,"max_iops":0,"max_bandwidth_bps":0,"warn_at_pct":80}"#,
        ),
        (
            "/console/api/ops/ilm",
            r#"{"policy_id":"","dataset":"b","rules":[],"updated_at_ms":0}"#,
        ),
        (
            "/console/api/ops/backups/schedules",
            r#"{"schedule_id":"","dataset":"b","interval_secs":0,"keep_last":1,"max_age_secs":60,"enabled":true}"#,
        ),
    ] {
        let r = admin.post(p, b).await;
        assert_eq!(
            (r.status.as_u16(), r.text().unwrap()),
            (400, "request denied"),
            "{p}"
        );
        assert_eq!(reader.post(p, b).await.status, 401, "{p}");
    }
    st.abort();
    idp.shutdown().await;
    h.shutdown().await
}

fn spawn_ai_mock(
    l: tokio::net::TcpListener,
    auth: std::sync::Arc<auth::Authority>,
) -> (
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (seen, unsup) = (
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    let (s2, u2) = (seen.clone(), unsup.clone());
    let mut g = json!({"revision":1,"bucket":"bucket-a","policy_id":"bucket.bucket-a","enabled":false,"target_table":"custom.rag_tbl","max_object_bytes":4096,"state":"disabled","indexed":0,"pending":0,"failed":0,"generation":0,"provider_fingerprint":""});
    let task = tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut buf = Vec::new();
            let (head, body) = loop {
                let mut tmp = [0u8; 4096];
                let n = s.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let h = String::from_utf8_lossy(&buf[..pos]).into_owned();
                    let cl = h
                        .lines()
                        .find_map(|l| {
                            l.split_once(':')
                                .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if n == 0 || buf.len() >= pos + 4 + cl {
                        break (
                            h,
                            String::from_utf8_lossy(&buf[pos + 4..pos + 4 + cl]).into_owned(),
                        );
                    }
                }
            };
            let mut lines = head.lines();
            let parts: Vec<_> = lines.next().unwrap().split_whitespace().collect();
            let (m, uri) = (parts[0], parts[1]);
            let hdrs: std::collections::HashMap<_, _> = lines
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim()))
                .collect();
            let ak = hdrs["authorization"]
                .split("Credential=")
                .nth(1)
                .unwrap()
                .split('/')
                .next()
                .unwrap();
            let sess = auth.signing_session(ak).await.unwrap().unwrap();
            let (p, q) = uri.split_once('?').unwrap_or((uri, ""));
            let creds = auth::sigv4::SigV4Credentials {
                access_key: ak,
                secret_key: sess.credential.secret_key.expose_secret(),
                region: "us-east-1",
                service: "s3",
            };
            let exp = auth::sigv4::sign_v4(
                creds,
                m,
                p,
                q,
                &[
                    ("host", hdrs["host"]),
                    ("x-amz-date", hdrs["x-amz-date"]),
                    ("x-amz-content-sha256", hdrs["x-amz-content-sha256"]),
                    ("x-amz-security-token", hdrs["x-amz-security-token"]),
                ],
                hdrs["x-amz-date"],
                &auth::sigv4::sha256_hex(body.as_bytes()),
            );
            let prin = sess.authz_principal().unwrap();
            assert!(
                ak.starts_with("ASIA")
                    && hdrs["authorization"] == exp
                    && sess.credential.session_token.as_deref()
                        == Some(hdrs["x-amz-security-token"])
                    && m != "DELETE"
                    && prin.userid() == format!("{ak}:console-auto-index")
            );
            s2.lock()
                .unwrap()
                .push(format!("{m} {uri}|{}", prin.namespace()));
            let (code, resp) = if u2.load(std::sync::atomic::Ordering::SeqCst) {
                (
                    501,
                    json!({"code":"AutoIndexUnsupportedTopology","message":"unsupported"}),
                )
            } else if m == "PUT" {
                let req: Value = serde_json::from_str(&body).unwrap();
                (g["enabled"], g["revision"]) = (
                    req["enabled"].clone(),
                    json!(g["revision"].as_u64().unwrap() + 1),
                );
                for k in ["provider_id", "include_prefixes", "include_suffixes"] {
                    if let Some(v) = req.get(k) {
                        g[k] = v.clone();
                    }
                }
                if req["enabled"] == true {
                    (g["state"], g["generation"], g["indexed"]) =
                        (json!("ready"), json!(1), json!(3));
                } else {
                    g["state"] = json!("disabled");
                }
                (200, g.clone())
            } else if m == "POST" {
                g["indexed"] = json!(g["indexed"].as_u64().unwrap() + 1);
                (
                    200,
                    json!({"bucket":"bucket-a","policy_id":"bucket.bucket-a","generation":1,"enqueued_missing_or_stale":1,"deleted_orphans":0,"reconciled_at_ms":1_700_000_005_000u64}),
                )
            } else {
                (200, g.clone())
            };
            let out = resp.to_string();
            let _ = s.write_all(format!("HTTP/1.1 {code} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{out}", out.len()).as_bytes()).await;
        }
    });
    (seen, unsup, task)
}
