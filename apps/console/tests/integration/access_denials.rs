//! Live user and admin Console listeners with a cookie-authenticated object reader.
use crate::common::{Session, TlsClusterHarness};
use contracts::{ObjectService, iam_actions::s3};
use model::{DatasetId, Result};
use serde_json::{Value, json};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denied_download_replays_as_allow_after_admin_grant() -> Result<()> {
    let password = "console-denials-pw-123";
    let h = TlsClusterHarness::start(password, None, true).await?;
    let admin = Session::login_local(&h.origin, password).await;
    let idp = crate::start_tenant_idp().await;
    let auth = h.node.user.authority().unwrap();
    auth.reload_external_auth(auth::ExternalAuthState {
        oidc: Some(auth::OidcConfig::new(&idp.issuer, "console-client")),
        ..Default::default()
    })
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

    // Apply the UI's exact-action, exact-resource suggestion through admin IAM only.
    let grant = json!({"Effect":"Allow","Action":detail["action"],"Resource":detail["resource"]});
    admin.post_j(roles, &role(vec![list, grant])).await;
    auth.sync_authz_epoch()?;
    assert_eq!(reader.post_j(&replay, "").await["decision"], "allow");
    assert_eq!(reader.get_j(&path).await["deny_reason"], "implicit_deny");
    assert_eq!(reader.get(&download).await.text().unwrap(), "s3-obj");

    let denied_auto = reader
        .post(
            "/console/api/user/autorag/bucket/get",
            r#"{"bucket":"bucket-a"}"#,
        )
        .await;
    assert_eq!(denied_auto.status, 403);
    let auto_err: Value = denied_auto.json().unwrap();
    assert_eq!(auto_err["code"], "AccessDenied");
    assert!(
        auth.denial_writer()
            .wait_drained(Duration::from_secs(5))
            .await
    );
    let auto_id = auto_err["request_id"].as_str().unwrap();
    let auto_detail = reader.get_j(&format!("/auth/v1/denials/{auto_id}")).await;
    assert_eq!(auto_detail["action"], s3::GET_BUCKET_AUTO_INDEX);
    assert_eq!(auto_detail["resource"], "arn:gamja:s3:::bucket-a");

    idp.shutdown().await;
    h.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_bucket_auto_index_signs_gateway_lifecycle_and_fails_closed() -> Result<()> {
    use auth::authz::AuthzRequest;
    use contracts::{
        authz::Decision,
        auto_rag::{
            BucketAutoIndexPhase, BucketAutoIndexStatus, PutBucketAutoIndexReq,
            ReconcileBucketAutoIndexResp, auto_index_unsupported_topology,
        },
    };
    use ::s3::BucketAutoIndexPort;
    use std::sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    };

    struct AuthCreds {
        authority: Arc<OnceLock<Arc<auth::Authority>>>,
        keys: Arc<Mutex<Vec<String>>>,
    }
    #[async_trait::async_trait]
    impl ::s3::CredentialProvider for AuthCreds {
        async fn lookup(&self, access_key: &str) -> Result<Option<::s3::SigningCredential>> {
            self.keys.lock().unwrap().push(access_key.to_owned());
            let Some(auth) = self.authority.get() else {
                return Ok(None);
            };
            Ok(auth.signing_session(access_key).await?.map(|s| {
                let principal = s
                    .authz_principal()
                    .map(|p| p.userid().to_owned())
                    .unwrap_or_default();
                let c = s.credential;
                ::s3::SigningCredential {
                    secret_key: c.secret_key,
                    session_token: c.session_token,
                    expires_at: c.expires_at,
                    principal,
                }
            }))
        }
        async fn authorize(
            &self,
            access_key: &str,
            session_token: Option<&str>,
            action: &str,
            resource: &str,
        ) -> Result<bool> {
            let Some(auth) = self.authority.get() else {
                return Ok(false);
            };
            let Some(sess) = auth.signing_session(access_key).await? else {
                return Ok(false);
            };
            if session_token.is_some() && sess.credential.session_token.as_deref() != session_token
            {
                return Ok(false);
            }
            let Some(principal) = sess.authz_principal() else {
                return Ok(false);
            };
            Ok(matches!(
                auth.authorizer()
                    .authorize(principal, &AuthzRequest::new(action, resource))?,
                Decision::Allow
            ))
        }
    }

    struct MemAutoIndex {
        status: Mutex<BucketAutoIndexStatus>,
        calls: Mutex<Vec<(&'static str, String, Option<bool>)>>,
        unsupported: AtomicBool,
    }
    impl BucketAutoIndexPort for MemAutoIndex {
        fn put_bucket_auto_index(
            &self,
            req: &PutBucketAutoIndexReq,
        ) -> Result<BucketAutoIndexStatus> {
            self.calls
                .lock()
                .unwrap()
                .push(("PUT", req.bucket.clone(), Some(req.enabled)));
            if self.unsupported.load(Ordering::SeqCst) {
                return Err(auto_index_unsupported_topology());
            }
            let mut st = self.status.lock().unwrap();
            st.revision += 1;
            st.enabled = req.enabled;
            if let Some(p) = &req.provider_id {
                st.provider_id = Some(p.clone());
            }
            if let Some(pfx) = &req.include_prefixes {
                st.include_prefixes = pfx.clone();
            }
            if let Some(sfx) = &req.include_suffixes {
                st.include_suffixes = sfx.clone();
            }
            if req.enabled {
                st.state = BucketAutoIndexPhase::Ready;
                st.generation = st.generation.max(1);
                st.indexed = st.indexed.max(3);
            } else {
                st.state = BucketAutoIndexPhase::Disabled;
            }
            Ok(st.clone())
        }
        fn get_bucket_auto_index(&self, bucket: &str) -> Result<BucketAutoIndexStatus> {
            self.calls
                .lock()
                .unwrap()
                .push(("GET", bucket.into(), None));
            if self.unsupported.load(Ordering::SeqCst) {
                return Err(auto_index_unsupported_topology());
            }
            Ok(self.status.lock().unwrap().clone())
        }
        fn reconcile_bucket_auto_index(
            &self,
            bucket: &str,
        ) -> Result<ReconcileBucketAutoIndexResp> {
            self.calls
                .lock()
                .unwrap()
                .push(("POST", bucket.into(), None));
            let mut st = self.status.lock().unwrap();
            st.indexed += 1;
            st.last_reconciled_ms = Some(1_700_000_005_000);
            Ok(ReconcileBucketAutoIndexResp {
                bucket: bucket.into(),
                policy_id: st.policy_id.clone(),
                generation: st.generation,
                enqueued_missing_or_stale: 1,
                deleted_orphans: 0,
                reconciled_at_ms: 1_700_000_005_000,
            })
        }
        fn delete_bucket_auto_index(&self, bucket: &str) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(("DELETE", bucket.into(), None));
            Err(model::Error::InvalidArgument(
                "delete must never be called".into(),
            ))
        }
    }

    let auth_slot = Arc::new(OnceLock::new());
    let seen_keys = Arc::new(Mutex::new(Vec::new()));
    let port = Arc::new(MemAutoIndex {
        status: Mutex::new(BucketAutoIndexStatus {
            revision: 1,
            incarnation: None,
            bucket: "bucket-a".into(),
            policy_id: "bucket.bucket-a".into(),
            enabled: false,
            target_table: "custom.rag_tbl".into(),
            provider_id: None,
            include_prefixes: Vec::new(),
            include_suffixes: Vec::new(),
            max_object_bytes: 4096,
            state: BucketAutoIndexPhase::Disabled,
            indexed: 0,
            pending: 0,
            failed: 0,
            generation: 0,
            provider_fingerprint: String::new(),
            last_reconciled_ms: None,
            other_policies: Vec::new(),
        }),
        calls: Mutex::new(Vec::new()),
        unsupported: AtomicBool::new(false),
    });
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(contracts_test_support::MemObjects::default());
    let creds = Arc::new(AuthCreds {
        authority: auth_slot.clone(),
        keys: seen_keys.clone(),
    });
    let port_for_srv = port.clone();
    let s3_srv = ::s3::test_support::http::Running::start_cfg(store, dir.path(), move |cfg| {
        cfg.security.bucket_directory = ::s3::test_support::http::static_directory([
            ("bucket-a", DatasetId(1)),
            ("bucket-b", DatasetId(2)),
        ]);
        cfg.security.credential_provider = Some(creds);
        cfg.security.auto_index = Some(port_for_srv);
    })
    .await;

    let password = "console-autoindex-pw-123";
    let s3_url = format!("http://{}", s3_srv.address);
    let h = TlsClusterHarness::start_configured(password, None, false, None, |cfg| {
        cfg.s3_endpoint = Some(s3_url);
        cfg.allow_insecure_loopback = true;
    })
    .await?;
    let auth = h.node.user.authority().unwrap();
    auth_slot.set(auth.clone()).ok();

    let admin = Session::login_local(&h.origin, password).await;
    let idp = crate::start_tenant_idp().await;
    auth.reload_external_auth(auth::ExternalAuthState {
        oidc: Some(auth::OidcConfig::new(&idp.issuer, "console-client")),
        ..Default::default()
    })
    .await?;
    admin
        .post_j(
            "/auth/v1/authz/roles",
            &json!({
                "namespace": "root", "name": "reader",
                "trust_policy_json": crate::trust_oidc_tags_policy(),
                "inline_policy_json": json!({
                    "Version":"2012-10-17",
                    "Statement":[
                        {"Effect":"Allow","Action":[s3::GET_BUCKET_AUTO_INDEX,s3::PUT_BUCKET_AUTO_INDEX],"Resource":"arn:gamja:s3:::bucket-a"},
                        {"Effect":"Allow","Action":contracts::iam_actions::rag::GET,"Resource":"arn:gamja:rag:us-east-1:root:provider/det-v1"}
                    ]
                }).to_string(),
                "enabled": true, "max_session_secs": 3600
            })
            .to_string(),
        )
        .await;
    auth.sync_authz_epoch()?;
    let tenant = Session::login_oidc(&h).await?;

    let get_p = "/console/api/user/autorag/bucket/get";
    let put_p = "/console/api/user/autorag/bucket/put";
    let rec_p = "/console/api/user/autorag/bucket/reconcile";

    let initial = tenant.post_j(get_p, r#"{"bucket":"bucket-a"}"#).await;
    assert_eq!(initial["enabled"], false);
    assert_eq!(initial["target_table"], "custom.rag_tbl");
    assert_eq!(initial["max_object_bytes"], 4096);

    let enabled = tenant
        .post_j(
            put_p,
            &json!({
                "bucket":"bucket-a","enabled":true,"provider_id":"det-v1",
                "include_prefixes":["docs/"],"include_suffixes":[".md"]
            })
            .to_string(),
        )
        .await;
    assert_eq!(enabled["enabled"], true);
    assert_eq!(enabled["state"], "ready");
    assert_eq!(enabled["target_table"], "custom.rag_tbl");
    assert_eq!(enabled["max_object_bytes"], 4096);
    assert_eq!(enabled["generation"], 1);
    assert_eq!(enabled["indexed"], 3);

    let rec = tenant.post_j(rec_p, r#"{"bucket":"bucket-a"}"#).await;
    assert_eq!(rec["enqueued_missing_or_stale"], 1);
    assert_eq!(
        tenant.post_j(get_p, r#"{"bucket":"bucket-a"}"#).await["indexed"],
        4
    );

    let disabled = tenant
        .post_j(put_p, r#"{"bucket":"bucket-a","enabled":false}"#)
        .await;
    assert_eq!(disabled["enabled"], false);
    assert_eq!(disabled["state"], "disabled");
    assert_eq!(disabled["indexed"], 4);

    assert!(
        seen_keys
            .lock()
            .unwrap()
            .iter()
            .all(|k| k.starts_with("ASIA"))
    );
    assert!(!seen_keys.lock().unwrap().is_empty());
    let call_count = port.calls.lock().unwrap().len();
    assert!(
        port.calls
            .lock()
            .unwrap()
            .iter()
            .all(|(m, _, _)| *m != "DELETE")
    );

    assert_eq!(
        tenant
            .post(put_p, r#"{"bucket":"bucket-b","enabled":true}"#)
            .await
            .status,
        403
    );
    assert_eq!(
        tenant
            .post(
                put_p,
                r#"{"bucket":"bucket-a","enabled":true,"provider_id":"forbidden-prov"}"#
            )
            .await
            .status,
        403
    );
    assert_eq!(port.calls.lock().unwrap().len(), call_count);

    port.unsupported.store(true, Ordering::SeqCst);
    let unsup = tenant.post(get_p, r#"{"bucket":"bucket-a"}"#).await;
    assert_eq!(unsup.status, 501);
    assert_eq!(
        unsup.json::<Value>().unwrap()["code"],
        "AutoIndexUnsupportedTopology"
    );

    idp.shutdown().await;
    s3_srv.stop().await;
    h.shutdown().await
}
