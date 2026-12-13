//! Deterministic concurrency and public-ingress routing-boundary tests for email verification.

use crate::{
    crypto::StaticAutoUnseal,
    idp::{
        directory::CreateUserReq,
        types::OAuthClientRecord,
        verify_email::{EmailVerifier, SendVerificationReq, VerifyEmailReq},
    },
    tables::VaultStore,
    tests::open_test_vault,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use contracts::table::{
    AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp, CommitTransactReq,
    DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, PrepareTransactReq,
    PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, TableId,
    TableMetricsSnapshot, TablePort, TransactWriteReq, TransactWriteResp, UpdateItemReq,
    UpdateItemResp,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use model::{Error, Result};
use parking_lot::Mutex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
};

struct GetBarrier {
    first: Arc<Barrier>,
    release: Option<Arc<Barrier>>,
    remaining: usize,
}

/// Deterministic `TablePort` wrapper that synchronizes initial `get_item` reads across `N`
/// concurrent workers on `target_table` (forcing all `N` workers to observe the identical initial
/// record version and collide on `put_item`), and counts conditional `Error::Conflict` responses.
struct BarrierTablePort {
    inner: Arc<dyn TablePort>,
    target_table: TableId,
    get_barrier: Mutex<Option<GetBarrier>>,
    before_write: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
    transaction_failure: Mutex<Option<Error>>,
    put_conflicts: AtomicUsize,
}

impl BarrierTablePort {
    fn new(inner: Arc<dyn TablePort>, target_table: TableId) -> Self {
        Self {
            inner,
            target_table,
            get_barrier: Mutex::new(None),
            before_write: Mutex::new(None),
            transaction_failure: Mutex::new(None),
            put_conflicts: AtomicUsize::new(0),
        }
    }

    fn arm_get_barrier(&self, parties: usize) {
        let barrier = Arc::new(Barrier::new(parties));
        *self.get_barrier.lock() = Some(GetBarrier {
            first: barrier,
            release: None,
            remaining: parties,
        });
    }

    fn arm_pause_after_get(&self) -> (Arc<Barrier>, Arc<Barrier>) {
        let read_done = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        *self.get_barrier.lock() = Some(GetBarrier {
            first: Arc::clone(&read_done),
            release: Some(Arc::clone(&release)),
            remaining: 1,
        });
        (read_done, release)
    }

    fn pause_before_write(&self) {
        let pause = self.before_write.lock().take();
        if let Some((ready, resume)) = pause {
            ready.send(()).expect("signal paused send");
            resume.recv().expect("resume send");
        }
    }

    fn put_conflicts(&self) -> usize {
        self.put_conflicts.load(Ordering::SeqCst)
    }
}

impl TablePort for BarrierTablePort {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        if req.table_id == self.target_table {
            self.pause_before_write();
        }
        let res = self.inner.put_item(req);
        if req.table_id == self.target_table && matches!(res, Err(Error::Conflict(_))) {
            self.put_conflicts.fetch_add(1, Ordering::SeqCst);
        }
        res
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        let res = self.inner.get_item(req);
        if req.table_id == self.target_table {
            let barriers = {
                let mut guard = self.get_barrier.lock();
                if let Some(gb) = guard.as_mut() {
                    let pair = (Arc::clone(&gb.first), gb.release.clone());
                    gb.remaining -= 1;
                    if gb.remaining == 0 {
                        *guard = None;
                    }
                    Some(pair)
                } else {
                    None
                }
            };
            if let Some((b1, b2)) = barriers {
                b1.wait();
                if let Some(release) = b2 {
                    release.wait();
                }
            }
        }
        res
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.inner.update_item(req)
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.inner.delete_item(req)
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.inner.query(req)
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.inner.batch_get(req)
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.inner.batch_write(req)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        if req
            .items
            .iter()
            .any(|action| action.table_id() == self.target_table)
        {
            self.pause_before_write();
            if let Some(err) = self.transaction_failure.lock().take() {
                return Err(err);
            }
        }
        self.inner.transact_write(req)
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.commit_transact(req)
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.abort_transact(req)
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.inner.table_metrics(table_id)
    }
}

fn extract_otp(mail_body: &str) -> String {
    mail_body
        .lines()
        .find_map(|l| l.strip_prefix("Verification code: "))
        .expect("verification code line")
        .trim()
        .to_owned()
}

/// Parse `(path, pathType)` pairs from the `idVaultHost` rule in `tools/deploy/helm/templates/ingress.yaml`.
fn parse_helm_id_vault_ingress_paths(yaml: &str) -> Vec<(String, String)> {
    let section = yaml
        .split("idVaultHost")
        .last()
        .expect("idVaultHost section in ingress.yaml");
    let mut rules = Vec::new();
    let mut cur_path: Option<String> = None;
    for line in section.lines() {
        let t = line.trim();
        if let Some(p) = t.strip_prefix("- path:") {
            cur_path = Some(p.trim().to_owned());
        } else if let Some(pt) = t.strip_prefix("pathType:")
            && let Some(p) = cur_path.take()
        {
            rules.push((p, pt.trim().to_owned()));
        }
    }
    rules
}

fn helm_ingress_matches(rules: &[(String, String)], req_path: &str) -> bool {
    rules
        .iter()
        .any(|(path, path_type)| match path_type.as_str() {
            "Exact" => req_path == path,
            "Prefix" => req_path == path || req_path.starts_with(path),
            _ => false,
        })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn concurrent_invalid_attempts_enforce_attempt_limit_under_cas_conflicts() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x41; 32]))).await?;
    h.svc.bootstrap_auto_unseal()?;
    h.svc.dir.create_user(&CreateUserReq {
        tenant: "acme".into(),
        user_id: "alice".into(),
        email: "alice@acme.test".into(),
        password: Some("SuperSecret!1234".into()),
        email_verified: false,
        principal_tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
    })?;

    let barrier_port = Arc::new(BarrierTablePort::new(
        Arc::clone(&h.engine) as Arc<dyn TablePort>,
        h.svc.store.ids.idp_tokens,
    ));
    let vstore = VaultStore::new(
        Arc::clone(&barrier_port) as Arc<dyn TablePort>,
        h.svc.store.ids,
    );
    let verifier = Arc::new(EmailVerifier::new(
        vstore,
        h.svc.dir.clone(),
        Arc::clone(&h.svc.audit),
        "https://id.gamja.test".to_owned(),
        Some(Arc::clone(&h.mail) as Arc<dyn crate::idp::mail::MailSender>),
    ));

    verifier
        .send_verification(
            &h.svc.keys,
            &SendVerificationReq {
                tenant: "acme".into(),
                user_id: "alice".into(),
                email: None,
            },
            std::net::Ipv4Addr::LOCALHOST.into(),
        )
        .await?;
    let valid_otp = extract_otp(&h.mail.sent.lock().last().expect("mail").text_body);

    // Arm barrier for 5 concurrent invalid attempts so all 5 deterministically read `attempts == 0`
    // before any worker executes its conditional `put_item`.
    barrier_port.arm_get_barrier(5);
    let mut handles = Vec::with_capacity(5);
    for i in 0..5 {
        let v = Arc::clone(&verifier);
        let wrong_otp = format!("99999{i}");
        handles.push(tokio::task::spawn_blocking(move || {
            v.verify_code(&VerifyEmailReq {
                tenant: "acme".into(),
                user_id: "alice".into(),
                otp: Some(wrong_otp),
                magic_token: None,
            })
        }));
    }
    for handle in handles {
        let res = handle.await.expect("join");
        assert!(matches!(res, Err(Error::Unauthorized)), "got {res:?}");
    }

    assert!(
        barrier_port.put_conflicts() >= 4,
        "expected deterministic CAS conflicts across concurrent invalid attempts, got {}",
        barrier_port.put_conflicts()
    );

    // All 5 invalid attempts must have been counted and locked out the challenge: valid OTP MUST fail.
    let after = verifier.verify_code(&VerifyEmailReq {
        tenant: "acme".into(),
        user_id: "alice".into(),
        otp: Some(valid_otp),
        magic_token: None,
    });
    assert!(
        matches!(after, Err(Error::Unauthorized)),
        "valid OTP must be rejected after 5 concurrent invalid attempts, got {after:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_invalid_attempt_stops_when_challenge_is_replaced() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x42; 32]))).await?;
    h.svc.bootstrap_auto_unseal()?;
    h.svc.dir.create_user(&CreateUserReq {
        tenant: "acme".into(),
        user_id: "bob".into(),
        email: "bob@acme.test".into(),
        password: Some("SuperSecret!1234".into()),
        email_verified: false,
        principal_tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
    })?;

    let barrier_port = Arc::new(BarrierTablePort::new(
        Arc::clone(&h.engine) as Arc<dyn TablePort>,
        h.svc.store.ids.idp_tokens,
    ));
    let vstore = VaultStore::new(
        Arc::clone(&barrier_port) as Arc<dyn TablePort>,
        h.svc.store.ids,
    );
    let verifier = Arc::new(EmailVerifier::new(
        vstore,
        h.svc.dir.clone(),
        Arc::clone(&h.svc.audit),
        "https://id.gamja.test".to_owned(),
        Some(Arc::clone(&h.mail) as Arc<dyn crate::idp::mail::MailSender>),
    ));

    // Challenge #1.
    verifier
        .send_verification(
            &h.svc.keys,
            &SendVerificationReq {
                tenant: "acme".into(),
                user_id: "bob".into(),
                email: None,
            },
            std::net::Ipv4Addr::LOCALHOST.into(),
        )
        .await?;

    // Pause the stale invalid attempt right after it reads challenge #1.
    let (read_done, release) = barrier_port.arm_pause_after_get();
    let v_stale = Arc::clone(&verifier);
    let stale_task = tokio::task::spawn_blocking(move || {
        v_stale.verify_code(&VerifyEmailReq {
            tenant: "acme".into(),
            user_id: "bob".into(),
            otp: Some("000000".into()),
            magic_token: None,
        })
    });

    // Wait until stale_task has read challenge #1, then replace it with challenge #2.
    read_done.wait();
    verifier
        .send_verification(
            &h.svc.keys,
            &SendVerificationReq {
                tenant: "acme".into(),
                user_id: "bob".into(),
                email: None,
            },
            std::net::Ipv4Addr::LOCALHOST.into(),
        )
        .await?;
    let otp2 = extract_otp(&h.mail.sent.lock().last().expect("mail").text_body);

    // Release the stale worker so it hits Conflict on challenge #1, re-reads challenge #2, and stops.
    release.wait();
    let stale_res = stale_task.await.expect("join");
    assert!(matches!(stale_res, Err(Error::Unauthorized)));
    assert_eq!(barrier_port.put_conflicts(), 1);

    // Challenge #2 must still have 0 counted attempts: 4 wrong attempts fail, 5th valid attempt succeeds.
    for i in 0..4 {
        let wrong = verifier.verify_code(&VerifyEmailReq {
            tenant: "acme".into(),
            user_id: "bob".into(),
            otp: Some(format!("11111{i}")),
            magic_token: None,
        });
        assert!(matches!(wrong, Err(Error::Unauthorized)));
    }
    let ok = verifier.verify_code(&VerifyEmailReq {
        tenant: "acme".into(),
        user_id: "bob".into(),
        otp: Some(otp2),
        magic_token: None,
    })?;
    assert!(ok.verified);
    Ok(())
}

#[tokio::test]
async fn emailed_confirmation_flow_passes_public_ingress_routing_boundary() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x43; 32]))).await?;
    h.svc.bootstrap_auto_unseal()?;
    h.svc.dir.create_user(&CreateUserReq {
        tenant: "acme".into(),
        user_id: "carol".into(),
        email: "carol@acme.test".into(),
        password: Some("SuperSecret!1234".into()),
        email_verified: false,
        principal_tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
    })?;
    h.svc.dir.upsert_client(
        OAuthClientRecord {
            tenant: "acme".into(),
            client_id: "web-app".into(),
            confidential: false,
            client_secret_hash: None,
            redirect_uris: vec!["https://app.example/cb".into()],
            allowed_scopes: vec!["openid".into(), "email".into()],
            principal_tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            revocation_webhook_url: None,
            enabled: true,
            created_at_ms: model::time::now_ms(),
        },
        None,
    )?;
    let verifier = "verifier-12345678901234567890123456789012345678901234";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let authz_resp = h
        .svc
        .handle_raw(
            &Method::POST,
            "/oauth2/authorize",
            &HeaderMap::new(),
            Bytes::from(
                serde_json::to_vec(&json!({
                    "tenant": "acme",
                    "user_id": "carol",
                    "password": "SuperSecret!1234",
                    "client_id": "web-app",
                    "redirect_uri": "https://app.example/cb",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                }))
                .expect("json"),
            ),
            None,
        )
        .await;
    assert_eq!(authz_resp.status(), StatusCode::OK);
    let authz_json: Value = serde_json::from_slice(
        &authz_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes(),
    )
    .expect("json");
    let code = authz_json["code"].as_str().expect("code");
    let tok_resp = h
        .svc
        .handle_raw(
            &Method::POST,
            "/oauth2/token",
            &HeaderMap::new(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&client_id=web-app&code_verifier={verifier}"
            )),
            None,
        )
        .await;
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok_json: Value = serde_json::from_slice(
        &tok_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes(),
    )
    .expect("json");
    let tok = tok_json["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned();

    h.svc
        .email_verifier
        .send_verification(
            &h.svc.keys,
            &SendVerificationReq {
                tenant: "acme".into(),
                user_id: "carol".into(),
                email: Some("new-carol@acme.test".into()),
            },
            std::net::Ipv4Addr::LOCALHOST.into(),
        )
        .await?;

    let body = h.mail.sent.lock().last().expect("mail").text_body.clone();
    let link = body
        .lines()
        .find_map(|l| l.strip_prefix("Magic link: "))
        .expect("magic link");
    let path_q = link
        .strip_prefix("https://id.gamja.test")
        .expect("issuer prefix");
    let (link_path, query) = path_q.split_once('?').expect("query string");

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let ingress_yaml = model::fs::read_text(
        &repo_root.join("tools/deploy/helm/templates/ingress.yaml"),
        256 * 1024,
    )?;
    let ingress_rules = parse_helm_id_vault_ingress_paths(&ingress_yaml);

    // 1. Emailed link path must be reachable through Helm public Ingress.
    assert!(
        helm_ingress_matches(&ingress_rules, link_path),
        "emailed link path {link_path} must be exposed on Helm idVaultHost Ingress: {ingress_rules:?}"
    );

    // 2. Fetch the emailed link page and extract its JS fetch(...) submission path.
    let page = h
        .svc
        .handle_raw(&Method::GET, path_q, &HeaderMap::new(), Bytes::new(), None)
        .await;
    assert_eq!(page.status(), StatusCode::OK);
    let html_bytes = page.into_body().collect().await.expect("body").to_bytes();
    let html = String::from_utf8(html_bytes.to_vec()).expect("utf8 html");
    let submit_path = html
        .split("fetch('")
        .nth(1)
        .and_then(|rest| rest.split('\'').next())
        .expect("fetch target in confirmation HTML");

    // 3. Submission endpoint must also be reachable through Helm Ingress,
    //    while internal-only management/lifecycle endpoints remain blocked.
    assert!(
        helm_ingress_matches(&ingress_rules, submit_path),
        "confirmation submit path {submit_path} must be exposed on Helm idVaultHost Ingress"
    );
    for forbidden in [
        "/v1/sys/init",
        "/v1/sys/seal",
        "/v1/idp/users",
        "/v1/idp/tenants",
        "/v1/idp/settings/email",
    ] {
        assert!(
            !helm_ingress_matches(&ingress_rules, forbidden),
            "internal path {forbidden} must NEVER be exposed on Helm idVaultHost Ingress"
        );
    }

    // 4. Execute the confirmation submission against the extracted path: unauth -> 401, auth -> 200.
    let magic = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("magic_token="))
        .expect("magic_token");
    let payload = Bytes::from(
        serde_json::to_vec(&json!({
            "tenant": "acme",
            "user_id": "carol",
            "magic_token": magic,
        }))
        .expect("json"),
    );
    let unauth = h
        .svc
        .handle_raw(
            &Method::POST,
            submit_path,
            &HeaderMap::new(),
            payload.clone(),
            None,
        )
        .await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let mut auth_headers = HeaderMap::new();
    auth_headers.insert("content-type", HeaderValue::from_static("application/json"));
    auth_headers.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {tok}")).expect("auth header"),
    );
    let authed = h
        .svc
        .handle_raw(&Method::POST, submit_path, &auth_headers, payload, None)
        .await;
    assert_eq!(authed.status(), StatusCode::OK);
    let u = h.svc.dir.get_user("acme", "carol")?.expect("user");
    assert!(u.email_verified);
    assert_eq!(u.email, "new-carol@acme.test");
    Ok(())
}

#[tokio::test]
async fn paused_send_cannot_overwrite_a_newer_challenge() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x47; 32]))).await?;
    h.svc.bootstrap_auto_unseal()?;
    h.svc.dir.create_user(&CreateUserReq {
        tenant: "root".into(),
        user_id: "alice".into(),
        email: "alice@acme.test".into(),
        password: None,
        email_verified: false,
        principal_tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
    })?;

    // Intercept both standalone and transactional token writes from A only.
    let port = Arc::new(BarrierTablePort::new(
        h.engine.clone(),
        h.svc.store.ids.idp_tokens,
    ));
    let (ready, paused) = mpsc::channel();
    let (resume, release) = mpsc::channel();
    *port.before_write.lock() = Some((ready, release));
    let store = VaultStore::new(port, h.svc.store.ids);
    let mut dir = h.svc.dir.clone();
    dir.store = store.clone();
    let verifier = EmailVerifier::new(
        store,
        dir,
        Arc::clone(&h.svc.audit),
        "https://id.gamja.test".into(),
        Some(h.mail.clone()),
    );
    let keys = Arc::clone(&h.svc.keys);
    let first = tokio::task::spawn_blocking(move || {
        tokio::runtime::Handle::current().block_on(verifier.send_verification(
            &keys,
            &SendVerificationReq {
                tenant: "root".into(),
                user_id: "alice".into(),
                email: Some("first@acme.test".into()),
            },
            std::net::Ipv4Addr::LOCALHOST.into(),
        ))
    });
    paused
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("A reached token write");
    let second = issue_email(&h, Some("second@acme.test")).await;
    resume.send(()).expect("release A");
    assert!(matches!(
        first.await.expect("join A"),
        Err(Error::Conflict(_))
    ));
    assert!(
        h.mail.sent.lock().is_empty(),
        "A must not deliver a stale code"
    );
    let verified = h.svc.email_verifier.verify_code(&second?)?;
    assert!(verified.verified);
    assert_eq!(verified.email, "second@acme.test");
    Ok(())
}

async fn issue_email(
    h: &crate::tests::TestVaultHandle,
    target: Option<&str>,
) -> Result<VerifyEmailReq> {
    h.svc
        .email_verifier
        .send_verification(
            &h.svc.keys,
            &SendVerificationReq {
                tenant: "root".into(),
                user_id: "alice".into(),
                email: target.map(str::to_owned),
            },
            std::net::Ipv4Addr::LOCALHOST.into(),
        )
        .await?;
    let mail = h.mail.sent.lock().pop().expect("sent challenge");
    Ok(VerifyEmailReq {
        tenant: "root".into(),
        user_id: "alice".into(),
        otp: Some(extract_otp(&mail.text_body)),
        magic_token: None,
    })
}

async fn replace_address(
    h: &crate::tests::TestVaultHandle,
    scim: bool,
    address: Option<&str>,
) -> Result<()> {
    if scim {
        let emails: Vec<_> = address
            .into_iter()
            .map(|value| json!({"value":value,"primary":true}))
            .collect();
        let request = hyper::Request::put("/scim/v2/Users/alice")
            .header("authorization", "Bearer test-static-scim-bearer")
            .header("content-type", "application/scim+json")
            .body(http_body_util::Full::new(Bytes::from(
                json!({"userName":"alice","active":true,"emails":emails}).to_string(),
            )))
            .expect("SCIM replacement");
        let response = h
            .svc
            .authority
            .handle_buffered_http_request(
                request,
                auth::http::front_door::FrontDoorTransport::direct_plaintext(
                    std::net::Ipv4Addr::LOCALHOST.into(),
                ),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
    } else {
        h.svc.dir.update_user_cas("root", "alice", |user| {
            user.email = address.unwrap_or_default().to_owned();
            Ok(())
        })?;
    }
    Ok(())
}

fn restart_directory(h: &mut crate::tests::TestVaultHandle) -> Result<()> {
    h.svc = crate::IdVaultService::new(
        h.svc.store.clone(),
        h.svc.authority.clone(),
        Arc::new(StaticAutoUnseal::from_bytes([0x46; 32])),
        crate::IdVaultConfig {
            issuer: "https://id.gamja.test".into(),
            ..Default::default()
        },
        Some(h.mail.clone()),
    );
    h.svc.bootstrap_auto_unseal()?;
    Ok(())
}

fn check_minted_email(svc: &crate::IdVaultService, address: &str, verified: bool) -> Result<()> {
    let verifier = "verifier-12345678901234567890123456789012345678901234";
    let code = svc
        .idp
        .issue_auth_code(&crate::idp::oauth::IssueAuthCodeReq {
            tenant: "root".into(),
            user_id: "alice".into(),
            client_id: "web".into(),
            redirect_uri: "https://app.example/cb".into(),
            scope: Some("openid email".into()),
            code_challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
            code_challenge_method: "S256".into(),
            nonce: None,
            session_tags: BTreeMap::new(),
        })?;
    let tokens = svc
        .idp
        .exchange_auth_code(&code, "web", "https://app.example/cb", verifier)?;
    let claims = svc.idp.verify_access_token(&tokens.access_token)?;
    assert_eq!(claims.email.as_deref(), Some(address));
    assert_eq!(claims.email_verified, Some(verified));
    Ok(())
}

#[tokio::test]
async fn directory_email_proof_is_bound_across_scim_and_idp_restarts() -> Result<()> {
    for scim in [true, false] {
        let mut h = crate::tests::open_test_vault_with_auth(
            Arc::new(StaticAutoUnseal::from_bytes([0x46; 32])),
            |cfg| {
                cfg.network.allow_insecure_loopback = true;
                cfg.providers.scim = auth::ScimConfig {
                    enabled: true,
                    static_bearer_token: Some(zeroize::Zeroizing::new(
                        "test-static-scim-bearer".into(),
                    )),
                    ..auth::ScimConfig::new()
                };
            },
        )
        .await?;
        h.svc.bootstrap_auto_unseal()?;
        h.svc.dir.create_user(&CreateUserReq {
            tenant: "root".into(),
            user_id: "alice".into(),
            email: "alice@acme.test".into(),
            password: None,
            email_verified: false,
            principal_tags: BTreeMap::new(),
            transitive_tag_keys: vec![],
        })?;
        h.svc.dir.upsert_client(
            OAuthClientRecord {
                tenant: "root".into(),
                client_id: "web".into(),
                confidential: false,
                client_secret_hash: None,
                redirect_uris: vec!["https://app.example/cb".into()],
                allowed_scopes: vec!["openid".into(), "email".into()],
                principal_tags: BTreeMap::new(),
                transitive_tag_keys: vec![],
                revocation_webhook_url: None,
                enabled: true,
                created_at_ms: model::time::now_ms(),
            },
            None,
        )?;
        let initial = issue_email(&h, None).await?;
        let proof = h.svc.email_verifier.verify_code(&initial)?;
        let next = "Alice@acme.test";
        let stale = issue_email(&h, Some(next)).await?;
        replace_address(&h, scim, Some("alice@ACME.TEST")).await?;
        restart_directory(&mut h)?;
        let same = h.svc.dir.get_user("root", "alice")?.expect("user");
        assert!(same.email_verified);
        assert_eq!(same.email_verified_at_ms, Some(proof.email_verified_at_ms));
        assert_eq!(same.pending_email.as_deref(), Some(next));
        check_minted_email(&h.svc, "alice@acme.test", true)?;

        // Replacing with the pending target must not authorize its old code.
        replace_address(&h, scim, Some(next)).await?;
        restart_directory(&mut h)?;
        let replaced = h.svc.dir.get_user("root", "alice")?.expect("user");
        assert!(!replaced.email_verified);
        assert_eq!(replaced.email_verified_at_ms, None);
        assert_eq!(replaced.pending_email, None);
        assert_eq!(replaced.email_challenge, None);
        assert!(matches!(
            h.svc.email_verifier.verify_code(&stale),
            Err(Error::Unauthorized)
        ));
        check_minted_email(&h.svc, next, false)?;
        let fresh = issue_email(&h, None).await?;
        h.svc.email_verifier.verify_code(&fresh)?;
        check_minted_email(&h.svc, next, true)?;

        let old = issue_email(&h, None).await?;
        replace_address(&h, scim, None).await?;
        restart_directory(&mut h)?;
        let removed = h.svc.dir.get_user("root", "alice")?.expect("user");
        assert!(removed.email.is_empty());
        assert!(!removed.email_verified);
        assert_eq!(removed.email_verified_at_ms, None);
        assert_eq!(removed.pending_email, None);
        assert_eq!(removed.email_challenge, None);
        replace_address(&h, scim, Some(next)).await?;
        assert!(matches!(
            h.svc.email_verifier.verify_code(&old),
            Err(Error::Unauthorized)
        ));
    }
    Ok(())
}

mod directory_transactions;
