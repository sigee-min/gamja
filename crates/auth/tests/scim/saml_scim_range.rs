#![allow(
    clippy::unwrap_used,
    clippy::type_complexity,
    clippy::disallowed_methods
)]
use crate::common;
use auth::{Authority, ScimConfig, test_support::MockOidcIdp};
use base64::{Engine, engine::general_purpose::STANDARD};
use common::{
    Http, TestSaml, form_body, free_addr, iso_offset, loopback_cfg, mem_tables,
    seed_default_storage_role, seed_role,
};
use contracts_test_support::{HookedTable, MemTable};
use model::{
    Error,
    time::{Clock, ManualClock},
};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
};
use tokio::sync::Semaphore;

#[tokio::test]
async fn saml_sso_scim_enrichment_runtime_rbac_and_viewer_range() {
    let (saml, issuer) = (TestSaml::new(), "https://idp.corp.local/saml");
    let (addr, origin) = free_addr();
    let mut cfg = loopback_cfg(&origin, Some("super-secret-admin-pass"));
    cfg.providers.saml = Some(saml.saml_config(issuer, None));
    cfg.providers.scim = ScimConfig {
        enabled: true,
        static_bearer_token: None,
        max_users: 64,
        max_groups: 32,
        max_tokens: 8,
    };

    let auth = Authority::new(mem_tables(), cfg).await.unwrap();
    let committed = auth.active_external_auth();
    auth.publish_registration(0, &committed).await.unwrap();
    seed_role(
        &auth,
        "root",
        "finance-ro",
        &json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "gamja:issuer": issuer,
                        "gamja:claim/groups": ["finance-readers"]
                    }
                }
            }]
        })
        .to_string(),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::finance-ledger"},{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance-ledger/2026/*"},{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance-ledger/2026/payroll/*"},{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"}]}"#,
        false,
    );
    let server = auth.clone().serve(addr).await.unwrap();
    use transport::http_client::{HttpClient, HttpRequest};
    let cli = HttpClient::new(Default::default()).unwrap();
    let h = Http {
        cli: cli.clone(),
        base: origin.clone(),
        origin: origin.clone(),
    };

    let meta = cli
        .send(HttpRequest::get(format!("{origin}/auth/saml/metadata")))
        .await
        .unwrap();
    assert!(
        meta.status == 200
            && meta
                .text()
                .unwrap()
                .contains(&format!("{origin}/auth/saml/acs"))
    );

    let adm = h
        .post_json(
            "/auth/local/login",
            None,
            json!({"username":"admin","password":"super-secret-admin-pass"}),
        )
        .await;
    let asess = Some((
        adm["cookie"].as_str().unwrap(),
        adm["csrf_token"].as_str().unwrap(),
    ));
    let tok = h
        .post_json("/auth/scim/tokens", asess, json!({"name":"okta"}))
        .await;
    let (tid, bearer) = (tok["id"].as_str().unwrap(), tok["token"].as_str().unwrap());
    assert_eq!(h.get_st("/scim/v2/Users", None).await, 401);

    let su: Value = cli
        .send(
            HttpRequest::post(format!("{origin}/scim/v2/Users"))
                .bearer_auth(bearer)
                .unwrap()
                .json(&json!({"userName":"alice@corp.io","externalId":"alice@corp.io","displayName":"Alice","active":true,"emails":[{"value":"alice@corp.io","primary":true}]}))
                .unwrap(),
        )
        .await
        .unwrap()
        .json()
        .unwrap();
    let suid = su["id"].as_str().unwrap();
    assert_eq!(
        cli.send(
            HttpRequest::post(format!("{origin}/scim/v2/Groups"))
                .bearer_auth(bearer)
                .unwrap()
                .json(&json!({"displayName":"team-share-editors","members":[{"value":suid,"display":"Alice"}]}))
                .unwrap(),
        )
        .await
        .unwrap()
        .status,
        201
    );

    let (acs, sp_ent) = (
        format!("{origin}/auth/saml/acs"),
        format!("{origin}/auth/saml/metadata"),
    );
    let start_flow = || async {
        let r = cli
            .send(HttpRequest::get(format!("{origin}/auth/saml/start")))
            .await
            .unwrap();
        assert_eq!(r.status, 302);
        let ck = r.headers["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let rs = url::Url::parse(r.headers["location"].to_str().unwrap())
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "RelayState")
            .unwrap()
            .1
            .into_owned();
        (ck, rs)
    };
    let (p1, rs1) = start_flow().await;
    let bad = saml
        .signed_response(
            "_a1",
            &format!("_{rs1}"),
            issuer,
            &acs,
            &sp_ent,
            "alice@corp.io",
            &["finance-readers"],
        )
        .replace("finance-readers", "admin");
    let bad_b64 = STANDARD.encode(bad);
    assert_eq!(
        cli.send(
            HttpRequest::post(&acs)
                .header("cookie", &p1)
                .unwrap()
                .header("content-type", "application/x-www-form-urlencoded")
                .unwrap()
                .body(form_body(&[
                    ("SAMLResponse", &bad_b64),
                    ("RelayState", &rs1)
                ])),
        )
        .await
        .unwrap()
        .status,
        401
    );

    let (p2, rs2) = start_flow().await;
    let good = saml.signed_response(
        "_a2",
        &format!("_{rs2}"),
        issuer,
        &acs,
        &sp_ent,
        "alice@corp.io",
        &["finance-readers"],
    );
    let good_b64 = STANDARD.encode(good);
    let alice: Value = cli
        .send(
            HttpRequest::post(&acs)
                .header("cookie", &p2)
                .unwrap()
                .header("content-type", "application/x-www-form-urlencoded")
                .unwrap()
                .body(form_body(&[
                    ("SAMLResponse", &good_b64),
                    ("RelayState", &rs2),
                ])),
        )
        .await
        .unwrap()
        .json()
        .unwrap();
    let alice_ck = alice["cookie"].as_str().unwrap();
    assert!(alice["provider"] == "saml" && alice["viewer_range"].is_null());
    let alice_access = auth.resolve_session_access(alice_ck, None).await.unwrap();
    assert!(alice_access.allows("s3:ListBucket", "arn:aws:s3:::finance-ledger"));
    assert!(alice_access.allows("s3:GetObject", "arn:aws:s3:::finance-ledger/2026/q1.csv"));
    assert!(!alice_access.allows(
        "s3:GetObject",
        "arn:aws:s3:::finance-ledger/2026/payroll/a.csv"
    ));
    assert!(!alice_access.allows("s3:ListBucket", "arn:aws:s3:::secrets"));
    assert!(!alice_access.allows_share("share", "dataset-team", ""));

    let csrf = alice["csrf_token"].as_str().unwrap();
    let request = serde_json::from_value(json!({"name": "ledger"})).unwrap();
    let key = auth.create_static_key(alice_ck, csrf, request);
    let key = key.await.unwrap();
    let configured = (*auth.active_external_auth()).clone();
    let other = Some(saml.saml_config("https://other.corp.local/saml", None));
    let now = configured.saml.clone();
    for (provider, live) in [(other, false), (None, false), (now, true)] {
        let mut next = configured.clone();
        next.saml = provider;
        auth.publish_registration(0, &next).await.unwrap();
        let signing = auth.signing_session(&key.access_key).await.unwrap();
        assert_eq!(signing.is_some(), live);
        let session = auth.resolve_session_access(alice_ck, None).await;
        assert_eq!(session.is_ok(), live);
    }

    // Purged legacy RBAC/range routes fail closed (404).
    assert_eq!(
        h.post_st("/auth/rbac/simulate", asess, json!({})).await,
        404
    );

    assert_eq!(
        cli.send(
            HttpRequest::patch(format!("{origin}/scim/v2/Users/{suid}"))
                .bearer_auth(bearer)
                .unwrap()
                .json(&json!({"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}))
                .unwrap(),
        )
        .await
        .unwrap()
        .status,
        200
    );
    assert!(auth.resolve_session_access(alice_ck, None).await.is_err());
    assert_eq!(h.get_st("/auth/range", Some(alice_ck)).await, 404);
    assert_eq!(
        h.post_st("/auth/scim/tokens/revoke", asess, json!({"id":tid}))
            .await,
        204
    );
    assert_eq!(
        cli.send(
            HttpRequest::get(format!("{origin}/scim/v2/Users"))
                .bearer_auth(bearer)
                .unwrap(),
        )
        .await
        .unwrap()
        .status,
        401
    );
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn saml_xsw_and_mandatory_subject_confirmation_hardening() {
    let (saml, origin, iss) = (
        TestSaml::new(),
        "http://127.0.0.1:18443",
        "https://idp.corp.local/saml",
    );
    let (acs, sp) = (
        format!("{origin}/auth/saml/acs"),
        format!("{origin}/auth/saml/metadata"),
    );
    let mut cfg = loopback_cfg(origin, Some("super-secret-admin-pass"));
    cfg.providers.saml = Some(saml.saml_config(iss, None));
    let auth = Authority::new(mem_tables(), cfg).await.unwrap();
    let ext = auth.active_external_auth();
    auth.publish_registration(0, &ext).await.unwrap();
    seed_role(
        &auth,
        "root",
        "finance-r",
        &json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "gamja:issuer": iss,
                        "gamja:claim/groups": ["finance-readers"]
                    }
                }
            }]
        })
        .to_string(),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::finance-ledger"}]}"#,
        false,
    );

    let mk_a = |id: &str, sub: &str, sc: &str| {
        TestSaml::c14n_assertion(id, iss, sub, sc, &sp, &["finance-readers"])
    };
    let sign_a = |id: &str, sc: &str| {
        saml.signed_assertion(id, iss, "alice@corp.io", sc, &sp, &["finance-readers"])
    };
    let wrap = |id: &str, req: &str, body: &str| TestSaml::wrap_response(id, req, &acs, iss, body);

    assert!(
        TestSaml::submit_xml(&auth, |r| wrap(
            "_ok",
            r,
            &sign_a("_a0", &TestSaml::valid_sc(r, &acs))
        ))
        .await
        .is_ok()
    );

    for i in 0..6usize {
        let res = TestSaml::submit_xml(&auth, |req| {
            let sc = TestSaml::valid_sc(req, &acs);
            match i {
                0 => wrap(
                    "_r1",
                    req,
                    &format!("{}{}", sign_a("_a1", &sc), mk_a("_e1", "evil@c", &sc)),
                ),
                1 => wrap(
                    "_r2",
                    req,
                    &format!("{}{}", mk_a("_e2", "evil@c", &sc), sign_a("_a2", &sc)),
                ),
                2 => wrap(
                    "_r3",
                    req,
                    &format!(
                        "<samlp:Extensions>{}</samlp:Extensions>{}",
                        mk_a("_n", "evil@c", &sc),
                        sign_a("_a3", &sc)
                    ),
                ),
                3 => wrap(
                    "_r4",
                    req,
                    &format!(
                        "<samlp:Extensions>{}</samlp:Extensions>",
                        sign_a("_a4", &sc)
                    ),
                ),
                4 => {
                    let a = mk_a("_a5", "alice@corp.io", &sc);
                    let sig = saml.sign_element(&a, "_a5");
                    wrap(
                        "_r5",
                        req,
                        &a.replacen(
                            &format!("<saml:Issuer>{iss}</saml:Issuer>"),
                            &format!("<saml:Issuer>{iss}</saml:Issuer>{sig}{sig}"),
                            1,
                        ),
                    )
                }
                _ => {
                    let r = wrap("_r6", req, &mk_a("_a6", "alice@corp.io", &sc));
                    let sig = saml.sign_element(&r, "_r6");
                    r.replacen("</saml:Issuer>", &format!("</saml:Issuer>{sig}{sig}"), 1)
                }
            }
        })
        .await;
        assert!(matches!(res, Err(Error::Unauthorized)), "xsw {i}");
    }

    let (na, exp) = (iso_offset(300), iso_offset(-120));
    let scw = |s: &str| {
        format!(
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">{s}</saml:SubjectConfirmation>"
        )
    };
    let scd = |a: &str| {
        scw(&format!(
            "<saml:SubjectConfirmationData {a}></saml:SubjectConfirmationData>"
        ))
    };
    for (i, tpl) in [
        String::new(),
        scw(""),
        scd(&format!("NotOnOrAfter=\"{na}\" Recipient=\"{acs}\"")),
        scd(&format!(
            "InResponseTo=\"_bad\" NotOnOrAfter=\"{na}\" Recipient=\"{acs}\""
        )),
        scd(&format!("InResponseTo=\"__R__\" NotOnOrAfter=\"{na}\"")),
        scd(&format!(
            "InResponseTo=\"__R__\" NotOnOrAfter=\"{na}\" Recipient=\"https://evil/acs\""
        )),
        scd(&format!("InResponseTo=\"__R__\" Recipient=\"{acs}\"")),
        scd(&format!(
            "InResponseTo=\"__R__\" NotOnOrAfter=\"{exp}\" Recipient=\"{acs}\""
        )),
    ]
    .iter()
    .enumerate()
    {
        let res = TestSaml::submit_xml(&auth, |req| {
            wrap(
                &format!("_rs{i}"),
                req,
                &sign_a(&format!("_as{i}"), &tpl.replace("__R__", req)),
            )
        })
        .await;
        assert!(matches!(res, Err(Error::Unauthorized)), "scd {i}");
    }

    for (i, ok) in [(0, true), (1, false)] {
        let res = TestSaml::submit_xml(&auth, |req| {
            let sc = if ok {
                TestSaml::valid_sc(req, &acs)
            } else {
                String::new()
            };
            let r = wrap(
                &format!("_ro{i}"),
                req,
                &mk_a(&format!("_ao{i}"), "alice@corp.io", &sc),
            );
            let sig = saml.sign_element(&r, &format!("_ro{i}"));
            r.replacen("</saml:Issuer>", &format!("</saml:Issuer>{sig}"), 1)
        })
        .await;
        assert_eq!(res.is_ok(), ok);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sign_in_stores_nothing_until_proven_and_completes_once() {
    let gate = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_token = format!("http://{}", gate.local_addr().unwrap());
    let token = format!("{slow_token}/token");
    let idp = MockOidcIdp::builder().discovery(move |i| json!({"issuer":i,"authorization_endpoint":format!("{i}/authorize"),"token_endpoint":token,"jwks_uri":format!("{i}/jwks"),"code_challenge_methods_supported":["S256"]})).start().await;
    // The token endpoint answers only once `open` has permits.
    let (open, held) = (Arc::new(Semaphore::new(0)), Arc::new(AtomicUsize::new(0)));
    let (opened, seen, upstream) = (
        open.clone(),
        held.clone(),
        idp.issuer.replace("http://", ""),
    );
    tokio::spawn(async move {
        loop {
            let (mut c, _) = gate.accept().await.unwrap();
            seen.fetch_add(1, SeqCst);
            let (opened, upstream) = (opened.clone(), upstream.clone());
            tokio::spawn(async move {
                let _permit = opened.acquire().await.unwrap();
                let mut u = tokio::net::TcpStream::connect(upstream).await.unwrap();
                tokio::io::copy_bidirectional(&mut c, &mut u).await
            });
        }
    });
    let clock = ManualClock::arc(common::now_secs() * 1000);
    let (writes, fail_at) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let applied = Arc::<AtomicBool>::default();
    let (slow, late, racing) = (
        Arc::<AtomicBool>::default(),
        Arc::<AtomicBool>::default(),
        Arc::<AtomicUsize>::default(),
    );
    let (mem, barrier) = (Arc::new(MemTable::default()), std::sync::Barrier::new(2));
    let (w, f, p, s, l, r, at, on) = (
        writes.clone(),
        fail_at.clone(),
        applied.clone(),
        slow.clone(),
        late.clone(),
        racing.clone(),
        clock.clone(),
        clock.clone(),
    );
    let store = HookedTable::new(mem.clone())
        .on_get(move |port, req| {
            if s.swap(false, SeqCst) {
                at.advance_secs(300);
            }
            if r.try_update(SeqCst, SeqCst, |n| n.checked_sub(1)).is_ok() {
                barrier.wait();
            }
            port.get_item(req)
        })
        .on_transact_write(move |port, req| {
            if l.swap(false, SeqCst) {
                on.advance_secs(300);
            }
            if f.load(SeqCst) == w.fetch_add(1, SeqCst) + 1 {
                if p.load(SeqCst) {
                    port.transact_write(req)?;
                }
                return Err(Error::outcome_unknown("lost"));
            }
            port.transact_write(req)
        })
        .platform_client(mem);
    let (saml, (addr, origin)) = (TestSaml::new(), free_addr());
    let node = async |client: &str| {
        let mut cfg = loopback_cfg(&origin, None);
        let mut oidc = idp.oidc_config_for(client);
        oidc.approved_endpoint_origins = vec![slow_token.clone()];
        cfg.providers.oidc = Some(oidc);
        let mut relying = saml.saml_config(&idp.issuer, Some("urn:console".into()));
        relying.core.sso_url = format!("https://idp.corp.local/{client}");
        cfg.providers.saml = Some(relying);
        Authority::new_with_clock(store.clone(), cfg, clock.clone())
            .await
            .unwrap()
    };
    let (a, b, other) = (
        node("console").await,
        node("console").await,
        node("other").await,
    );
    seed_default_storage_role(&a, &idp.issuer, false);
    let ext = a.active_external_auth();
    a.publish_registration(0, &ext).await.unwrap();
    let start = async || {
        let before = writes.load(SeqCst);
        let st = a.saml_start().await.unwrap();
        assert_eq!(writes.load(SeqCst), before, "a start stored something");
        let url = url::Url::parse(&st.authorization_url).unwrap();
        let rs = url
            .query_pairs()
            .find(|(k, _)| k == "RelayState")
            .unwrap()
            .1;
        let xml = saml.signed_response(
            "_a",
            &format!("_{rs}"),
            &idp.issuer,
            &format!("{origin}/auth/saml/acs"),
            "urn:console",
            "alice",
            &["operators"],
        );
        (
            st.pending_cookie,
            STANDARD.encode(&xml),
            STANDARD.encode(xml.replace("operators", "admins")),
        )
    };
    // Refused before the insert: expired, expired during verification, other provider, bad proof.
    let (ck, good, _) = start().await;
    clock.advance_secs(300);
    let before = writes.load(SeqCst);
    assert!(a.saml_acs(&good, None, &ck).await.is_err());
    let (ck, good, _) = start().await;
    slow.store(true, SeqCst);
    assert!(a.saml_acs(&good, None, &ck).await.is_err());
    let (ck, good, forged) = start().await;
    assert!(other.saml_acs(&good, None, &ck).await.is_err());
    assert!(a.oidc_callback("state", "code", &ck).await.is_err());
    assert!(a.saml_acs(&forged, None, &ck).await.is_err());
    assert_eq!(writes.load(SeqCst), before);
    a.saml_acs(&good, None, &ck).await.unwrap();
    // One row per completed exchange, whatever happens after it.
    let (ck, good, _) = start().await;
    let now = clock.now_ms();
    late.store(true, SeqCst);
    assert!(
        a.saml_acs(&good, None, &ck).await.is_err(),
        "expired in flight"
    );
    clock.set_ms(now);
    assert!(a.saml_acs(&good, None, &ck).await.is_err(), "row kept");
    // Marker lost, session lost, marker applied but its answer lost: first try, then a reload.
    for (write, stored, outcomes) in [
        (1, false, [false, true]),
        (2, false, [false, false]),
        (1, true, [true, false]),
    ] {
        let (ck, good, _) = start().await;
        fail_at.store(writes.load(SeqCst) + write, SeqCst);
        applied.store(stored, SeqCst);
        let first = a.saml_acs(&good, None, &ck).await.is_ok();
        assert_eq!(
            [first, a.saml_acs(&good, None, &ck).await.is_ok()],
            outcomes
        );
    }
    let (ck, good, _) = start().await;
    racing.store(2, SeqCst);
    let (x, y) = tokio::join!(a.saml_acs(&good, None, &ck), b.saml_acs(&good, None, &ck));
    assert_ne!(x.is_ok(), y.is_ok());
    assert!(
        node("console")
            .await
            .saml_acs(&good, None, &ck)
            .await
            .is_err(),
        "restart"
    );
    // Six held exchanges fill a node; a refusal there leaves the sign-in usable.
    let server = a.clone().serve(addr).await.unwrap();
    let begin = async || {
        let (st, params) = common::start_oidc(&a).await;
        (st.pending_cookie, params)
    };
    let before = writes.load(SeqCst);
    let ((ck, p), (ck2, p2), (ck3, p3)) = (begin().await, begin().await, begin().await);
    assert_eq!(writes.load(SeqCst), before, "a start stored something");
    idp.prepare_flow(p["nonce"].clone(), p["code_challenge"].clone());
    let mut calls = tokio::task::JoinSet::new();
    for n in [&a, &a, &a, &a, &a, &a, &b] {
        let (n, state, ck) = (n.clone(), p["state"].clone(), ck.clone());
        calls.spawn(async move { n.oidc_callback(&state, "code", &ck).await });
    }
    while held.load(SeqCst) < 7 {
        tokio::task::yield_now().await;
    }
    let cli = transport::http_client::HttpClient::new(Default::default()).unwrap();
    let url = format!(
        "{origin}/auth/oidc/callback?code=code&state={}",
        p2["state"]
    );
    let request = transport::http_client::HttpRequest::get(url)
        .header("cookie", &format!("gamja_oidc_pending={ck2}"))
        .unwrap();
    let busy = cli.send(request).await.unwrap();
    assert_eq!(
        (
            busy.status.as_u16(),
            busy.headers["retry-after"].to_str().unwrap()
        ),
        (429, "5")
    );
    open.add_permits(100);
    let sessions = calls
        .join_all()
        .await
        .into_iter()
        .filter(Result::is_ok)
        .count();
    assert_eq!(sessions, 1, "one sign-in verified seven times");
    let exchanges = held.load(SeqCst);
    assert!(a.oidc_callback(&p["state"], "code", &ck).await.is_err());
    assert_eq!(
        held.load(SeqCst),
        exchanges,
        "a replay reached the provider"
    );
    // Another provider and a wrong proof leave the sign-in usable.
    let exchanges = held.load(SeqCst);
    assert!(
        other
            .oidc_callback(&p2["state"], "code", &ck2)
            .await
            .is_err()
    );
    assert_eq!(
        held.load(SeqCst),
        exchanges,
        "not refused before the exchange"
    );
    for (nonce, ok) in [("wrong", false), (p2["nonce"].as_str(), true)] {
        idp.prepare_flow(nonce, p2["code_challenge"].clone());
        assert_eq!(
            a.oidc_callback(&p2["state"], "code", &ck2).await.is_ok(),
            ok
        );
    }
    clock.advance_secs(300);
    assert!(a.oidc_callback(&p3["state"], "code", &ck3).await.is_err());
    // Rows outlast the cookie for another lifetime, then are released once each.
    clock.set_ms(now + 599_000);
    assert_eq!(a.prune_expired("flow", None, 128).await.unwrap().deleted, 0);
    clock.advance_secs(1);
    assert_eq!(a.prune_expired("flow", None, 128).await.unwrap().deleted, 8);
    server.shutdown().await.unwrap();
}
