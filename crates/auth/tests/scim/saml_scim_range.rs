#![allow(clippy::unwrap_used, clippy::type_complexity)]
use crate::common;
use auth::{Authority, ScimConfig};
use base64::{Engine, engine::general_purpose::STANDARD};
use common::{
    Http, TestSaml, form_body, free_addr, iso_offset, loopback_cfg, mem_tables, seed_role,
};
use model::Error;
use serde_json::{Value, json};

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
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::finance-ledger"},{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance-ledger/2026/*"},{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance-ledger/2026/payroll/*"}]}"#,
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
