#![allow(clippy::unwrap_used, clippy::expect_used)]
use crate::common;
use auth::{
    Authority, Config, ExternalAuthState, OidcConfig,
    oidc::JwtAlgorithm,
    sts::VerifiedWebIdentityInput,
    test_support::{MockOidcIdp, ec_keypair, ed25519_keypair, sign_ec, sign_eddsa},
};
use common::{loopback_cfg, mem_tables, now_secs, seed_role};
use contracts::ops::WorkloadOidcIssuerConfig;
use ed25519_dalek::SigningKey;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use model::{Error, Result};
use serde_json::json;
use std::time::Duration;

fn base_cfg() -> Config {
    loopback_cfg("http://127.0.0.1:39111", None)
}
fn ed_jwt(
    k: &SigningKey,
    kid: &str,
    iss: &str,
    sub: &str,
    aud: &str,
    iat: u64,
    exp: u64,
) -> String {
    sign_eddsa(
        k,
        kid,
        &json!({"iss":iss,"sub":sub,"aud":aud,"iat":iat,"exp":exp}),
    )
}

#[tokio::test]
async fn k8s_discovery_workload_sa_override_bounded_cache_reload_and_es384() -> Result<()> {
    let now = now_secs();

    // 1. K8s discovery without interactive endpoints verifies JWTs and rejects interactive login.
    let (ed_key, ed_jwk) = ed25519_keypair(11, "k8s-1");
    let k8s_idp = MockOidcIdp::builder()
        .discovery(|iss| json!({"issuer":iss,"jwks_uri":format!("{iss}/openid/v1/jwks"),"response_types_supported":["id_token"],"id_token_signing_alg_values_supported":["EdDSA"]}))
        .jwks(json!({"keys":[ed_jwk]}))
        .start()
        .await;
    let mut cfg = base_cfg();
    let mut p = OidcConfig::new(&k8s_idp.issuer, "sts.gamja.internal");
    p.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
    cfg.providers.oidc = Some(p);
    let auth = Authority::new(mem_tables(), cfg).await?;
    let probe = auth.test_oidc_discovery(&k8s_idp.issuer).await;
    assert!(!probe.ok && probe.authorization_endpoint.is_none() && probe.token_endpoint.is_none());
    assert_eq!(
        probe.error.as_deref(),
        Some("OIDC discovery missing authorization_endpoint")
    );
    let tok = ed_jwt(
        &ed_key,
        "k8s-1",
        &k8s_idp.issuer,
        "system:serviceaccount:default:reader",
        "sts.gamja.internal",
        now - 5,
        now + 600,
    );
    assert_eq!(
        auth.verify_identity(&tok).await?.subject,
        "system:serviceaccount:default:reader"
    );
    assert!(auth.oidc_start().await.is_err());
    auth.quiesce(Duration::from_secs(2)).await?;

    // 2. Dual SSO + K8s ES256 + ES384 shared issuer + claim normalization + STS + malformed K8s claims.
    let (sso_key, sso_jwk) = ed25519_keypair(21, "sso-kid");
    let (es384_der, es384_jwk) = ec_keypair(true, "es384-kid");
    let sso_idp = MockOidcIdp::builder()
        .discovery(|iss| json!({"issuer":iss,"authorization_endpoint":format!("{iss}/authorize"),"token_endpoint":format!("{iss}/token"),"jwks_uri":format!("{iss}/jwks"),"code_challenge_methods_supported":["S256"]}))
        .jwks(json!({"keys":[sso_jwk, es384_jwk]}))
        .start()
        .await;
    let (k8s_der, k8s_jwk) = ec_keypair(false, "k8s-es256");
    let k8s2 = MockOidcIdp::builder()
        .discovery(|iss| json!({"issuer":iss,"jwks_uri":format!("{iss}/openid/v1/jwks")}))
        .jwks(json!({"keys":[k8s_jwk]}))
        .start()
        .await;

    let mut cfg = base_cfg();
    let mut p = OidcConfig::new(&sso_idp.issuer, "gamja-console");
    p.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
    cfg.providers.oidc = Some(p);
    cfg.providers.seed_workload_oidc_issuers = vec![
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            name: "k8s-prod".into(),
            issuer_url: k8s2.issuer.clone(),
            audiences: vec!["sts.gamja.internal".into()],
            allowed_algorithms: Vec::new(),
            jwks_uri_override: None,
            pinned_jwks: None,
            enabled: true,
        },
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            name: "same-idp".into(),
            issuer_url: sso_idp.issuer.clone(),
            audiences: vec!["sts.gamja.internal".into()],
            allowed_algorithms: vec!["ES384".into()],
            jwks_uri_override: None,
            pinned_jwks: None,
            enabled: true,
        },
    ];
    let auth = Authority::new(mem_tables(), cfg).await?;
    seed_role(
        &auth,
        "123456789012",
        "k8s-pay",
        &json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "gamja:issuer": k8s2.issuer,
                        "gamja:sub": "system:serviceaccount:prod-apps:pay",
                        "gamja:claim/k8s_namespace": "prod-apps"
                    }
                }
            }]
        })
        .to_string(),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::pay/*"}]}"#,
        false,
    );

    let sso_id = auth.verify_identity(&sign_eddsa(&sso_key, "sso-kid", &json!({"iss":sso_idp.issuer,"sub":"alice","aud":"gamja-console","iat":now-5,"exp":now+600,"email":"a@e.io","email_verified":true}))).await?;
    assert!(sso_id.subject == "alice" && !sso_id.claims.contains_key("k8s_namespace"));
    let k8s_tok = sign_ec(
        false,
        &k8s_der,
        "k8s-es256",
        &json!({"iss":k8s2.issuer,"sub":"system:serviceaccount:prod-apps:pay","aud":["sts.gamja.internal"],"iat":now-5,"nbf":now-5,"exp":now+3600,"kubernetes.io":{"namespace":"prod-apps","serviceaccount":{"name":"pay"},"pod":{"name":"p0"}}}),
    );
    let kid = auth.verify_identity(&k8s_tok).await?;
    assert_eq!(
        (
            &kid.claims["k8s_namespace"],
            &kid.claims["k8s_service_account"],
            &kid.claims["k8s_pod"]
        ),
        (
            &vec!["prod-apps".into()],
            &vec!["pay".into()],
            &vec!["p0".into()]
        )
    );
    let (identity, token_exp) = auth.verify_external_workload_token(&k8s_tok).await?;
    let k8s_creds = auth
        .issue_verified_web_identity(VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: "arn:aws:iam::123456789012:role/k8s-pay",
            session_name: "pod-s",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials;
    assert!(
        k8s_creds.access_key_id.starts_with("ASIA")
            && k8s_creds.access_key_id.len() == 20
            && auth
                .authorize(
                    &k8s_creds.access_key_id,
                    Some(&k8s_creds.session_token),
                    "s3:GetObject",
                    "arn:aws:s3:::pay/x",
                )
                .await?
    );
    let e384 = auth.verify_identity(&sign_ec(true, &es384_der, "es384-kid", &json!({"iss":sso_idp.issuer,"sub":"system:serviceaccount:sh:r","aud":"sts.gamja.internal","iat":now-5,"exp":now+600,"kubernetes.io":{"namespace":"sh","serviceaccount":{"name":"r"}}}))).await?;
    assert_eq!(e384.claims["k8s_namespace"], vec!["sh"]);
    for bad in [
        json!("str"),
        json!({"namespace":""}),
        json!({"namespace":"a".repeat(257)}),
        json!({"namespace":"bad\nns"}),
        json!({"serviceaccount":"x"}),
        json!({"pod":{"name":1}}),
    ] {
        let bt = sign_ec(
            false,
            &k8s_der,
            "k8s-es256",
            &json!({"iss":k8s2.issuer,"sub":"s","aud":"sts.gamja.internal","iat":now-5,"exp":now+600,"kubernetes.io":bad}),
        );
        assert!(matches!(
            auth.verify_identity(&bt).await,
            Err(Error::Unauthorized)
        ));
    }
    auth.quiesce(Duration::from_secs(2)).await?;

    // 3. jwks_uri_override skips discovery + rejects unregistered/disabled/bad claims/alg confusion.
    let (ov_k, ov_jwk) = ed25519_keypair(31, "ov-kid");
    let ov = MockOidcIdp::builder()
        .discovery(|iss| json!({"issuer":iss,"jwks_uri":format!("{iss}/jwks")}))
        .jwks(json!({"keys":[ov_jwk]}))
        .start()
        .await;
    let liss = "https://kubernetes.default.svc.cluster.local";
    let wl = WorkloadOidcIssuerConfig {
        operator_bindings: vec![],
        name: "k8s-ov".into(),
        issuer_url: liss.into(),
        audiences: vec!["sts.gamja.internal".into()],
        allowed_algorithms: vec!["EdDSA".into()],
        jwks_uri_override: Some(format!("{}/custom-jwks", ov.issuer)),
        pinned_jwks: None,
        enabled: true,
    };
    let dis = WorkloadOidcIssuerConfig {
        operator_bindings: vec![],
        name: "dis".into(),
        issuer_url: "https://dis.example.com".into(),
        audiences: vec!["sts.gamja.internal".into()],
        allowed_algorithms: Vec::new(),
        jwks_uri_override: None,
        pinned_jwks: None,
        enabled: false,
    };
    let mut cfg = base_cfg();
    cfg.providers.seed_workload_oidc_issuers = vec![wl, dis];
    let auth = Authority::new(mem_tables(), cfg).await?;
    assert_eq!(
        auth.verify_identity(&ed_jwt(
            &ov_k,
            "ov-kid",
            liss,
            "sa:ml",
            "sts.gamja.internal",
            now - 5,
            now + 600
        ))
        .await?
        .subject,
        "sa:ml"
    );
    assert_eq!((ov.discovery_hits(), ov.jwks_hits()), (0, 1));
    let (uk, _) = ed25519_keypair(32, "other");
    let mut hs_h = Header::new(Algorithm::HS256);
    hs_h.kid = Some("ov-kid".into());
    for bad in [
        ed_jwt(
            &uk,
            "other",
            "https://unreg.example.com",
            "w",
            "sts.gamja.internal",
            now - 5,
            now + 600,
        ),
        ed_jwt(
            &uk,
            "other",
            "https://dis.example.com",
            "w",
            "sts.gamja.internal",
            now - 5,
            now + 600,
        ),
        ed_jwt(&ov_k, "ov-kid", liss, "s", "wrong", now - 5, now + 600),
        ed_jwt(
            &ov_k,
            "ov-kid",
            liss,
            "s",
            "sts.gamja.internal",
            now - 600,
            now - 1,
        ),
        ed_jwt(
            &ov_k,
            "ov-kid",
            liss,
            "s",
            "sts.gamja.internal",
            now + 60,
            now + 600,
        ),
        ed_jwt(
            &ov_k,
            "ov-kid",
            liss,
            "s",
            "sts.gamja.internal",
            now - 5,
            now + 90_000,
        ),
        sign_ec(
            false,
            &k8s_der,
            "ov-kid",
            &json!({"iss":liss,"sub":"s","aud":"sts.gamja.internal","iat":now-5,"exp":now+600}),
        ),
        jsonwebtoken::encode(
            &hs_h,
            &json!({"iss":liss,"sub":"s","aud":"sts.gamja.internal","iat":now-5,"exp":now+600}),
            &EncodingKey::from_secret(b"forged").unwrap(),
        )
        .unwrap(),
    ] {
        assert!(matches!(
            auth.verify_identity(&bad).await,
            Err(Error::Unauthorized)
        ));
    }
    auth.quiesce(Duration::from_secs(2)).await?;

    // 4. 17-issuer bounded caches + ArcSwap hot reload.
    let (mut ks, mut srvs) = (Vec::new(), Vec::new());
    for i in 0..17u8 {
        let kid = format!("k{i}");
        let (k, jwk) = ed25519_keypair(50 + i, &kid);
        srvs.push(
            MockOidcIdp::builder()
                .discovery(|iss| json!({"issuer":iss,"jwks_uri":format!("{iss}/jwks")}))
                .jwks(json!({"keys":[jwk]}))
                .start()
                .await,
        );
        ks.push((kid, k));
    }
    let mut cfg = base_cfg();
    let mut p0 = OidcConfig::new(&srvs[0].issuer, "p-aud");
    p0.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
    cfg.providers.oidc = Some(p0);
    for (i, s) in srvs.iter().enumerate().skip(1) {
        cfg.providers
            .seed_workload_oidc_issuers
            .push(WorkloadOidcIssuerConfig {
                operator_bindings: vec![],
                name: format!("w{i}"),
                issuer_url: s.issuer.clone(),
                audiences: vec!["sts.gamja.internal".into()],
                allowed_algorithms: vec!["EdDSA".into()],
                jwks_uri_override: None,
                pinned_jwks: None,
                enabled: true,
            });
    }
    let auth = Authority::new(mem_tables(), cfg).await?;
    for i in 0..17usize {
        let aud = if i == 0 {
            "p-aud"
        } else {
            "sts.gamja.internal"
        };
        let t = ed_jwt(
            &ks[i].1,
            &ks[i].0,
            &srvs[i].issuer,
            &format!("s{i}"),
            aud,
            now - 5,
            now + 600,
        );
        assert_eq!(auth.verify_identity(&t).await?.subject, format!("s{i}"));
    }
    assert_eq!(auth.jwks_cache_stats().await.0, 17);

    let (hk, hjwk) = ed25519_keypair(99, "hk");
    let hsrv = MockOidcIdp::builder()
        .discovery(|iss| json!({"issuer":iss,"jwks_uri":format!("{iss}/jwks")}))
        .jwks(json!({"keys":[hjwk]}))
        .start()
        .await;
    auth.reload_external_auth(ExternalAuthState {
        oidc: None,
        saml: None,
        scim: auth::ScimConfig::new(),
    })
    .await?;
    auth.replace_workload_oidc_issuers(vec![
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            name: "w1".into(),
            issuer_url: srvs[1].issuer.clone(),
            audiences: vec!["sts.gamja.internal".into()],
            allowed_algorithms: vec!["EdDSA".into()],
            jwks_uri_override: None,
            pinned_jwks: None,
            enabled: true,
        },
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            name: "hot".into(),
            issuer_url: hsrv.issuer.clone(),
            audiences: vec!["sts.hot".into()],
            allowed_algorithms: vec!["EdDSA".into()],
            jwks_uri_override: None,
            pinned_jwks: None,
            enabled: true,
        },
    ])
    .await?;
    assert_eq!(auth.jwks_cache_stats().await, (0, 0));
    assert!(matches!(
        auth.verify_identity(&ed_jwt(
            &ks[2].1,
            &ks[2].0,
            &srvs[2].issuer,
            "s2",
            "sts.gamja.internal",
            now - 5,
            now + 600
        ))
        .await,
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        auth.verify_identity(&ed_jwt(
            &hk,
            "hk",
            &hsrv.issuer,
            "hot",
            "sts.hot",
            now - 5,
            now + 600
        ))
        .await?
        .subject,
        "hot"
    );
    auth.quiesce(Duration::from_secs(2)).await?;
    Ok(())
}

#[allow(clippy::disallowed_methods)]
async fn start_fail_on_call_server() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (format!("http://{addr}"), hits)
}

#[tokio::test]
async fn pinned_jwks_registration_reload_sts_and_invariants() -> Result<()> {
    use contracts::ops::{
        ExternalAuthConfig, ExternalAuthRuntimeConfig, MAX_WORKLOAD_OIDC_JWKS_BYTES,
        auth::OperatorBinding,
    };
    use std::sync::atomic::Ordering;

    let now = now_secs();
    let (trap_issuer, trap_hits) = start_fail_on_call_server().await;
    let (k1, jwk1) = ed25519_keypair(101, "rot-kid");
    let (k2, jwk2) = ed25519_keypair(102, "rot-kid");
    let (other_k, _) = ed25519_keypair(103, "unknown-kid");
    let (es384_der, es384_jwk) = ec_keypair(true, "es384-1");
    let jwks1 = json!({"keys": [jwk1]}).to_string();
    let jwks2 = json!({"keys": [jwk2]}).to_string();

    // 1. Admin registration -> persistence -> reload -> real HTTP AssumeRoleWithWebIdentity
    //    with zero outbound requests.
    let tables = mem_tables();
    let auth1 = Authority::new(tables.clone(), base_cfg()).await?;
    let binding = OperatorBinding {
        cluster_uid: "kind-cluster-1".into(),
        namespace: "gamja-system".into(),
        service_account: "gamja-stack".into(),
        audience: "sts.gamja.internal".into(),
        account: "123456789012".into(),
        role_arn: "arn:gamja:iam::123456789012:role/preview-op".into(),
    };
    let pinned_cfg = WorkloadOidcIssuerConfig {
        operator_bindings: vec![binding],
        name: "kind-preview".into(),
        issuer_url: trap_issuer.clone(),
        audiences: vec!["sts.gamja.internal".into()],
        allowed_algorithms: vec!["EdDSA".into()],
        jwks_uri_override: None,
        pinned_jwks: Some(format!("  {jwks1}  ")),
        enabled: true,
    };
    let runtime_cfg = ExternalAuthRuntimeConfig {
        config: ExternalAuthConfig {
            revision: 1,
            ..ExternalAuthConfig::default()
        },
        ..ExternalAuthRuntimeConfig::default()
    };
    let saved = auth1
        .replace_admin_issuers(vec![pinned_cfg.clone()], || async {
            Ok(runtime_cfg.clone())
        })
        .await?;
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].pinned_jwks.as_deref(), Some(jwks1.as_str()));
    auth1.quiesce(Duration::from_secs(2)).await?;

    // Fresh Authority reloads persisted pinned issuer from `_gamja.idp.oidc` without seeding.
    let auth = Authority::new(tables.clone(), base_cfg()).await?;
    assert_eq!(auth.list_workload_oidc_issuers().await?, saved);
    seed_role(
        &auth,
        "123456789012",
        "preview-op",
        &json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "gamja:issuer": trap_issuer,
                        "gamja:sub": "system:serviceaccount:gamja-system:gamja-stack",
                        "gamja:claim/k8s_namespace": "gamja-system"
                    }
                }
            }]
        })
        .to_string(),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::preview/*"}]}"#,
        false,
    );

    let sa_claims = json!({
        "iss": trap_issuer,
        "sub": "system:serviceaccount:gamja-system:gamja-stack",
        "aud": ["sts.gamja.internal"],
        "iat": now - 5,
        "exp": now + 600,
        "kubernetes.io": {
            "namespace": "gamja-system",
            "serviceaccount": {"name": "gamja-stack"}
        }
    });
    let valid_jwt = sign_eddsa(&k1, "rot-kid", &sa_claims);

    // Operator binding proof + real AssumeRoleWithWebIdentity issuance via Authority.
    let (identity, token_exp, proof) = auth.verify_workload_for_issuance(&valid_jwt).await?;
    assert!(proof.is_some());
    let issued = auth
        .issue_verified_workload(
            VerifiedWebIdentityInput {
                identity,
                token_exp,
                email_verified: None,
                role_arn: "arn:aws:iam::123456789012:role/preview-op",
                session_name: "kind-op",
                duration_seconds: Some(900),
                session_policy_json: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            },
            proof,
        )
        .await?
        .credentials;
    assert!(issued.access_key_id.starts_with("ASIA") && issued.access_key_id.len() == 20);
    assert!(
        auth.authorize(
            &issued.access_key_id,
            Some(&issued.session_token),
            "s3:GetObject",
            "arn:aws:s3:::preview/ok",
        )
        .await?
    );
    assert_eq!(trap_hits.load(Ordering::SeqCst), 0);

    // 2. Unknown kid, invalid signature, wrong issuer/audience, expired token, and denied binding
    //    all fail closed with zero outbound requests.
    let unknown_kid_jwt = sign_eddsa(&other_k, "unknown-kid", &sa_claims);
    let bad_sig_jwt = sign_eddsa(&k2, "rot-kid", &sa_claims);
    let wrong_iss_jwt = ed_jwt(
        &k1,
        "rot-kid",
        "https://wrong-issuer.example.test",
        "system:serviceaccount:gamja-system:gamja-stack",
        "sts.gamja.internal",
        now - 5,
        now + 600,
    );
    let wrong_aud_jwt = ed_jwt(
        &k1,
        "rot-kid",
        &trap_issuer,
        "system:serviceaccount:gamja-system:gamja-stack",
        "wrong-aud",
        now - 5,
        now + 600,
    );
    let expired_jwt = ed_jwt(
        &k1,
        "rot-kid",
        &trap_issuer,
        "system:serviceaccount:gamja-system:gamja-stack",
        "sts.gamja.internal",
        now - 600,
        now - 1,
    );
    for bad in [
        &unknown_kid_jwt,
        &bad_sig_jwt,
        &wrong_iss_jwt,
        &wrong_aud_jwt,
        &expired_jwt,
    ] {
        assert!(matches!(
            auth.verify_identity(bad).await,
            Err(Error::Unauthorized)
        ));
    }

    // Denied binding: valid signature & issuer/audience, wrong namespace/subject.
    let wrong_sa_jwt = sign_eddsa(
        &k1,
        "rot-kid",
        &json!({
            "iss": trap_issuer,
            "sub": "system:serviceaccount:other-ns:gamja-stack",
            "aud": ["sts.gamja.internal"],
            "iat": now - 5,
            "exp": now + 600,
            "kubernetes.io": {
                "namespace": "other-ns",
                "serviceaccount": {"name": "gamja-stack"}
            }
        }),
    );
    let (denied_id, denied_exp, denied_proof) =
        auth.verify_workload_for_issuance(&wrong_sa_jwt).await?;
    assert!(denied_proof.is_none());
    assert!(matches!(
        auth.issue_verified_workload(
            VerifiedWebIdentityInput {
                identity: denied_id,
                token_exp: denied_exp,
                email_verified: None,
                role_arn: "arn:aws:iam::123456789012:role/preview-op",
                session_name: "denied",
                duration_seconds: Some(900),
                session_policy_json: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            },
            denied_proof,
        )
        .await,
        Err(Error::Unauthorized)
    ));
    assert_eq!(trap_hits.load(Ordering::SeqCst), 0);

    // 3. Reject conflicting sources and every invalid-set class before publication,
    //    preserving prior configuration on failure.
    let mut priv_jwk = jwk1.clone();
    priv_jwk["d"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    let mut enc_jwk = jwk2.clone();
    enc_jwk["kid"] = json!("enc-kid");
    enc_jwk["use"] = json!("enc");
    let oct_jwk = json!({"kty": "oct", "kid": "sym-1", "k": "c2VjcmV0"});
    let p521_jwk = json!({"kty": "EC", "crv": "P-521", "kid": "p521", "x": "AA", "y": "AA"});
    let oversized = format!(
        r#"{{"keys":[{}],"pad":"{}"}}"#,
        jwk1,
        "a".repeat(MAX_WORKLOAD_OIDC_JWKS_BYTES)
    );
    let over_key_limit = json!({
        "keys": (0..17u8).map(|i| ed25519_keypair(200 + i, &format!("k{i}")).1).collect::<Vec<_>>()
    })
    .to_string();

    let invalid_cases = vec![
        // Conflicting jwks_uri_override + pinned_jwks
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            jwks_uri_override: Some(format!("{trap_issuer}/jwks")),
            pinned_jwks: Some(jwks1.clone()),
            ..pinned_cfg.clone()
        },
        // Empty string / whitespace / empty keys array
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            pinned_jwks: Some("   ".into()),
            ..pinned_cfg.clone()
        },
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            pinned_jwks: Some(r#"{"keys":[]}"#.into()),
            ..pinned_cfg.clone()
        },
        // Malformed JSON / oversized document / > MAX_JWKS_KEYS
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            pinned_jwks: Some("{bad".into()),
            ..pinned_cfg.clone()
        },
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            pinned_jwks: Some(oversized),
            ..pinned_cfg.clone()
        },
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            pinned_jwks: Some(over_key_limit),
            ..pinned_cfg.clone()
        },
        // Private material (`d`)
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            pinned_jwks: Some(json!({"keys": [priv_jwk]}).to_string()),
            ..pinned_cfg.clone()
        },
        // Symmetric material (`oct`/`k`), both alone and alongside a valid key
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            pinned_jwks: Some(json!({"keys": [oct_jwk]}).to_string()),
            ..pinned_cfg.clone()
        },
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            pinned_jwks: Some(json!({"keys": [jwk1, oct_jwk]}).to_string()),
            ..pinned_cfg.clone()
        },
        // Duplicate kid
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            pinned_jwks: Some(json!({"keys": [jwk1, jwk2]}).to_string()),
            ..pinned_cfg.clone()
        },
        // Unsupported curve / enc key / disallowed algorithm mixed with valid key
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            pinned_jwks: Some(json!({"keys": [jwk1, p521_jwk]}).to_string()),
            ..pinned_cfg.clone()
        },
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            pinned_jwks: Some(json!({"keys": [jwk1, enc_jwk]}).to_string()),
            ..pinned_cfg.clone()
        },
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            pinned_jwks: Some(json!({"keys": [jwk1, es384_jwk]}).to_string()),
            ..pinned_cfg.clone()
        },
    ];
    for bad_cfg in invalid_cases {
        assert!(matches!(
            auth.replace_workload_oidc_issuers(vec![bad_cfg]).await,
            Err(Error::InvalidArgument(_))
        ));
    }
    // Prior configuration and verification remain intact after rejected writes.
    assert_eq!(auth.list_workload_oidc_issuers().await?, saved);
    assert_eq!(
        auth.verify_identity(&valid_jwt).await?.subject,
        "system:serviceaccount:gamja-system:gamja-stack"
    );
    assert_eq!(trap_hits.load(Ordering::SeqCst), 0);

    // 4. Warm-cache rotation with the SAME kid ("rot-kid") invalidates k1 and accepts k2.
    let rotated = WorkloadOidcIssuerConfig {
        operator_bindings: vec![],
        pinned_jwks: Some(jwks2.clone()),
        ..pinned_cfg.clone()
    };
    auth.replace_workload_oidc_issuers(vec![rotated.clone()])
        .await?;
    assert!(matches!(
        auth.verify_identity(&valid_jwt).await,
        Err(Error::Unauthorized)
    ));
    let k2_jwt = sign_eddsa(&k2, "rot-kid", &sa_claims);
    assert_eq!(
        auth.verify_identity(&k2_jwt).await?.subject,
        "system:serviceaccount:gamja-system:gamja-stack"
    );
    assert_eq!(trap_hits.load(Ordering::SeqCst), 0);

    // 5. Mode change invalidation (Pinned -> UriOverride -> Pinned).
    let (rem_k, rem_jwk) = ed25519_keypair(104, "rot-kid");
    let rem_idp = MockOidcIdp::builder()
        .discovery(|iss| json!({"issuer":iss,"jwks_uri":format!("{iss}/jwks")}))
        .jwks(json!({"keys":[rem_jwk]}))
        .start()
        .await;
    auth.replace_workload_oidc_issuers(vec![WorkloadOidcIssuerConfig {
        jwks_uri_override: Some(format!("{}/jwks", rem_idp.issuer)),
        pinned_jwks: None,
        ..rotated.clone()
    }])
    .await?;
    assert!(matches!(
        auth.verify_identity(&k2_jwt).await,
        Err(Error::Unauthorized)
    ));
    let rem_jwt = sign_eddsa(&rem_k, "rot-kid", &sa_claims);
    assert_eq!(
        auth.verify_identity(&rem_jwt).await?.subject,
        "system:serviceaccount:gamja-system:gamja-stack"
    );
    assert_eq!(rem_idp.jwks_hits(), 1);
    auth.replace_workload_oidc_issuers(vec![rotated.clone()])
        .await?;
    assert!(matches!(
        auth.verify_identity(&rem_jwt).await,
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        auth.verify_identity(&k2_jwt).await?.subject,
        "system:serviceaccount:gamja-system:gamja-stack"
    );
    assert_eq!(rem_idp.jwks_hits(), 1);

    // 6. Disabled provider and deleted provider both fail closed with zero outbound fetches.
    auth.replace_workload_oidc_issuers(vec![WorkloadOidcIssuerConfig {
        enabled: false,
        ..rotated.clone()
    }])
    .await?;
    assert!(matches!(
        auth.verify_identity(&k2_jwt).await,
        Err(Error::Unauthorized)
    ));
    auth.replace_workload_oidc_issuers(Vec::new()).await?;
    assert!(matches!(
        auth.verify_identity(&k2_jwt).await,
        Err(Error::Unauthorized)
    ));
    assert_eq!(trap_hits.load(Ordering::SeqCst), 0);
    auth.quiesce(Duration::from_secs(2)).await?;

    // 7. Isolation across pinned issuers (production mode: allow_insecure_loopback = false)
    //    with identical kid ("shared") and unreachable HTTPS issuer URLs.
    let (ka, jwka) = ed25519_keypair(111, "shared");
    let (kb, jwkb) = ed25519_keypair(112, "shared");
    let prod_cfg = Config::new("https://console.gamja.example.com")?;
    assert!(!prod_cfg.network.allow_insecure_loopback);
    let prod_auth = Authority::new(mem_tables(), prod_cfg).await?;
    let iss_a = "https://kubernetes.default.svc.cluster.local";
    let iss_b = "https://cluster-b.internal.example.com";
    prod_auth
        .replace_workload_oidc_issuers(vec![
            WorkloadOidcIssuerConfig {
                operator_bindings: vec![],
                name: "cluster-a".into(),
                issuer_url: iss_a.into(),
                audiences: vec!["sts.gamja.internal".into()],
                allowed_algorithms: vec!["EdDSA".into()],
                jwks_uri_override: None,
                pinned_jwks: Some(json!({"keys": [jwka]}).to_string()),
                enabled: true,
            },
            WorkloadOidcIssuerConfig {
                operator_bindings: vec![],
                name: "cluster-b".into(),
                issuer_url: iss_b.into(),
                audiences: vec!["sts.gamja.internal".into()],
                allowed_algorithms: vec!["EdDSA".into(), "ES384".into()],
                jwks_uri_override: None,
                pinned_jwks: Some(json!({"keys": [jwkb, es384_jwk]}).to_string()),
                enabled: true,
            },
        ])
        .await?;
    let tok_a = ed_jwt(
        &ka,
        "shared",
        iss_a,
        "sa-a",
        "sts.gamja.internal",
        now - 5,
        now + 600,
    );
    let tok_b = ed_jwt(
        &kb,
        "shared",
        iss_b,
        "sa-b",
        "sts.gamja.internal",
        now - 5,
        now + 600,
    );
    let tok_b_es384 = sign_ec(
        true,
        &es384_der,
        "es384-1",
        &json!({"iss": iss_b, "sub": "sa-b-ec", "aud": "sts.gamja.internal", "iat": now - 5, "exp": now + 600}),
    );
    let cross_ab = ed_jwt(
        &kb,
        "shared",
        iss_a,
        "sa-a",
        "sts.gamja.internal",
        now - 5,
        now + 600,
    );
    let cross_ba = ed_jwt(
        &ka,
        "shared",
        iss_b,
        "sa-b",
        "sts.gamja.internal",
        now - 5,
        now + 600,
    );
    assert_eq!(prod_auth.verify_identity(&tok_a).await?.subject, "sa-a");
    assert_eq!(prod_auth.verify_identity(&tok_b).await?.subject, "sa-b");
    assert_eq!(
        prod_auth.verify_identity(&tok_b_es384).await?.subject,
        "sa-b-ec"
    );
    assert!(matches!(
        prod_auth.verify_identity(&cross_ab).await,
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        prod_auth.verify_identity(&cross_ba).await,
        Err(Error::Unauthorized)
    ));
    prod_auth.quiesce(Duration::from_secs(2)).await?;
    Ok(())
}
