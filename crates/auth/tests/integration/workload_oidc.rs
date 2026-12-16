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
            enabled: true,
        },
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            name: "same-idp".into(),
            issuer_url: sso_idp.issuer.clone(),
            audiences: vec!["sts.gamja.internal".into()],
            allowed_algorithms: vec!["ES384".into()],
            jwks_uri_override: None,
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
        enabled: true,
    };
    let dis = WorkloadOidcIssuerConfig {
        operator_bindings: vec![],
        name: "dis".into(),
        issuer_url: "https://dis.example.com".into(),
        audiences: vec!["sts.gamja.internal".into()],
        allowed_algorithms: Vec::new(),
        jwks_uri_override: None,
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
            enabled: true,
        },
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            name: "hot".into(),
            issuer_url: hsrv.issuer.clone(),
            audiences: vec!["sts.hot".into()],
            allowed_algorithms: vec!["EdDSA".into()],
            jwks_uri_override: None,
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
