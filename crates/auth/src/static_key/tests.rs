#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::{
    Authority, Config,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    identity::{Identity, IdentityProvider},
    session::Principal,
    sigv4::SigV4Request,
    sts::assume::AssumeRoleRequest,
    test_support::{MockOidcIdp, loopback_cfg, mem_tables, signed_sts_headers},
};
use contracts::{
    iam_actions::{s3 as s3_actions, sts as sts_actions},
    security_shield::QuarantinedPrincipal,
};
use serde_json::json;
use std::time::Duration;

const ROLE: &str = "arn:gamja:iam::root:role/finance-reader";

fn req_key(
    name: &str,
    role_arn: Option<&str>,
    policy_json: Option<&str>,
    expires_at: Option<u64>,
) -> CreateStaticKeyRequest {
    CreateStaticKeyRequest {
        name: name.into(),
        description: "unit".into(),
        namespace: None,
        role_arn: role_arn.map(str::to_owned),
        policy_json: policy_json.map(str::to_owned),
        expires_at,
    }
}

#[test]
fn static_key_format_and_validation_are_strict_aws_akia_20_chars() {
    let key = generate_access_key().unwrap();
    assert_eq!(key.len(), 20);
    assert!(key.starts_with("AKIA"));
    assert!(is_static_access_key(&key));

    for bad in [
        "ASIA0123456789ABCDEF",
        "AKIA0123456789abcdef",
        "AKIA0123",
        "AKIA0123456789ABCDEG",
        "AKIA0123456789ABCDEF0123456789ABCDEF",
    ] {
        assert!(!is_static_access_key(bad), "unexpectedly accepted {bad}");
    }
    let mut cfg = Config::new("https://auth.example.test").unwrap();
    assert!(cfg.limits.max_static_keys == 2048 && cfg.validate().is_ok());
    for bad in [0, 65537] {
        cfg.limits.max_static_keys = bad;
        assert!(cfg.validate().is_err());
    }
}

#[tokio::test]
async fn static_key_crud_policy_narrowing_quarantine_expiry_and_sts_assume() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let mut cfg = loopback_cfg();
    cfg.providers.oidc = Some(idp.oidc_config());
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
    cfg.limits.max_static_keys = 8;
    let auth = Authority::new(mem_tables(), cfg).await?;

    let actor = ActorAuthority::root();
    auth.authz_store().upsert_namespace(
        &actor,
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    let role_pol = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject"],
            "Resource": "arn:aws:s3:::finance/*"
        }]
    })
    .to_string();
    let role_trust = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": ["sts:AssumeRoleWithWebIdentity", "sts:AssumeRole"]
        }]
    })
    .to_string();
    auth.authz_store().upsert_role(
        &actor,
        UpsertRoleInput {
            namespace: "root".into(),
            name: "finance-reader".into(),
            description: None,
            trust_policy_json: role_trust,
            attached_policies: vec![],
            inline_policy_json: Some(role_pol),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let admin = auth.create_session(Principal::LocalAdmin).await?;
    let alice_id = Identity {
        provider: IdentityProvider::Oidc,
        issuer: idp.issuer.clone(),
        subject: "alice".into(),
        ..Identity::default()
    };
    let alice = auth
        .create_session(Principal::External {
            identity: Box::new(alice_id),
            role_arn: ROLE.into(),
        })
        .await?;

    // 1. Role-bound AKIA key with narrower session policy intersection.
    let narrow = auth
        .create_static_key(
            &admin.cookie,
            &admin.csrf_token,
            req_key(
                "narrow",
                Some(ROLE),
                Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance/r/*"}]}"#),
                None,
            ),
        )
        .await?;
    assert!(is_static_access_key(&narrow.access_key));
    let s = auth
        .signing_session(&narrow.access_key)
        .await?
        .expect("AKIA session");
    assert_eq!(s.credential.session_token, None);
    assert!(s.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/r/a.csv")?);
    assert!(!s.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::finance/r/a.csv")?);
    assert!(!s.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/w/a.csv")?);

    // 2. Quarantine + update disable + revoke immediately blocks access.
    auth.quarantine_principal(QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: narrow.access_key.clone(),
            reason: "compromised".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-1".into(),
        quarantined_at_ms: 1000,
        quarantined_by: "admin".into(),
    })?;
    auth.set_quarantine_block_reads(true);
    assert!(
        !auth
            .signing_session(&narrow.access_key)
            .await?
            .unwrap()
            .allows(s3_actions::GET_OBJECT, "arn:aws:s3:::finance/r/a.csv")?
    );
    auth.set_quarantine_block_reads(false);
    auth.unquarantine_principal(&narrow.access_key);

    auth.update_static_key(
        &admin.cookie,
        &admin.csrf_token,
        &narrow.access_key,
        UpdateStaticKeyRequest {
            disabled: Some(true),
            ..Default::default()
        },
    )
    .await?;
    assert!(auth.signing_session(&narrow.access_key).await?.is_none());

    // 3. Static key with STS AssumeRole + GetCallerIdentity mints AWS-standard ASIA... key.
    let sts_key = auth
        .create_static_key_as_root(req_key(
            "sts-caller",
            None,
            Some(&format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["sts:GetCallerIdentity","sts:AssumeRole"],"Resource":["*","{ROLE}"]}}]}}"#
            )),
            None,
        ))
        .await?;
    let body = b"Action=GetCallerIdentity&Version=2011-06-15";
    let hdrs = signed_sts_headers(
        &sts_key.access_key,
        sts_key.secret_access_key.expose_secret(),
        None,
        body,
    );
    let cid = auth
        .get_caller_identity_sigv4(SigV4Request {
            method: "POST",
            path: "/sts",
            query: "",
            headers: &hdrs,
            body,
        })
        .await?;
    assert_eq!(cid.user_id, sts_key.access_key);

    let assume_body = b"Action=AssumeRole&Version=2011-06-15";
    let assume_hdrs = signed_sts_headers(
        &sts_key.access_key,
        sts_key.secret_access_key.expose_secret(),
        None,
        assume_body,
    );
    let (caller_ak, caller_sess) = auth
        .verify_sigv4_session(
            SigV4Request {
                method: "POST",
                path: "/sts",
                query: "",
                headers: &assume_hdrs,
                body: assume_body,
            },
            "us-east-1",
            &["sts"],
        )
        .await
        .map_err(|_| Error::Unauthorized)?;
    let assumed = auth
        .assume_role_with_session(
            &caller_ak,
            &caller_sess,
            AssumeRoleRequest {
                role_arn: ROLE,
                role_session_name: "from-akia",
                duration_seconds: Some(900),
                ..Default::default()
            },
        )
        .await?;
    assert!(crate::sts::is_sts_access_key(
        &assumed.credentials.access_key_id
    ));
    assert!(
        auth.authorize(
            &assumed.credentials.access_key_id,
            Some(&assumed.credentials.session_token),
            s3_actions::GET_OBJECT,
            "arn:aws:s3:::finance/doc.csv",
        )
        .await?
    );

    // 4. Expiry enforced on cache hit; non-owner cannot access admin's key.
    let eph = auth
        .create_static_key_as_root(req_key(
            "eph",
            None,
            Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance/*"}]}"#),
            Some(crate::now()? + 1),
        ))
        .await?;
    assert!(auth.signing_session(&eph.access_key).await?.is_some());
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(auth.signing_session(&eph.access_key).await?.is_none());
    assert!(matches!(
        auth.get_static_key(&alice.cookie, &sts_key.access_key)
            .await,
        Err(Error::Unauthorized)
    ));

    auth.revoke_static_key(&admin.cookie, &admin.csrf_token, &sts_key.access_key)
        .await?;
    assert!(auth.signing_session(&sts_key.access_key).await?.is_none());
    assert!(auth.list_static_keys(&admin.cookie).await?.len() >= 3);
    let _ = sts_actions::ASSUME_ROLE;
    Ok(())
}

fn upsert_test_role(
    auth: &Authority,
    name: &str,
    inline_policy_json: Option<String>,
    enabled: bool,
) -> Result<()> {
    let actor = ActorAuthority::root();
    let trust = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": ["sts:AssumeRoleWithWebIdentity", "sts:AssumeRole"]
        }]
    })
    .to_string();
    auth.authz_store().upsert_role(
        &actor,
        UpsertRoleInput {
            namespace: "root".into(),
            name: name.into(),
            description: None,
            trust_policy_json: trust,
            attached_policies: vec![],
            inline_policy_json,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled,
        },
    )?;
    Ok(())
}

fn error_signature(err: &Error) -> (&'static str, String) {
    match err {
        Error::InvalidArgument(msg) => ("invalid_argument", msg.to_string()),
        Error::Unauthorized => ("unauthorized", String::new()),
        other => ("other", other.to_string()),
    }
}

#[tokio::test]
async fn static_key_provisioning_entrypoints_share_validation_and_normalization() -> Result<()> {
    let mut cfg = loopback_cfg();
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
    cfg.limits.max_static_keys = 32;
    let auth = Authority::new(mem_tables(), cfg).await?;

    let actor = ActorAuthority::root();
    for ns in ["root", "finance"] {
        auth.authz_store().upsert_namespace(
            &actor,
            UpsertNamespaceInput {
                namespace: ns.into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
    }
    upsert_test_role(&auth, "finance-reader", None, true)?;
    upsert_test_role(&auth, "disabled-role", None, false)?;

    let admin = auth.create_session(Principal::LocalAdmin).await?;
    let now = crate::now()?;
    let future_exp = now + 3600;
    let valid_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::finance/*"}]}"#;

    let valid_cases = [
        (
            "trimmed_defaults",
            CreateStaticKeyRequest {
                name: "  ci-deploy  ".into(),
                description: "  nightly sync  ".into(),
                namespace: Some("   ".into()),
                role_arn: None,
                policy_json: None,
                expires_at: None,
            },
            ("ci-deploy", "nightly sync", "root"),
        ),
        (
            "explicit_namespace_role_policy_and_expiry",
            CreateStaticKeyRequest {
                name: "  analytics  ".into(),
                description: "  read reports  ".into(),
                namespace: Some("  finance  ".into()),
                role_arn: Some(ROLE.into()),
                policy_json: Some(valid_policy.into()),
                expires_at: Some(future_exp),
            },
            ("analytics", "read reports", "finance"),
        ),
    ];

    for (case, req, (exp_name, exp_desc, exp_ns)) in valid_cases {
        let via_console = auth
            .create_static_key(&admin.cookie, &admin.csrf_token, req.clone())
            .await?;
        let via_root = auth.create_static_key_as_root(req).await?;

        for created in [&via_console, &via_root] {
            assert_eq!(created.name, exp_name, "case {case}");
            assert_eq!(created.description, exp_desc, "case {case}");
            assert_eq!(created.namespace, exp_ns, "case {case}");
        }
        assert_eq!(via_console.role_arn, via_root.role_arn, "case {case}");
        assert_eq!(via_console.policy_json, via_root.policy_json, "case {case}");
        assert_eq!(via_console.expires_at, via_root.expires_at, "case {case}");
        assert_eq!(via_root.owner_subject, format!("root:{exp_name}"));
    }

    let invalid_cases = [
        (
            "empty_name",
            CreateStaticKeyRequest {
                name: "   ".into(),
                ..Default::default()
            },
            "invalid_argument",
        ),
        (
            "control_char_name",
            CreateStaticKeyRequest {
                name: "bad\nname".into(),
                ..Default::default()
            },
            "invalid_argument",
        ),
        (
            "overlong_name",
            CreateStaticKeyRequest {
                name: "a".repeat(MAX_STATIC_KEY_NAME_BYTES + 1),
                ..Default::default()
            },
            "invalid_argument",
        ),
        (
            "control_char_description",
            CreateStaticKeyRequest {
                name: "valid".into(),
                description: "bad\0desc".into(),
                ..Default::default()
            },
            "invalid_argument",
        ),
        (
            "overlong_description",
            CreateStaticKeyRequest {
                name: "valid".into(),
                description: "d".repeat(MAX_STATIC_KEY_DESCRIPTION_BYTES + 1),
                ..Default::default()
            },
            "invalid_argument",
        ),
        (
            "invalid_namespace",
            CreateStaticKeyRequest {
                name: "valid".into(),
                namespace: Some("Bad Namespace!".into()),
                ..Default::default()
            },
            "invalid_argument",
        ),
        (
            "non_root_without_role_arn",
            CreateStaticKeyRequest {
                name: "valid".into(),
                namespace: Some("  finance  ".into()),
                ..Default::default()
            },
            "invalid_argument",
        ),
        (
            "root_account_alias_without_role_arn",
            CreateStaticKeyRequest {
                name: "valid".into(),
                namespace: Some(contracts::authz::AWS_ROOT_ACCOUNT_ALIAS.into()),
                ..Default::default()
            },
            "invalid_argument",
        ),
        (
            "non_future_expires_at",
            req_key("valid", None, None, Some(now)),
            "invalid_argument",
        ),
        (
            "malformed_policy_json",
            req_key("valid", None, Some("{not-json"), None),
            "invalid_argument",
        ),
        (
            "malformed_role_arn",
            req_key("valid", Some("not-a-role-arn"), None, None),
            "invalid_argument",
        ),
        (
            "missing_role_arn",
            req_key(
                "valid",
                Some("arn:gamja:iam::root:role/does-not-exist"),
                None,
                None,
            ),
            "unauthorized",
        ),
        (
            "disabled_role_arn",
            req_key(
                "valid",
                Some("arn:gamja:iam::root:role/disabled-role"),
                None,
                None,
            ),
            "unauthorized",
        ),
    ];

    for (case, req, expected_kind) in invalid_cases {
        let console_err = auth
            .create_static_key(&admin.cookie, &admin.csrf_token, req.clone())
            .await
            .expect_err(case);
        let root_err = auth.create_static_key_as_root(req).await.expect_err(case);

        let console_sig = error_signature(&console_err);
        let root_sig = error_signature(&root_err);
        assert_eq!(console_sig.0, expected_kind, "case {case}");
        assert_eq!(console_sig, root_sig, "case {case}");
    }

    Ok(())
}

#[tokio::test]
async fn static_key_console_provisioning_enforces_create_and_pass_role_permissions() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let mut cfg = loopback_cfg();
    cfg.providers.oidc = Some(idp.oidc_config());
    let auth = Authority::new(mem_tables(), cfg).await?;

    let actor = ActorAuthority::root();
    auth.authz_store().upsert_namespace(
        &actor,
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    upsert_test_role(&auth, "finance-reader", None, true)?;
    upsert_test_role(&auth, "no-create-perms", None, true)?;
    upsert_test_role(
        &auth,
        "create-only",
        Some(
            json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "iam:CreateAccessKey",
                    "Resource": ROLE
                }]
            })
            .to_string(),
        ),
        true,
    )?;
    upsert_test_role(
        &auth,
        "create-and-pass",
        Some(
            json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": ["iam:CreateAccessKey", contracts::iam_actions::iam::PASS_ROLE],
                    "Resource": ROLE
                }]
            })
            .to_string(),
        ),
        true,
    )?;

    let mk_session = |subject: &str, role_name: &str| {
        let identity = Identity {
            provider: IdentityProvider::Oidc,
            issuer: idp.issuer.clone(),
            subject: subject.into(),
            ..Identity::default()
        };
        auth.create_session(Principal::External {
            identity: Box::new(identity),
            role_arn: format!("arn:gamja:iam::root:role/{role_name}"),
        })
    };

    // Without iam:CreateAccessKey, unauthorized fails before role_arn and bare-static validation.
    let denied = mk_session("denied", "no-create-perms").await?;
    let err = auth
        .create_static_key(
            &denied.cookie,
            &denied.csrf_token,
            req_key("denied", Some("not-a-role-arn"), None, None),
        )
        .await
        .expect_err("missing iam:CreateAccessKey must return Unauthorized");
    assert!(matches!(err, Error::Unauthorized));
    let err = auth
        .create_static_key(
            &denied.cookie,
            &denied.csrf_token,
            CreateStaticKeyRequest {
                name: "denied-acme".into(),
                namespace: Some("acme".into()),
                ..Default::default()
            },
        )
        .await
        .expect_err("missing iam:CreateAccessKey must return Unauthorized for roleless non-root");
    assert!(matches!(err, Error::Unauthorized));

    // With iam:CreateAccessKey but without iam:PassRole, binding a role is rejected.
    let create_only = mk_session("create-only", "create-only").await?;
    let err = auth
        .create_static_key(
            &create_only.cookie,
            &create_only.csrf_token,
            req_key("needs-pass", Some(ROLE), None, None),
        )
        .await
        .expect_err("missing iam:PassRole must return Unauthorized");
    assert!(matches!(err, Error::Unauthorized));

    // With both iam:CreateAccessKey and iam:PassRole on an enabled role, creation succeeds.
    let allowed = mk_session("allowed", "create-and-pass").await?;
    let created = auth
        .create_static_key(
            &allowed.cookie,
            &allowed.csrf_token,
            req_key("  delegated  ", Some(ROLE), None, None),
        )
        .await?;
    assert_eq!(created.name, "delegated");
    assert_eq!(created.role_arn.as_deref(), Some(ROLE));

    Ok(())
}

const ACME_ROLE: &str = "arn:gamja:iam::acme:role/acme-reader";

async fn non_root_static_key_fixture()
-> Result<(std::sync::Arc<Authority>, crate::session::ConsoleSession)> {
    let mut cfg = loopback_cfg();
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
    cfg.limits.max_static_keys = 2;
    let auth = Authority::new(mem_tables(), cfg).await?;

    let actor = ActorAuthority::root();
    for ns in ["root", "acme"] {
        auth.authz_store().upsert_namespace(
            &actor,
            UpsertNamespaceInput {
                namespace: ns.into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
    }
    auth.authz_store().upsert_role(
        &actor,
        UpsertRoleInput {
            namespace: "acme".into(),
            name: "acme-reader".into(),
            description: None,
            trust_policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": ["sts:AssumeRoleWithWebIdentity", "sts:AssumeRole"]
                }]
            })
            .to_string(),
            attached_policies: vec![],
            inline_policy_json: Some(
                json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::acme/*"
                    }]
                })
                .to_string(),
            ),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let admin = auth.create_session(Principal::LocalAdmin).await?;
    Ok((auth, admin))
}

#[tokio::test]
async fn create_static_key_rejects_roleless_non_root_before_persistence() -> Result<()> {
    let (auth, admin) = non_root_static_key_fixture().await?;

    let err = auth
        .create_static_key(
            &admin.cookie,
            &admin.csrf_token,
            CreateStaticKeyRequest {
                name: "acme-bare".into(),
                namespace: Some("  acme  ".into()),
                ..Default::default()
            },
        )
        .await
        .expect_err("roleless non-root static key must be rejected");
    assert!(matches!(err, Error::InvalidArgument(_)), "got {err:?}");
    assert!(
        auth.list_static_keys(&admin.cookie).await?.is_empty(),
        "rejected creation must not persist any static key"
    );

    let acme_bound = auth
        .create_static_key(
            &admin.cookie,
            &admin.csrf_token,
            CreateStaticKeyRequest {
                name: "acme-bound".into(),
                namespace: Some("acme".into()),
                role_arn: Some(ACME_ROLE.into()),
                ..Default::default()
            },
        )
        .await?;
    assert_eq!(acme_bound.namespace, "acme");
    assert_eq!(acme_bound.role_arn.as_deref(), Some(ACME_ROLE));
    let acme_sess = auth
        .signing_session(&acme_bound.access_key)
        .await?
        .expect("role-bound acme signing session");
    assert!(acme_sess.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::acme/report.csv")?);

    // max_static_keys == 2: succeeding here also proves the rejected call left quota unchanged.
    let root_bare = auth
        .create_static_key(
            &admin.cookie,
            &admin.csrf_token,
            CreateStaticKeyRequest {
                name: "team/root-bare".into(),
                ..Default::default()
            },
        )
        .await?;
    assert_eq!(root_bare.namespace, "root");
    assert_eq!(root_bare.role_arn, None);
    assert!(auth.signing_session(&root_bare.access_key).await?.is_some());
    assert_eq!(auth.list_static_keys(&admin.cookie).await?.len(), 2);

    Ok(())
}

#[tokio::test]
async fn create_static_key_as_root_rejects_roleless_non_root_before_persistence() -> Result<()> {
    let (auth, admin) = non_root_static_key_fixture().await?;

    let err = auth
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "acme-bare".into(),
            namespace: Some("  acme  ".into()),
            ..Default::default()
        })
        .await
        .expect_err("roleless non-root static key must be rejected");
    assert!(matches!(err, Error::InvalidArgument(_)), "got {err:?}");
    assert!(
        auth.list_static_keys(&admin.cookie).await?.is_empty(),
        "rejected creation must not persist any static key"
    );

    let acme_bound = auth
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "acme-bound".into(),
            namespace: Some("acme".into()),
            role_arn: Some(ACME_ROLE.into()),
            ..Default::default()
        })
        .await?;
    assert_eq!(acme_bound.namespace, "acme");
    assert_eq!(acme_bound.role_arn.as_deref(), Some(ACME_ROLE));
    let acme_sess = auth
        .signing_session(&acme_bound.access_key)
        .await?
        .expect("role-bound acme signing session");
    assert!(acme_sess.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::acme/report.csv")?);

    // max_static_keys == 2: succeeding here also proves the rejected call left quota unchanged.
    let root_bare = auth
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "team/root-bare".into(),
            ..Default::default()
        })
        .await?;
    assert_eq!(root_bare.namespace, "root");
    assert_eq!(root_bare.role_arn, None);
    assert!(auth.signing_session(&root_bare.access_key).await?.is_some());
    assert_eq!(auth.list_static_keys(&admin.cookie).await?.len(), 2);

    Ok(())
}
