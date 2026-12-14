#![forbid(unsafe_code)]

use super::{
    ActorAuthority, AuthzManifest, AuthzStore, DEFAULT_SESSION_SECS, ManifestPolicy,
    PolicyDocInput, UpsertNamespaceInput, UpsertPolicyInput, UpsertResourcePolicyInput,
    UpsertRoleInput, apply_manifest,
    store::{encode_json, policy_key},
    types::{PolicyValidationOutcome, ValidatedPolicyJson, validate_policy_doc_and_lint},
};
use crate::{Authority, test_support::mem_tables};
use contracts::authz::{AuthzQuotas, LintSeverity, PolicyKind};
use model::{Error, Result};
use serde_json::{Value, json};
use transport::http_client::{HttpClient, HttpRequest};

const VALID_MANAGED_JSON: &str = r#"{
    "Version": "2012-10-17",
    "Statement": [{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::ledger/*"}]
}"#;

const VALID_MANAGED_MISSING_VERSION_JSON: &str = r#"{
    "Statement": [{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::ledger/*"}]
}"#;

const INVALID_ACTION_POLICY_JSON: &str = r#"{
    "Version": "2012-10-17",
    "Statement": [{"Effect":"Allow","Action":"unknownsvc:DoThing","Resource":"*"}]
}"#;

const VALID_TRUST_JSON: &str = r#"{
    "Version": "2012-10-17",
    "Statement": [{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]
}"#;

const VALID_RESOURCE_JSON: &str = r#"{
    "Version": "2012-10-17",
    "Statement": [{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::ledger/*"}]
}"#;

#[test]
fn validate_policy_doc_and_lint_returns_diagnostics_on_both_valid_and_invalid() -> Result<()> {
    // Valid + lint: returns Valid with LintReport (preserving warnings such as missing_version).
    match validate_policy_doc_and_lint(
        VALID_MANAGED_MISSING_VERSION_JSON.to_owned(),
        PolicyKind::Managed,
        true,
    )? {
        PolicyValidationOutcome::Valid { policy, lint } => {
            let report = lint.expect("run_lint=true must return LintReport");
            assert!(report.valid);
            assert!(
                report
                    .issues
                    .iter()
                    .any(|i| i.severity == LintSeverity::Warning && i.code == "missing_version")
            );
            let inner = policy.into_inner_for(PolicyKind::Managed)?;
            assert_eq!(inner, VALID_MANAGED_MISSING_VERSION_JSON);
        }
        PolicyValidationOutcome::LintFailed(report) => {
            panic!("expected valid policy, got lint failure: {report:?}");
        }
    }

    // Invalid + lint: returns LintFailed carrying the single-pass LintReport instead of Err.
    match validate_policy_doc_and_lint(
        INVALID_ACTION_POLICY_JSON.to_owned(),
        PolicyKind::Managed,
        true,
    )? {
        PolicyValidationOutcome::LintFailed(report) => {
            assert!(!report.valid);
            assert!(
                report
                    .issues
                    .iter()
                    .any(|i| i.severity == LintSeverity::Error && i.code == "compile_error")
            );
        }
        PolicyValidationOutcome::Valid { .. } => {
            panic!("expected invalid policy to return LintFailed");
        }
    }

    // Valid + no lint: returns Valid with lint=None.
    match validate_policy_doc_and_lint(VALID_MANAGED_JSON.to_owned(), PolicyKind::Managed, false)? {
        PolicyValidationOutcome::Valid { policy, lint } => {
            assert!(lint.is_none());
            assert_eq!(
                policy.into_inner_for(PolicyKind::Managed)?,
                VALID_MANAGED_JSON
            );
        }
        PolicyValidationOutcome::LintFailed(report) => {
            panic!("unexpected LintFailed when run_lint=false: {report:?}");
        }
    }

    // Invalid + no lint: returns typed Error::InvalidArgument directly.
    let err = validate_policy_doc_and_lint(
        INVALID_ACTION_POLICY_JSON.to_owned(),
        PolicyKind::Managed,
        false,
    )
    .expect_err("invalid policy with run_lint=false must fail");
    assert!(matches!(err, Error::InvalidArgument(_)));

    // Kind mismatch boundary: a Managed-validated policy fails closed if unpacked as RoleTrust.
    let managed = ValidatedPolicyJson::compile(VALID_MANAGED_JSON.to_owned(), PolicyKind::Managed)?;
    assert!(matches!(
        managed.into_inner_for(PolicyKind::RoleTrust),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}

#[test]
fn direct_authz_store_and_bootstrap_enforce_authoritative_validation() -> Result<()> {
    let store = AuthzStore::new(mem_tables(), AuthzQuotas::default())?;
    let root = ActorAuthority::root();

    // Seed a valid namespace so boundary/policy/role mutations target an existing namespace.
    let (_, ns_epoch) = store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "finance".into(),
            display_name: Some("Finance".into()),
            description: None,
            boundary_policy_json: None,
        },
    )?;

    // Direct store boundary checks reject malformed documents without advancing epoch.
    assert!(matches!(
        store.upsert_namespace(
            &root,
            UpsertNamespaceInput {
                namespace: "finance".into(),
                display_name: None,
                description: None,
                boundary_policy_json: Some(INVALID_ACTION_POLICY_JSON.into()),
            },
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        store.set_namespace_boundary(&root, "finance", Some(INVALID_ACTION_POLICY_JSON.into())),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        store.upsert_policy(
            &root,
            UpsertPolicyInput {
                namespace: "finance".into(),
                name: "bad".into(),
                description: None,
                policy_json: INVALID_ACTION_POLICY_JSON.into(),
            },
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        store.upsert_role(
            &root,
            UpsertRoleInput {
                namespace: "finance".into(),
                name: "bad-trust".into(),
                description: None,
                trust_policy_json: INVALID_ACTION_POLICY_JSON.into(),
                attached_policies: vec![],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: DEFAULT_SESSION_SECS,
                allow_console_admin: false,
                enabled: true,
            },
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        store.upsert_role(
            &root,
            UpsertRoleInput {
                namespace: "finance".into(),
                name: "bad-inline".into(),
                description: None,
                trust_policy_json: VALID_TRUST_JSON.into(),
                attached_policies: vec![],
                inline_policy_json: Some(INVALID_ACTION_POLICY_JSON.into()),
                permission_boundary: None,
                max_session_secs: DEFAULT_SESSION_SECS,
                allow_console_admin: false,
                enabled: true,
            },
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        store.put_resource_policy(
            &root,
            UpsertResourcePolicyInput {
                bucket: "ledger".into(),
                authoring_namespace: "finance".into(),
                policy_json: INVALID_ACTION_POLICY_JSON.into(),
            },
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(store.epoch()?, ns_epoch);

    // Bootstrap manifest rejects malformed managed policy without writing.
    assert!(matches!(
        apply_manifest(
            &store,
            &root,
            AuthzManifest {
                policies: vec![ManifestPolicy {
                    namespace: "finance".into(),
                    name: "malformed".into(),
                    description: None,
                    policy: PolicyDocInput::JsonString(INVALID_ACTION_POLICY_JSON.into()),
                }],
                ..Default::default()
            },
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(store.epoch()?, ns_epoch);
    assert!(store.get_policy("finance", "malformed")?.is_none());

    Ok(())
}

#[test]
fn bootstrap_revalidates_unchanged_managed_policy() -> Result<()> {
    let store = AuthzStore::new(mem_tables(), AuthzQuotas::default())?;
    let root = ActorAuthority::root();
    let mut manifest = AuthzManifest {
        policies: vec![ManifestPolicy {
            namespace: "finance".into(),
            name: "valid-ro".into(),
            description: Some("Read access".into()),
            policy: PolicyDocInput::JsonString(VALID_MANAGED_JSON.into()),
        }],
        ..Default::default()
    };

    // Valid bootstrap manifest applies once and skips unchanged on replay.
    let initial_epoch = store.epoch()?;
    let applied = apply_manifest(&store, &root, manifest.clone())?;
    assert_eq!(applied.namespaces_applied, 1);
    assert_eq!(applied.policies_applied, 1);
    assert_eq!(applied.epoch, initial_epoch + 2);
    let mut persisted = store.get_policy("finance", "valid-ro")?.unwrap();
    let skipped = apply_manifest(&store, &root, manifest.clone())?;
    assert_eq!(skipped.policies_applied, 0);
    assert_eq!(skipped.skipped_unchanged, 1);
    assert_eq!(skipped.epoch, applied.epoch);
    assert_eq!(store.epoch()?, applied.epoch);
    assert_eq!(
        store.get_policy("finance", "valid-ro")?,
        Some(persisted.clone())
    );

    // Simulate a stored policy from an earlier compiler that is invalid today.
    persisted.policy_json = INVALID_ACTION_POLICY_JSON.into();
    store.authz.save(
        &policy_key(&persisted.namespace, &persisted.name),
        &encode_json(&persisted)?,
    )?;
    manifest.policies[0].policy = PolicyDocInput::JsonString(persisted.policy_json.clone());
    assert_eq!(
        store.get_policy("finance", "valid-ro")?,
        Some(persisted.clone())
    );
    assert!(matches!(
        apply_manifest(&store, &root, manifest),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(store.epoch()?, applied.epoch);
    assert_eq!(store.get_policy("finance", "valid-ro")?, Some(persisted));
    Ok(())
}

#[tokio::test]
async fn http_policy_mutations_preserve_lint_diagnostics_and_persistence_semantics() -> Result<()> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    drop(listener);
    let base = format!("http://{addr}");
    let mut cfg = crate::Config::new(&base)?;
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Strong-Admin-Pass-9876!".into()));
    let auth = Authority::new(mem_tables(), cfg).await?;
    let srv = auth.clone().serve(addr).await?;
    let cli = HttpClient::new(Default::default())?;

    let login = cli
        .send(
            HttpRequest::post(format!("{base}/auth/local/login"))
                .header("origin", &base)?
                .json(&json!({"username":"admin","password":"Strong-Admin-Pass-9876!"}))?,
        )
        .await?;
    assert_eq!(login.status, 200);
    let cookie = login.headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let sess: Value = login.json()?;
    let csrf = sess["csrf_token"].as_str().unwrap().to_owned();

    // Seed namespace.
    let ns_put = cli
        .send(
            HttpRequest::put(format!("{base}/auth/v1/authz/namespaces/finance"))
                .header("origin", &base)?
                .header("cookie", &cookie)?
                .header("x-csrf-token", &csrf)?
                .json(&json!({"display_name":"Finance"}))?,
        )
        .await?;
    assert_eq!(ns_put.status, 200);
    let epoch_after_ns = auth.authz_store().epoch()?;

    // 1. Invalid policy with ?validate=true returns 400 with structured error + lint diagnostics.
    let bad_validate = cli
        .send(
            HttpRequest::put(format!(
                "{base}/auth/v1/authz/policies/finance/bad?validate=true"
            ))
            .header("origin", &base)?
            .header("cookie", &cookie)?
            .header("x-csrf-token", &csrf)?
            .json(&json!({"policy_json": INVALID_ACTION_POLICY_JSON}))?,
        )
        .await?;
    assert_eq!(bad_validate.status, 400);
    let bad_validate_body: Value = bad_validate.json()?;
    assert!(
        bad_validate_body["error"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert_eq!(bad_validate_body["lint"]["valid"], json!(false));
    assert!(
        !bad_validate_body["lint"]["issues"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(auth.authz_store().epoch()?, epoch_after_ns);

    // 2. Invalid policy without ?validate=true returns 400 without lint payload.
    let bad_plain = cli
        .send(
            HttpRequest::put(format!("{base}/auth/v1/authz/policies/finance/bad"))
                .header("origin", &base)?
                .header("cookie", &cookie)?
                .header("x-csrf-token", &csrf)?
                .json(&json!({"policy_json": INVALID_ACTION_POLICY_JSON}))?,
        )
        .await?;
    assert_eq!(bad_plain.status, 400);
    let bad_plain_text = String::from_utf8_lossy(&bad_plain.body);
    assert!(!bad_plain_text.contains("\"lint\""));
    assert_eq!(auth.authz_store().epoch()?, epoch_after_ns);

    // 3. Role with valid trust policy + invalid inline policy under ?validate=true returns 400 lint.
    let bad_inline_role = cli
        .send(
            HttpRequest::put(format!(
                "{base}/auth/v1/authz/roles/finance/bad-inline?validate=true"
            ))
            .header("origin", &base)?
            .header("cookie", &cookie)?
            .header("x-csrf-token", &csrf)?
            .json(&json!({
                "trust_policy_json": VALID_TRUST_JSON,
                "inline_policy_json": INVALID_ACTION_POLICY_JSON,
            }))?,
        )
        .await?;
    assert_eq!(bad_inline_role.status, 400);
    let bad_inline_body: Value = bad_inline_role.json()?;
    assert_eq!(bad_inline_body["lint"]["valid"], json!(false));
    assert_eq!(auth.authz_store().epoch()?, epoch_after_ns);

    // 4. Valid policy + role + resource policy commits persist and return lint when requested.
    let good_pol = cli
        .send(
            HttpRequest::put(format!(
                "{base}/auth/v1/authz/policies/finance/good?validate=true"
            ))
            .header("origin", &base)?
            .header("cookie", &cookie)?
            .header("x-csrf-token", &csrf)?
            .json(&json!({"policy_json": VALID_MANAGED_MISSING_VERSION_JSON}))?,
        )
        .await?;
    assert_eq!(good_pol.status, 200);
    let good_pol_body: Value = good_pol.json()?;
    assert_eq!(good_pol_body["lint"]["valid"], json!(true));
    assert!(auth.authz_store().get_policy("finance", "good")?.is_some());

    let good_role = cli
        .send(
            HttpRequest::put(format!(
                "{base}/auth/v1/authz/roles/finance/reader?validate=true"
            ))
            .header("origin", &base)?
            .header("cookie", &cookie)?
            .header("x-csrf-token", &csrf)?
            .json(&json!({
                "trust_policy_json": VALID_TRUST_JSON,
                "inline_policy_json": VALID_MANAGED_JSON,
            }))?,
        )
        .await?;
    assert_eq!(good_role.status, 200);
    let good_role_body: Value = good_role.json()?;
    assert_eq!(good_role_body["lint"]["valid"], json!(true));
    assert!(auth.authz_store().get_role("finance", "reader")?.is_some());

    auth.authz_store()
        .record_bucket_owner("ledger", "finance", "1:1")?;
    let good_rp = cli
        .send(
            HttpRequest::put(format!(
                "{base}/auth/v1/authz/resource-policies/s3/ledger?validate=true"
            ))
            .header("origin", &base)?
            .header("cookie", &cookie)?
            .header("x-csrf-token", &csrf)?
            .json(&json!({
                "authoring_namespace": "finance",
                "policy_json": VALID_RESOURCE_JSON,
            }))?,
        )
        .await?;
    assert_eq!(good_rp.status, 200);
    let good_rp_body: Value = good_rp.json()?;
    assert_eq!(good_rp_body["lint"]["valid"], json!(true));
    assert!(auth.authz_store().get_resource_policy("ledger")?.is_some());

    srv.shutdown().await?;
    Ok(())
}
