use super::*;

fn issuer(i: usize) -> WorkloadOidcIssuerConfig {
    WorkloadOidcIssuerConfig {
        operator_bindings: vec![],
        name: format!("issuer-{i}"),
        issuer_url: format!("https://issuer-{i}.example.com"),
        audiences: vec!["sts.gamja.internal".into()],
        allowed_algorithms: vec!["RS256".into(), "EdDSA".into()],
        jwks_uri_override: None,
        enabled: true,
    }
}

#[test]
fn settings_snapshot_requires_all_sections_and_a_revision() {
    let snapshot = serde_json::to_value(ExternalAuthConfig::default()).unwrap();
    for key in ["revision", "oidc", "saml", "scim", "workload_oidc_issuers"] {
        let mut partial = snapshot.clone();
        partial.as_object_mut().unwrap().remove(key);
        assert!(serde_json::from_value::<ExternalAuthConfig>(partial).is_err());
    }
    for section in ["oidc", "saml", "scim"] {
        for key in snapshot[section].as_object().unwrap().keys() {
            let mut partial = snapshot.clone();
            partial[section].as_object_mut().unwrap().remove(key);
            assert!(
                serde_json::from_value::<ExternalAuthConfig>(partial).is_err(),
                "{section}.{key}"
            );
        }
    }
    let mut runtime = ExternalAuthRuntimeConfig::default();
    runtime.config.revision = u64::MAX;
    let request = ControllerExternalAuthUpsertReq {
        primary_decision: None,
        expected_revision: u64::MAX,
        change: ExternalAuthSection::Scim(ScimExternalAuthUpsertReq { enabled: true }),
        bootstrap_secrets: None,
    };
    assert!(matches!(request.merge(runtime, 1), Err(Error::Conflict(_))));
}

#[test]
fn external_auth_rejects_ambiguous_incomplete_and_masked_writes() {
    for raw in [
        r#"{}"#,
        r#"{"settings":{"change":{"scim":{"enabled":true}}}}"#,
        r#"{"settings":{"expected_revision":0,"change":{"scim":{}}}}"#,
        r#"{"settings":{"expected_revision":0,"change":{"scim":{"enabled":true}}},"replace_issuers":[]}"#,
        r#"{"settings":{"expected_revision":0,"change":{"scim":{"enabled":true},"saml":{"enabled":false}}}}"#,
        r#"{"workload_oidc_issuers":[]}"#,
    ] {
        assert!(
            serde_json::from_str::<ExternalAuthUpsertReq>(raw).is_err(),
            "{raw}"
        );
    }
    let mut req = ControllerExternalAuthUpsertReq {
        primary_decision: None,
        expected_revision: 0,
        change: ExternalAuthSection::Oidc(OidcExternalAuthUpsertReq {
            enabled: true,
            ..Default::default()
        }),
        bootstrap_secrets: None,
    };
    assert!(req.validate().is_err());
    let ExternalAuthSection::Oidc(ref mut o) = req.change else {
        unreachable!()
    };
    o.issuer_url = "https://idp.example.com".into();
    o.client_id = "console".into();
    o.client_secret = Some("****1234".into());
    assert!(req.validate().is_err());
    let cfg = ExternalAuthConfig {
        updated_at_ms: 42,
        ..Default::default()
    };
    let empty_runtime = ExternalAuthRuntimeConfig::default();
    assert!(empty_runtime.is_uninitialized());

    let runtime = ExternalAuthRuntimeConfig {
        primary_decision: None,
        config: cfg,
        oidc_client_secret: Some(SecretString::new("oidc-runtime-secret-9876")),
        scim_static_bearer_token: Some(SecretString::new("scim_runtime_token_5432")),
    };
    assert!(!runtime.is_uninitialized());
    let dbg = format!("{runtime:?}");
    assert!(!dbg.contains("oidc-runtime-secret-9876") && !dbg.contains("scim_runtime_token_5432"));
    let wire = serde_json::to_string(&runtime).unwrap();
    assert!(wire.contains("oidc-runtime-secret-9876") && wire.contains("scim_runtime_token_5432"));
    let decoded: ExternalAuthRuntimeConfig = serde_json::from_str(&wire).unwrap();
    assert_eq!(decoded, runtime);
    let masked_json = serde_json::to_string(&runtime.masked()).unwrap();
    assert!(
        !masked_json.contains("oidc-runtime-secret-9876")
            && !masked_json.contains("scim_runtime_token_5432")
    );
}

#[test]
fn workload_oidc_issuer_validation_enforces_limits_uniqueness_and_formats() {
    let mut max_req = (0..MAX_WORKLOAD_OIDC_ISSUERS)
        .map(issuer)
        .collect::<Vec<_>>();
    assert!(validate_workload_oidc_issuers(&max_req).is_ok());
    max_req.push(issuer(MAX_WORKLOAD_OIDC_ISSUERS));
    assert!(validate_workload_oidc_issuers(&max_req).is_err());

    for mutate_second in [
        (|s: &mut WorkloadOidcIssuerConfig| s.name = "  ISSUER-0 ".into())
            as fn(&mut WorkloadOidcIssuerConfig),
        |s| s.issuer_url = " https://issuer-0.example.com ".into(),
    ] {
        let mut second = issuer(1);
        mutate_second(&mut second);
        assert!(validate_workload_oidc_issuers(&[issuer(0), second]).is_err());
    }

    for bad_url in [
        "",
        "   ",
        "ftp://issuer.example.com",
        "https://",
        "https://bad host.example.com",
        "https://issuer.example.com/\npath",
    ] {
        let mut it = issuer(0);
        it.issuer_url = bad_url.into();
        assert!(validate_workload_oidc_issuers(&[it]).is_err());
    }

    let mut all_algs = issuer(0);
    all_algs.allowed_algorithms = WorkloadOidcAlgorithm::ALL
        .iter()
        .map(|alg| alg.as_str().to_owned())
        .collect();
    assert!(validate_workload_oidc_issuers(&[all_algs]).is_ok());
    for bad_alg in ["HS256", "none", "rs256", "PS256"] {
        let mut it = issuer(0);
        it.allowed_algorithms = vec![bad_alg.into()];
        assert!(validate_workload_oidc_issuers(&[it]).is_err());
    }

    for bad_mutate in [
        (|it: &mut WorkloadOidcIssuerConfig| it.name = "k8s\0sa".into())
            as fn(&mut WorkloadOidcIssuerConfig),
        |it| it.name = "a".repeat(65),
        |it| {
            it.audiences.clear();
            it.enabled = true;
        },
        |it| {
            it.enabled = false;
            it.audiences = vec!["aud\tbad".into()];
        },
        |it| it.jwks_uri_override = Some("not-a-url".into()),
    ] {
        let mut it = issuer(0);
        bad_mutate(&mut it);
        assert!(validate_workload_oidc_issuers(&[it]).is_err());
    }

    let mut disabled_empty = issuer(0);
    disabled_empty.audiences.clear();
    disabled_empty.enabled = false;
    assert!(validate_workload_oidc_issuers(&[disabled_empty]).is_ok());

    let mut blank_jwks = issuer(0);
    blank_jwks.jwks_uri_override = Some("   ".into());
    assert_eq!(blank_jwks.normalized().jwks_uri_override, None);
    assert!(validate_workload_oidc_issuers(std::slice::from_ref(&blank_jwks)).is_ok());
    blank_jwks.jwks_uri_override = Some("https://keys.example.com/.well-known/jwks.json".into());
    assert!(validate_workload_oidc_issuers(&[blank_jwks]).is_ok());
}

#[test]
fn public_upsert_rejects_scim_token_and_bootstrap_while_controller_dto_validates_bootstrap() {
    let from_ui: ExternalAuthUpsertReq = serde_json::from_str(
        r#"{"settings":{"expected_revision":0,"change":{"scim":{"enabled":true}}}}"#,
    )
    .unwrap();
    let ExternalAuthUpsertReq::Settings {
        expected_revision,
        change,
    } = from_ui
    else {
        unreachable!()
    };

    // Public Console PUT DTO must reject caller-supplied SCIM static bearer tokens and bootstrap_secrets.
    assert!(
        serde_json::from_str::<ExternalAuthUpsertReq>(
            r#"{"settings":{"expected_revision":0,"change":{"scim":{"enabled":true,"static_bearer_token":"scim_caller_supplied_0123456789"}}}}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<ExternalAuthUpsertReq>(
            r#"{"settings":{"expected_revision":0,"change":{"scim":{"enabled":true}},"bootstrap_secrets":{"scim_static_bearer_token":"scim_caller_supplied_0123456789"}}}"#
        )
        .is_err()
    );

    // Internal Controller DTO accepts and validates bootstrap_secrets with redacted Debug.
    let with_bootstrap = ControllerExternalAuthUpsertReq {
        primary_decision: None,
        expected_revision,
        change,
        bootstrap_secrets: Some(ExternalAuthBootstrapSecrets {
            oidc_client_secret: Some(SecretString::new("oidc-bootstrap-secret-1234")),
            scim_static_bearer_token: Some(SecretString::new("scim_static_token_0123456789")),
        }),
    };
    assert!(with_bootstrap.validate().is_ok());
    let dbg = format!("{with_bootstrap:?}");
    assert!(
        !dbg.contains("oidc-bootstrap-secret-1234")
            && !dbg.contains("scim_static_token_0123456789"),
        "Debug must redact bootstrap secrets"
    );
    let wire = serde_json::to_string(&with_bootstrap).unwrap();
    assert!(wire.contains("oidc-bootstrap-secret-1234"));
    assert!(wire.contains("scim_static_token_0123456789"));

    let mut too_short = with_bootstrap.clone();
    too_short
        .bootstrap_secrets
        .as_mut()
        .unwrap()
        .scim_static_bearer_token = Some(SecretString::new("short"));
    assert!(too_short.validate().is_err());

    let mut with_ctrl = with_bootstrap.clone();
    with_ctrl
        .bootstrap_secrets
        .as_mut()
        .unwrap()
        .scim_static_bearer_token = Some(SecretString::new("scim_token_with_\nnewline_1234"));
    assert!(with_ctrl.validate().is_err());

    let mut huge_oidc = with_bootstrap;
    huge_oidc
        .bootstrap_secrets
        .as_mut()
        .unwrap()
        .oidc_client_secret = Some(SecretString::new("x".repeat(1025)));
    assert!(huge_oidc.validate().is_err());
}
