use super::*;
use model::Result;
use serde::Serialize;
use serde_json::json;

#[test]
fn cloudevent_hook_and_outbox_validation_and_redaction() -> Result<()> {
    let ev = CloudEvent::new(
        "evt-0001",
        "gamja-controller/ctrl-1",
        "io.gamja.node.state_changed",
        1_700_000_000_000,
        "node-a",
        EventSeverity::Warning,
        json!({"from": "active", "to": "degraded"}),
    );
    let enc = ev.to_json()?;
    let val: serde_json::Value = serde_json::from_str(&enc).unwrap();
    assert_eq!(
        (&val["specversion"], &val["type"], &val["severity"]),
        (
            &json!("1.0"),
            &json!("io.gamja.node.state_changed"),
            &json!("warning")
        )
    );
    assert_eq!(CloudEvent::from_json_bytes(enc.as_bytes())?, ev);
    assert_eq!(CloudEvent::from_json_bytes(&ev.to_json_bytes()?)?, ev);
    assert!(
        CloudEvent::from_json_bytes(
            br#"{"id":"1","source":"s","type":"t","time_ms":1,"subject":"sub","severity":"info"}"#
        )
        .is_err()
    );

    for mutate in [
        (|e: &mut CloudEvent| e.specversion = "0.3".into()) as fn(&mut CloudEvent),
        |e| e.id.clear(),
        |e| e.source.clear(),
        |e| e.event_type.clear(),
        |e| e.data = json!({"blob": "x".repeat(MAX_EVENT_DATA_BYTES + 1)}),
    ] {
        let mut bad = ev.clone();
        mutate(&mut bad);
        assert!(bad.validate().is_err());
    }

    assert_eq!(
        (
            mask_secret(""),
            mask_secret("abc"),
            mask_secret("super-secret-token-1234")
        ),
        ("".into(), "****".into(), "****1234".into())
    );
    let req = HookUpsertRequest {
        id: "slack-alerts".into(),
        name: "Cluster Alerts".into(),
        preset: HookTargetPreset::Slack,
        url: "https://hooks.slack.com/services/T00/B00/XXX".into(),
        secret: Some("whsec_very_secret_9876".into()),
        enabled: true,
        dedup_window_secs: 60,
        filter: HookEventFilter {
            event_types: vec!["io.gamja.node.*".into()],
            min_severity: EventSeverity::Warning,
            subjects: vec![],
            tenant_scope: None,
        },
    };
    req.validate()?;
    let dbg = format!("{req:?}");
    assert!(!dbg.contains("whsec_very_secret_9876") && dbg.contains("[REDACTED]"));
    let cfg = req.to_masked_config();
    cfg.validate()?;
    assert_eq!(cfg.secret_masked.as_deref(), Some("****9876"));
    assert!(!cfg.to_string().contains("whsec_very_secret_9876"));

    OutboxEventRecord {
        seq: 1,
        event: ev,
        created_at_ms: 1000,
    }
    .validate()?;
    OutboxReplayRequest {
        from_seq: 1,
        to_seq: Some(10),
        hook_id: Some("hook-1".into()),
        limit: 100,
    }
    .validate()?;
    assert!(
        OutboxReplayRequest {
            from_seq: 10,
            to_seq: Some(5),
            ..Default::default()
        }
        .validate()
        .is_err()
    );

    #[derive(Serialize)]
    struct TypedPayload<'a> {
        node: &'a str,
        count: u32,
    }
    let typed = CloudEvent::from_typed(
        "evt-typed",
        "gamja-pool/sealer",
        "placement.scheme_upgraded",
        1234,
        "tier2",
        EventSeverity::Info,
        &TypedPayload {
            node: "n1",
            count: 3,
        },
    )?;
    assert_eq!(typed.data["node"], json!("n1"));
    assert_eq!(typed.data["count"], json!(3));
    Ok(())
}

#[test]
fn hook_url_validation_rejects_ssrf_and_requires_opt_in_for_loopback() {
    for bad in [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/hook",
        "https://127.0.0.1/hook",
        "https://10.0.0.1/hook",
        "https://[::ffff:127.0.0.1]/hook",
        "https://0x7f000001/hook",
        "https://user:pass@example.com/hook",
        "http://hooks.example.com/webhook",
    ] {
        let req = HookUpsertRequest {
            id: "ssrf-check".into(),
            name: "SSRF Check".into(),
            preset: HookTargetPreset::Webhook,
            url: bad.into(),
            secret: None,
            enabled: true,
            dedup_window_secs: 0,
            filter: HookEventFilter::default(),
        };
        assert!(
            req.validate().is_err(),
            "default validate must reject {bad}"
        );
        assert!(
            validate_hook_url(bad).is_err(),
            "validate_hook_url must reject {bad}"
        );
    }

    let loopback_req = HookUpsertRequest {
        id: "local-dev".into(),
        name: "Local".into(),
        preset: HookTargetPreset::Webhook,
        url: "http://127.0.0.1:9999/hook".into(),
        secret: None,
        enabled: true,
        dedup_window_secs: 0,
        filter: HookEventFilter::default(),
    };
    assert!(loopback_req.validate().is_err());
    assert!(loopback_req.validate_with_loopback(true).is_ok());
    assert!(
        validate_hook_url_with_loopback("http://169.254.169.254/latest/meta-data/", true).is_err()
    );
}

#[test]
fn tenant_scoped_hook_filter_and_id_binding_fail_closed() -> Result<()> {
    let scoped_id = scope_user_hook_id("tenant-a", "obj-hook")?;
    assert!(is_user_scoped_hook_id(&scoped_id));
    assert!(scoped_id.starts_with(&user_hook_prefix("tenant-a")));

    let valid_filter = HookEventFilter {
        event_types: vec!["object.*".into()],
        min_severity: EventSeverity::Info,
        subjects: vec!["bucket-a/*".into()],
        tenant_scope: Some("tenant-a".into()),
    };
    valid_filter.validate()?;
    validate_hook_scope_binding(&scoped_id, &valid_filter)?;

    let valid_req = HookUpsertRequest {
        id: scoped_id.clone(),
        name: "Tenant A Objects".into(),
        preset: HookTargetPreset::Webhook,
        url: "https://hooks.example.com/tenant-a".into(),
        secret: None,
        enabled: true,
        dedup_window_secs: 0,
        filter: valid_filter.clone(),
    };
    valid_req.validate()?;
    valid_req.to_masked_config().validate()?;

    // Empty subjects MUST fail closed for tenant-scoped filters.
    let mut empty_subjects = valid_filter.clone();
    empty_subjects.subjects.clear();
    assert!(empty_subjects.validate().is_err());
    assert!(validate_hook_scope_binding(&scoped_id, &empty_subjects).is_err());

    // Wildcard-prefix or admin-reserved subjects MUST fail closed.
    for bad_subject in [
        "*",
        "**",
        "*/*",
        "bucket-*",
        "bucket-a*",
        "bucket-a*/logs/*",
        "/secret",
        "bucket-a/",
        "*:latest",
        "node:n1",
        "cluster:all",
        "controller:leader",
        "admin:audit",
    ] {
        let mut bad = valid_filter.clone();
        bad.subjects = vec![bad_subject.into()];
        assert!(
            bad.validate().is_err(),
            "expected subject {bad_subject:?} to be rejected"
        );
    }

    // Admin/wildcard event types MUST fail closed for tenant-scoped filters.
    for bad_event in ["*", "cluster.degraded", "io.gamja.node.*"] {
        let mut bad = valid_filter.clone();
        bad.event_types = vec![bad_event.into()];
        assert!(
            bad.validate().is_err(),
            "expected event_type {bad_event:?} to be rejected"
        );
    }

    // Hook ID and tenant_scope MUST stay crypto-bound 1-to-1.
    let other_tenant_id = scope_user_hook_id("tenant-b", "obj-hook")?;
    assert!(validate_hook_scope_binding(&other_tenant_id, &valid_filter).is_err());
    assert!(validate_hook_scope_binding("plain-admin-id", &valid_filter).is_err());

    // Legacy/unscoped `u.*` hook without tenant_scope MUST fail closed.
    let unscoped_admin_filter = HookEventFilter {
        event_types: vec!["object.*".into()],
        min_severity: EventSeverity::Info,
        subjects: vec![],
        tenant_scope: None,
    };
    assert!(unscoped_admin_filter.validate().is_ok());
    assert!(validate_hook_scope_binding(&scoped_id, &unscoped_admin_filter).is_err());
    assert!(validate_hook_scope_binding("admin-ops", &unscoped_admin_filter).is_ok());

    // CloudEvent with valid or invalid tenant_id.
    let ev = CloudEvent::new(
        "evt-tenant",
        "gamja/gw-s3",
        "object.created",
        1_700_000_000_000,
        "bucket-a/hello.txt",
        EventSeverity::Info,
        serde_json::json!({"bucket": "bucket-a"}),
    )
    .with_tenant_id("tenant-a");
    ev.validate()?;
    let bad_ev = ev.clone().with_tenant_id("");
    assert!(bad_ev.validate().is_err());
    Ok(())
}
