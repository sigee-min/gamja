#![allow(clippy::unwrap_used)]

use serde_json::{Value, json};
use stack::spec::*;

const SHOP: &str = include_str!("../fixtures/shop.toml");
const ARN: &str = "arn:gamja:secretsmanager:us-east-1:acme:secret:shop/db";

fn shop() -> StackSpec {
    parse_toml(SHOP).unwrap()
}

fn value() -> Value {
    serde_json::to_value(shop()).unwrap()
}

fn decode(value: Value) -> StackSpec {
    serde_json::from_value(value).unwrap()
}

fn errors(value: Value) -> Vec<SpecError> {
    validate(&decode(value)).unwrap_err()
}

fn assert_error(errors: &[SpecError], kind: SpecErrorKind, path: &str) {
    assert!(
        errors.iter().any(|e| e.kind == kind && e.path == path),
        "expected {kind:?} at {path}, got {errors:?}"
    );
}

#[test]
fn shop_round_trips_toml_and_crd_json_with_same_digest() {
    let original = shop();
    let expected = digest(&validate(&original).unwrap());
    let toml = to_toml(&original);
    let reparsed = parse_toml(&toml).unwrap();
    assert_eq!(reparsed, original);
    assert_eq!(digest(&validate(&reparsed).unwrap()), expected);
    let json = serde_json::to_string(&original).unwrap();
    let crd: StackSpec = serde_json::from_str(&json).unwrap();
    assert_eq!(crd, original);
    assert_eq!(digest(&validate(&crd).unwrap()), expected);
    assert_eq!(expected.to_string().len(), 64);
    let mut changed = crd;
    changed.name = "other".into();
    assert_ne!(digest(&validate(&changed).unwrap()), expected);

    assert_eq!(
        original.buckets["assets"].deletion_policy,
        DeletionPolicy::Retain
    );
    assert_eq!(
        original.tables["orders"].deletion_policy,
        DeletionPolicy::Retain
    );
    assert_eq!(
        original.functions["ingest"].deletion_policy,
        DeletionPolicy::Delete
    );
    assert_eq!(
        original.triggers["on-order"].deletion_policy,
        DeletionPolicy::Delete
    );
    assert_eq!(original.functions["ingest"].on_branch, OnBranch::Deploy);
    assert!(!original.functions["ingest"].adopt);
    assert!(original.triggers["on-order"].enabled);
    assert!(original.buckets["assets"].name.is_none());
}

fn full() -> Value {
    let mut spec = value();
    spec["buckets"]["assets"]["policy"] = json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "ref:bucket.assets/*"}]
    });
    spec["rdb"]["database"] = json!({
        "adminSecret": {"secretArn": ARN},
        "roles": {
            "reader": {},
            "user": {"login": true, "password": {"secretArn": ARN}, "memberOf": ["reader"]}
        }
    });
    spec["kv"]["cache"] = json!({"engine":"redis", "tls":true, "tags":{"team":"shop"}});
    spec["queues"]["work"] =
        json!({"name":"some-queue.fifo", "fifo":true, "attributes":{"VisibilityTimeout":"30"}});
    spec["iam"] = json!({
        "policies": {"reader": {"Version":"2012-10-17", "Statement": [{
            "Effect":"Allow", "Action":"s3:*", "Resource":["ref:bucket.assets", "ref:bucket.assets/*"]
        }]}},
        "roles": {
            "worker": {"trust":{"kubernetesServiceAccount":{"namespace":"shop","name":"worker"}}, "policies":["reader"]},
            "other": {"trust":{"principal":{"arn":"arn:gamja:iam::acme:role/worker"}}},
            "document": {"trust":{"document":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":"*"}]}}}
        }
    });
    spec["functions"]["ingest"]["role"] = json!("worker");
    spec["functions"]["consumer"] = json!({
        "runtime":"js", "handler":"index.handler", "code":{"bucket":"existing-code","key":"worker.zip"}
    });
    spec["functions"]["timer"] = json!({
        "runtime":"js", "handler":"index.handler", "code":{"sha256":"a".repeat(64)}
    });
    spec["triggers"]["work"] = json!({"function":"consumer","source":{"sqs":{"queue":"work"}}});
    spec["triggers"]["on-object"] = json!({
        "function":"ingest","source":{"s3":{"bucket":"assets", "events":["s3:ObjectCreated:*"], "prefix":"upload/"}}
    });
    spec["triggers"]["timer"] = json!({"function":"timer","source":{"schedule":{"expression":"rate(1 minute)"}}, "onFailure":"work"});
    spec["outputs"] = json!({"appRole":"worker","exportSecrets":{"DB_PASSWORD":{"secretArn":ARN}}});
    spec
}

#[test]
fn every_resource_and_variant_round_trips_with_rust_defaults() {
    let spec = decode(full());
    let valid = validate(&spec).unwrap();
    let round_trip = parse_toml(&to_toml(&spec)).unwrap();
    let round_trip_valid = validate(&round_trip).unwrap();
    assert_eq!(round_trip_valid, valid);
    assert_eq!(digest(&round_trip_valid), digest(&valid));
    assert_eq!(to_toml(&round_trip), to_toml(&spec));
    assert_eq!(spec.rdb["database"].deletion_policy, DeletionPolicy::Retain);
    assert_eq!(spec.kv["cache"].deletion_policy, DeletionPolicy::Retain);
    assert_eq!(spec.queues["work"].deletion_policy, DeletionPolicy::Delete);
    assert_eq!(
        spec.iam.roles["worker"].deletion_policy,
        DeletionPolicy::Delete
    );
    assert!(spec.queues["work"].fifo);
    let resolved = ResolvedStackSpec::try_from(valid).unwrap();
    assert_eq!(
        resolved.as_spec().rdb["database"]
            .admin_secret
            .secret_arn
            .as_str(),
        ARN
    );
    assert_eq!(
        serde_json::to_value(resolved).unwrap(),
        serde_json::to_value(spec).unwrap()
    );
}

#[test]
fn codec_accepts_exact_limit_and_rejects_excess_without_echoing_input() {
    let prefix = "apiVersion = \"stack.gamja.io/v1alpha1\"\nname = \"shop\"\n#";
    let at_limit = format!("{prefix}{}", " ".repeat(MAX_SPEC_BYTES - prefix.len()));
    assert_eq!(at_limit.len(), MAX_SPEC_BYTES);
    assert!(parse_toml(&at_limit).is_ok());
    let over = format!("{at_limit}x");
    let error = parse_toml(&over).unwrap_err();
    assert_eq!(error.kind, SpecErrorKind::InputTooLarge);
    assert_eq!(error.path, "");
    let bad = parse_toml(&format!(
        "{SHOP}\n[functions.improper]\npassword = \"hunter2\""
    ))
    .unwrap_err();
    assert_eq!(bad.kind, SpecErrorKind::Parse);
    assert!(!bad.to_string().contains("hunter2"));
}

#[test]
fn closed_types_reject_plaintext_and_unknown_nested_fields() {
    for (path, bad) in [
        ("/functions/ingest/password", json!("hunter2")),
        ("/functions/ingest/code/password", json!("hunter2")),
        (
            "/functions/ingest/secrets/DB_PASSWORD/password",
            json!("hunter2"),
        ),
        (
            "/functions/ingest/secrets/DB_PASSWORD/secretKeyRef",
            json!({"name":"s","key":"p"}),
        ),
        ("/tables/orders/partitionKey/unknown", json!("x")),
        ("/triggers/on-order/source/tableStream/unknown", json!("x")),
    ] {
        let mut spec = value();
        let (parent, field) = path.rsplit_once('/').unwrap();
        spec.pointer_mut(parent).unwrap()[field] = bad;
        assert!(serde_json::from_value::<StackSpec>(spec).is_err(), "{path}");
    }
    let mut spec = full();
    spec["rdb"]["database"]["roles"]["user"]["password"] = json!("hunter2");
    assert!(serde_json::from_value::<StackSpec>(spec).is_err());
    let mut spec = value();
    spec["functions"]["ingest"]["secrets"]["DB_PASSWORD"] = json!({"secretArn":"hunter2"});
    assert!(serde_json::from_value::<StackSpec>(spec).is_err());
    assert!(parse_toml(&SHOP.replace("v1alpha1", "v1alpha2")).is_err());
}

#[test]
fn secret_detection_does_not_echo_values_and_escapes_json_pointers() {
    let mut spec = full();
    spec["functions"]["ingest"]["env"] = json!({
        "API_KEY": "x",
        "secret/url~key": "x",
        "PassWd": "x",
        "password": "x",
        "myToken": "x",
        "privateKey": "x",
        "apikey": "x",
        "DB_PASSWORD": "x",
        "ORDINARY": "prefix AKIAABCDEFGHIJKLMNOP trailing",
        "CERT": "-----BEGIN PRIVATE KEY-----",
        "SAFE": "a normal value"
    });
    let found = errors(spec);
    for field in [
        "API_KEY",
        "secret~1url~0key",
        "PassWd",
        "password",
        "myToken",
        "privateKey",
        "apikey",
        "DB_PASSWORD",
        "ORDINARY",
        "CERT",
    ] {
        assert_error(
            &found,
            SpecErrorKind::PlaintextSecret,
            &format!("/functions/ingest/env/{field}"),
        );
    }
    assert_error(
        &found,
        SpecErrorKind::EnvSecretConflict,
        "/functions/ingest/env/DB_PASSWORD",
    );
    assert_eq!(found.len(), 11);
    assert!(!format!("{found:?}").contains("AKIAABCDEFGHIJKLMNOP"));
    assert!(!format!("{found:?}").contains("-----BEGIN"));
}

#[test]
fn kubernetes_refs_parse_but_cannot_cross_engine_boundary() {
    for (path, secret) in [
        (
            "/functions/ingest/secrets/DB_PASSWORD",
            json!({"secretKeyRef":{"name":"db","key":"password"}}),
        ),
        (
            "/rdb/database/adminSecret",
            json!({"secretKeyRef":{"name":"db","key":"admin"}}),
        ),
        (
            "/rdb/database/roles/user/password",
            json!({"secretKeyRef":{"name":"db","key":"password"}}),
        ),
        (
            "/outputs/exportSecrets/DB_PASSWORD",
            json!({"secretKeyRef":{"name":"db","key":"password"}}),
        ),
    ] {
        let mut spec = full();
        *spec.pointer_mut(path).unwrap() = secret;
        let spec = decode(spec);
        let valid = validate(&spec).unwrap();
        let round_trip = parse_toml(&to_toml(&spec)).unwrap();
        assert_eq!(validate(&round_trip).unwrap(), valid);
        let err = ResolvedStackSpec::try_from(valid).unwrap_err();
        assert_eq!(err.kind, SpecErrorKind::UnresolvedSecret);
        assert_eq!(err.path, path);
    }
    let mut spec = full();
    spec["outputs"]["exportSecrets"]["DB_PASSWORD"] = json!({"secretKeyRef":{"name":"", "key":""}});
    let found = errors(spec);
    assert_error(
        &found,
        SpecErrorKind::InvalidSecretRef,
        "/outputs/exportSecrets/DB_PASSWORD/secretKeyRef/name",
    );
    assert_error(
        &found,
        SpecErrorKind::InvalidSecretRef,
        "/outputs/exportSecrets/DB_PASSWORD/secretKeyRef/key",
    );
}

#[test]
fn json_schema_has_no_defaults_and_is_golden() {
    let schema = json_schema();
    fn no_defaults(value: &Value) {
        match value {
            Value::Object(map) => {
                assert!(!map.contains_key("default"));
                map.values().for_each(no_defaults);
            }
            Value::Array(items) => items.iter().for_each(no_defaults),
            _ => {}
        }
    }
    no_defaults(&schema);
    let generated = serde_json::to_string_pretty(&schema).unwrap();
    assert_eq!(
        format!("{generated}\n"),
        include_str!("../fixtures/stack.schema.json")
    );
}

fn graph(spec: &StackSpec) -> stack::engine::ResourceGraph {
    stack::lower::lower(
        &validate(spec).unwrap(),
        &stack::lower::MainTarget {
            region: "us-east-1",
            account: "acme",
        },
    )
    .unwrap()
}

#[test]
fn lowering_scopes_secret_grants_to_managed_roles_and_preserves_code() {
    use stack::engine::{ResourceAddr, ResourceKind::*};
    let mut input = full();
    let other = "arn:gamja:secretsmanager:us-east-1:acme:secret:shop/queue";
    let external = "arn:gamja:iam::acme:role/external";
    input["functions"]["consumer"]["role"] = json!("worker");
    input["functions"]["consumer"]["env"] = json!({"REGION":"us-east-1"});
    input["functions"]["consumer"]["secrets"] =
        json!({"QUEUE":{"secretArn":other},"DB":{"secretArn":ARN}});
    input["functions"]["timer"]["role"] = json!(external);
    input["functions"]["timer"]["secrets"] =
        json!({"CLOCK":{"secretArn":"arn:gamja:secretsmanager:us-east-1:acme:secret:clock"}});
    let graph = graph(&decode(input.clone()));
    let node = |kind, name: &str| graph.node(&ResourceAddr::new(kind, name)).unwrap();
    for name in ["consumer", "timer", "ingest"] {
        let desired = &node(Function, name).desired;
        assert_eq!(desired["code"], input["functions"][name]["code"]);
        assert!(desired.get("secrets").is_none());
    }
    assert_eq!(
        node(Function, "ingest").desired["env"],
        json!({"DB_PASSWORD_SECRET_ARN":ARN})
    );
    assert_eq!(
        node(Function, "consumer").desired["env"],
        json!({"REGION":"us-east-1","DB_SECRET_ARN":ARN,"QUEUE_SECRET_ARN":other})
    );
    let timer = node(Function, "timer");
    assert_eq!(timer.desired["role"], external);
    assert!(timer.deps.is_empty());
    assert!(
        graph
            .node(&ResourceAddr::new(IamRole, "external"))
            .is_none()
    );
    assert!(node(IamRole, "other").desired.get("inlinePolicy").is_none());
    let role = node(IamRole, "worker");
    assert_eq!(
        role.desired["inlinePolicy"],
        json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":[ARN,other]}]})
    );
    assert_eq!(
        role.desired["trust"]["document"],
        json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":"system:serviceaccount:shop:worker"}}}]})
    );
    let policy = node(IamPolicy, "reader");
    assert_eq!(
        policy.desired["Statement"][0]["Resource"],
        json!(["arn:gamja:s3:::assets", "arn:gamja:s3:::assets/*"])
    );
    for (parent, child) in [
        (policy, role),
        (role, node(Function, "consumer")),
        (role, node(Function, "ingest")),
        (node(Bucket, "assets"), node(AutoIndex, "assets")),
    ] {
        assert!(child.deps.contains(&parent.addr));
        let parent_lvl = graph
            .levels()
            .iter()
            .position(|lvl| lvl.contains(&parent.addr));
        let child_lvl = graph
            .levels()
            .iter()
            .position(|lvl| lvl.contains(&child.addr));
        assert!(matches!((parent_lvl, child_lvl), (Some(p), Some(c)) if p < c));
    }
}

#[test]
fn lowering_rejects_conflicting_env_unresolved_secrets_and_ambiguous_subjects() {
    let mut input = full();
    input["functions"]["ingest"]["env"]["DB_PASSWORD_SECRET_ARN"] = json!("collision");
    assert_error(
        &errors(input),
        SpecErrorKind::EnvSecretConflict,
        "/functions/ingest/env/DB_PASSWORD_SECRET_ARN",
    );
    let mut input = full();
    input["functions"]["ingest"]["secrets"]["DB_PASSWORD"] =
        json!({"secretKeyRef":{"name":"db","key":"password"}});
    let validated = validate(&decode(input)).unwrap();
    assert!(
        stack::lower::lower(
            &validated,
            &stack::lower::MainTarget {
                region: "us-east-1",
                account: "acme"
            }
        )
        .is_err()
    );
    let mut input = full();
    input["iam"]["roles"]["worker"]["trust"]["kubernetesServiceAccount"]["namespace"] =
        json!("shop:other");
    assert_error(
        &errors(input),
        SpecErrorKind::InvalidName,
        "/iam/roles/worker/trust",
    );
    let mut input = full();
    input["functions"]["ingest"]["role"] = json!("arn:gamja:iam::acme:policy/foo");
    assert_error(
        &errors(input),
        SpecErrorKind::InvalidName,
        "/functions/ingest/role",
    );
}

#[test]
fn reject_sql_punctuation_in_role_identifiers() {
    for role in ["bad\"name", "app;drop"] {
        let mut spec = full();
        spec["rdb"]["database"]["roles"][role] = json!({});
        assert_error(
            &errors(spec),
            SpecErrorKind::InvalidName,
            &format!("/rdb/database/roles/{role}"),
        );
    }
}

#[test]
fn preview_spec_validates_defaults_ttl_bounds_and_branch_rules() {
    use stack::spec::{
        DEFAULT_PREVIEW_TTL, MAX_PREVIEW_TTL, PreviewDuration, PreviewSpec, validate_preview,
    };
    let stack = decode(value());
    let minimal = PreviewSpec {
        stack: stack.clone(),
        base: None,
        branch: None,
        app_service_account: "web-app".into(),
        ttl: None,
    };
    let valid = validate_preview(&minimal, "pr-42").unwrap();
    assert_eq!(valid.base, "shop");
    assert_eq!(valid.branch.as_str(), "pr-42");
    assert_eq!(valid.app_service_account, "web-app");
    assert_eq!(valid.ttl, DEFAULT_PREVIEW_TTL);

    assert_eq!(
        PreviewDuration::parse("720h").unwrap().as_duration(),
        MAX_PREVIEW_TTL
    );
    assert_eq!(
        PreviewDuration::parse("1h30m").unwrap().as_duration(),
        std::time::Duration::from_secs(5400)
    );
    for bad_ttl in ["", "0s", "721h", "31d", "-1h", "10x", "abc"] {
        assert!(
            PreviewDuration::parse(bad_ttl).is_err(),
            "expected invalid ttl: {bad_ttl}"
        );
    }

    let mut preview = minimal.clone();
    let mut input = value();
    for cluster in ["east", "west"] {
        input["rdb"][cluster] =
            json!({"cluster":cluster,"adminSecret":{"secretArn":ARN},"roles":{"app":{}}});
    }
    preview.stack = decode(input);
    validate_preview(&preview, "pr-1").unwrap();
    for db in preview.stack.rdb.values_mut() {
        db.cluster = None;
    }
    preview.stack.rdb.get_mut("west").unwrap().name = Some("east--pr-1".into());
    let errors = validate_preview(&preview, "pr-1").unwrap_err();
    for path in ["/stack/rdb/east", "/stack/rdb/west/roles/app"] {
        assert_error(&errors, SpecErrorKind::InvalidName, path);
    }
    preview.stack.rdb.clear();
    let functions = &mut preview.stack.functions;
    let mut second = functions["ingest"].clone();
    second.name = Some("ingest--pr-1".into());
    functions.insert("second".into(), second);
    for mode in [OnBranch::Deploy, OnBranch::Skip] {
        preview.stack.functions.get_mut("second").unwrap().on_branch = mode;
        assert_error(
            &validate_preview(&preview, "pr-1").unwrap_err(),
            SpecErrorKind::InvalidName,
            "/stack/functions/ingest",
        );
    }

    let bad_sa = PreviewSpec {
        app_service_account: "Bad_SA".into(),
        ..minimal.clone()
    };
    assert_error(
        &validate_preview(&bad_sa, "pr-42").unwrap_err(),
        SpecErrorKind::InvalidName,
        "/appServiceAccount",
    );

    assert_error(
        &validate_preview(&minimal, "main").unwrap_err(),
        SpecErrorKind::InvalidName,
        "/branch",
    );
    assert_error(
        &validate_preview(&minimal, "bad--branch").unwrap_err(),
        SpecErrorKind::InvalidName,
        "/branch",
    );

    let schema = stack::spec::preview_json_schema();
    assert!(schema["properties"]["stack"].is_object());
    assert!(schema["properties"]["appServiceAccount"].is_object());
    assert!(!schema.to_string().contains("\"default\":"));
}
