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
fn name_boundaries_and_exact_pointers() {
    let mut spec = full();
    spec["name"] = json!(" ");
    spec["codeBucket"] = json!("Upper");
    spec["buckets"]["assets"]["name"] = json!("a".repeat(64));
    spec["queues"]["work"]["name"] = json!("a".repeat(76) + ".fifo");
    spec["tables"]["orders"]["name"] = json!("x");
    spec["functions"]["ingest"]["name"] = json!("invalid.name");
    spec["kv"]["cache"]["name"] = json!("_bad");
    spec["rdb"]["database"]["name"] = json!("bad/name");
    spec["triggers"]["on-order"]["name"] = json!("bad/name");
    spec["iam"]["roles"]["worker"]["name"] = json!("?");
    let found = errors(spec);
    for path in [
        "/name",
        "/codeBucket",
        "/buckets/assets/name",
        "/queues/work/name",
        "/tables/orders/name",
        "/functions/ingest/name",
        "/kv/cache/name",
        "/rdb/database/name",
        "/triggers/on-order/name",
        "/iam/roles/worker/name",
    ] {
        assert_error(&found, SpecErrorKind::InvalidName, path);
    }
    // Name length exactly 80 (including .fifo) is accepted; 81 is not.
    let mut spec = full();
    spec["buckets"]["assets"]["name"] = json!("a".repeat(63));
    spec["queues"]["work"]["name"] = json!("a".repeat(75) + ".fifo");
    assert!(validate(&decode(spec.clone())).is_ok());
    spec["queues"]["work"]["name"] = json!("bad.queue.fifo");
    assert_error(
        &errors(spec),
        SpecErrorKind::InvalidName,
        "/queues/work/name",
    );
    let mut spec = full();
    spec["buckets"]["assets"]["name"] = json!("UPPER");
    spec["queues"]["work"]["name"] = json!("not-fifo");
    let found = errors(spec);
    assert_error(&found, SpecErrorKind::InvalidName, "/buckets/assets/name");
    assert_error(&found, SpecErrorKind::InvalidName, "/queues/work/name");
}

#[test]
fn each_reference_resolves_to_the_expected_kind_and_reports_its_path() {
    let mut spec = full();
    spec["functions"]["ingest"]["role"] = json!("assets"); // bucket exists, role does not
    spec["triggers"]["on-order"]["function"] = json!("orders");
    spec["triggers"]["on-order"]["source"]["tableStream"]["table"] = json!("assets");
    spec["triggers"]["work"]["source"]["sqs"]["queue"] = json!("assets");
    spec["triggers"]["on-object"]["source"]["s3"]["bucket"] = json!("orders");
    spec["triggers"]["timer"]["onFailure"] = json!("assets");
    spec["iam"]["roles"]["worker"]["policies"] = json!(["orders"]);
    spec["iam"]["policies"]["reader"]["Statement"][0]["Resource"] = json!(["ref:bucket.orders"]);
    spec["rdb"]["database"]["roles"]["user"]["memberOf"] = json!(["reader-missing"]);
    spec["outputs"]["appRole"] = json!("orders");
    let found = errors(spec);
    for path in [
        "/functions/ingest/role",
        "/triggers/on-order/function",
        "/triggers/on-order/source/tableStream/table",
        "/triggers/work/source/sqs/queue",
        "/triggers/on-object/source/s3/bucket",
        "/triggers/timer/onFailure",
        "/iam/roles/worker/policies/0",
        "/iam/policies/reader/Statement/0/Resource/0",
        "/rdb/database/roles/user/memberOf/0",
        "/outputs/appRole",
    ] {
        assert_error(&found, SpecErrorKind::UnresolvedReference, path);
    }
    assert_eq!(found.len(), 10);
}

#[test]
fn detects_cycles_including_self_cycles_without_rejecting_shared_dependencies() {
    let mut spec = full();
    // reader -> user -> reader
    spec["rdb"]["database"]["roles"]["reader"]["memberOf"] = json!(["user"]);
    // ingest -> worker -> reader policy -> ingest
    spec["iam"]["policies"]["reader"]["Statement"][0]["Resource"] = json!("ref:function.ingest");
    let found = errors(spec);
    assert_error(
        &found,
        SpecErrorKind::DependencyCycle,
        "/rdb/database/roles/user/memberOf/0",
    );
    assert_error(
        &found,
        SpecErrorKind::DependencyCycle,
        "/iam/policies/reader/Statement/0/Resource",
    );
    let mut spec = full();
    spec["rdb"]["database"]["roles"]["reader"]["memberOf"] = json!(["reader"]);
    assert_error(
        &errors(spec),
        SpecErrorKind::DependencyCycle,
        "/rdb/database/roles/reader/memberOf/0",
    );
    assert!(validate(&decode(full())).is_ok());
}

#[test]
fn resource_count_limit_and_duplicate_trigger() {
    let mut spec = decode(json!({"apiVersion":"stack.gamja.io/v1alpha1", "name":"shop"}));
    let mut bucket = shop().buckets["assets"].clone();
    bucket.auto_index = None;
    for index in 0..MAX_RESOURCES {
        spec.buckets.insert(format!("b-{index}"), bucket.clone());
    }
    assert!(validate(&spec).is_ok());
    spec.buckets.insert("overflow".into(), bucket);
    assert_error(
        &validate(&spec).unwrap_err(),
        SpecErrorKind::TooManyResources,
        "",
    );
    let mut spec = value();
    spec["triggers"]["z-duplicate"] = spec["triggers"]["on-order"].clone();
    assert_error(
        &errors(spec),
        SpecErrorKind::DuplicateTrigger,
        "/triggers/z-duplicate/source",
    );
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
fn table_conversion_uses_canonical_validation_and_round_trips_contract() {
    let spec = shop();
    let table = contracts::table::TableSpec::from(NamedTableSpec(
        "orders".into(),
        spec.tables["orders"].clone(),
    ));
    assert_eq!(table.name, "orders");
    table.validate().unwrap();
    let again = contracts::table::TableSpec::from(NamedTableSpec(
        "ignored".into(),
        TableSpec::from(table.clone()),
    ));
    assert_eq!(again, table);
    use contracts::table::{StreamSpecification, StreamViewType as View};
    for (source, expected) in [
        (None, None),
        (Some(None), None),
        (Some(Some(View::KeysOnly)), Some(StreamViewType::KeysOnly)),
        (Some(Some(View::NewImage)), Some(StreamViewType::NewImage)),
        (Some(Some(View::OldImage)), Some(StreamViewType::OldImage)),
        (
            Some(Some(View::NewAndOldImages)),
            Some(StreamViewType::NewAndOldImages),
        ),
    ] {
        let mut input = table.clone();
        input.stream_specification = source.map(|view_type| StreamSpecification {
            enabled: view_type.is_some(),
            view_type,
            label_ms: 42,
        });
        let mut exported = spec.clone();
        exported.tables.insert("orders".into(), input.into());
        let parsed = parse_toml(&to_toml(&exported)).unwrap();
        assert_eq!(parsed.tables["orders"].stream, expected);
        let create = contracts::table::TableSpec::from(NamedTableSpec(
            "orders".into(),
            parsed.tables["orders"].clone(),
        ));
        assert_eq!(create, table);
    }
    let mut spec = value();
    spec["tables"]["orders"]["vectorIndexes"] = json!([{
        "name":"vec", "vectorAttr":"embedding", "dimension":0,
        "metric":"cosine", "quantization":"float32", "nlist":1
    }]);
    assert_error(&errors(spec), SpecErrorKind::InvalidTable, "/tables/orders");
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

#[test]
fn policy_json_values_and_full_u64_table_contract_round_trip() {
    let mut source = full();
    source["tables"]["orders"]["incarnation"] = json!(u64::MAX);
    source["iam"]["policies"]["reader"]["Statement"][0]["Condition"] =
        json!({"StringEquals": {"key": null}});
    let spec = decode(source);
    let expected = digest(&validate(&spec).unwrap());
    let reparsed = parse_toml(&to_toml(&spec)).unwrap();
    assert_eq!(digest(&validate(&reparsed).unwrap()), expected);

    // A serialized IAM JSON document and an inline object have one canonical digest.
    let mut string_form = serde_json::to_value(spec).unwrap();
    let document = string_form["iam"]["policies"]["reader"].to_string();
    string_form["iam"]["policies"]["reader"] = json!(document);
    assert_eq!(digest(&validate(&decode(string_form)).unwrap()), expected);
}

#[test]
fn duplicate_s3_event_set_ignores_event_order() {
    let mut spec = full();
    spec["triggers"]["on-object"]["source"]["s3"]["events"] =
        json!(["s3:ObjectRemoved:*", "s3:ObjectCreated:*"]);
    spec["triggers"]["z-object"] = spec["triggers"]["on-object"].clone();
    spec["triggers"]["z-object"]["source"]["s3"]["events"] =
        json!(["s3:ObjectCreated:*", "s3:ObjectRemoved:*"]);
    assert_error(
        &errors(spec),
        SpecErrorKind::DuplicateTrigger,
        "/triggers/z-object/source",
    );
}

#[test]
fn duplicate_trigger_rejects_differing_starting_positions_and_physical_aliases() {
    // Same table stream and function with differing startingPosition share one
    // (sourceArn, function) mapping identity and must be rejected.
    let mut spec = value();
    spec["triggers"]["z-trim"] = json!({
        "function": "ingest",
        "source": {
            "tableStream": {
                "table": "orders",
                "startingPosition": "trimHorizon"
            }
        }
    });
    assert_error(
        &errors(spec),
        SpecErrorKind::DuplicateTrigger,
        "/triggers/z-trim/source",
    );

    // Distinct logical aliases resolving to the same physical table and function
    // names also collide on mapping identity.
    let mut spec = value();
    spec["tables"]["orders-alias"] = spec["tables"]["orders"].clone();
    spec["tables"]["orders-alias"]["name"] = json!("orders");
    spec["functions"]["ingest-alias"] = spec["functions"]["ingest"].clone();
    spec["functions"]["ingest-alias"]["name"] = json!("ingest");
    spec["triggers"]["z-alias"] = json!({
        "function": "ingest-alias",
        "source": {
            "tableStream": {
                "table": "orders-alias",
                "startingPosition": "trimHorizon"
            }
        }
    });
    assert_error(
        &errors(spec),
        SpecErrorKind::DuplicateTrigger,
        "/triggers/z-alias/source",
    );

    // Distinct logical SQS queue aliases with the same physical queue name collide.
    let mut spec = full();
    spec["queues"]["work-alias"] = spec["queues"]["work"].clone();
    spec["triggers"]["z-work-alias"] = json!({
        "function": "consumer",
        "source": { "sqs": { "queue": "work-alias" } }
    });
    assert_error(
        &errors(spec),
        SpecErrorKind::DuplicateTrigger,
        "/triggers/z-work-alias/source",
    );
}

#[test]
fn toml_string_policies_preserve_containing_field_pointers() {
    let raw = format!(
        r#"{SHOP}
[buckets.assets]
autoIndex = {{ enabled = true }}
policy = '{{"Statement":{{"Resource":"ref:bucket.missing"}}}}'

[iam.policies]
reader = '{{"Statement":[{{"Resource":"ref:unknown.x"}}]}}'

[iam.policies.inline]
Statement = [{{ Resource = "ref:bucket.missing" }}]

[iam.roles.doc]
trust = {{ document = '{{"Statement":{{"Resource":"ref:bucket.missing"}}}}' }}
"#
    );
    // Replace the original [buckets.assets] header from SHOP to avoid duplicate TOML table.
    let raw = raw.replacen("[buckets.assets]\nautoIndex = { enabled = true }\n", "", 1);
    let parsed = parse_toml(&raw).unwrap();
    let found = validate(&parsed).unwrap_err();
    assert_error(
        &found,
        SpecErrorKind::UnresolvedReference,
        "/buckets/assets/policy",
    );
    assert_error(
        &found,
        SpecErrorKind::UnresolvedReference,
        "/iam/policies/reader",
    );
    assert_error(
        &found,
        SpecErrorKind::UnresolvedReference,
        "/iam/roles/doc/trust/document",
    );
    assert_error(
        &found,
        SpecErrorKind::UnresolvedReference,
        "/iam/policies/inline/Statement/0/Resource",
    );
    assert_eq!(found.len(), 4);
}

#[test]
fn malformed_or_wrong_kind_policy_refs_are_reported_at_existing_json_pointers() {
    let mut spec = full();
    spec["iam"]["policies"]["reader"] = json!(r#"{"Statement":{"Resource":"ref:unknown.x"}}"#);
    assert_error(
        &errors(spec),
        SpecErrorKind::UnresolvedReference,
        "/iam/policies/reader",
    );
    let mut spec = full();
    spec["iam"]["policies"]["reader"] = json!("not JSON");
    assert_error(
        &errors(spec),
        SpecErrorKind::InvalidPolicy,
        "/iam/policies/reader",
    );
    let mut spec = full();
    spec["iam"]["policies"]["reader"] = json!({"Statement":{"Resource":"ref:bucket"}});
    assert_error(
        &errors(spec),
        SpecErrorKind::UnresolvedReference,
        "/iam/policies/reader/Statement/Resource",
    );
}

#[test]
fn limit_counts_nested_lowerable_resources_and_bounds_canonical_export() {
    let mut spec = decode(json!({"apiVersion":"stack.gamja.io/v1alpha1", "name":"shop"}));
    let mut bucket = shop().buckets["assets"].clone();
    bucket.policy = Some(PolicyDocument::Object(json!({"Statement":[]})));
    for index in 0..(MAX_RESOURCES / 3) {
        spec.buckets.insert(format!("b-{index}"), bucket.clone());
    }
    // 166 buckets with a policy + auto index = 498 independent resources.
    assert!(validate(&spec).is_ok());
    spec.buckets.insert("overflow".into(), bucket);
    assert_error(
        &validate(&spec).unwrap_err(),
        SpecErrorKind::TooManyResources,
        "",
    );
    let mut spec = shop();
    spec.functions
        .get_mut("ingest")
        .unwrap()
        .env
        .insert("DATA".into(), "x".repeat(MAX_SPEC_BYTES));
    assert_error(
        &validate(&spec).unwrap_err(),
        SpecErrorKind::InputTooLarge,
        "",
    );
}

#[test]
fn logical_names_support_the_full_kind_specific_physical_bounds() {
    let mut spec = full();
    let table = spec["tables"]
        .as_object_mut()
        .unwrap()
        .remove("orders")
        .unwrap();
    let name = "t".repeat(contracts::table::MAX_TABLE_NAME_BYTES);
    spec["tables"][&name] = table;
    spec["triggers"]["on-order"]["source"]["tableStream"]["table"] = json!(name);
    let policy = spec["iam"]["policies"]
        .as_object_mut()
        .unwrap()
        .remove("reader")
        .unwrap();
    spec["iam"]["policies"]["reader@shop"] = policy;
    spec["iam"]["roles"]["worker"]["policies"] = json!(["reader@shop"]);
    assert!(validate(&decode(spec)).is_ok());
}

#[test]
fn typed_export_accepts_exact_pretty_bytes_and_bounds_scratch() {
    for mut spec in [shop(), decode(full())] {
        spec.functions
            .get_mut("ingest")
            .unwrap()
            .env
            .insert("DATA".into(), "α\n'\"".into());
        let padding = MAX_SPEC_BYTES - to_toml(&spec).len();
        spec.functions
            .get_mut("ingest")
            .unwrap()
            .env
            .get_mut("DATA")
            .unwrap()
            .push_str(&"x".repeat(padding));
        assert_eq!(to_toml(&spec).len(), MAX_SPEC_BYTES);
        validate(&spec).unwrap();
        spec.functions
            .get_mut("ingest")
            .unwrap()
            .env
            .get_mut("DATA")
            .unwrap()
            .push('x');
        let stats = allocation_counter::measure(|| {
            assert_error(
                &validate(&spec).unwrap_err(),
                SpecErrorKind::InputTooLarge,
                "",
            );
        });
        assert!(stats.bytes_max < MAX_SPEC_BYTES as u64 / 4, "{stats:?}");
    }
}

#[test]
fn nested_database_roles_preflight_before_export() {
    let mut spec = decode(full());
    let roles = &mut spec.rdb.get_mut("database").unwrap().roles;
    let role = roles.values().next().unwrap().clone();
    for i in 0..MAX_RESOURCES {
        roles.insert(format!("role{i}"), role.clone());
    }
    let errors = validate(&spec).unwrap_err();
    assert_eq!(errors.len(), 1);
    assert_error(&errors, SpecErrorKind::TooManyResources, "");
}

#[test]
fn equivalent_policy_errors_follow_the_input_representation() {
    let document = json!({"Statement":[{"Resource":"ref:bucket.missing"}]});
    for (input, suffix) in [
        (document.clone(), "/Statement/0/Resource"),
        (json!(document.to_string()), ""),
    ] {
        let mut spec = value();
        spec["buckets"]["assets"]["policy"] = input;
        assert_error(
            &errors(spec),
            SpecErrorKind::UnresolvedReference,
            &format!("/buckets/assets/policy{suffix}"),
        );
    }
}

#[test]
fn oversized_policy_strings_and_keys_are_rejected_before_copying() {
    let payload = "x".repeat(8 * MAX_SPEC_BYTES);
    for policy in [
        PolicyDocument::JsonString(format!(r#"{{"data":"{payload}"}}"#)),
        PolicyDocument::JsonString(format!(
            r#"{{"data":"{}"}}"#,
            r"\uAC00".repeat(MAX_SPEC_BYTES / 2)
        )),
        PolicyDocument::Object(json!({(payload): true})),
    ] {
        let mut spec = shop();
        spec.buckets.get_mut("assets").unwrap().policy = Some(policy);
        let stats = allocation_counter::measure(|| {
            assert_error(
                &validate(&spec).unwrap_err(),
                SpecErrorKind::InputTooLarge,
                "",
            );
        });
        assert!(stats.bytes_total < MAX_SPEC_BYTES as u64 / 4, "{stats:?}");
    }
}

#[test]
fn policy_budget_counts_normalized_json_and_preserves_string_whitespace() {
    let mut spec = shop();
    let padding = " ".repeat(MAX_SPEC_BYTES);
    spec.buckets.get_mut("assets").unwrap().policy = Some(PolicyDocument::JsonString(format!(
        r#"{{{padding}"data":{padding}"a \" b\u0020c"}}"#
    )));
    let validated = validate(&spec).unwrap();
    spec.buckets.get_mut("assets").unwrap().policy =
        Some(PolicyDocument::Object(json!({"data": "a \" b c"})));
    assert_eq!(digest(&validated), digest(&validate(&spec).unwrap()));
}

#[test]
fn zip_digest_ignores_file_metadata_and_discovery_order() {
    use stack::package::pack;
    use std::{
        io::{Read, Seek, Write},
        time::{Duration, UNIX_EPOCH},
    };
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(b"import './lib/helper.js';").unwrap();
    let helper = ("lib/helper.js", b"export default 42;".as_slice());
    for (i, seconds) in [1_000_000_000, 1_700_000_000].into_iter().enumerate() {
        let modified = UNIX_EPOCH + Duration::from_secs(seconds);
        file.set_modified(modified).unwrap();
        assert_eq!(file.metadata().unwrap().modified().unwrap(), modified);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode([0o600, 0o755][i]))
                .unwrap();
        }
        file.rewind().unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        let mut files = [helper, ("index.js", bytes.as_slice())];
        files.rotate_left(i);
        assert_eq!(
            pack(files).unwrap().sha256,
            "efdeef920ff48c9d10b7b2f359caafe53145532dd33562f41018839a12c290ed"
        );
    }
}

#[test]
fn package_paths_cannot_shadow_directories() {
    let files = ["lib/index.js", "lib.js", "lib"].map(|name| (name, b"".as_slice()));
    assert!(stack::package::pack(files).is_err());
    assert!(stack::package::pack(files.into_iter().rev()).is_err());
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
        assert!(graph.level_of(&parent.addr).unwrap() < graph.level_of(&child.addr).unwrap());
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
fn auto_index_preserves_omission_false_and_bucket_contract_limits() {
    use stack::engine::{ResourceAddr, ResourceKind};
    let addr = ResourceAddr::new(ResourceKind::AutoIndex, "assets");
    let mut input = value();
    input["buckets"]["assets"] = json!({});
    assert!(graph(&decode(input.clone())).node(&addr).is_none());
    for options in [
        json!({"enabled":false}),
        json!({"enabled":true,"providerId":"local","includePrefixes":["docs/"],"includeSuffixes":[],"maxObjectBytes":268435456}),
    ] {
        input["buckets"]["assets"]["autoIndex"] = options.clone();
        let spec = decode(input.clone());
        assert_eq!(parse_toml(&to_toml(&spec)).unwrap(), spec);
        assert_eq!(
            serde_json::to_value(&spec).unwrap()["buckets"]["assets"]["autoIndex"],
            options
        );
        let graph = graph(&spec);
        let node = graph.node(&addr).unwrap();
        assert_eq!(node.desired, options);
        assert_eq!(node.deletion, stack::engine::DeletionPolicy::Delete);
        assert!(
            graph
                .node(&ResourceAddr::new(ResourceKind::Bucket, "assets"))
                .unwrap()
                .desired
                .get("autoIndex")
                .is_none()
        );
    }
    for invalid in [
        json!({"providerId":""}),
        json!({"includePrefixes":vec!["a";65]}),
        json!({"includeSuffixes":[""]}),
        json!({"maxObjectBytes":0}),
        json!({"maxObjectBytes":268435457}),
    ] {
        input["buckets"]["assets"]["autoIndex"] = invalid;
        assert_error(
            &errors(input.clone()),
            SpecErrorKind::InvalidAutoIndex,
            "/buckets/assets/autoIndex",
        );
    }
}

#[test]
fn role_outputs_preserve_component_boundaries_and_lengths() {
    use stack::{lower::MainTarget, outputs::Outputs};
    let mut input = value();
    let alias = "d".repeat(255);
    let role = "r".repeat(128);
    input["rdb"] = json!({
        "a.b": {"adminSecret": {"secretArn": ARN}, "roles": {"c": {}}},
        "a": {"adminSecret": {"secretArn": ARN}, "roles": {
            "b.c": {}, "b_c": {}, "bx2ec": {}, "B.c": {}
        }},
        (&alias): {"name": "short", "adminSecret": {"secretArn": ARN}, "roles": {(&role): {}}}
    });
    let target = MainTarget {
        region: "us-east-1",
        account: "acme",
    };
    let stack = validate(&decode(input)).unwrap();
    let graph = stack::lower::lower(&stack, &target).unwrap();
    let env = Outputs::for_target(&stack, &graph, &target, "https://edge", target.region);
    let longest = format!("{}_{}", "D".repeat(255), "R".repeat(128));
    for (suffix, logical) in [
        ("Ax2EB_C", "a.b:c"),
        ("A_Bx2EC", "a:b.c"),
        ("A_Bx5FC", "a:b_c"),
        ("A_BX2EC", "a:bx2ec"),
        ("A_x42x2EC", "a:B.c"),
        (&longest, &format!("{alias}:{role}")),
    ] {
        let key = format!("GAMJA_RDBROLE_{suffix}");
        let (_, name) = logical.split_once(':').unwrap();
        assert_eq!(env[&key], name);
        assert!(env[&format!("{key}_ARN")].ends_with(name));
    }
}

#[test]
fn main_outputs_follow_lowered_names_and_reject_env_collisions() {
    use stack::{lower::MainTarget, outputs::Outputs};
    let target = MainTarget {
        region: "us-east-1",
        account: "acme",
    };
    let spec = decode(full());
    let stack = validate(&spec).unwrap();
    let graph = stack::lower::lower(&stack, &target).unwrap();
    let env = Outputs::for_target(&stack, &graph, &target, "https://edge", target.region);
    assert_eq!(env["GAMJA_ENDPOINT"], "https://edge");
    assert_eq!(env["AWS_REGION"], target.region);
    assert_eq!(env["GAMJA_STACK"], "shop");
    assert_eq!(env["GAMJA_TARGET"], "main");
    assert_eq!(env["GAMJA_QUEUE_WORK"], "some-queue.fifo");
    assert_eq!(
        env["GAMJA_QUEUE_WORK_ARN"],
        "arn:gamja:sqs:us-east-1:acme:some-queue.fifo"
    );
    assert_eq!(env["AWS_ROLE_ARN"], "arn:gamja:iam::acme:role/worker");
    assert_eq!(env["AWS_ROLE_ARN"], env["GAMJA_IAMROLE_WORKER_ARN"]);
    assert!(env.contains_key("GAMJA_TRIGGER_ON_ORDER"));
    assert!(env.contains_key("GAMJA_RDBROLE_DATABASE_USER"));
    assert!(!env.contains_key("DB_PASSWORD"));
    assert!(!env.values().any(|value| value == ARN));
    for names in [["a-b", "a_b"], ["orders", "orders-arn"], ["one", "ONE"]] {
        let mut input = value();
        for name in names {
            input["queues"][name] = json!({});
        }
        assert!(
            errors(input)
                .iter()
                .any(|e| e.kind == SpecErrorKind::InvalidName
                    && e.message.contains("duplicate output key"))
        );
    }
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
