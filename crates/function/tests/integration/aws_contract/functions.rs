use super::support::*;
use function::ports::RuntimePolicyConfig;
use http::Method;
use serde_json::{Value, json};

#[tokio::test]
async fn create_and_get_round_trip_the_full_configuration() {
    let h = Harness::new();
    let mut body = create_body("fn", "v1");
    for (key, value) in [
        ("Description", json!("demo")),
        ("Timeout", json!(10)),
        ("MemorySize", json!(256)),
        ("Environment", json!({"Variables": {"STAGE": "dev"}})),
        ("Architectures", json!(["arm64"])),
        ("PackageType", json!("Zip")),
        ("Tags", json!({"team": "core"})),
    ] {
        body[key] = value;
    }
    let created = h.call(Method::POST, FUNCTIONS, body, 201).await;
    let modified = created["LastModified"].as_str().unwrap();
    assert_eq!(modified.len(), "2026-12-08T03:39:38.123+0000".len());
    assert!(modified.ends_with("+0000") && modified.as_bytes()[19] == b'.');
    assert_eq!(
        created,
        json!({
            "FunctionName": "fn",
            "FunctionArn": "arn:aws:lambda:us-east-1:acme:function:fn",
            "Runtime": "nodejs22.x",
            "Role": ROLE,
            "Handler": "index.handler",
            "CodeSize": bundle("v1").len(),
            "Description": "demo",
            "Timeout": 10,
            "MemorySize": 256,
            "LastModified": modified,
            "CodeSha256": sha("v1"),
            "Version": "$LATEST",
            "Environment": {"Variables": {"STAGE": "dev"}},
            "RevisionId": created["RevisionId"],
            "State": "Active",
            "LastUpdateStatus": "Successful",
            "PackageType": "Zip",
            "Architectures": ["arm64"],
        })
    );
    assert_eq!(
        h.get(&format!("{FUNCTIONS}/fn/configuration")).await,
        created
    );
    assert_eq!(
        h.get(&format!("{FUNCTIONS}/fn")).await,
        json!({
            "Configuration": created,
            "Code": {"RepositoryType": "S3"},
            "Tags": {"team": "core"},
        })
    );
    h.assert_exact_blob_ownership().await;
}

#[tokio::test]
async fn create_applies_defaults_and_publishes_on_request() {
    let h = Harness::new();
    let created = h.create("plain").await;
    assert_eq!(
        (&created["Timeout"], &created["MemorySize"]),
        (&json!(3), &json!(128))
    );
    assert_eq!(created["Architectures"], json!(["x86_64"]));
    assert!(created.get("Environment").is_none());

    let mut body = create_body("pub", "v1");
    body["Publish"] = json!(true);
    let published = h.call(Method::POST, FUNCTIONS, body, 201).await;
    assert_eq!(published["Version"], "1");
    assert_eq!(
        published["FunctionArn"],
        "arn:aws:lambda:us-east-1:acme:function:pub:1"
    );
    h.assert_exact_blob_ownership().await;
}

#[tokio::test]
async fn list_functions_paginates_within_the_namespace() {
    let h = Harness::new();
    for name in ["c", "a", "b"] {
        h.create(name).await;
    }
    let names = |page: &Value| -> Vec<String> {
        let functions = page["Functions"].as_array().unwrap();
        functions
            .iter()
            .map(|f| f["FunctionName"].as_str().unwrap().to_owned())
            .collect()
    };
    let first = h.get(&format!("{FUNCTIONS}?MaxItems=2")).await;
    assert_eq!(names(&first), ["a", "b"]);
    let marker = first["NextMarker"].as_str().unwrap();
    let second = h
        .get(&format!("{FUNCTIONS}?MaxItems=2&Marker={marker}"))
        .await;
    assert_eq!(names(&second), ["c"]);
    assert!(second.get("NextMarker").is_none());

    let exact = h.get(&format!("{FUNCTIONS}?MaxItems=3")).await;
    assert!(exact.get("NextMarker").is_none());
    for query in [
        "MaxItems=0",
        "MaxItems=10001",
        "MaxItems=x",
        "Marker=a.b",
        "FunctionVersion=ALL",
    ] {
        let req = request(Method::GET, &format!("{FUNCTIONS}?{query}"), Value::Null);
        h.expect_error(req, 400, "InvalidParameterValueException")
            .await;
    }
}

#[tokio::test]
async fn update_code_compares_revisions_and_replaces_the_bundle() {
    let h = Harness::new();
    let created = h.create("fn").await;
    let uri = format!("{FUNCTIONS}/fn/code");
    let body = json!({"ZipFile": zip("v2"), "RevisionId": created["RevisionId"]});
    let updated = h.call(Method::PUT, &uri, body.clone(), 200).await;
    assert_eq!(updated["CodeSha256"], sha("v2"));
    assert_ne!(updated["RevisionId"], created["RevisionId"]);
    h.assert_exact_blob_ownership().await;

    h.expect_error(
        request(Method::PUT, &uri, body),
        412,
        "PreconditionFailedException",
    )
    .await;
    let current = h.get(&format!("{FUNCTIONS}/fn/configuration")).await;
    assert_eq!(current, updated);
    h.assert_exact_blob_ownership().await;

    let body = json!({"ZipFile": zip("v3"), "Publish": true});
    let published = h.call(Method::PUT, &uri, body, 200).await;
    assert_eq!(
        (&published["Version"], &published["CodeSha256"]),
        (&json!("1"), &json!(sha("v3")))
    );
    h.assert_exact_blob_ownership().await;
}

#[tokio::test]
async fn update_configuration_merges_fields_and_compares_revisions() {
    let h = Harness::new();
    let created = h.create("fn").await;
    let uri = format!("{FUNCTIONS}/fn/configuration");
    let body = json!({
        "Handler": "src/app.api.main",
        "Timeout": 20,
        "Environment": {"Variables": {"A1": "x"}},
        "RevisionId": created["RevisionId"],
    });
    let updated = h.call(Method::PUT, &uri, body.clone(), 200).await;
    assert_eq!(updated["Handler"], "src/app.api.main");
    assert_eq!(updated["Timeout"], 20);
    for unchanged in [
        "Runtime",
        "Role",
        "MemorySize",
        "CodeSha256",
        "Architectures",
    ] {
        assert_eq!(updated[unchanged], created[unchanged], "{unchanged}");
    }
    h.expect_error(
        request(Method::PUT, &uri, body),
        412,
        "PreconditionFailedException",
    )
    .await;
    let body = json!({"Environment": {}, "Runtime": "v8"});
    let cleared = h.call(Method::PUT, &uri, body, 200).await;
    assert!(cleared.get("Environment").is_none());
    assert_eq!(
        (&cleared["Runtime"], &cleared["Timeout"]),
        (&json!("v8"), &json!(20))
    );
    h.assert_exact_blob_ownership().await;
}

#[tokio::test]
async fn publish_version_freezes_code_and_skips_unchanged_functions() {
    let h = Harness::new();
    let created = h.create("fn").await;
    let uri = format!("{FUNCTIONS}/fn/versions");

    let wrong_sha = json!({"CodeSha256": sha("other")});
    h.expect_error(
        request(Method::POST, &uri, wrong_sha),
        400,
        "InvalidParameterValueException",
    )
    .await;
    let stale = json!({"RevisionId": "stale"});
    h.expect_error(
        request(Method::POST, &uri, stale),
        412,
        "PreconditionFailedException",
    )
    .await;

    let body = json!({
        "CodeSha256": sha("v1"),
        "RevisionId": created["RevisionId"],
        "Description": "first",
    });
    let first = h.call(Method::POST, &uri, body, 201).await;
    assert_eq!(
        (&first["Version"], &first["Description"]),
        (&json!("1"), &json!("first"))
    );
    assert_eq!(h.call(Method::POST, &uri, Value::Null, 201).await, first);

    // A tag change is not a new revision; a configuration change is.
    h.call(
        Method::POST,
        "/2017-03-31/tags/arn:aws:lambda:us-east-1:acme:function:fn",
        json!({"Tags": {"a": "1"}}),
        204,
    )
    .await;
    assert_eq!(h.call(Method::POST, &uri, Value::Null, 201).await, first);
    let code = json!({"ZipFile": zip("v2")});
    h.call(Method::PUT, &format!("{FUNCTIONS}/fn/code"), code, 200)
        .await;
    let second = h.call(Method::POST, &uri, Value::Null, 201).await;
    assert_eq!(
        (&second["Version"], &second["CodeSha256"]),
        (&json!("2"), &json!(sha("v2")))
    );
    assert_eq!(
        h.get(&format!("{FUNCTIONS}/fn/configuration?Qualifier=1"))
            .await,
        first
    );
    h.assert_exact_blob_ownership().await;
}

#[tokio::test]
async fn list_versions_starts_with_latest_and_orders_numerically() {
    let h = Harness::new();
    h.create("fn").await;
    let config = format!("{FUNCTIONS}/fn/configuration");
    let uri = format!("{FUNCTIONS}/fn/versions");
    for n in 1..=11 {
        h.call(Method::PUT, &config, json!({"Timeout": n}), 200)
            .await;
        h.call(Method::POST, &uri, Value::Null, 201).await;
    }
    for max_items in [1, 2, 5, 50] {
        let mut seen = Vec::new();
        let mut marker = String::new();
        loop {
            let page = h.get(&format!("{uri}?MaxItems={max_items}{marker}")).await;
            let versions = page["Versions"].as_array().unwrap();
            assert!(!versions.is_empty() && versions.len() <= max_items);
            for version in versions {
                let number = version["Version"].as_str().unwrap().to_owned();
                assert!(
                    version["FunctionArn"]
                        .as_str()
                        .unwrap()
                        .ends_with(&format!(":{number}"))
                );
                seen.push(number);
            }
            match page["NextMarker"].as_str() {
                Some(next) => marker = format!("&Marker={}", next.replace('$', "%24")),
                None => break,
            }
        }
        let expected: Vec<String> = std::iter::once("$LATEST".to_owned())
            .chain((1..=11).map(|n: u32| n.to_string()))
            .collect();
        assert_eq!(seen, expected, "MaxItems={max_items}");
    }
}

#[tokio::test]
async fn delete_leaves_zero_residual() {
    let h = Harness::new();
    h.create("keep").await;
    h.create("fn").await;
    let versions = format!("{FUNCTIONS}/fn/versions");
    for tag in ["v2", "v3"] {
        let body = json!({"ZipFile": zip(tag), "Publish": true});
        h.call(Method::PUT, &format!("{FUNCTIONS}/fn/code"), body, 200)
            .await;
    }
    let alias = json!({"Name": "prod", "FunctionVersion": "2"});
    h.call(Method::POST, &format!("{FUNCTIONS}/fn/aliases"), alias, 201)
        .await;
    assert_eq!(h.bundles.len(), 4);

    let delete = |qualifier: &str| {
        let uri = format!("{FUNCTIONS}/fn?Qualifier={qualifier}");
        request(Method::DELETE, &uri, Value::Null)
    };
    h.expect_error(delete("2"), 409, "ResourceConflictException")
        .await;
    h.expect_error(delete("9"), 404, "ResourceNotFoundException")
        .await;
    h.expect_error(delete("%24LATEST"), 400, "InvalidParameterValueException")
        .await;
    h.expect_error(delete("prod"), 400, "InvalidParameterValueException")
        .await;
    assert_eq!(h.send(delete("1")).await.status, 204);
    h.assert_exact_blob_ownership().await;
    assert_eq!(h.bundles.len(), 3);

    // Deleted version numbers are not reused.
    let body = json!({"Timeout": 9});
    h.call(
        Method::PUT,
        &format!("{FUNCTIONS}/fn/configuration"),
        body,
        200,
    )
    .await;
    assert_eq!(
        h.call(Method::POST, &versions, Value::Null, 201).await["Version"],
        "3"
    );

    let uri = format!("{FUNCTIONS}/fn");
    h.call(Method::DELETE, &uri, Value::Null, 204).await;
    h.assert_exact_blob_ownership().await;
    {
        use contracts::table::{
            PlatformTableClient, TablePort,
            platform_specs::{function_aliases_spec, function_versions_spec},
        };
        assert_eq!(h.all_functions().await.len(), 1);
        let client = PlatformTableClient::from_unified(h.metadata.table.clone());
        let ver_tid = client.ensure_table(&function_versions_spec()).unwrap();
        let alias_tid = client.ensure_table(&function_aliases_spec()).unwrap();
        assert_eq!(
            h.metadata.table.table_metrics(ver_tid).unwrap().item_count,
            0
        );
        assert_eq!(
            h.metadata
                .table
                .table_metrics(alias_tid)
                .unwrap()
                .item_count,
            0
        );
        let blobs = h.bundles.keys();
        assert!(blobs.len() == 1 && blobs.iter().all(|k| k.starts_with("code/acme/keep/")));
    }
    h.expect_error(
        request(Method::DELETE, &uri, Value::Null),
        404,
        "ResourceNotFoundException",
    )
    .await;
    h.create("fn").await;
}

#[tokio::test]
async fn invalid_creates_are_rejected_without_side_effects() {
    let h = Harness::new();
    let too_many_tags: serde_json::Map<_, _> =
        (0..51).map(|i| (format!("k{i}"), json!("v"))).collect();
    for (field, value) in [
        ("FunctionName", json!("bad name")),
        ("FunctionName", json!("a".repeat(65))),
        ("FunctionName", json!("fn:1")),
        ("FunctionName", Value::Null),
        ("Role", Value::Null),
        ("Runtime", json!("python3.12")),
        ("Runtime", Value::Null),
        ("Handler", json!("handler")),
        ("Handler", json!("../index.handler")),
        ("Handler", json!("/index.handler")),
        ("Handler", json!("index.")),
        ("Handler", Value::Null),
        ("Timeout", json!(0)),
        ("Timeout", json!(61)),
        ("Timeout", json!(-1)),
        ("MemorySize", json!(127)),
        ("MemorySize", json!(257)),
        ("Description", json!("d".repeat(257))),
        ("Environment", json!({"Variables": {"AWS_REGION": "x"}})),
        ("Environment", json!({"Variables": {"1A": "x"}})),
        (
            "Environment",
            json!({"Variables": {"BIG": "x".repeat(4096)}}),
        ),
        ("Architectures", json!(["arm64", "x86_64"])),
        ("PackageType", json!("Image")),
        ("Tags", json!({"aws:reserved": "x"})),
        ("Tags", Value::Object(too_many_tags)),
        ("Code", json!({"S3Bucket": "b", "S3Key": "k"})),
        ("Code", json!({"ZipFile": "not base64!"})),
        ("Code", json!({"ZipFile": "bm90IGEgemlw"})),
        ("Code", Value::Null),
        ("VpcConfig", json!({"SubnetIds": ["s"]})),
    ] {
        let mut body = create_body("fn", "v1");
        body[field] = value;
        let req = request(Method::POST, FUNCTIONS, body);
        h.expect_error(req, 400, "InvalidParameterValueException")
            .await;
    }
    let malformed = raw_request(Method::POST, FUNCTIONS, "{");
    h.expect_error(malformed, 400, "InvalidParameterValueException")
        .await;
    assert!(h.all_functions().await.is_empty());
    assert!(h.bundles.is_empty());
}

#[tokio::test]
async fn duplicate_missing_and_oversized_requests_use_aws_errors() {
    let h = Harness::new();
    h.create("fn").await;
    let duplicate = request(Method::POST, FUNCTIONS, create_body("fn", "v2"));
    h.expect_error(duplicate, 409, "ResourceConflictException")
        .await;
    h.assert_exact_blob_ownership().await;

    for (method, path, body) in [
        (Method::GET, "/none", Value::Null),
        (Method::GET, "/none/configuration", Value::Null),
        (Method::GET, "/fn?Qualifier=1", Value::Null),
        (Method::GET, "/fn?Qualifier=prod", Value::Null),
        (Method::PUT, "/none/code", json!({"ZipFile": zip("v1")})),
        (Method::PUT, "/none/configuration", json!({"Timeout": 5})),
        (Method::POST, "/none/versions", Value::Null),
        (Method::GET, "/none/versions", Value::Null),
        (Method::GET, "/none/aliases", Value::Null),
        (Method::POST, "/none/invocations", Value::Null),
    ] {
        let req = request(method, &format!("{FUNCTIONS}{path}"), body);
        h.expect_error(req, 404, "ResourceNotFoundException").await;
    }
    h.assert_exact_blob_ownership().await;

    let mut oversized_zip = create_body("big", "v1");
    oversized_zip["Code"]["ZipFile"] =
        json!("A".repeat((50 * 1024 * 1024_usize).div_ceil(3) * 4 + 4));
    let req = request(Method::POST, FUNCTIONS, oversized_zip);
    h.expect_error(req, 413, "RequestTooLargeException").await;

    let small = Harness::with_policy(RuntimePolicyConfig {
        max_body_bytes: 4096,
        ..RuntimePolicyConfig::default()
    });
    let req = request(
        Method::POST,
        FUNCTIONS,
        create_body("big", &"x".repeat(4096)),
    );
    small
        .expect_error(req, 413, "RequestTooLargeException")
        .await;
}
