use super::support::*;
use http::Method;
use serde_json::{Value, json};

const TAGS: &str = "/2017-03-31/tags/arn:aws:lambda:us-east-1:acme:function:fn";

async fn with_two_versions() -> Harness {
    let h = Harness::new();
    h.create("fn").await;
    for tag in ["v1", "v2"] {
        let body = json!({"ZipFile": zip(tag), "Publish": true});
        h.call(Method::PUT, &format!("{FUNCTIONS}/fn/code"), body, 200)
            .await;
    }
    h
}

#[tokio::test]
async fn alias_crud_round_trips() {
    let h = with_two_versions().await;
    let aliases = format!("{FUNCTIONS}/fn/aliases");
    let prod = format!("{aliases}/prod");
    // Terraform always sends an empty RoutingConfig.
    let body =
        json!({"Name": "prod", "FunctionVersion": "1", "Description": "live", "RoutingConfig": {}});
    let created = h.call(Method::POST, &aliases, body.clone(), 201).await;
    assert_eq!(
        created,
        json!({
            "AliasArn": "arn:aws:lambda:us-east-1:acme:function:fn:prod",
            "Name": "prod",
            "FunctionVersion": "1",
            "Description": "live",
            "RevisionId": created["RevisionId"],
        })
    );
    assert_eq!(h.get(&prod).await, created);
    h.expect_error(
        request(Method::POST, &aliases, body),
        409,
        "ResourceConflictException",
    )
    .await;

    let body = json!({"FunctionVersion": "2", "RevisionId": created["RevisionId"]});
    let updated = h.call(Method::PUT, &prod, body.clone(), 200).await;
    assert_eq!(
        (&updated["FunctionVersion"], &updated["Description"]),
        (&json!("2"), &json!("live"))
    );
    h.expect_error(
        request(Method::PUT, &prod, body),
        412,
        "PreconditionFailedException",
    )
    .await;

    let via_alias = h
        .get(&format!("{FUNCTIONS}/fn/configuration?Qualifier=prod"))
        .await;
    assert_eq!(via_alias["Version"], "2");
    assert_eq!(
        via_alias["FunctionArn"],
        "arn:aws:lambda:us-east-1:acme:function:fn:prod"
    );

    for _ in 0..2 {
        h.call(Method::DELETE, &prod, Value::Null, 204).await;
    }
    h.expect_error(
        request(Method::GET, &prod, Value::Null),
        404,
        "ResourceNotFoundException",
    )
    .await;
}

#[tokio::test]
async fn alias_listing_paginates_and_filters_by_version() {
    let h = with_two_versions().await;
    let aliases = format!("{FUNCTIONS}/fn/aliases");
    for (name, version) in [("a", "1"), ("b", "2"), ("c", "1"), ("d", "$LATEST")] {
        let body = json!({"Name": name, "FunctionVersion": version});
        h.call(Method::POST, &aliases, body, 201).await;
    }
    let names = |page: &Value| -> String {
        let aliases = page["Aliases"].as_array().unwrap();
        aliases
            .iter()
            .map(|a| a["Name"].as_str().unwrap())
            .collect()
    };
    let first = h.get(&format!("{aliases}?MaxItems=3")).await;
    assert_eq!(
        (names(&first).as_str(), &first["NextMarker"]),
        ("abc", &json!("c"))
    );
    let second = h.get(&format!("{aliases}?MaxItems=3&Marker=c")).await;
    assert_eq!(names(&second), "d");
    assert!(second.get("NextMarker").is_none());
    assert_eq!(
        names(&h.get(&format!("{aliases}?FunctionVersion=1")).await),
        "ac"
    );
    assert_eq!(
        names(&h.get(&format!("{aliases}?FunctionVersion=%24LATEST")).await),
        "d"
    );
}

#[tokio::test]
async fn invalid_aliases_are_rejected() {
    let h = with_two_versions().await;
    let aliases = format!("{FUNCTIONS}/fn/aliases");
    for body in [
        json!({"Name": "123", "FunctionVersion": "1"}),
        json!({"Name": "a b", "FunctionVersion": "1"}),
        json!({"FunctionVersion": "1"}),
        json!({"Name": "prod"}),
        json!({"Name": "prod", "FunctionVersion": "other-alias"}),
        json!({"Name": "prod", "FunctionVersion": "+1"}),
        json!({"Name": "prod", "FunctionVersion": "1",
               "RoutingConfig": {"AdditionalVersionWeights": {"2": 0.5}}}),
    ] {
        let req = request(Method::POST, &aliases, body);
        h.expect_error(req, 400, "InvalidParameterValueException")
            .await;
    }
    let dangling = json!({"Name": "prod", "FunctionVersion": "9"});
    h.expect_error(
        request(Method::POST, &aliases, dangling),
        404,
        "ResourceNotFoundException",
    )
    .await;
}

#[tokio::test]
async fn tags_crud_round_trips_without_changing_the_revision() {
    let h = Harness::new();
    let created = h.create("fn").await;
    h.call(
        Method::POST,
        TAGS,
        json!({"Tags": {"a": "1", "b c": "2"}}),
        204,
    )
    .await;
    h.call(
        Method::POST,
        TAGS,
        json!({"Tags": {"a": "3", "d": ""}}),
        204,
    )
    .await;
    assert_eq!(
        h.get(TAGS).await,
        json!({"Tags": {"a": "3", "b c": "2", "d": ""}})
    );

    let untag = format!("{TAGS}?tagKeys=a&tagKeys=b%20c&tagKeys=absent");
    h.call(Method::DELETE, &untag, Value::Null, 204).await;
    assert_eq!(h.get(TAGS).await, json!({"Tags": {"d": ""}}));
    assert_eq!(
        h.get(&format!("{FUNCTIONS}/fn/configuration")).await,
        created
    );

    let many: serde_json::Map<_, _> = (0..50).map(|i| (format!("k{i}"), json!("v"))).collect();
    for (method, uri, body) in [
        (Method::POST, TAGS.to_owned(), json!({"Tags": many})),
        (Method::POST, TAGS.to_owned(), json!({})),
        (Method::DELETE, TAGS.to_owned(), Value::Null),
        (Method::GET, format!("{TAGS}:1"), Value::Null),
        (Method::GET, "/2017-03-31/tags/fn".to_owned(), Value::Null),
    ] {
        let req = request(method, &uri, body);
        h.expect_error(req, 400, "InvalidParameterValueException")
            .await;
    }
    assert_eq!(h.get(TAGS).await, json!({"Tags": {"d": ""}}));
    let absent = request(Method::GET, &TAGS.replace(":fn", ":none"), Value::Null);
    h.expect_error(absent, 404, "ResourceNotFoundException")
        .await;
}
