//! AWS Lambda resource control-plane contracts: aliases, tags, event-invoke configs,
//! resource policies, and event source mappings.
use super::support::*;
use contracts::iam_actions::lambda as action;
use function::aws::classify_request;
use http::Method;
use serde_json::{Value, json};

const TAGS: &str = "/2017-03-31/tags/arn:aws:lambda:us-east-1:acme:function:fn";
const EVENT_INVOKE_PREFIX: &str = "/2019-09-25/functions";
const OK_SQS_ARN: &str = "arn:aws:sqs:us-east-1:acme:ok-queue";
const DLQ_SQS_ARN: &str = "arn:aws:sqs:us-east-1:acme:fail-queue";
const ESM_PREFIX: &str = "/2015-03-31/event-source-mappings";
const SQS_ARN: &str = "arn:aws:sqs:us-east-1:acme:events";

async fn with_two_versions() -> Harness {
    let h = Harness::new();
    h.create("fn").await;
    for tag in ["v1", "v2"] {
        let body = json!({"ZipFile": zip(tag), "Publish": true});
        h.put(&format!("{FUNCTIONS}/fn/code"), body, 200).await;
    }
    h
}

async fn with_prod_alias(name: &str) -> Harness {
    let h = Harness::new();
    h.create(name).await;
    h.post(&format!("{FUNCTIONS}/{name}/versions"), json!({}), 201)
        .await;
    let body = json!({"Name": "prod", "FunctionVersion": "1"});
    h.post(&format!("{FUNCTIONS}/{name}/aliases"), body, 201)
        .await;
    h
}

#[tokio::test]
async fn alias_crud_round_trips() {
    let h = with_two_versions().await;
    let aliases = format!("{FUNCTIONS}/fn/aliases");
    let prod = format!("{aliases}/prod");
    let body =
        json!({"Name": "prod", "FunctionVersion": "1", "Description": "live", "RoutingConfig": {}});
    let created = h.post(&aliases, body.clone(), 201).await;
    assert_eq!(
        created,
        json!({
            "AliasArn": "arn:aws:lambda:us-east-1:acme:function:fn:prod",
            "Name": "prod", "FunctionVersion": "1", "Description": "live",
            "RevisionId": created["RevisionId"],
        })
    );
    assert_eq!(h.get(&prod).await, created);
    h.err(Method::POST, &aliases, body, 409).await;

    let body = json!({"FunctionVersion": "2", "RevisionId": created["RevisionId"]});
    let updated = h.put(&prod, body.clone(), 200).await;
    assert_eq!(
        (&updated["FunctionVersion"], &updated["Description"]),
        (&json!("2"), &json!("live"))
    );
    h.err(Method::PUT, &prod, body, 412).await;

    let via_alias = h
        .get(&format!("{FUNCTIONS}/fn/configuration?Qualifier=prod"))
        .await;
    assert_eq!(via_alias["Version"], "2");
    assert_eq!(
        via_alias["FunctionArn"],
        "arn:aws:lambda:us-east-1:acme:function:fn:prod"
    );

    for _ in 0..2 {
        h.delete(&prod, 204).await;
    }
    h.err(Method::GET, &prod, Value::Null, 404).await;
}

#[tokio::test]
async fn alias_listing_paginates_and_filters_by_version() {
    let h = with_two_versions().await;
    let aliases = format!("{FUNCTIONS}/fn/aliases");
    for (name, version) in [("a", "1"), ("b", "2"), ("c", "1"), ("d", "$LATEST")] {
        h.post(
            &aliases,
            json!({"Name": name, "FunctionVersion": version}),
            201,
        )
        .await;
    }
    let names = |page: &Value| -> String {
        page["Aliases"]
            .as_array()
            .unwrap()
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
        json!({"Name": "prod", "FunctionVersion": "1", "RoutingConfig": {"AdditionalVersionWeights": {"2": 0.5}}}),
    ] {
        h.err(Method::POST, &aliases, body, 400).await;
    }
    let dangling = json!({"Name": "prod", "FunctionVersion": "9"});
    h.err(Method::POST, &aliases, dangling, 404).await;
}

#[tokio::test]
async fn tags_crud_round_trips_without_changing_the_revision() {
    let h = Harness::new();
    let created = h.create("fn").await;
    h.post(TAGS, json!({"Tags": {"a": "1", "b c": "2"}}), 204)
        .await;
    h.post(TAGS, json!({"Tags": {"a": "3", "d": ""}}), 204)
        .await;
    assert_eq!(
        h.get(TAGS).await,
        json!({"Tags": {"a": "3", "b c": "2", "d": ""}})
    );

    h.delete(
        &format!("{TAGS}?tagKeys=a&tagKeys=b%20c&tagKeys=absent"),
        204,
    )
    .await;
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
        h.err(method, &uri, body, 400).await;
    }
    assert_eq!(h.get(TAGS).await, json!({"Tags": {"d": ""}}));
    let absent = TAGS.replace(":fn", ":none");
    h.err(Method::GET, &absent, Value::Null, 404).await;
}

#[tokio::test]
async fn event_invoke_config_crud_list_and_bounds() {
    let h = with_prod_alias("fn").await;
    let base = format!("{EVENT_INVOKE_PREFIX}/fn/event-invoke-config");
    h.err(Method::GET, &base, json!({}), 404).await;
    h.err(Method::POST, &base, json!({"MaximumRetryAttempts": 1}), 404)
        .await;

    let put = h.put(&base, json!({}), 200).await;
    assert_eq!(put["MaximumRetryAttempts"], 2);
    assert_eq!(put["MaximumEventAgeInSeconds"], 21600);
    assert_eq!(
        put["FunctionArn"],
        "arn:aws:lambda:us-east-1:acme:function:fn:$LATEST"
    );

    let updated = h
        .post(
            &base,
            json!({
                "MaximumRetryAttempts": 1,
                "DestinationConfig": {
                    "OnSuccess": { "Destination": OK_SQS_ARN },
                    "OnFailure": { "Destination": DLQ_SQS_ARN }
                }
            }),
            200,
        )
        .await;
    assert_eq!(
        (
            &updated["MaximumRetryAttempts"],
            &updated["MaximumEventAgeInSeconds"]
        ),
        (&json!(1), &json!(21600))
    );
    assert_eq!(
        updated["DestinationConfig"]["OnSuccess"]["Destination"],
        OK_SQS_ARN
    );
    assert_eq!(
        updated["DestinationConfig"]["OnFailure"]["Destination"],
        DLQ_SQS_ARN
    );

    let alias_url = format!("{base}?Qualifier=prod");
    let alias_cfg = h
        .put(
            &alias_url,
            json!({"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60}),
            200,
        )
        .await;
    assert_eq!(
        alias_cfg["FunctionArn"],
        "arn:aws:lambda:us-east-1:acme:function:fn:prod"
    );

    let page1 = h.get(&format!("{base}/list?MaxItems=1")).await;
    assert_eq!(
        page1["FunctionEventInvokeConfigs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let marker = page1["NextMarker"].as_str().unwrap();
    let page2 = h
        .get(&format!("{base}/list?MaxItems=1&Marker={marker}"))
        .await;
    assert_eq!(
        page2["FunctionEventInvokeConfigs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(page2.get("NextMarker").is_none());

    h.delete(&alias_url, 204).await;
    for method in [Method::GET, Method::DELETE] {
        h.err(method, &alias_url, json!({}), 404).await;
    }
}

#[tokio::test]
async fn event_invoke_config_rejects_out_of_bounds_and_non_sqs_destinations() {
    let h = Harness::new();
    h.create("fn").await;
    let base = format!("{EVENT_INVOKE_PREFIX}/fn/event-invoke-config");
    for invalid in [
        json!({"MaximumRetryAttempts": 3}),
        json!({"MaximumEventAgeInSeconds": 59}),
        json!({"MaximumEventAgeInSeconds": 21601}),
        json!({"DestinationConfig": {"OnFailure": {"Destination": "arn:aws:sns:us-east-1:acme:topic"}}}),
        json!({"DestinationConfig": {"OnSuccess": {"Destination": "arn:aws:events:us-east-1:acme:event-bus/default"}}}),
        json!({"DestinationConfig": {"OnFailure": {"Destination": "arn:aws:lambda:us-east-1:acme:function:other"}}}),
        json!({"DestinationConfig": {"OnFailure": {"Destination": "arn:aws:sqs:us-west-2:acme:wrong-region"}}}),
        json!({"DestinationConfig": {"OnFailure": {"Destination": "arn:aws:sqs:us-east-1:other:wrong-ns"}}}),
        json!({"DestinationConfig": {"OnFailure": {"Destination": "arn:aws:sqs:us-east-1:acme:_gamja.function.async"}}}),
    ] {
        h.err(Method::PUT, &base, invalid, 400).await;
    }
}

#[tokio::test]
async fn event_invoke_config_iam_classification_matches_aws_actions() {
    for (method, uri, expected_action, expected_arn) in [
        (
            Method::PUT,
            "/2019-09-25/functions/fn/event-invoke-config?Qualifier=prod",
            action::PUT_FUNCTION_EVENT_INVOKE_CONFIG,
            "arn:gamja:function:us-east-1:acme:function:fn:prod",
        ),
        (
            Method::GET,
            "/2019-09-25/functions/fn/event-invoke-config",
            action::GET_FUNCTION_EVENT_INVOKE_CONFIG,
            "arn:gamja:function:us-east-1:acme:function:fn",
        ),
        (
            Method::POST,
            "/2019-09-25/functions/fn/event-invoke-config?Qualifier=1",
            action::UPDATE_FUNCTION_EVENT_INVOKE_CONFIG,
            "arn:gamja:function:us-east-1:acme:function:fn:1",
        ),
        (
            Method::DELETE,
            "/2019-09-25/functions/fn/event-invoke-config",
            action::DELETE_FUNCTION_EVENT_INVOKE_CONFIG,
            "arn:gamja:function:us-east-1:acme:function:fn",
        ),
        (
            Method::GET,
            "/2019-09-25/functions/fn/event-invoke-config/list",
            action::LIST_FUNCTION_EVENT_INVOKE_CONFIGS,
            "arn:gamja:function:us-east-1:acme:function:fn",
        ),
    ] {
        let auth = classify_request(&request(method, uri, json!({})), REGION, NS).unwrap();
        assert_eq!(auth.authorization().action, expected_action);
        assert_eq!(auth.authorization().resource_arn, expected_arn);
    }
}

#[tokio::test]
async fn role_update_and_function_delete_invalidate_runtime_credentials() {
    let h = Harness::new();
    h.create("fn").await;
    h.post(&format!("{FUNCTIONS}/fn/versions"), json!({}), 201)
        .await;

    h.put(
        &format!("{FUNCTIONS}/fn/configuration"),
        json!({"MemorySize": 256}),
        200,
    )
    .await;
    assert!(h.runtime.invalidated.lock().is_empty());

    let role_body = json!({"Role": "arn:aws:iam::acme:role/lambda-exec-v2"});
    h.put(&format!("{FUNCTIONS}/fn/configuration"), role_body, 200)
        .await;
    assert_eq!(
        *h.runtime.invalidated.lock(),
        vec![(NS.to_owned(), "fn".to_owned())]
    );
    h.runtime.invalidated.lock().clear();

    h.delete(&format!("{FUNCTIONS}/fn?Qualifier=1"), 204).await;
    assert!(h.runtime.invalidated.lock().is_empty());

    h.delete(&format!("{FUNCTIONS}/fn"), 204).await;
    assert_eq!(
        *h.runtime.invalidated.lock(),
        vec![(NS.to_owned(), "fn".to_owned())]
    );
}

#[tokio::test]
async fn policy_add_get_remove_cas_and_delete_function_cleanup() {
    use function::ports::FunctionPolicyStore;
    let h = with_prod_alias("thumb").await;
    let policy_url = format!("{FUNCTIONS}/thumb/policy");
    h.err(Method::GET, &policy_url, json!({}), 404).await;

    let add_body = json!({
        "StatementId": "s3-allow", "Action": "lambda:InvokeFunction", "Principal": "s3.amazonaws.com",
        "SourceArn": "arn:aws:s3:::photos", "SourceAccount": "acme"
    });
    let auth = classify_request(
        &request(Method::POST, &policy_url, add_body.clone()),
        REGION,
        NS,
    )
    .unwrap();
    assert_eq!(auth.authorization().action, action::ADD_PERMISSION);
    assert_eq!(
        auth.authorization().resource_arn,
        "arn:gamja:function:us-east-1:acme:function:thumb"
    );

    let added = h.post(&policy_url, add_body, 201).await;
    let stmt: Value = serde_json::from_str(added["Statement"].as_str().unwrap()).unwrap();
    assert_eq!(stmt["Sid"], "s3-allow");
    assert_eq!(stmt["Principal"]["Service"], "s3.amazonaws.com");
    assert_eq!(stmt["Action"], "lambda:InvokeFunction");
    assert_eq!(
        stmt["Resource"],
        "arn:aws:lambda:us-east-1:acme:function:thumb"
    );
    assert_eq!(
        stmt["Condition"]["ArnLike"]["AWS:SourceArn"],
        "arn:aws:s3:::photos"
    );
    assert_eq!(
        stmt["Condition"]["StringEquals"]["AWS:SourceAccount"],
        "acme"
    );
    let stored = h
        .metadata
        .get_function_policy(NS, "thumb", "")
        .await
        .unwrap()
        .unwrap();
    let internal: Value = serde_json::from_str(&stored.policy_json).unwrap();
    assert_eq!(
        internal["Statement"][0]["Resource"],
        "arn:gamja:function:us-east-1:acme:function:thumb"
    );

    let dup = json!({"StatementId": "s3-allow", "Action": "lambda:InvokeFunction", "Principal": "s3.amazonaws.com"});
    h.err(Method::POST, &policy_url, dup, 409).await;

    let got = h.get(&policy_url).await;
    let rev1 = got["RevisionId"].as_str().unwrap().to_owned();
    let doc: Value = serde_json::from_str(got["Policy"].as_str().unwrap()).unwrap();
    assert_eq!(doc["Statement"].as_array().unwrap().len(), 1);
    assert_eq!(doc["Statement"][0], stmt);

    let stale = json!({"StatementId": "acct-allow", "Action": "lambda:InvokeFunction", "Principal": "acme", "RevisionId": "stale-rev"});
    h.err(Method::POST, &policy_url, stale, 412).await;
    let ok_add = json!({"StatementId": "acct-allow", "Action": "lambda:InvokeFunction", "Principal": "acme", "RevisionId": rev1});
    h.post(&policy_url, ok_add, 201).await;
    let rev2 = h.get(&policy_url).await["RevisionId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(rev1, rev2);

    h.err(
        Method::DELETE,
        &format!("{policy_url}/s3-allow?RevisionId={rev1}"),
        json!({}),
        412,
    )
    .await;
    h.delete(&format!("{policy_url}/s3-allow?RevisionId={rev2}"), 204)
        .await;
    let doc3: Value =
        serde_json::from_str(h.get(&policy_url).await["Policy"].as_str().unwrap()).unwrap();
    assert_eq!(doc3["Statement"].as_array().unwrap().len(), 1);

    h.delete(&format!("{policy_url}/acct-allow"), 204).await;
    h.err(Method::GET, &policy_url, json!({}), 404).await;
    let bad_latest = json!({"StatementId": "bad-latest", "Action": "lambda:InvokeFunction", "Principal": "s3.amazonaws.com"});
    h.err(
        Method::POST,
        &format!("{policy_url}?Qualifier=$LATEST"),
        bad_latest,
        400,
    )
    .await;

    let prod_body = json!({"StatementId": "prod-s3", "Action": "lambda:InvokeFunction", "Principal": "s3.amazonaws.com", "SourceArn": "arn:aws:s3:::photos"});
    let qualified_added = h
        .post(&format!("{policy_url}?Qualifier=prod"), prod_body, 201)
        .await;
    let qualified_got = h.get(&format!("{policy_url}?Qualifier=prod")).await;
    let qualified_stmt: Value =
        serde_json::from_str(qualified_added["Statement"].as_str().unwrap()).unwrap();
    let qualified_doc: Value =
        serde_json::from_str(qualified_got["Policy"].as_str().unwrap()).unwrap();
    assert_eq!(
        qualified_stmt["Resource"],
        "arn:aws:lambda:us-east-1:acme:function:thumb:prod"
    );
    assert_eq!(qualified_doc["Statement"][0], qualified_stmt);

    h.delete(&format!("{FUNCTIONS}/thumb"), 204).await;
    for qual in ["$LATEST", "prod"] {
        assert!(
            h.metadata
                .get_function_policy(NS, "thumb", qual)
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn esm_validation_iam_classification_and_delete_function_hygiene() {
    let h = Harness::new();
    h.create("fn").await;

    for bad_arn in [
        "arn:aws:kinesis:us-east-1:acme:stream/s1",
        "arn:aws:dynamodb:us-east-1:acme:table/t1/stream/2026-01-01T00:00:00.000",
        "arn:aws:sqs:us-east-1:acme:_gamja.function.async",
        "arn:aws:sqs:us-west-2:acme:events",
    ] {
        let body = json!({ "EventSourceArn": bad_arn, "FunctionName": "fn" });
        h.err(Method::POST, ESM_PREFIX, body, 400).await;
    }
    for bad_body in [
        json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn", "UnknownField": 1 }),
        json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn", "BatchSize": 0 }),
        json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn", "BatchSize": 11 }),
        json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn", "MaximumBatchingWindowInSeconds": 301 }),
        json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn", "ScalingConfig": { "MaximumConcurrency": 1 } }),
        json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn", "ScalingConfig": { "MaximumConcurrency": 1001 } }),
    ] {
        h.err(Method::POST, ESM_PREFIX, bad_body, 400).await;
    }

    let valid = json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn" });
    assert_eq!(
        classify_request(
            &request(Method::POST, ESM_PREFIX, valid.clone()),
            REGION,
            NS
        )
        .unwrap()
        .authorization()
        .action,
        action::CREATE_EVENT_SOURCE_MAPPING
    );
    assert_eq!(
        classify_request(&request(Method::GET, ESM_PREFIX, json!({})), REGION, NS)
            .unwrap()
            .authorization()
            .action,
        action::LIST_EVENT_SOURCE_MAPPINGS
    );

    let created = h.post(ESM_PREFIX, valid, 202).await;
    let uuid = created["UUID"].as_str().unwrap();
    for (method, expected_action) in [
        (Method::GET, action::GET_EVENT_SOURCE_MAPPING),
        (Method::PUT, action::UPDATE_EVENT_SOURCE_MAPPING),
        (Method::DELETE, action::DELETE_EVENT_SOURCE_MAPPING),
    ] {
        let req = request(method, &format!("{ESM_PREFIX}/{uuid}"), json!({}));
        assert_eq!(
            classify_request(&req, REGION, NS)
                .unwrap()
                .authorization()
                .action,
            expected_action
        );
    }

    h.delete(&format!("{FUNCTIONS}/fn"), 204).await;
    let after = h.get(&format!("{ESM_PREFIX}/{uuid}")).await;
    assert_eq!(after["State"], "Disabled");
    assert_eq!(after["LastProcessingResult"], "PROBLEM: Function not found");
}
