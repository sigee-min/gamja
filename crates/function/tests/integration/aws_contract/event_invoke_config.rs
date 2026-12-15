use super::support::*;
use contracts::iam_actions::lambda as action;
use function::aws::classify_request;
use http::Method;
use serde_json::json;

const EVENT_INVOKE_PREFIX: &str = "/2019-09-25/functions";
const OK_SQS_ARN: &str = "arn:aws:sqs:us-east-1:acme:ok-queue";
const DLQ_SQS_ARN: &str = "arn:aws:sqs:us-east-1:acme:fail-queue";

#[tokio::test]
async fn event_invoke_config_crud_list_and_bounds() {
    let h = Harness::new();
    h.create("fn").await;
    h.call(
        Method::POST,
        &format!("{FUNCTIONS}/fn/versions"),
        json!({}),
        201,
    )
    .await;
    h.call(
        Method::POST,
        &format!("{FUNCTIONS}/fn/aliases"),
        json!({"Name": "prod", "FunctionVersion": "1"}),
        201,
    )
    .await;

    let base = format!("{EVENT_INVOKE_PREFIX}/fn/event-invoke-config");
    // Missing before Put.
    h.expect_error(
        request(Method::GET, &base, json!({})),
        404,
        "ResourceNotFoundException",
    )
    .await;
    h.expect_error(
        request(Method::POST, &base, json!({"MaximumRetryAttempts": 1})),
        404,
        "ResourceNotFoundException",
    )
    .await;

    // Put with defaults on $LATEST.
    let put = h.call(Method::PUT, &base, json!({}), 200).await;
    assert_eq!(put["MaximumRetryAttempts"], 2);
    assert_eq!(put["MaximumEventAgeInSeconds"], 21600);
    assert_eq!(
        put["FunctionArn"],
        "arn:aws:lambda:us-east-1:acme:function:fn:$LATEST"
    );

    // Update merges fields and preserves unspecified ones.
    let updated = h
        .call(
            Method::POST,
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
    assert_eq!(updated["MaximumRetryAttempts"], 1);
    assert_eq!(updated["MaximumEventAgeInSeconds"], 21600);
    assert_eq!(
        updated["DestinationConfig"]["OnSuccess"]["Destination"],
        OK_SQS_ARN
    );
    assert_eq!(
        updated["DestinationConfig"]["OnFailure"]["Destination"],
        DLQ_SQS_ARN
    );

    // Put on alias qualifier.
    let alias_url = format!("{base}?Qualifier=prod");
    let alias_cfg = h
        .call(
            Method::PUT,
            &alias_url,
            json!({"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60}),
            200,
        )
        .await;
    assert_eq!(
        alias_cfg["FunctionArn"],
        "arn:aws:lambda:us-east-1:acme:function:fn:prod"
    );

    // List returns both configs with pagination.
    let page1 = h
        .call(
            Method::GET,
            &format!("{base}/list?MaxItems=1"),
            json!({}),
            200,
        )
        .await;
    assert_eq!(
        page1["FunctionEventInvokeConfigs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let marker = page1["NextMarker"].as_str().unwrap();
    let page2 = h
        .call(
            Method::GET,
            &format!("{base}/list?MaxItems=1&Marker={marker}"),
            json!({}),
            200,
        )
        .await;
    assert_eq!(
        page2["FunctionEventInvokeConfigs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(page2.get("NextMarker").is_none());

    // Delete and verify 404 thereafter.
    h.call(Method::DELETE, &alias_url, json!({}), 204).await;
    h.expect_error(
        request(Method::GET, &alias_url, json!({})),
        404,
        "ResourceNotFoundException",
    )
    .await;
    h.expect_error(
        request(Method::DELETE, &alias_url, json!({})),
        404,
        "ResourceNotFoundException",
    )
    .await;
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
        h.expect_error(
            request(Method::PUT, &base, invalid),
            400,
            "InvalidParameterValueException",
        )
        .await;
    }
}

#[tokio::test]
async fn event_invoke_config_iam_classification_matches_aws_actions() {
    let cases = [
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
    ];
    for (method, uri, expected_action, expected_arn) in cases {
        let req = request(method, uri, json!({}));
        let classified = classify_request(&req, REGION, NS).unwrap();
        assert_eq!(classified.authorization().action, expected_action);
        assert_eq!(classified.authorization().resource_arn, expected_arn);
    }
}

#[tokio::test]
async fn role_update_and_function_delete_invalidate_runtime_credentials() {
    let h = Harness::new();
    h.create("fn").await;
    h.call(
        Method::POST,
        &format!("{FUNCTIONS}/fn/versions"),
        json!({}),
        201,
    )
    .await;

    // Memory-only update does not invalidate credentials.
    h.call(
        Method::PUT,
        &format!("{FUNCTIONS}/fn/configuration"),
        json!({"MemorySize": 256}),
        200,
    )
    .await;
    assert!(h.runtime.invalidated.lock().is_empty());

    // Role change invalidates immediately.
    h.call(
        Method::PUT,
        &format!("{FUNCTIONS}/fn/configuration"),
        json!({"Role": "arn:aws:iam::acme:role/lambda-exec-v2"}),
        200,
    )
    .await;
    assert_eq!(
        *h.runtime.invalidated.lock(),
        vec![(NS.to_owned(), "fn".to_owned())]
    );
    h.runtime.invalidated.lock().clear();

    // Deleting a single version does not invalidate function credentials.
    h.call(
        Method::DELETE,
        &format!("{FUNCTIONS}/fn?Qualifier=1"),
        json!({}),
        204,
    )
    .await;
    assert!(h.runtime.invalidated.lock().is_empty());

    // Deleting the whole function invalidates credentials immediately.
    h.call(Method::DELETE, &format!("{FUNCTIONS}/fn"), json!({}), 204)
        .await;
    assert_eq!(
        *h.runtime.invalidated.lock(),
        vec![(NS.to_owned(), "fn".to_owned())]
    );
}
