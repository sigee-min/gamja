use super::support::*;
use contracts::iam_actions::lambda as action;
use function::aws::classify_request;
use http::Method;
use serde_json::json;

const ESM_PREFIX: &str = "/2015-03-31/event-source-mappings";
const SQS_ARN: &str = "arn:aws:sqs:us-east-1:acme:events";

#[tokio::test]
async fn esm_validation_iam_classification_and_delete_function_hygiene() {
    let h = Harness::new();
    h.create("fn").await;

    // Non-SQS ARN rejected with 400 InvalidParameterValueException
    for bad_arn in [
        "arn:aws:kinesis:us-east-1:acme:stream/s1",
        "arn:aws:dynamodb:us-east-1:acme:table/t1/stream/2026-01-01T00:00:00.000",
        "arn:aws:sqs:us-east-1:acme:_gamja.function.async",
        "arn:aws:sqs:us-west-2:acme:events",
    ] {
        h.expect_error(
            request(
                Method::POST,
                ESM_PREFIX,
                json!({ "EventSourceArn": bad_arn, "FunctionName": "fn" }),
            ),
            400,
            "InvalidParameterValueException",
        )
        .await;
    }

    // Strict deny_unknown_fields
    h.expect_error(
        request(
            Method::POST,
            ESM_PREFIX,
            json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn", "UnknownField": 1 }),
        ),
        400,
        "InvalidParameterValueException",
    )
    .await;

    // Bounds validation
    for bad_body in [
        json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn", "BatchSize": 0 }),
        json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn", "BatchSize": 11 }),
        json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn", "MaximumBatchingWindowInSeconds": 301 }),
        json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn", "ScalingConfig": { "MaximumConcurrency": 1 } }),
        json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn", "ScalingConfig": { "MaximumConcurrency": 1001 } }),
    ] {
        h.expect_error(
            request(Method::POST, ESM_PREFIX, bad_body),
            400,
            "InvalidParameterValueException",
        )
        .await;
    }

    // IAM action classification
    let create_req = request(
        Method::POST,
        ESM_PREFIX,
        json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn" }),
    );
    let c = classify_request(&create_req, REGION, NS).unwrap();
    assert_eq!(
        c.authorization().action,
        action::CREATE_EVENT_SOURCE_MAPPING
    );

    let list_req = request(Method::GET, ESM_PREFIX, json!({}));
    assert_eq!(
        classify_request(&list_req, REGION, NS)
            .unwrap()
            .authorization()
            .action,
        action::LIST_EVENT_SOURCE_MAPPINGS
    );

    let created = h
        .call(
            Method::POST,
            ESM_PREFIX,
            json!({ "EventSourceArn": SQS_ARN, "FunctionName": "fn" }),
            202,
        )
        .await;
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

    // DeleteFunction transitions ESM to Disabled with PROBLEM: Function not found
    h.call(Method::DELETE, &format!("{FUNCTIONS}/fn"), json!({}), 204)
        .await;
    let after = h
        .call(Method::GET, &format!("{ESM_PREFIX}/{uuid}"), json!({}), 200)
        .await;
    assert_eq!(after["State"], "Disabled");
    assert_eq!(after["LastProcessingResult"], "PROBLEM: Function not found");
}
