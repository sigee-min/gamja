use http::{Method, StatusCode};
use serde_json::json;

use crate::support::{Fixture, PassRole, ROLE, assert_status, json_body};

const ESM_PATH: &str = "/2015-03-31/event-source-mappings";
const SIMPLE: &str = "exports.handler = () => true;";
const QUEUE_ARN: &str = "arn:aws:sqs:us-east-1:root:orders";

#[tokio::test]
async fn esm_exact_actions_allow_deny_and_function_scoped_retargeting() {
    let fixture = Fixture::start(PassRole::Lambda).await;

    for name in ["fn-initial", "fn-allowed", "fn-denied"] {
        let resp = fixture.create(name, ROLE, 3, &[("index.js", SIMPLE)]).await;
        assert_status(&resp, StatusCode::CREATED);
    }

    // 1. Explicit allow policy using exact ESM action names (validates ACTION_CATALOG registration).
    let allow_all_esm = fixture
        .create_scoped_key(
            "esm-exact-allow",
            json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": [
                        "lambda:CreateEventSourceMapping",
                        "lambda:GetEventSourceMapping",
                        "lambda:UpdateEventSourceMapping",
                        "lambda:DeleteEventSourceMapping",
                        "lambda:ListEventSourceMappings"
                    ],
                    "Resource": "*"
                }]
            }),
        )
        .await;

    // 2. Explicit deny policy using exact ESM action names.
    let deny_all_esm = fixture
        .create_scoped_key(
            "esm-exact-deny",
            json!({
                "Version": "2012-10-17",
                "Statement": [
                    { "Effect": "Allow", "Action": "lambda:*", "Resource": "*" },
                    {
                        "Effect": "Deny",
                        "Action": [
                            "lambda:CreateEventSourceMapping",
                            "lambda:GetEventSourceMapping",
                            "lambda:UpdateEventSourceMapping",
                            "lambda:DeleteEventSourceMapping",
                            "lambda:ListEventSourceMappings"
                        ],
                        "Resource": "*"
                    }
                ]
            }),
        )
        .await;

    // 3. Function-scoped retargeting policy: allows UpdateEventSourceMapping on ESM ARN + fn-allowed,
    //    but does NOT allow fn-denied.
    let scoped_retarget = fixture
        .create_scoped_key(
            "esm-scoped-retarget",
            json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "lambda:UpdateEventSourceMapping",
                    "Resource": [
                        "arn:aws:lambda:us-east-1:root:event-source-mapping:*",
                        "arn:aws:lambda:us-east-1:root:function:fn-allowed"
                    ]
                }]
            }),
        )
        .await;

    // Create allowed with exact action, denied with explicit deny.
    let denied_create = fixture
        .request_with_key(
            &deny_all_esm,
            Method::POST,
            ESM_PATH,
            Some(json!({ "EventSourceArn": QUEUE_ARN, "FunctionName": "fn-initial" })),
        )
        .await;
    assert_status(&denied_create, StatusCode::FORBIDDEN);

    let created = fixture
        .request_with_key(
            &allow_all_esm,
            Method::POST,
            ESM_PATH,
            Some(json!({ "EventSourceArn": QUEUE_ARN, "FunctionName": "fn-initial" })),
        )
        .await;
    assert_status(&created, StatusCode::ACCEPTED);
    let uuid = json_body(&created)["UUID"].as_str().unwrap().to_owned();
    let item_path = format!("{ESM_PATH}/{uuid}");

    // List & Get: allowed vs denied.
    assert_status(
        &fixture
            .request_with_key(&allow_all_esm, Method::GET, ESM_PATH, None)
            .await,
        StatusCode::OK,
    );
    assert_status(
        &fixture
            .request_with_key(&deny_all_esm, Method::GET, ESM_PATH, None)
            .await,
        StatusCode::FORBIDDEN,
    );
    assert_status(
        &fixture
            .request_with_key(&allow_all_esm, Method::GET, &item_path, None)
            .await,
        StatusCode::OK,
    );
    assert_status(
        &fixture
            .request_with_key(&deny_all_esm, Method::GET, &item_path, None)
            .await,
        StatusCode::FORBIDDEN,
    );

    // Update: denied by explicit deny; non-retargeting update allowed by scoped key;
    // retargeting to fn-denied rejected (403); retargeting to fn-allowed succeeds (202).
    assert_status(
        &fixture
            .request_with_key(
                &deny_all_esm,
                Method::PUT,
                &item_path,
                Some(json!({ "BatchSize": 5 })),
            )
            .await,
        StatusCode::FORBIDDEN,
    );
    assert_status(
        &fixture
            .request_with_key(
                &scoped_retarget,
                Method::PUT,
                &item_path,
                Some(json!({ "BatchSize": 5 })),
            )
            .await,
        StatusCode::ACCEPTED,
    );
    assert_status(
        &fixture
            .request_with_key(
                &scoped_retarget,
                Method::PUT,
                &item_path,
                Some(json!({ "FunctionName": "fn-denied" })),
            )
            .await,
        StatusCode::FORBIDDEN,
    );
    assert_status(
        &fixture
            .request_with_key(
                &scoped_retarget,
                Method::PUT,
                &item_path,
                Some(json!({ "FunctionName": "fn-allowed" })),
            )
            .await,
        StatusCode::ACCEPTED,
    );

    // Delete: denied vs allowed.
    assert_status(
        &fixture
            .request_with_key(&deny_all_esm, Method::DELETE, &item_path, None)
            .await,
        StatusCode::FORBIDDEN,
    );
    assert_status(
        &fixture
            .request_with_key(&allow_all_esm, Method::DELETE, &item_path, None)
            .await,
        StatusCode::ACCEPTED,
    );
}
