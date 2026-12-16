use super::support::*;
use contracts::iam_actions::lambda as action;
use function::aws::classify_request;
use http::Method;
use serde_json::{Value, json};

#[tokio::test]
async fn policy_add_get_remove_cas_and_delete_function_cleanup() {
    let h = Harness::new();
    h.create("thumb").await;
    h.call(
        Method::POST,
        &format!("{FUNCTIONS}/thumb/versions"),
        json!({}),
        201,
    )
    .await;
    h.call(
        Method::POST,
        &format!("{FUNCTIONS}/thumb/aliases"),
        json!({"Name": "prod", "FunctionVersion": "1"}),
        201,
    )
    .await;

    let policy_url = format!("{FUNCTIONS}/thumb/policy");

    // GetPolicy before any permission -> 404.
    h.expect_error(
        request(Method::GET, &policy_url, json!({})),
        404,
        "ResourceNotFoundException",
    )
    .await;

    // IAM classification checks.
    let add_req = request(
        Method::POST,
        &policy_url,
        json!({
            "StatementId": "s3-allow",
            "Action": "lambda:InvokeFunction",
            "Principal": "s3.amazonaws.com",
            "SourceArn": "arn:aws:s3:::photos",
            "SourceAccount": "acme"
        }),
    );
    let classified = classify_request(&add_req, REGION, NS).unwrap();
    assert_eq!(classified.authorization().action, action::ADD_PERMISSION);
    assert_eq!(
        classified.authorization().resource_arn,
        "arn:gamja:function:us-east-1:acme:function:thumb"
    );

    // AddPermission -> 201 Created.
    let added = h
        .call(
            Method::POST,
            &policy_url,
            json!({
                "StatementId": "s3-allow",
                "Action": "lambda:InvokeFunction",
                "Principal": "s3.amazonaws.com",
                "SourceArn": "arn:aws:s3:::photos",
                "SourceAccount": "acme"
            }),
            201,
        )
        .await;
    let stmt: Value = serde_json::from_str(added["Statement"].as_str().unwrap()).unwrap();
    assert_eq!(stmt["Sid"], "s3-allow");
    assert_eq!(stmt["Principal"]["Service"], "s3.amazonaws.com");
    assert_eq!(stmt["Action"], "lambda:InvokeFunction");
    assert_eq!(
        stmt["Resource"],
        "arn:aws:lambda:us-east-1:acme:function:thumb"
    );
    {
        use function::ports::FunctionPolicyStore;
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
    }
    assert_eq!(
        stmt["Condition"]["ArnLike"]["AWS:SourceArn"],
        "arn:aws:s3:::photos"
    );
    assert_eq!(
        stmt["Condition"]["StringEquals"]["AWS:SourceAccount"],
        "acme"
    );

    // Duplicate StatementId -> 409 ResourceConflictException.
    h.expect_error(
        request(
            Method::POST,
            &policy_url,
            json!({
                "StatementId": "s3-allow",
                "Action": "lambda:InvokeFunction",
                "Principal": "s3.amazonaws.com"
            }),
        ),
        409,
        "ResourceConflictException",
    )
    .await;

    // GetPolicy -> 200 OK with Policy + RevisionId.
    let got = h.call(Method::GET, &policy_url, json!({}), 200).await;
    let rev1 = got["RevisionId"].as_str().unwrap().to_owned();
    let doc: Value = serde_json::from_str(got["Policy"].as_str().unwrap()).unwrap();
    assert_eq!(doc["Statement"].as_array().unwrap().len(), 1);
    assert_eq!(doc["Statement"][0], stmt);

    // AddPermission with wrong RevisionId -> 412 PreconditionFailedException.
    h.expect_error(
        request(
            Method::POST,
            &policy_url,
            json!({
                "StatementId": "acct-allow",
                "Action": "lambda:InvokeFunction",
                "Principal": "acme",
                "RevisionId": "stale-rev"
            }),
        ),
        412,
        "PreconditionFailedException",
    )
    .await;

    // AddPermission with matching RevisionId -> 201 Created.
    h.call(
        Method::POST,
        &policy_url,
        json!({
            "StatementId": "acct-allow",
            "Action": "lambda:InvokeFunction",
            "Principal": "acme",
            "RevisionId": rev1
        }),
        201,
    )
    .await;
    let got2 = h.call(Method::GET, &policy_url, json!({}), 200).await;
    let rev2 = got2["RevisionId"].as_str().unwrap().to_owned();
    assert_ne!(rev1, rev2);

    // RemovePermission with stale RevisionId -> 412.
    h.expect_error(
        request(
            Method::DELETE,
            &format!("{policy_url}/s3-allow?RevisionId={rev1}"),
            json!({}),
        ),
        412,
        "PreconditionFailedException",
    )
    .await;

    // RemovePermission with valid RevisionId -> 204.
    h.call(
        Method::DELETE,
        &format!("{policy_url}/s3-allow?RevisionId={rev2}"),
        json!({}),
        204,
    )
    .await;
    let got3 = h.call(Method::GET, &policy_url, json!({}), 200).await;
    let doc3: Value = serde_json::from_str(got3["Policy"].as_str().unwrap()).unwrap();
    assert_eq!(doc3["Statement"].as_array().unwrap().len(), 1);

    // Removing last statement deletes the policy row cleanly.
    h.call(
        Method::DELETE,
        &format!("{policy_url}/acct-allow"),
        json!({}),
        204,
    )
    .await;
    h.expect_error(
        request(Method::GET, &policy_url, json!({})),
        404,
        "ResourceNotFoundException",
    )
    .await;

    // $LATEST qualifier rejected.
    h.expect_error(
        request(
            Method::POST,
            &format!("{policy_url}?Qualifier=$LATEST"),
            json!({
                "StatementId": "bad-latest",
                "Action": "lambda:InvokeFunction",
                "Principal": "s3.amazonaws.com"
            }),
        ),
        400,
        "InvalidParameterValueException",
    )
    .await;

    // Qualified policy on alias `prod` + DeleteFunction cleans up all policy rows (zero residual).
    let qualified_added = h
        .call(
            Method::POST,
            &format!("{policy_url}?Qualifier=prod"),
            json!({
                "StatementId": "prod-s3",
                "Action": "lambda:InvokeFunction",
                "Principal": "s3.amazonaws.com",
                "SourceArn": "arn:aws:s3:::photos"
            }),
            201,
        )
        .await;
    let qualified_got = h
        .call(
            Method::GET,
            &format!("{policy_url}?Qualifier=prod"),
            json!({}),
            200,
        )
        .await;
    let qualified_stmt: Value =
        serde_json::from_str(qualified_added["Statement"].as_str().unwrap()).unwrap();
    let qualified_doc: Value =
        serde_json::from_str(qualified_got["Policy"].as_str().unwrap()).unwrap();
    assert_eq!(
        qualified_stmt["Resource"],
        "arn:aws:lambda:us-east-1:acme:function:thumb:prod"
    );
    assert_eq!(qualified_doc["Statement"][0], qualified_stmt);

    h.call(
        Method::DELETE,
        &format!("{FUNCTIONS}/thumb"),
        json!({}),
        204,
    )
    .await;
    {
        use function::ports::FunctionPolicyStore;
        assert!(
            h.metadata
                .get_function_policy(NS, "thumb", "$LATEST")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            h.metadata
                .get_function_policy(NS, "thumb", "prod")
                .await
                .unwrap()
                .is_none()
        );
    }
}
