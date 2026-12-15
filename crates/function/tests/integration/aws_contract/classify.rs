use super::support::*;
use function::{
    FunctionError,
    aws::{classify_request, dispatch, router::RouteAuthorization},
};
use http::Method;
use serde_json::{Value, json};

/// Canonical internal authz resource for `fn`; requests may still name the AWS wire form.
const FN_ARN: &str = "arn:gamja:function:us-east-1:acme:function:fn";
const WIRE_FN_ARN: &str = "arn:aws:lambda:us-east-1:acme:function:fn";

fn authorization(method: Method, uri: &str, body: Value) -> RouteAuthorization {
    classify_request(&request(method, uri, body), REGION, NS)
        .unwrap_or_else(|e| panic!("{uri}: {e}"))
        .authorization()
        .clone()
}

fn rejection(method: Method, uri: &str, body: Value) -> FunctionError {
    classify_request(&request(method, uri, body), REGION, NS)
        .err()
        .unwrap_or_else(|| panic!("{uri} must be rejected"))
}

#[test]
fn every_route_maps_to_its_iam_action_resource_and_pass_role() {
    let tags = format!("/2017-03-31/tags/{}", FN_ARN.replace(':', "%3A"));
    let untag = format!("{tags}?tagKeys=a&tagKeys=b");
    let alias = json!({"Name": "prod", "FunctionVersion": "1"});
    let unqualified: &[(Method, &str, Value, &str, Option<&str>)] = &[
        (
            Method::POST,
            "",
            create_body("fn", "v1"),
            "CreateFunction",
            Some(ROLE),
        ),
        (Method::GET, "/fn", Value::Null, "GetFunction", None),
        (
            Method::GET,
            "/fn/configuration",
            Value::Null,
            "GetFunctionConfiguration",
            None,
        ),
        (
            Method::PUT,
            "/fn/code",
            json!({"ZipFile": zip("v2")}),
            "UpdateFunctionCode",
            None,
        ),
        (
            Method::PUT,
            "/fn/configuration",
            json!({"Timeout": 5}),
            "UpdateFunctionConfiguration",
            None,
        ),
        (
            Method::PUT,
            "/fn/configuration",
            json!({"Role": ROLE}),
            "UpdateFunctionConfiguration",
            Some(ROLE),
        ),
        (Method::DELETE, "/fn", Value::Null, "DeleteFunction", None),
        (
            Method::POST,
            "/fn/versions",
            Value::Null,
            "PublishVersion",
            None,
        ),
        (
            Method::GET,
            "/fn/versions",
            Value::Null,
            "ListVersionsByFunction",
            None,
        ),
        (Method::POST, "/fn/aliases", alias, "CreateAlias", None),
        (Method::GET, "/fn/aliases", Value::Null, "ListAliases", None),
        (
            Method::GET,
            "/fn/aliases/prod",
            Value::Null,
            "GetAlias",
            None,
        ),
        (
            Method::PUT,
            "/fn/aliases/prod",
            json!({"FunctionVersion": "2"}),
            "UpdateAlias",
            None,
        ),
        (
            Method::DELETE,
            "/fn/aliases/prod",
            Value::Null,
            "DeleteAlias",
            None,
        ),
        (
            Method::POST,
            "/fn/invocations",
            json!({}),
            "InvokeFunction",
            None,
        ),
    ];
    for (method, path, body, action, role) in unqualified {
        let got = authorization(method.clone(), &format!("{FUNCTIONS}{path}"), body.clone());
        assert_eq!(got.action, format!("lambda:{action}"));
        assert_eq!(got.resource_arn, FN_ARN, "{action}");
        assert_eq!(got.pass_role_arn.as_deref(), *role, "{action}");
    }
    for (method, uri, body, action) in [
        (
            Method::POST,
            &tags,
            json!({"Tags": {"a": "1"}}),
            "lambda:TagResource",
        ),
        (Method::DELETE, &untag, Value::Null, "lambda:UntagResource"),
        (Method::GET, &tags, Value::Null, "lambda:ListTags"),
    ] {
        let got = authorization(method, uri, body);
        assert_eq!((got.action, got.resource_arn.as_str()), (action, FN_ARN));
        assert_eq!(got.pass_role_arn, None);
    }
    // botocore sends ListFunctions with a trailing slash.
    for uri in [FUNCTIONS.to_owned(), format!("{FUNCTIONS}/")] {
        let got = authorization(Method::GET, &uri, Value::Null);
        assert_eq!(got.action, "lambda:ListFunctions");
        assert_eq!(
            got.resource_arn,
            "arn:gamja:function:us-east-1:acme:function:*"
        );
    }
}

#[test]
fn qualifiers_become_part_of_the_authorized_arn() {
    for (method, suffix) in [
        (Method::GET, ""),
        (Method::GET, "/configuration"),
        (Method::DELETE, ""),
        (Method::POST, "/invocations"),
    ] {
        for qualifier in ["%24LATEST", "7", "prod"] {
            let uri = format!("{FUNCTIONS}/fn{suffix}?Qualifier={qualifier}");
            let got = authorization(method.clone(), &uri, Value::Null);
            let decoded = qualifier.replace("%24", "$");
            assert_eq!(got.resource_arn, format!("{FN_ARN}:{decoded}"));
        }
    }
}

#[test]
fn function_references_accept_names_and_arns_in_scope_only() {
    for reference in [
        "fn:prod",
        "acme:function:fn:prod",
        &format!("{FN_ARN}:prod"),
        &format!("{WIRE_FN_ARN}:prod"),
    ] {
        let uri = format!("{FUNCTIONS}/{reference}/invocations");
        let got = authorization(Method::POST, &uri, Value::Null);
        assert_eq!(got.resource_arn, format!("{FN_ARN}:prod"));
    }
    let conflicting = format!("{FUNCTIONS}/fn:prod?Qualifier=dev");
    assert_eq!(
        rejection(Method::GET, &conflicting, Value::Null).status(),
        400
    );
    let repeated = format!("{FUNCTIONS}/fn?Qualifier=dev&Qualifier=prod");
    assert_eq!(rejection(Method::GET, &repeated, Value::Null).status(), 400);
    for (reference, status) in [
        ("arn:aws:lambda:us-east-1:other:function:fn", 403),
        ("arn:gamja:function:us-east-1:other:function:fn", 403),
        ("arn:gamja:function:eu-west-1:acme:function:fn", 404),
        ("arn:gamja:sqs:us-east-1:acme:fn", 400),
        ("arn:aws:lambda:us-east-1:acme:layer:fn", 400),
        ("other:function:fn", 403),
        ("arn:aws:lambda:eu-west-1:acme:function:fn", 404),
        ("arn:aws:s3:::bucket", 400),
        ("bad%2Fname", 400),
        ("bad.name", 400),
        ("fn:", 400),
        ("fn:0", 400),
        ("fn:01", 400),
        ("fn:$OTHER", 400),
    ] {
        let uri = format!("{FUNCTIONS}/{reference}");
        let error = rejection(Method::GET, &uri, Value::Null);
        assert_eq!(error.status(), status, "{reference}: {error}");
    }
    // Function-wide operations reject a version or alias.
    for path in ["/fn:1/code", "/fn:prod/configuration", "/fn:1/aliases/prod"] {
        let uri = format!("{FUNCTIONS}{path}");
        assert_eq!(
            rejection(Method::PUT, &uri, json!({})).status(),
            400,
            "{path}"
        );
    }
}

#[test]
fn roles_must_be_iam_roles_in_the_callers_namespace() {
    for (role, status) in [
        (json!("arn:aws:iam::other:role/lambda-exec"), 403),
        (json!("arn:aws:iam::acme:policy/p"), 400),
        (json!("lambda-exec"), 400),
        (Value::Null, 400),
    ] {
        let mut body = create_body("fn", "v1");
        body["Role"] = role.clone();
        assert_eq!(
            rejection(Method::POST, FUNCTIONS, body).status(),
            status,
            "{role}"
        );
    }
}

#[test]
fn unknown_operations_are_not_found() {
    for (method, uri) in [
        (Method::GET, "/"),
        (Method::GET, "/2015-03-31/functionsX"),
        (Method::PATCH, "/2015-03-31/functions/fn"),
        (Method::GET, "/2015-03-31/functions/fn/concurrency"),
        (Method::POST, "/2015-03-31/functions/fn/aliases/prod"),
        (Method::GET, "/2017-03-31/tags"),
    ] {
        assert_eq!(rejection(method, uri, Value::Null).status(), 404, "{uri}");
    }
}

#[tokio::test]
async fn denied_requests_never_execute() {
    let h = Harness::new();
    let req = request(Method::POST, FUNCTIONS, create_body("fn", "v1"));
    let response = dispatch(&h.service, &req, NS, None, |authz| async move {
        assert_eq!(authz.pass_role_arn.as_deref(), Some(ROLE));
        Err(FunctionError::AccessDenied("not authorized".into()))
    })
    .await;
    let message = assert_error(&response, 403, "AccessDeniedException", FUNCTIONS);
    assert_eq!(message, "not authorized");
    assert!(h.metadata.0.lock().functions.is_empty());
    assert!(h.bundles.0.lock().is_empty());
}
