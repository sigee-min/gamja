//! AWS Lambda interface contract regression checks.

use function::aws::{error::FunctionError, validation::validate_role_arn};
use function::record::{InvocationSource, InvocationStatus};

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Ok,
    Invalid,
    Denied,
}

#[test]
fn validate_role_arn_preserves_function_contract() {
    let cases: &[(&str, &str, Outcome)] = &[
        ("arn:gamja:iam::acme:role/lambda-exec", "acme", Outcome::Ok),
        (
            "arn:aws:iam::000000000000:role/team/lambda-exec",
            "root",
            Outcome::Ok,
        ),
        (
            "arn:aws:iam::000000000000:role/lambda-exec",
            "000000000000",
            Outcome::Denied,
        ),
        (
            "arn:gamja:iam::acme:role/lambda-exec",
            "other",
            Outcome::Denied,
        ),
        (
            "  arn:gamja:iam::acme:role/lambda-exec  ",
            "acme",
            Outcome::Invalid,
        ),
        ("", "acme", Outcome::Invalid),
        ("not-an-arn", "acme", Outcome::Invalid),
        (
            "arn:other:iam::acme:role/lambda-exec",
            "acme",
            Outcome::Invalid,
        ),
        (
            "arn:gamja:s3:::bucket/role/lambda-exec",
            "acme",
            Outcome::Invalid,
        ),
        (
            "arn:aws:sts::acme:assumed-role/lambda-exec/sess",
            "acme",
            Outcome::Invalid,
        ),
        ("arn:gamja:iam::acme:user/alice", "acme", Outcome::Invalid),
        ("arn:gamja:iam:::role/lambda-exec", "acme", Outcome::Invalid),
        ("arn:gamja:iam::acme:role/", "acme", Outcome::Invalid),
        ("arn:gamja:iam::acme:role/a/../b", "acme", Outcome::Invalid),
    ];

    for &(role_arn, namespace, ref expected) in cases {
        let actual = match validate_role_arn(role_arn, namespace) {
            Ok(()) => Outcome::Ok,
            Err(FunctionError::InvalidParameterValue(_)) => Outcome::Invalid,
            Err(FunctionError::AccessDenied(msg))
                if msg == "Cross-account pass role is not allowed" =>
            {
                Outcome::Denied
            }
            Err(other) => panic!("unexpected error for {role_arn:?}: {other:?}"),
        };
        assert_eq!(
            actual, *expected,
            "role_arn={role_arn:?}, namespace={namespace:?}"
        );
    }
    for raw in ["Sync", "Async", "Esm{m}", "S3", "Schedule"] {
        let source = InvocationSource::decode_attr(raw).unwrap();
        assert_eq!(source.encode_attr(), raw);
    }
    for raw in ["Succeeded", "Failed", "Retrying", "DeadLettered"] {
        assert_eq!(InvocationStatus::parse(raw).unwrap().as_str(), raw);
    }
}
