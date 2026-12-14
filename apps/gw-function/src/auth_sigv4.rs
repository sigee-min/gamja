use auth::{authz::VerifiedServiceInvocation, sigv4::SigV4ErrorKind};
use contracts::authz::LAMBDA_SERVICE_PRINCIPAL;
use function::{FunctionError, FunctionResult, aws::router::RouteAuthorization};
use gateway_kit::{
    security::FrontDoorTransport,
    sigv4::{
        GatewaySigV4Authorizer, GatewaySigV4Error, SigV4AuthzInput, VerificationFreshness,
        VerifiedSigV4Session,
    },
};

pub(crate) async fn authorize(
    authorizer: &GatewaySigV4Authorizer,
    session: &VerifiedSigV4Session,
    route: RouteAuthorization,
    resource_policy_json: Option<String>,
    transport: FrontDoorTransport,
    request_id: Option<contracts::RequestId>,
    freshness: VerificationFreshness,
) -> FunctionResult<()> {
    let resource_policy_namespace = resource_policy_json
        .as_ref()
        .map(|_| session.namespace().to_owned());
    authorizer
        .authorize_session_with_freshness(
            session,
            SigV4AuthzInput {
                action: route.action.into(),
                resource_arn: route.resource_arn,
                resource_policy_json,
                resource_policy_namespace,
                transport,
                deny_message: "caller policy denies requested Lambda operation",
                request_id,
                ..Default::default()
            },
            freshness,
        )
        .await
        .map_err(map_error)?;

    if let Some(role) = route.pass_role_arn {
        authorizer
            .authorize_session_with_freshness(
                session,
                SigV4AuthzInput {
                    action: contracts::iam_actions::iam::PASS_ROLE.into(),
                    resource_arn: role,
                    passed_to_service: Some(LAMBDA_SERVICE_PRINCIPAL.into()),
                    transport,
                    deny_message: "caller policy denies passing this role to Lambda",
                    request_id,
                    ..Default::default()
                },
                freshness,
            )
            .await
            .map_err(map_error)?;
    }

    if let Some(s3_arn) = route.s3_code_arn {
        s3_code_bucket(&s3_arn)?;
        authorizer
            .authorize_owned_s3_object(
                session,
                SigV4AuthzInput {
                    action: contracts::iam_actions::s3::GET_OBJECT.into(),
                    resource_arn: s3_arn,
                    transport,
                    deny_message: "caller policy denies reading function code from S3",
                    request_id,
                    ..Default::default()
                },
                freshness,
            )
            .await
            .map_err(map_error)?;
    }

    if let Some(target_fn_arn) = route.target_function_arn {
        authorizer
            .authorize_session_with_freshness(
                session,
                SigV4AuthzInput {
                    action: route.action.into(),
                    resource_arn: target_fn_arn,
                    transport,
                    deny_message: "caller policy denies retargeting event source mapping to this function",
                    request_id,
                    ..Default::default()
                },
                freshness,
            )
            .await
            .map_err(map_error)?;
    }
    Ok(())
}

/// Bucket of an S3 function-code object ARN (`arn:{gamja,aws}:s3:::<bucket>/<key>`), parsed by the
/// canonical `contracts::authz::parse_s3_arn`; bucket-only, scoped, or malformed ARNs fail closed.
fn s3_code_bucket(s3_arn: &str) -> FunctionResult<String> {
    contracts::authz::parse_s3_arn(s3_arn)
        .ok()
        .filter(|s3| s3.key.as_deref().is_some_and(|key| !key.is_empty()))
        .map(|s3| s3.bucket)
        .ok_or_else(|| FunctionError::invalid("invalid S3 code resource ARN"))
}

pub(crate) async fn authorize_service(
    authorizer: &GatewaySigV4Authorizer,
    verified: &VerifiedServiceInvocation,
    route: RouteAuthorization,
    resource_policy_json: Option<String>,
    transport: FrontDoorTransport,
    request_id: Option<contracts::RequestId>,
) -> FunctionResult<()> {
    if resource_policy_json.is_none() {
        return Err(FunctionError::AccessDenied(
            "function resource policy denies service invocation".into(),
        ));
    }
    authorizer
        .authorize_principal(
            verified.principal.clone(),
            SigV4AuthzInput {
                action: route.action.into(),
                resource_arn: route.resource_arn,
                source_arn: Some(verified.claims.source_arn.clone()),
                source_account: Some(verified.claims.source_account.clone()),
                resource_policy_json,
                resource_policy_namespace: Some(verified.claims.source_account.clone()),
                transport,
                deny_message: "function resource policy denies service invocation",
                request_id,
                ..Default::default()
            },
        )
        .await
        .map_err(map_error)
}

pub(crate) fn map_error(error: GatewaySigV4Error) -> FunctionError {
    match error {
        GatewaySigV4Error::InvalidHeader(message) => FunctionError::invalid(message),
        GatewaySigV4Error::SigV4(error) => match error.kind {
            SigV4ErrorKind::InvalidHeader => FunctionError::invalid(error.message),
            _ => FunctionError::AccessDenied(error.message),
        },
        GatewaySigV4Error::StaleSecuritySync => {
            FunctionError::AccessDenied("security state synchronization is stale".into())
        }
        GatewaySigV4Error::NoAuthority | GatewaySigV4Error::UnknownAccessKey => {
            FunctionError::AccessDenied("invalid or expired AWS access key".into())
        }
        GatewaySigV4Error::TokenExpired => {
            FunctionError::AccessDenied("security token expired".into())
        }
        GatewaySigV4Error::InvalidSecurityToken => {
            FunctionError::AccessDenied("invalid security token".into())
        }
        GatewaySigV4Error::Quarantined => {
            FunctionError::AccessDenied(contracts::QUARANTINED_MSG.into())
        }
        GatewaySigV4Error::AccessDenied(message) => FunctionError::AccessDenied(message),
        GatewaySigV4Error::Backend(message) => FunctionError::Service(message),
    }
}

#[cfg(test)]
mod tests {
    use super::s3_code_bucket;

    #[test]
    fn s3_code_bucket_accepts_canonical_and_aws_partitions() {
        for arn in [
            "arn:gamja:s3:::code-bucket/fn.zip",
            "arn:aws:s3:::code-bucket/dir/fn.zip",
        ] {
            assert_eq!(s3_code_bucket(arn).unwrap(), "code-bucket", "{arn}");
        }
    }

    #[test]
    fn s3_code_bucket_fails_closed_for_malformed_wrong_service_and_scoped_arns() {
        for arn in [
            "",
            "code-bucket/fn.zip",
            "arn:other:s3:::code-bucket/fn.zip",
            "arn:aws:s3:::code-bucket",
            "arn:aws:s3:::code-bucket/",
            "arn:aws:s3::tenant-b:code-bucket/fn.zip",
            "arn:gamja:s3:us-east-1::code-bucket/fn.zip",
            "arn:aws:s3:::code-bucket/../fn.zip",
            "arn:aws:lambda:us-east-1:root:function:code-bucket",
        ] {
            assert!(s3_code_bucket(arn).is_err(), "{arn}");
        }
    }
}
