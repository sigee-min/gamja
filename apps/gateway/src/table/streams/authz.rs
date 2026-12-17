//! SigV4 + IAM authorization and namespace isolation for DynamoDB Streams operations.

use super::{resolve_iterator_token, resolve_stream_arn};
use crate::table::{
    auth_sigv4::{SigV4Request, SigV4Verifier, TableAuthContext},
    error::{DynamoError, DynamoErrorCode},
    mapper::TargetOp,
};
use serde_json::Value;

/// Returns `true` when `op` is a `DynamoDBStreams_20120810` read operation.
#[must_use]
pub(crate) const fn is_stream_op(op: TargetOp) -> bool {
    matches!(
        op,
        TargetOp::ListStreams
            | TargetOp::DescribeStream
            | TargetOp::GetShardIterator
            | TargetOp::GetRecords
    )
}

/// Request-scoped inputs for authorizing a `DynamoDBStreams_20120810` operation.
pub(crate) struct StreamAuthzParams<'a> {
    pub region: &'a str,
    pub stream_token_key: Option<&'a [u8; 32]>,
    pub op: TargetOp,
    pub action: &'a str,
    pub body: &'a Value,
}

/// Authorize a `DynamoDBStreams_20120810` request through [`SigV4Verifier`] (`GatewaySigV4Authorizer`)
/// with strict namespace isolation, returning the verified caller namespace.
pub(crate) async fn authorize_stream_op(
    verifier: &SigV4Verifier,
    params: StreamAuthzParams<'_>,
    request: SigV4Request<'_>,
    auth_ctx: &TableAuthContext<'_>,
) -> Result<String, DynamoError> {
    let StreamAuthzParams {
        region,
        stream_token_key,
        op,
        action,
        body,
    } = params;
    match op {
        TargetOp::ListStreams => {
            if let Some(table) = body.get("TableName").and_then(Value::as_str)
                && contracts::table::is_platform_table_name(table)
            {
                return Err(DynamoError::access_denied(format!(
                    "access to platform-managed table '{table}' is forbidden"
                )));
            }
            let id = verifier
                .verify_and_authorize_resource_arn_ctx(
                    request,
                    action,
                    "*".to_owned(),
                    false,
                    auth_ctx,
                )
                .await?;
            Ok(id.namespace)
        }
        TargetOp::DescribeStream | TargetOp::GetShardIterator => {
            let raw_arn = body
                .get("StreamArn")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let parsed = match raw_arn.map(|raw| resolve_stream_arn(raw, region)) {
                Some(Ok(p)) => p,
                Some(Err(err)) => {
                    let _ = verifier
                        .verify_session_only_ctx(request, false, auth_ctx)
                        .await?;
                    return Err(err);
                }
                None => {
                    let _ = verifier
                        .verify_session_only_ctx(request, false, auth_ctx)
                        .await?;
                    return Err(DynamoError::validation(
                        "missing required string field 'StreamArn'",
                    ));
                }
            };
            if contracts::table::is_platform_table_name(&parsed.table_name) {
                return Err(DynamoError::access_denied(format!(
                    "access to platform-managed table '{}' is forbidden",
                    parsed.table_name
                )));
            }
            let id = verifier
                .verify_and_authorize_resource_arn_ctx(
                    request,
                    action,
                    parsed.canonical_arn,
                    false,
                    auth_ctx,
                )
                .await?;
            if parsed.namespace != id.namespace {
                return Err(DynamoError::access_denied(
                    "cross-namespace stream access is forbidden",
                ));
            }
            Ok(id.namespace)
        }
        TargetOp::GetRecords => {
            let key = stream_token_key.ok_or_else(|| {
                DynamoError::new(
                    DynamoErrorCode::InternalServerError,
                    "stream iterator token key not configured",
                )
            })?;
            let raw_iter = body
                .get("ShardIterator")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let token = match raw_iter.map(|raw| resolve_iterator_token(key, raw, region)) {
                Some(Ok(tok)) => tok,
                Some(Err(err)) => {
                    let _ = verifier
                        .verify_session_only_ctx(request, false, auth_ctx)
                        .await?;
                    return Err(err);
                }
                None => {
                    let _ = verifier
                        .verify_session_only_ctx(request, false, auth_ctx)
                        .await?;
                    return Err(DynamoError::validation(
                        "missing required string field 'ShardIterator'",
                    ));
                }
            };
            if contracts::table::is_platform_table_name(&token.table_name) {
                return Err(DynamoError::access_denied(format!(
                    "access to platform-managed table '{}' is forbidden",
                    token.table_name
                )));
            }
            let resource_arn = token.canonical_arn();
            let id = verifier
                .verify_and_authorize_resource_arn_ctx(
                    request,
                    action,
                    resource_arn,
                    false,
                    auth_ctx,
                )
                .await?;
            if token.namespace != id.namespace {
                return Err(DynamoError::access_denied(
                    "cross-namespace stream access is forbidden",
                ));
            }
            Ok(id.namespace)
        }
        _ => unreachable!("is_stream_op matched non-stream op"),
    }
}
