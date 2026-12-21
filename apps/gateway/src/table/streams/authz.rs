//! SigV4 + IAM authorization and namespace isolation for DynamoDB Streams operations.

use super::{resolve_iterator_token, resolve_stream_arn};
use crate::table::{
    auth_sigv4::{SigV4Request, SigV4Verifier, TableAuthContext},
    error::{DynamoError, DynamoErrorCode},
    mapper::TableOpSpec,
};
use serde_json::Value;

/// Authorization mode derived from a stream operation's [`crate::table::mapper::TableScope`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StreamAuthzMode {
    List,
    StreamArn,
    ShardIterator,
}

/// Request-scoped inputs for authorizing a `DynamoDBStreams_20120810` operation.
pub(crate) struct StreamAuthzParams<'a> {
    pub region: &'a str,
    pub stream_token_key: Option<&'a [u8; 32]>,
    pub spec: &'static TableOpSpec,
    pub mode: StreamAuthzMode,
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
    match params.mode {
        StreamAuthzMode::List => {
            if let Some(table) = params.body.get("TableName").and_then(Value::as_str)
                && contracts::table::is_platform_table_name(table)
            {
                return Err(DynamoError::access_denied(format!(
                    "access to platform-managed table '{table}' is forbidden"
                )));
            }
            let id = verifier
                .verify_and_authorize_resource_arn_ctx(
                    request,
                    params.spec.iam_action,
                    "*".to_owned(),
                    false,
                    auth_ctx,
                )
                .await?;
            Ok(id.namespace)
        }
        StreamAuthzMode::StreamArn => {
            authorize_stream_resource(verifier, request, auth_ctx, &params, "StreamArn", |raw| {
                resolve_stream_arn(raw, params.region)
                    .map(|p| (p.table_name, p.namespace, p.canonical_arn))
            })
            .await
        }
        StreamAuthzMode::ShardIterator => {
            let key = params.stream_token_key.ok_or_else(|| {
                DynamoError::new(
                    DynamoErrorCode::InternalServerError,
                    "stream iterator token key not configured",
                )
            })?;
            authorize_stream_resource(
                verifier,
                request,
                auth_ctx,
                &params,
                "ShardIterator",
                |raw| {
                    resolve_iterator_token(key, raw, params.region).map(|tok| {
                        let arn = tok.canonical_arn();
                        (tok.table_name, tok.namespace, arn)
                    })
                },
            )
            .await
        }
    }
}

async fn authorize_stream_resource(
    verifier: &SigV4Verifier,
    request: SigV4Request<'_>,
    auth_ctx: &TableAuthContext<'_>,
    params: &StreamAuthzParams<'_>,
    field: &str,
    resolve: impl FnOnce(&str) -> Result<(String, String, String), DynamoError>,
) -> Result<String, DynamoError> {
    let raw = params
        .body
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let (table_name, namespace, canonical_arn) = match raw.map(resolve) {
        Some(Ok(resolved)) => resolved,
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
            return Err(DynamoError::validation(format!(
                "missing required string field '{field}'"
            )));
        }
    };
    if contracts::table::is_platform_table_name(&table_name) {
        return Err(DynamoError::access_denied(format!(
            "access to platform-managed table '{table_name}' is forbidden"
        )));
    }
    let id = verifier
        .verify_and_authorize_resource_arn_ctx(
            request,
            params.spec.iam_action,
            canonical_arn,
            false,
            auth_ctx,
        )
        .await?;
    if namespace != id.namespace {
        return Err(DynamoError::access_denied(
            "cross-namespace stream access is forbidden",
        ));
    }
    Ok(id.namespace)
}
