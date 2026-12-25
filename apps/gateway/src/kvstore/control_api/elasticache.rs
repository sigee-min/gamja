//! External AWS ElastiCache compatibility adapter (`POST /` AWS Query XML or `X-Amz-Target` JSON).
//!
//! Translates ElastiCache CRUD & tag actions onto the canonical `KvstoreControlStore` SSOT,
//! authorizing canonical `kvstore:*` IAM actions and formatting wire ARNs via `Arn::to_aws_arn()`.

use super::{
    ControlApiApp, ControlError, ControlHttpRequest, ControlOutput,
    elasticache_wire::{
        ElastiCacheErr, error_response, negotiate_wire_format, ok_response, parse_request,
    },
    freshness_for_mutation,
};
use bytes::Bytes;
use contracts::authz::{Arn, parse_arn};
use gateway_kit::plane::{PlaneClass, PreAuthPermit};
use http::{Response, StatusCode};
use http_body_util::Full;
use kvstore::validate_cluster_id;
use model::ErrorKind;
use std::sync::Arc;

pub(crate) async fn handle_elasticache(
    app: Arc<ControlApiApp>,
    req: &ControlHttpRequest<'_>,
    preauth: PreAuthPermit,
) -> Response<Full<Bytes>> {
    let fmt = negotiate_wire_format(req.headers);
    let (action, op) = match parse_request(fmt, req.headers, req.query, req.body) {
        Ok(op) => op,
        Err(err) => return error_response(fmt, &err, req.req_id),
    };
    let is_write = op.is_write();
    let freshness = freshness_for_mutation(is_write);
    let (caller, preauth) = match app
        .authenticate(req, is_write, false, freshness, preauth)
        .await
    {
        Ok(c) => c,
        Err(e) => return error_response(fmt, &e.into(), req.req_id),
    };
    let cp_permit = match preauth.handoff(PlaneClass::Control) {
        Ok(permit) => permit,
        Err(rej) => {
            return crate::kvstore::plane::elasticache_rejection_response(fmt, rej, req.req_id);
        }
    };
    match app
        .authorize_and_run(caller, op, req.transport, cp_permit)
        .await
    {
        Ok(ControlOutput::OptionalCluster(None)) => error_response(
            fmt,
            &ElastiCacheErr::not_found("CacheCluster not found"),
            req.req_id,
        ),
        Ok(output) => ok_response(fmt, &action, &output, &app.region, req.req_id),
        Err(err) => error_response(fmt, &err.into(), req.req_id),
    }
}

impl From<ControlError> for ElastiCacheErr {
    fn from(err: ControlError) -> Self {
        use ControlError::*;
        match err {
            Unauthenticated(msg) | AccessDenied(msg) => Self::access_denied(msg),
            Unavailable(msg) => {
                Self::new(StatusCode::SERVICE_UNAVAILABLE, "ServiceUnavailable", msg)
            }
            Invalid(msg) => Self::invalid_param(msg),
            Internal(msg) => Self::new(StatusCode::INTERNAL_SERVER_ERROR, "InternalFailure", msg),
            Store(e) => match e.kind() {
                ErrorKind::InvalidArgument => Self::invalid_param(e.to_string()),
                ErrorKind::Conflict => Self::new(
                    StatusCode::BAD_REQUEST,
                    "CacheClusterAlreadyExistsFault",
                    "CacheCluster already exists",
                ),
                ErrorKind::NotFound => Self::not_found("CacheCluster not found"),
                ErrorKind::ResourceExhausted => Self::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "ThrottlingException",
                    e.to_string(),
                ),
                _ => Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalFailure",
                    e.to_string(),
                ),
            },
        }
    }
}

/// Validate a `ResourceName` ARN (`arn:aws:elasticache:...` or `arn:gamja:kvstore:...`) and
/// verify fail-closed that it belongs to `caller_ns` in `region`.
pub(super) fn resolve_caller_cluster_arn(
    region: &str,
    caller_ns: &str,
    raw_arn: &str,
) -> Result<String, ControlError> {
    let parsed = parse_arn(raw_arn.trim())
        .map_err(|_| ControlError::Invalid("invalid ResourceName ARN".into()))?;
    if parsed.canonical_service() != "kvstore" {
        return Err(ControlError::Invalid(
            "ResourceName must be a kvstore/elasticache ARN".into(),
        ));
    }
    let Some(cluster_id) = parsed.resource.strip_prefix("cluster:") else {
        return Err(ControlError::Invalid(
            "ResourceName must reference a cluster ARN".into(),
        ));
    };
    validate_cluster_id(cluster_id).map_err(ControlError::Store)?;
    if !parsed.region.is_empty() && parsed.region != region {
        return Err(ControlError::AccessDenied(
            "ResourceName region does not match gateway region".into(),
        ));
    }
    let expected = Arn::kvstore_cluster(region, caller_ns, cluster_id);
    let same_tenant = parsed.account == caller_ns || parsed.to_aws_arn() == expected.to_aws_arn();
    if !same_tenant {
        return Err(ControlError::AccessDenied(
            "ResourceName belongs to a different tenant namespace".into(),
        ));
    }
    Ok(cluster_id.to_owned())
}
