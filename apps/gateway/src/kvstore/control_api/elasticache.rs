//! External AWS ElastiCache compatibility adapter (`POST /` AWS Query XML or `X-Amz-Target` JSON).
//!
//! Translates ElastiCache CRUD & tag actions onto the canonical `KvstoreControlStore` SSOT,
//! authorizing canonical `kvstore:*` IAM actions and formatting wire ARNs via `Arn::to_aws_arn()`.

use super::{
    ControlApiApp, ControlAuthError, ControlHttpRequest, ControlOp, ControlOpError, ControlOutput,
    elasticache_wire::{
        ElastiCacheErr, ElastiCacheOp, TagOp, error_response, negotiate_wire_format, ok_response,
        parse_request,
    },
    freshness_for_mutation,
};
use bytes::Bytes;
use contracts::{
    authz::{Arn, parse_arn},
    iam_actions::kvstore as kvstore_actions,
};
use gateway_kit::plane::{PlaneClass, PreAuthPermit};
use http::Response;
use http_body_util::Full;
use kvstore::{control::MAX_LIST_CLUSTERS_LIMIT, validate_cluster_id};
use std::sync::Arc;

pub(crate) async fn handle_elasticache(
    app: Arc<ControlApiApp>,
    req: &ControlHttpRequest<'_>,
    preauth: PreAuthPermit,
) -> Response<Full<Bytes>> {
    let fmt = negotiate_wire_format(req.headers);
    let (action, raw_op) = match parse_request(fmt, req.headers, req.query, req.body) {
        Ok(op) => op,
        Err(err) => return error_response(fmt, &err, req.req_id),
    };
    let is_write = match &raw_op {
        ElastiCacheOp::Ready(op) => op.is_write(),
        ElastiCacheOp::Describe { .. } => false,
        ElastiCacheOp::Tag { kind, .. } => !matches!(kind, TagOp::List),
    };
    let freshness = freshness_for_mutation(is_write);
    let (caller, preauth) = match app
        .authenticate(req, is_write, false, freshness, preauth)
        .await
    {
        Ok(c) => c,
        Err(e) => return error_response(fmt, &map_auth_err(e), req.req_id),
    };
    let cp_permit = match preauth.handoff(PlaneClass::Control) {
        Ok(permit) => permit,
        Err(rej) => {
            return crate::kvstore::plane::elasticache_rejection_response(fmt, rej, req.req_id);
        }
    };
    let op = match lower_op(raw_op, &app.region, caller.namespace()) {
        Ok(op) => op,
        Err(err) => return error_response(fmt, &err, req.req_id),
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
        Ok(output) => ok_response(fmt, action, &output, &app.region, req.req_id),
        Err(err) => error_response(fmt, &map_op_err(err), req.req_id),
    }
}

fn lower_op(
    op: ElastiCacheOp,
    region: &str,
    ns: &str,
) -> std::result::Result<ControlOp, ElastiCacheErr> {
    match op {
        ElastiCacheOp::Ready(op) => {
            validate_cluster_id(op.authz_target().1).map_err(map_store_err)?;
            Ok(op)
        }
        ElastiCacheOp::Describe {
            cluster_id,
            max_records,
            marker,
        } => {
            if max_records.is_some_and(|n| !(1..=MAX_LIST_CLUSTERS_LIMIT).contains(&n)) {
                return Err(ElastiCacheErr::invalid_param("MaxRecords must be 1..=100"));
            }
            if let Some(id) = cluster_id {
                if marker.is_some() {
                    return Err(ElastiCacheErr::invalid_param(
                        "Marker cannot be used with CacheClusterId",
                    ));
                }
                validate_cluster_id(&id).map_err(map_store_err)?;
                Ok(ControlOp::Get(id))
            } else {
                Ok(ControlOp::List(
                    kvstore_actions::DESCRIBE_CLUSTERS,
                    max_records,
                    marker,
                ))
            }
        }
        ElastiCacheOp::Tag { resource, kind } => {
            let id = resolve_caller_cluster_arn(region, ns, &resource)?;
            Ok(match kind {
                TagOp::Add(tags) => ControlOp::AddTags(id, tags),
                TagOp::Remove(keys) => ControlOp::RemoveTags(id, keys),
                TagOp::List => ControlOp::ListTags(id),
            })
        }
    }
}

fn map_op_err(err: ControlOpError) -> ElastiCacheErr {
    let (status, code, message) = err.into_parts(true);
    ElastiCacheErr {
        status,
        code,
        message,
    }
}

fn map_auth_err(err: ControlAuthError) -> ElastiCacheErr {
    map_op_err(ControlOpError::Auth(err))
}

fn map_store_err(err: model::Error) -> ElastiCacheErr {
    map_op_err(ControlOpError::Store(err))
}

/// Validate a `ResourceName` ARN (`arn:aws:elasticache:...` or `arn:gamja:kvstore:...`) and
/// verify fail-closed that it belongs to `caller_ns` in `region`.
fn resolve_caller_cluster_arn(
    region: &str,
    caller_ns: &str,
    raw_arn: &str,
) -> std::result::Result<String, ElastiCacheErr> {
    let parsed = parse_arn(raw_arn.trim())
        .map_err(|_| ElastiCacheErr::invalid_param("invalid ResourceName ARN"))?;
    if parsed.canonical_service() != "kvstore" {
        return Err(ElastiCacheErr::invalid_param(
            "ResourceName must be a kvstore/elasticache ARN",
        ));
    }
    let Some(cluster_id) = parsed.resource.strip_prefix("cluster:") else {
        return Err(ElastiCacheErr::invalid_param(
            "ResourceName must reference a cluster ARN",
        ));
    };
    validate_cluster_id(cluster_id).map_err(map_store_err)?;
    if !parsed.region.is_empty() && parsed.region != region {
        return Err(ElastiCacheErr::access_denied(
            "ResourceName region does not match gateway region",
        ));
    }
    let expected = Arn::kvstore_cluster(region, caller_ns, cluster_id);
    let same_tenant = parsed.account == caller_ns || parsed.to_aws_arn() == expected.to_aws_arn();
    if !same_tenant {
        return Err(ElastiCacheErr::access_denied(
            "ResourceName belongs to a different tenant namespace",
        ));
    }
    Ok(cluster_id.to_owned())
}
