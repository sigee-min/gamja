//! External AWS ElastiCache compatibility adapter (`POST /` AWS Query XML or `X-Amz-Target` JSON).
//!
//! Translates ElastiCache CRUD & tag actions onto the canonical `KvstoreControlStore` SSOT,
//! authorizing canonical `kvstore:*` IAM actions and formatting wire ARNs via `Arn::to_aws_arn()`.

use super::{
    ControlApiApp, ControlAuthError, ControlHttpRequest,
    elasticache_wire::{
        ElastiCacheErr, ElastiCacheOp, OpResult, error_response, negotiate_wire_format,
        ok_response, parse_request,
    },
    freshness_for_mutation,
};
use bytes::Bytes;
use contracts::{
    authz::{Arn, parse_arn},
    iam_actions::kvstore as kvstore_actions,
};
use gateway_kit::{
    plane::{PlaneClass, PlanePermit, PreAuthPermit},
    sigv4::VerificationFreshness,
};
use http::{Response, StatusCode};
use http_body_util::Full;
use kvstore::{
    ClusterPage, CreateClusterInput, ModifyClusterInput, control::MAX_LIST_CLUSTERS_LIMIT,
    validate_cluster_id,
};
use model::ErrorKind;
use std::sync::Arc;

pub(crate) async fn handle_elasticache(
    app: Arc<ControlApiApp>,
    req: &ControlHttpRequest<'_>,
    preauth: PreAuthPermit,
) -> Response<Full<Bytes>> {
    let fmt = negotiate_wire_format(req.headers);
    let op = match parse_request(fmt, req.headers, req.query, req.body) {
        Ok(op) => op,
        Err(err) => return error_response(fmt, &err, req.req_id),
    };
    let is_write = !matches!(
        op,
        ElastiCacheOp::DescribeCacheClusters { .. } | ElastiCacheOp::ListTagsForResource { .. }
    );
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
        Err(rej) => return crate::plane::elasticache_rejection_response(fmt, rej, req.req_id),
    };
    let ns = caller.namespace().to_owned();

    match execute_op(&app, caller, &ns, op, req.transport, freshness, cp_permit).await {
        Ok((action, payload)) => ok_response(fmt, action, payload, &app.region, req.req_id),
        Err(err) => error_response(fmt, &err, req.req_id),
    }
}

async fn execute_op(
    app: &Arc<ControlApiApp>,
    caller: super::ControlCaller,
    ns: &str,
    op: ElastiCacheOp,
    transport: auth::http::front_door::FrontDoorTransport,
    freshness: VerificationFreshness,
    cp_permit: PlanePermit,
) -> std::result::Result<(&'static str, OpResult), ElastiCacheErr> {
    match op {
        ElastiCacheOp::CreateCacheCluster {
            cluster_id,
            engine,
            port,
            tls_enabled,
            tags,
        } => {
            validate_cluster_id(&cluster_id).map_err(map_store_err)?;
            let arn = Arn::kvstore_cluster(&app.region, ns, &cluster_id).to_gamja_arn();
            let cp_permit = app
                .authorize(
                    caller,
                    kvstore_actions::CREATE_CLUSTER,
                    arn,
                    transport,
                    freshness,
                    cp_permit,
                )
                .await
                .map_err(map_auth_err)?;
            validate_public_port(port, app.store.endpoint_port())?;
            let input = CreateClusterInput {
                namespace: ns.to_owned(),
                cluster_id,
                engine,
                tls_enabled: tls_enabled.unwrap_or(app.default_tls_enabled),
                tags,
            };
            let store = Arc::clone(&app.store);
            let rec = run_blocking(app, cp_permit, move || store.create_cluster(input)).await?;
            Ok(("CreateCacheCluster", OpResult::SingleCluster(rec)))
        }
        ElastiCacheOp::DescribeCacheClusters {
            cluster_id,
            max_records,
            marker,
        } => {
            if max_records.is_some_and(|n| !(1..=MAX_LIST_CLUSTERS_LIMIT).contains(&n)) {
                return Err(ElastiCacheErr::invalid_param("MaxRecords must be 1..=100"));
            }
            if let Some(ref id) = cluster_id {
                if marker.is_some() {
                    return Err(ElastiCacheErr::invalid_param(
                        "Marker cannot be used with CacheClusterId",
                    ));
                }
                validate_cluster_id(id).map_err(map_store_err)?;
                let arn = Arn::kvstore_cluster(&app.region, ns, id).to_gamja_arn();
                let cp_permit = app
                    .authorize(
                        caller,
                        kvstore_actions::DESCRIBE_CLUSTERS,
                        arn,
                        transport,
                        freshness,
                        cp_permit,
                    )
                    .await
                    .map_err(map_auth_err)?;
                let store = Arc::clone(&app.store);
                let ns_owned = ns.to_owned();
                let id_owned = id.clone();
                let rec = run_blocking(app, cp_permit, move || {
                    store.get_cluster(&ns_owned, &id_owned)
                })
                .await?
                .ok_or_else(|| ElastiCacheErr::not_found("CacheCluster not found"))?;
                Ok((
                    "DescribeCacheClusters",
                    OpResult::ClusterList(ClusterPage {
                        records: vec![rec],
                        next_token: None,
                    }),
                ))
            } else {
                let arn = Arn::kvstore_cluster(&app.region, ns, "*").to_gamja_arn();
                let cp_permit = app
                    .authorize(
                        caller,
                        kvstore_actions::DESCRIBE_CLUSTERS,
                        arn,
                        transport,
                        freshness,
                        cp_permit,
                    )
                    .await
                    .map_err(map_auth_err)?;
                let store = Arc::clone(&app.store);
                let ns_owned = ns.to_owned();
                let list = run_blocking(app, cp_permit, move || {
                    store.list_clusters(&ns_owned, max_records, marker.as_deref())
                })
                .await?;
                Ok(("DescribeCacheClusters", OpResult::ClusterList(list)))
            }
        }
        ElastiCacheOp::DeleteCacheCluster { cluster_id } => {
            validate_cluster_id(&cluster_id).map_err(map_store_err)?;
            let arn = Arn::kvstore_cluster(&app.region, ns, &cluster_id).to_gamja_arn();
            let cp_permit = app
                .authorize(
                    caller,
                    kvstore_actions::DELETE_CLUSTER,
                    arn,
                    transport,
                    freshness,
                    cp_permit,
                )
                .await
                .map_err(map_auth_err)?;
            let store = Arc::clone(&app.store);
            let ns_owned = ns.to_owned();
            let rec = run_blocking(app, cp_permit, move || {
                store.delete_cluster(&ns_owned, &cluster_id)
            })
            .await?;
            Ok(("DeleteCacheCluster", OpResult::SingleCluster(rec)))
        }
        ElastiCacheOp::ModifyCacheCluster {
            cluster_id,
            port,
            tls_enabled,
        } => {
            validate_cluster_id(&cluster_id).map_err(map_store_err)?;
            let arn = Arn::kvstore_cluster(&app.region, ns, &cluster_id).to_gamja_arn();
            let cp_permit = app
                .authorize(
                    caller,
                    kvstore_actions::MODIFY_CLUSTER,
                    arn,
                    transport,
                    freshness,
                    cp_permit,
                )
                .await
                .map_err(map_auth_err)?;
            validate_public_port(port, app.store.endpoint_port())?;
            let input = ModifyClusterInput {
                namespace: ns.to_owned(),
                cluster_id,
                tls_enabled,
                tags: None,
            };
            let store = Arc::clone(&app.store);
            let rec = run_blocking(app, cp_permit, move || store.modify_cluster(input)).await?;
            Ok(("ModifyCacheCluster", OpResult::SingleCluster(rec)))
        }
        ElastiCacheOp::AddTagsToResource {
            resource_name,
            tags,
        } => {
            let cluster_id = resolve_caller_cluster_arn(&app.region, ns, &resource_name)?;
            let arn = Arn::kvstore_cluster(&app.region, ns, &cluster_id).to_gamja_arn();
            let cp_permit = app
                .authorize(
                    caller,
                    kvstore_actions::TAG_RESOURCE,
                    arn,
                    transport,
                    freshness,
                    cp_permit,
                )
                .await
                .map_err(map_auth_err)?;
            let store = Arc::clone(&app.store);
            let ns_owned = ns.to_owned();
            let updated = run_blocking(app, cp_permit, move || {
                store.add_tags(&ns_owned, &cluster_id, tags)
            })
            .await?;
            Ok(("AddTagsToResource", OpResult::TagList(updated)))
        }
        ElastiCacheOp::RemoveTagsFromResource {
            resource_name,
            tag_keys,
        } => {
            let cluster_id = resolve_caller_cluster_arn(&app.region, ns, &resource_name)?;
            let arn = Arn::kvstore_cluster(&app.region, ns, &cluster_id).to_gamja_arn();
            let cp_permit = app
                .authorize(
                    caller,
                    kvstore_actions::UNTAG_RESOURCE,
                    arn,
                    transport,
                    freshness,
                    cp_permit,
                )
                .await
                .map_err(map_auth_err)?;
            let store = Arc::clone(&app.store);
            let ns_owned = ns.to_owned();
            let updated = run_blocking(app, cp_permit, move || {
                store.remove_tags(&ns_owned, &cluster_id, &tag_keys)
            })
            .await?;
            Ok(("RemoveTagsFromResource", OpResult::TagList(updated)))
        }
        ElastiCacheOp::ListTagsForResource { resource_name } => {
            let cluster_id = resolve_caller_cluster_arn(&app.region, ns, &resource_name)?;
            let arn = Arn::kvstore_cluster(&app.region, ns, &cluster_id).to_gamja_arn();
            let cp_permit = app
                .authorize(
                    caller,
                    kvstore_actions::LIST_TAGS,
                    arn,
                    transport,
                    freshness,
                    cp_permit,
                )
                .await
                .map_err(map_auth_err)?;
            let store = Arc::clone(&app.store);
            let ns_owned = ns.to_owned();
            let tags = run_blocking(app, cp_permit, move || {
                store.list_tags(&ns_owned, &cluster_id)
            })
            .await?;
            Ok(("ListTagsForResource", OpResult::TagList(tags)))
        }
    }
}

fn validate_public_port(
    port: Option<u16>,
    public_port: u16,
) -> std::result::Result<(), ElastiCacheErr> {
    if port.is_some_and(|p| p != public_port) {
        return Err(ElastiCacheErr::invalid_param(
            "Port must match the configured shared RESP endpoint",
        ));
    }
    Ok(())
}

async fn run_blocking<T, F>(
    app: &ControlApiApp,
    permit: PlanePermit,
    f: F,
) -> std::result::Result<T, ElastiCacheErr>
where
    T: Send + 'static,
    F: FnOnce() -> model::Result<T> + Send + 'static,
{
    let (res, _permit) = app
        .run_control_store(permit, f)
        .await
        .map_err(|_| ElastiCacheErr {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "InternalFailure",
            message: "control store worker failed".into(),
        })?;
    res.map_err(map_store_err)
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

fn map_auth_err(err: ControlAuthError) -> ElastiCacheErr {
    match err {
        ControlAuthError::Unauthenticated(msg) | ControlAuthError::AccessDenied(msg) => {
            ElastiCacheErr::access_denied(msg)
        }
        ControlAuthError::Unavailable(msg) => ElastiCacheErr {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "ServiceUnavailable",
            message: msg,
        },
        ControlAuthError::Backend(msg) => {
            model::log::error(
                "gw-kvstore",
                "authorization backend failure",
                &[model::log::Field::str("error", &msg)],
            );
            ElastiCacheErr {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "InternalFailure",
                message: super::AUTHZ_BACKEND_ERROR_MSG.into(),
            }
        }
    }
}

fn map_store_err(err: model::Error) -> ElastiCacheErr {
    match err.kind() {
        ErrorKind::InvalidArgument => ElastiCacheErr::invalid_param(err.to_string()),
        ErrorKind::Conflict => ElastiCacheErr::already_exists("CacheCluster already exists"),
        ErrorKind::NotFound => ElastiCacheErr::not_found("CacheCluster not found"),
        ErrorKind::ResourceExhausted => ElastiCacheErr {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "ThrottlingException",
            message: err.to_string(),
        },
        _ => ElastiCacheErr {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "InternalFailure",
            message: err.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_auth_error_returns_500_with_safe_message_and_logs_internal_detail() {
        let secret = "internal-elasticache-authz-rpc-detail";
        let capture = model::log::LogCapture::new(model::log::LogLevel::Error);
        let err = map_auth_err(ControlAuthError::Backend(secret.into()));
        assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.code, "InternalFailure");
        assert_eq!(err.message, super::super::AUTHZ_BACKEND_ERROR_MSG);
        assert!(!err.message.contains(secret));
        assert!(
            capture.snapshot().contains(secret),
            "internal backend error detail must be logged"
        );
    }
}
