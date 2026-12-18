//! External AWS ElastiCache compatibility adapter (`POST /` AWS Query XML or `X-Amz-Target` JSON).
//!
//! Translates ElastiCache CRUD & tag actions onto the canonical `KvstoreControlStore` SSOT,
//! authorizing canonical `kvstore:*` IAM actions and formatting wire ARNs via `Arn::to_aws_arn()`.

use super::{
    ControlApiApp, ControlAuthError, ControlHttpRequest, ControlOpError,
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
        Err(rej) => {
            return crate::kvstore::plane::elasticache_rejection_response(fmt, rej, req.req_id);
        }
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
    let default_tls = app.default_tls_enabled;
    match op {
        ElastiCacheOp::CreateCacheCluster {
            cluster_id,
            engine,
            port,
            tls_enabled,
            tags,
        } => {
            validate_cluster_id(&cluster_id).map_err(map_store_err)?;
            let id_ref = cluster_id.clone();
            let rec = app
                .authorize_and_run(
                    caller,
                    kvstore_actions::CREATE_CLUSTER,
                    &id_ref,
                    transport,
                    freshness,
                    cp_permit,
                    move |store, namespace| {
                        validate_public_port(port, store.endpoint_port())?;
                        store.create_cluster(CreateClusterInput {
                            namespace,
                            cluster_id,
                            engine,
                            tls_enabled: tls_enabled.unwrap_or(default_tls),
                            tags,
                        })
                    },
                )
                .await
                .map_err(map_op_err)?;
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
            if let Some(id) = cluster_id {
                if marker.is_some() {
                    return Err(ElastiCacheErr::invalid_param(
                        "Marker cannot be used with CacheClusterId",
                    ));
                }
                validate_cluster_id(&id).map_err(map_store_err)?;
                let id_ref = id.clone();
                let rec = app
                    .authorize_and_run(
                        caller,
                        kvstore_actions::DESCRIBE_CLUSTERS,
                        &id_ref,
                        transport,
                        freshness,
                        cp_permit,
                        move |store, ns| store.get_cluster(&ns, &id),
                    )
                    .await
                    .map_err(map_op_err)?
                    .ok_or_else(|| ElastiCacheErr::not_found("CacheCluster not found"))?;
                Ok((
                    "DescribeCacheClusters",
                    OpResult::ClusterList(ClusterPage {
                        records: vec![rec],
                        next_token: None,
                    }),
                ))
            } else {
                let list = app
                    .authorize_and_run(
                        caller,
                        kvstore_actions::DESCRIBE_CLUSTERS,
                        "*",
                        transport,
                        freshness,
                        cp_permit,
                        move |store, ns| store.list_clusters(&ns, max_records, marker.as_deref()),
                    )
                    .await
                    .map_err(map_op_err)?;
                Ok(("DescribeCacheClusters", OpResult::ClusterList(list)))
            }
        }
        ElastiCacheOp::DeleteCacheCluster { cluster_id } => {
            validate_cluster_id(&cluster_id).map_err(map_store_err)?;
            let id_ref = cluster_id.clone();
            let rec = app
                .authorize_and_run(
                    caller,
                    kvstore_actions::DELETE_CLUSTER,
                    &id_ref,
                    transport,
                    freshness,
                    cp_permit,
                    move |store, ns| store.delete_cluster(&ns, &cluster_id),
                )
                .await
                .map_err(map_op_err)?;
            Ok(("DeleteCacheCluster", OpResult::SingleCluster(rec)))
        }
        ElastiCacheOp::ModifyCacheCluster {
            cluster_id,
            port,
            tls_enabled,
        } => {
            validate_cluster_id(&cluster_id).map_err(map_store_err)?;
            let id_ref = cluster_id.clone();
            let rec = app
                .authorize_and_run(
                    caller,
                    kvstore_actions::MODIFY_CLUSTER,
                    &id_ref,
                    transport,
                    freshness,
                    cp_permit,
                    move |store, namespace| {
                        validate_public_port(port, store.endpoint_port())?;
                        store.modify_cluster(ModifyClusterInput {
                            namespace,
                            cluster_id,
                            tls_enabled,
                            tags: None,
                        })
                    },
                )
                .await
                .map_err(map_op_err)?;
            Ok(("ModifyCacheCluster", OpResult::SingleCluster(rec)))
        }
        ElastiCacheOp::AddTagsToResource {
            resource_name,
            tags,
        } => {
            let cluster_id = resolve_caller_cluster_arn(&app.region, ns, &resource_name)?;
            let id_ref = cluster_id.clone();
            let updated = app
                .authorize_and_run(
                    caller,
                    kvstore_actions::TAG_RESOURCE,
                    &id_ref,
                    transport,
                    freshness,
                    cp_permit,
                    move |store, ns| store.add_tags(&ns, &cluster_id, tags),
                )
                .await
                .map_err(map_op_err)?;
            Ok(("AddTagsToResource", OpResult::TagList(updated)))
        }
        ElastiCacheOp::RemoveTagsFromResource {
            resource_name,
            tag_keys,
        } => {
            let cluster_id = resolve_caller_cluster_arn(&app.region, ns, &resource_name)?;
            let id_ref = cluster_id.clone();
            let updated = app
                .authorize_and_run(
                    caller,
                    kvstore_actions::UNTAG_RESOURCE,
                    &id_ref,
                    transport,
                    freshness,
                    cp_permit,
                    move |store, ns| store.remove_tags(&ns, &cluster_id, &tag_keys),
                )
                .await
                .map_err(map_op_err)?;
            Ok(("RemoveTagsFromResource", OpResult::TagList(updated)))
        }
        ElastiCacheOp::ListTagsForResource { resource_name } => {
            let cluster_id = resolve_caller_cluster_arn(&app.region, ns, &resource_name)?;
            let id_ref = cluster_id.clone();
            let tags = app
                .authorize_and_run(
                    caller,
                    kvstore_actions::LIST_TAGS,
                    &id_ref,
                    transport,
                    freshness,
                    cp_permit,
                    move |store, ns| store.list_tags(&ns, &cluster_id),
                )
                .await
                .map_err(map_op_err)?;
            Ok(("ListTagsForResource", OpResult::TagList(tags)))
        }
    }
}

fn validate_public_port(port: Option<u16>, public_port: u16) -> model::Result<()> {
    if port.is_some_and(|p| p != public_port) {
        return Err(model::Error::InvalidArgument(
            "Port must match the configured shared RESP endpoint".into(),
        ));
    }
    Ok(())
}

fn map_op_err(err: ControlOpError) -> ElastiCacheErr {
    match err {
        ControlOpError::Auth(e) => map_auth_err(e),
        ControlOpError::Store(e) => map_store_err(e),
        ControlOpError::WorkerFailed => ElastiCacheErr {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "InternalFailure",
            message: "control store worker failed".into(),
        },
    }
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
