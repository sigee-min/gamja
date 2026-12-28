//! Gamja native KVStore management JSON API (`/v1/kvstore/clusters[/{id}]`).
//! List accepts `limit` (1..=100) and `next_token` from the previous page.
//! Endpoints are configured by the gateway; RESP sessions are namespace-scoped
//! until per-cluster binding lands (https://github.com/sigee-hub/gamja/issues/1452).

use super::{
    ControlApiApp, ControlError, ControlHttpRequest, ControlOp, ControlOutput,
    freshness_for_mutation,
};
use bytes::Bytes;
use contracts::authz::Arn;
use gateway_kit::{
    http::response_with_request_id,
    plane::{PlaneClass, PreAuthPermit},
};
use http::{Method, Response, StatusCode};
use http_body_util::Full;
use kvstore::{ClusterPage, KvstoreClusterRecord, validate_cluster_id};
use model::ErrorKind;
use serde::Serialize;
use serde_json::json;
use std::{collections::BTreeMap, sync::Arc};

const COLLECTION_PATH: &str = "/v1/kvstore/clusters";
const ITEM_PREFIX: &str = "/v1/kvstore/clusters/";

#[derive(Serialize)]
struct NativeClusterView {
    #[serde(flatten)]
    identity: Option<kvstore::control::ClusterIdentity>,
    arn: String,
    namespace: String,
    cluster_id: String,
    status: String,
    engine: String,
    endpoint_host: String,
    endpoint_port: u16,
    tls_enabled: bool,
    created_at_secs: u64,
    tags: BTreeMap<String, String>,
}

impl NativeClusterView {
    fn from_record(region: &str, rec: KvstoreClusterRecord) -> Self {
        let arn = Arn::kvstore_cluster(region, &rec.namespace, &rec.cluster_id).to_gamja_arn();
        Self {
            identity: None,
            arn,
            namespace: rec.namespace,
            cluster_id: rec.cluster_id,
            status: rec.status,
            engine: rec.engine,
            endpoint_host: rec.endpoint_host,
            endpoint_port: rec.endpoint_port,
            tls_enabled: rec.tls_enabled,
            created_at_secs: rec.created_at_secs,
            tags: rec.tags,
        }
    }
}

pub(super) async fn signed_cluster(
    app: &ControlApiApp,
    req: &ControlHttpRequest<'_>,
    preauth: PreAuthPermit,
) -> Response<Full<Bytes>> {
    use contracts::stack_rpc::mutation::{Action, Effect, Kind, MutationContext};
    let denied = || {
        json_error(
            StatusCode::FORBIDDEN,
            "AccessDenied",
            "invalid signed cluster request",
            req.req_id,
        )
    };
    let Some(c) = req
        .headers
        .get(contracts::headers::STACK_MUTATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| MutationContext::decode(raw, req.body).ok())
    else {
        return denied();
    };
    if c.kind != Kind::KvCluster
        || !c.dependencies.is_empty()
        || validate_cluster_id(&c.name).is_err()
    {
        return denied();
    }
    let Ok(action) = c.permission() else {
        return denied();
    };
    let arn = Arn::kvstore_cluster(&app.region, &c.target.account, &c.name).to_gamja_arn();
    let mut check = auth::authz::AuthzRequest::new(action, &arn);
    check.source_ip = req.transport.source_ip;
    check.secure_transport = req.transport.secure_transport;
    let request = auth::sigv4::SigV4Request {
        method: req.method.as_str(),
        path: req.path,
        query: req.query,
        headers: req.headers,
        body: req.body,
    };
    let Ok(allow) = app
        .sigv4
        .authorize_stack(request, check, |_, _| async { Ok(None) })
        .await
    else {
        return denied();
    };
    let _permit = match preauth.handoff(PlaneClass::Control) {
        Ok(permit) => permit,
        Err(rej) => return crate::kvstore::plane::native_rejection_response(rej, req.req_id),
    };
    let Some(pool) = &app.sigv4.stack_pool else {
        return denied();
    };
    let effect = if c.action == Action::Recover {
        Effect::Recover
    } else {
        Effect::KvCluster(req.body.to_vec())
    };
    let call = contracts::stack_rpc::mutation::ServiceCall {
        evaluation: allow.into_evaluation(),
        effect,
    };
    match pool
        .publish_stack_resource(&call)
        .await
        .and_then(|reply| contracts::stack_rpc::encode(&reply))
    {
        Ok(bytes) => response_with_request_id(
            StatusCode::OK,
            "application/octet-stream",
            bytes,
            req.req_id,
        ),
        Err(model::Error::Unauthorized) => denied(),
        Err(err) if err.kind() == ErrorKind::Conflict => json_error(
            StatusCode::CONFLICT,
            "Conflict",
            "cluster publication conflict",
            req.req_id,
        ),
        Err(err) if err.kind() == ErrorKind::InvalidArgument => {
            op_error_response(ControlError::Store(err), req.req_id)
        }
        Err(_) => json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Unavailable",
            "unconfirmed cluster publication",
            req.req_id,
        ),
    }
}

pub(crate) async fn handle_native(
    app: Arc<ControlApiApp>,
    req: &ControlHttpRequest<'_>,
    preauth: PreAuthPermit,
) -> Response<Full<Bytes>> {
    let route = if req.path == COLLECTION_PATH {
        match *req.method {
            Method::POST => (true, None),
            Method::GET => (false, None),
            _ => {
                return json_error(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "MethodNotAllowed",
                    "expected GET or POST on /v1/kvstore/clusters",
                    req.req_id,
                );
            }
        }
    } else if let Some(cluster_id) = req.path.strip_prefix(ITEM_PREFIX) {
        if cluster_id.is_empty() || cluster_id.contains('/') {
            return json_error(
                StatusCode::NOT_FOUND,
                "NotFound",
                "invalid cluster path",
                req.req_id,
            );
        }
        match *req.method {
            Method::GET => (false, Some(cluster_id)),
            Method::PATCH | Method::DELETE => (true, Some(cluster_id)),
            _ => {
                return json_error(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "MethodNotAllowed",
                    "expected GET, PATCH, or DELETE on /v1/kvstore/clusters/{id}",
                    req.req_id,
                );
            }
        }
    } else {
        return json_error(
            StatusCode::NOT_FOUND,
            "NotFound",
            "unknown native kvstore route",
            req.req_id,
        );
    };

    let freshness = freshness_for_mutation(route.0);
    let (caller, preauth) = match app
        .authenticate(req, route.0, true, freshness, preauth)
        .await
    {
        Ok(c) => c,
        Err(e) => return op_error_response(e, req.req_id),
    };
    let cp_permit = match preauth.handoff(PlaneClass::Control) {
        Ok(permit) => permit,
        Err(rej) => return crate::kvstore::plane::native_rejection_response(rej, req.req_id),
    };
    let op = match parse_request(req, route.1) {
        Ok(op) => op,
        Err(e) => return op_error_response(e, req.req_id),
    };
    match app
        .authorize_and_run(caller, op, req.transport, cp_permit)
        .await
    {
        Ok(ControlOutput::Cluster(rec)) => {
            let status = if *req.method == Method::POST {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            json_ok(
                status,
                &NativeClusterView::from_record(&app.region, rec),
                req.req_id,
            )
        }
        Ok(ControlOutput::Page(page)) => list_response(&app.region, page, req.req_id),
        Ok(ControlOutput::Snapshot(Some((rec, identity)))) => json_ok(
            StatusCode::OK,
            &NativeClusterView {
                identity,
                ..NativeClusterView::from_record(&app.region, rec)
            },
            req.req_id,
        ),
        Ok(ControlOutput::Snapshot(None) | ControlOutput::OptionalCluster(None)) => json_error(
            StatusCode::NOT_FOUND,
            "NotFound",
            "KVStore cluster not found",
            req.req_id,
        ),
        Ok(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            "unexpected native control result",
            req.req_id,
        ),
        Err(e) => op_error_response(e, req.req_id),
    }
}

fn parse_request(
    req: &ControlHttpRequest<'_>,
    id: Option<&str>,
) -> Result<ControlOp, ControlError> {
    let invalid = |e: serde_json::Error| ControlError::Invalid(format!("invalid JSON body: {e}"));
    Ok(match (req.method, id) {
        (&Method::POST, None) => {
            ControlOp::Create(serde_json::from_slice(req.body).map_err(invalid)?, None)
        }
        (_, None) => {
            let (limit, token) = list_params(req.query).map_err(ControlError::Store)?;
            ControlOp::List(limit, token)
        }
        (&Method::GET, Some(id)) => ControlOp::Snapshot(id.to_owned()),
        (&Method::PATCH, Some(id)) => {
            let patch = serde_json::from_slice(req.body).map_err(|e| {
                // Path errors take precedence over malformed patch bodies.
                validate_cluster_id(id)
                    .err()
                    .map(ControlError::Store)
                    .unwrap_or_else(|| invalid(e))
            })?;
            ControlOp::Modify(id.to_owned(), patch, None)
        }
        (_, Some(id)) => ControlOp::Delete(id.to_owned()),
    })
}

/// Encode a native list page directly from the store records, moving each tag map.
pub fn list_response(region: &str, page: ClusterPage, req_id: &str) -> Response<Full<Bytes>> {
    #[derive(Serialize)]
    struct NativeClusterPage {
        clusters: Vec<NativeClusterView>,
        next_token: Option<String>,
    }
    let view = NativeClusterPage {
        clusters: page
            .records
            .into_iter()
            .map(|record| NativeClusterView::from_record(region, record))
            .collect(),
        next_token: page.next_token,
    };
    json_ok(StatusCode::OK, &view, req_id)
}

fn list_params(query: &str) -> model::Result<(Option<usize>, Option<String>)> {
    let mut limit = None;
    let mut next_token = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "limit" if limit.is_none() => {
                limit = Some(
                    value
                        .parse()
                        .map_err(|_| model::Error::InvalidArgument("invalid limit".into()))?,
                );
            }
            "next_token" if next_token.is_none() => next_token = Some(value.into_owned()),
            _ => {
                return Err(model::Error::InvalidArgument(
                    "unknown or duplicate list parameter".into(),
                ));
            }
        }
    }
    Ok((limit, next_token))
}

fn op_error_response(err: ControlError, req_id: &str) -> Response<Full<Bytes>> {
    use ControlError::*;
    let (status, code, msg) = match err {
        Unauthenticated(msg) => (StatusCode::UNAUTHORIZED, "Unauthorized", msg),
        AccessDenied(msg) => (StatusCode::FORBIDDEN, "AccessDenied", msg),
        Unavailable(msg) => (StatusCode::SERVICE_UNAVAILABLE, "ServiceUnavailable", msg),
        Internal(msg) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            msg.into(),
        ),
        Invalid(msg) => (StatusCode::BAD_REQUEST, "InvalidArgument", msg),
        Store(e) => match e.kind() {
            ErrorKind::InvalidArgument => {
                (StatusCode::BAD_REQUEST, "InvalidArgument", e.to_string())
            }
            ErrorKind::Conflict => (
                StatusCode::CONFLICT,
                "AlreadyExists",
                "KVStore cluster already exists".into(),
            ),
            ErrorKind::NotFound => (
                StatusCode::NOT_FOUND,
                "NotFound",
                "KVStore cluster not found".into(),
            ),
            ErrorKind::ResourceExhausted => {
                (StatusCode::TOO_MANY_REQUESTS, "Throttling", e.to_string())
            }
            _ => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                e.to_string(),
            ),
        },
    };
    json_error(status, code, &msg, req_id)
}

fn json_ok<T: Serialize>(status: StatusCode, value: &T, req_id: &str) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    response_with_request_id(status, "application/json", body, req_id)
}

pub(crate) fn json_error(
    status: StatusCode,
    code: &str,
    message: &str,
    req_id: &str,
) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&json!({
        "error": { "code": code, "message": message },
        "RequestId": req_id,
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    response_with_request_id(status, "application/json", body, req_id)
}
