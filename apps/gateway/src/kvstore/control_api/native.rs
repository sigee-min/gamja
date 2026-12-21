//! Gamja native KVStore management JSON API (`/v1/kvstore/clusters[/{id}]`).
//! List accepts `limit` (1..=100) and `next_token` from the previous page.
//! Endpoints are configured by the gateway; RESP sessions are namespace-scoped
//! until per-cluster binding lands (https://github.com/sigee-hub/gamja/issues/1452).

use super::{
    ControlApiApp, ControlAuthError, ControlCaller, ControlHttpRequest, ControlOp, ControlOpError,
    ControlOutput, build_response, freshness_for_mutation,
};
use bytes::Bytes;
use contracts::{authz::Arn, iam_actions::kvstore as kvstore_actions};
use gateway_kit::plane::{PlaneClass, PlanePermit, PreAuthPermit};
use http::{Method, Response, StatusCode};
use http_body_util::Full;
use kvstore::{
    ClusterPage, KvstoreClusterRecord, control::CreateClusterPayload, validate_cluster_id,
};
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
        Ok(bytes) => build_response(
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
            store_error_response(err, req.req_id)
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

    let (caller, cp_permit) = match auth_and_handoff(&app, req, route.0, preauth).await {
        Ok(ok) => ok,
        Err(resp) => return *resp,
    };
    let op = match decode_native(req, route.1) {
        Ok(op) => op,
        Err(resp) => return *resp,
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

async fn auth_and_handoff(
    app: &ControlApiApp,
    req: &ControlHttpRequest<'_>,
    is_write: bool,
    preauth: PreAuthPermit,
) -> std::result::Result<(ControlCaller, PlanePermit), Box<Response<Full<Bytes>>>> {
    let freshness = freshness_for_mutation(is_write);
    let (caller, preauth) = app
        .authenticate(req, is_write, true, freshness, preauth)
        .await
        .map_err(|e| Box::new(auth_error_response(e, req.req_id)))?;
    let cp_permit = preauth.handoff(PlaneClass::Control).map_err(|rej| {
        Box::new(crate::kvstore::plane::native_rejection_response(
            rej, req.req_id,
        ))
    })?;
    Ok((caller, cp_permit))
}

fn decode_native(
    req: &ControlHttpRequest<'_>,
    cluster_id: Option<&str>,
) -> std::result::Result<ControlOp, Box<Response<Full<Bytes>>>> {
    let store_err = |e| Box::new(store_error_response(e, req.req_id));
    match (req.method, cluster_id) {
        (&Method::POST, None) => {
            let payload: CreateClusterPayload = parse_json_body(req)?;
            validate_cluster_id(&payload.cluster_id).map_err(store_err)?;
            Ok(ControlOp::Create(payload, None))
        }
        (&Method::GET, None) => {
            let (limit, next_token) = list_params(req.query).map_err(store_err)?;
            Ok(ControlOp::List(
                kvstore_actions::LIST_CLUSTERS,
                limit,
                next_token,
            ))
        }
        (_, Some(id)) => {
            validate_cluster_id(id).map_err(store_err)?;
            let cluster_id = id.to_owned();
            match *req.method {
                Method::GET => Ok(ControlOp::Snapshot(cluster_id)),
                Method::PATCH => Ok(ControlOp::Modify(cluster_id, parse_json_body(req)?, None)),
                _ => Ok(ControlOp::Delete(cluster_id)),
            }
        }
        _ => unreachable!("method/route validated before decode_native"),
    }
}

fn parse_json_body<T: serde::de::DeserializeOwned>(
    req: &ControlHttpRequest<'_>,
) -> Result<T, Box<Response<Full<Bytes>>>> {
    serde_json::from_slice(req.body).map_err(|e| {
        Box::new(json_error(
            StatusCode::BAD_REQUEST,
            "InvalidArgument",
            &format!("invalid JSON body: {e}"),
            req.req_id,
        ))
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

fn op_error_response(err: ControlOpError, req_id: &str) -> Response<Full<Bytes>> {
    let (status, code, msg) = err.into_parts(false);
    json_error(status, code, &msg, req_id)
}

fn json_ok<T: Serialize>(status: StatusCode, value: &T, req_id: &str) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    build_response(status, "application/json", body, req_id)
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
    build_response(status, "application/json", body, req_id)
}

fn auth_error_response(err: ControlAuthError, req_id: &str) -> Response<Full<Bytes>> {
    op_error_response(ControlOpError::Auth(err), req_id)
}

fn store_error_response(err: model::Error, req_id: &str) -> Response<Full<Bytes>> {
    op_error_response(ControlOpError::Store(err), req_id)
}
