//! Gamja native KVStore management JSON API (`/v1/kvstore/clusters[/{id}]`).
//! List accepts `limit` (1..=100) and `next_token` from the previous page.
//! Endpoints are configured by the gateway; RESP sessions are namespace-scoped
//! until per-cluster binding lands (https://github.com/sigee-hub/gamja/issues/1452).

use super::{
    ControlApiApp, ControlAuthError, ControlCaller, ControlHttpRequest, build_response,
    freshness_for_mutation,
};
use bytes::Bytes;
use contracts::{authz::Arn, iam_actions::kvstore as kvstore_actions};
use gateway_kit::{
    plane::{PlaneClass, PlanePermit, PreAuthPermit},
    sigv4::VerificationFreshness,
};
use http::{Method, Response, StatusCode};
use http_body_util::Full;
use kvstore::{
    ClusterPage, CreateClusterInput, KvstoreClusterRecord, ModifyClusterInput, validate_cluster_id,
};
use model::ErrorKind;
use serde::Serialize;
use serde_json::json;
use std::{collections::BTreeMap, sync::Arc};

const COLLECTION_PATH: &str = "/v1/kvstore/clusters";
const ITEM_PREFIX: &str = "/v1/kvstore/clusters/";

use kvstore::control::{CreateClusterPayload, PatchClusterPayload};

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
        Err(rej) => return crate::plane::native_rejection_response(rej, req.req_id),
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
    if req.path == COLLECTION_PATH {
        match *req.method {
            Method::POST => handle_create(app, req, preauth).await,
            Method::GET => handle_list(app, req, preauth).await,
            _ => json_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "MethodNotAllowed",
                "expected GET or POST on /v1/kvstore/clusters",
                req.req_id,
            ),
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
            Method::GET => handle_get(app, req, cluster_id, preauth).await,
            Method::PATCH => handle_patch(app, req, cluster_id, preauth).await,
            Method::DELETE => handle_delete(app, req, cluster_id, preauth).await,
            _ => json_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "MethodNotAllowed",
                "expected GET, PATCH, or DELETE on /v1/kvstore/clusters/{id}",
                req.req_id,
            ),
        }
    } else {
        json_error(
            StatusCode::NOT_FOUND,
            "NotFound",
            "unknown native kvstore route",
            req.req_id,
        )
    }
}

async fn auth_and_handoff(
    app: &ControlApiApp,
    req: &ControlHttpRequest<'_>,
    is_write: bool,
    preauth: PreAuthPermit,
) -> std::result::Result<
    (ControlCaller, PlanePermit, VerificationFreshness),
    Box<Response<Full<Bytes>>>,
> {
    let freshness = freshness_for_mutation(is_write);
    let (caller, preauth) = app
        .authenticate(req, is_write, true, freshness, preauth)
        .await
        .map_err(|e| Box::new(auth_error_response(e, req.req_id)))?;
    let cp_permit = preauth
        .handoff(PlaneClass::Control)
        .map_err(|rej| Box::new(crate::plane::native_rejection_response(rej, req.req_id)))?;
    Ok((caller, cp_permit, freshness))
}

async fn handle_create(
    app: Arc<ControlApiApp>,
    req: &ControlHttpRequest<'_>,
    preauth: PreAuthPermit,
) -> Response<Full<Bytes>> {
    let (caller, cp_permit, freshness) = match auth_and_handoff(&app, req, true, preauth).await {
        Ok(ok) => ok,
        Err(resp) => return *resp,
    };
    let payload: CreateClusterPayload = match serde_json::from_slice(req.body) {
        Ok(p) => p,
        Err(e) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
                &format!("invalid JSON body: {e}"),
                req.req_id,
            );
        }
    };
    if let Err(e) = validate_cluster_id(&payload.cluster_id) {
        return store_error_response(e, req.req_id);
    }
    let ns = caller.namespace().to_owned();
    let arn = Arn::kvstore_cluster(&app.region, &ns, &payload.cluster_id).to_gamja_arn();
    let cp_permit = match app
        .authorize(
            caller,
            kvstore_actions::CREATE_CLUSTER,
            arn,
            req.transport,
            freshness,
            cp_permit,
        )
        .await
    {
        Ok(permit) => permit,
        Err(e) => return auth_error_response(e, req.req_id),
    };

    let input = CreateClusterInput {
        namespace: ns,
        cluster_id: payload.cluster_id,
        engine: payload.engine,
        tls_enabled: payload.tls_enabled.unwrap_or(app.default_tls_enabled),
        tags: payload.tags,
    };
    let store = Arc::clone(&app.store);
    match app
        .run_control_store(cp_permit, move || store.create_cluster(input))
        .await
    {
        Ok((Ok(rec), _cp_permit)) => json_ok(
            StatusCode::CREATED,
            &NativeClusterView::from_record(&app.region, rec),
            req.req_id,
        ),
        Ok((Err(e), _cp_permit)) => store_error_response(e, req.req_id),
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            "control store worker failed",
            req.req_id,
        ),
    }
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

async fn handle_list(
    app: Arc<ControlApiApp>,
    req: &ControlHttpRequest<'_>,
    preauth: PreAuthPermit,
) -> Response<Full<Bytes>> {
    let (caller, cp_permit, freshness) = match auth_and_handoff(&app, req, false, preauth).await {
        Ok(ok) => ok,
        Err(resp) => return *resp,
    };
    let ns = caller.namespace().to_owned();
    let arn = Arn::kvstore_cluster(&app.region, &ns, "*").to_gamja_arn();
    let cp_permit = match app
        .authorize(
            caller,
            kvstore_actions::LIST_CLUSTERS,
            arn,
            req.transport,
            freshness,
            cp_permit,
        )
        .await
    {
        Ok(permit) => permit,
        Err(e) => return auth_error_response(e, req.req_id),
    };

    let (limit, next_token) = match list_params(req.query) {
        Ok(params) => params,
        Err(err) => return store_error_response(err, req.req_id),
    };
    let store = Arc::clone(&app.store);
    match app
        .run_control_store(cp_permit, move || {
            store.list_clusters(&ns, limit, next_token.as_deref())
        })
        .await
    {
        Ok((Ok(page), _cp_permit)) => list_response(&app.region, page, req.req_id),
        Ok((Err(e), _cp_permit)) => store_error_response(e, req.req_id),
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            "control store worker failed",
            req.req_id,
        ),
    }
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

async fn handle_get(
    app: Arc<ControlApiApp>,
    req: &ControlHttpRequest<'_>,
    cluster_id: &str,
    preauth: PreAuthPermit,
) -> Response<Full<Bytes>> {
    let (caller, cp_permit, freshness) = match auth_and_handoff(&app, req, false, preauth).await {
        Ok(ok) => ok,
        Err(resp) => return *resp,
    };
    if let Err(e) = validate_cluster_id(cluster_id) {
        return store_error_response(e, req.req_id);
    }
    let ns = caller.namespace().to_owned();
    let arn = Arn::kvstore_cluster(&app.region, &ns, cluster_id).to_gamja_arn();
    let cp_permit = match app
        .authorize(
            caller,
            kvstore_actions::DESCRIBE_CLUSTERS,
            arn,
            req.transport,
            freshness,
            cp_permit,
        )
        .await
    {
        Ok(permit) => permit,
        Err(e) => return auth_error_response(e, req.req_id),
    };

    let store = Arc::clone(&app.store);
    let id = cluster_id.to_owned();
    match app
        .run_control_store(cp_permit, move || store.cluster_snapshot(&ns, &id))
        .await
    {
        Ok((Ok(Some((rec, identity))), _cp_permit)) => json_ok(
            StatusCode::OK,
            &NativeClusterView {
                identity,
                ..NativeClusterView::from_record(&app.region, rec)
            },
            req.req_id,
        ),
        Ok((Ok(None), _cp_permit)) => json_error(
            StatusCode::NOT_FOUND,
            "NotFound",
            "KVStore cluster not found",
            req.req_id,
        ),
        Ok((Err(e), _cp_permit)) => store_error_response(e, req.req_id),
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            "control store worker failed",
            req.req_id,
        ),
    }
}

async fn handle_patch(
    app: Arc<ControlApiApp>,
    req: &ControlHttpRequest<'_>,
    cluster_id: &str,
    preauth: PreAuthPermit,
) -> Response<Full<Bytes>> {
    let (caller, cp_permit, freshness) = match auth_and_handoff(&app, req, true, preauth).await {
        Ok(ok) => ok,
        Err(resp) => return *resp,
    };
    if let Err(e) = validate_cluster_id(cluster_id) {
        return store_error_response(e, req.req_id);
    }
    let payload: PatchClusterPayload = match serde_json::from_slice(req.body) {
        Ok(p) => p,
        Err(e) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
                &format!("invalid JSON body: {e}"),
                req.req_id,
            );
        }
    };
    let ns = caller.namespace().to_owned();
    let arn = Arn::kvstore_cluster(&app.region, &ns, cluster_id).to_gamja_arn();
    let cp_permit = match app
        .authorize(
            caller,
            kvstore_actions::MODIFY_CLUSTER,
            arn,
            req.transport,
            freshness,
            cp_permit,
        )
        .await
    {
        Ok(permit) => permit,
        Err(e) => return auth_error_response(e, req.req_id),
    };

    let input = ModifyClusterInput {
        namespace: ns,
        cluster_id: cluster_id.to_owned(),
        tls_enabled: payload.tls_enabled,
        tags: payload.tags,
    };
    let store = Arc::clone(&app.store);
    match app
        .run_control_store(cp_permit, move || store.modify_cluster(input))
        .await
    {
        Ok((Ok(rec), _cp_permit)) => json_ok(
            StatusCode::OK,
            &NativeClusterView::from_record(&app.region, rec),
            req.req_id,
        ),
        Ok((Err(e), _cp_permit)) => store_error_response(e, req.req_id),
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            "control store worker failed",
            req.req_id,
        ),
    }
}

async fn handle_delete(
    app: Arc<ControlApiApp>,
    req: &ControlHttpRequest<'_>,
    cluster_id: &str,
    preauth: PreAuthPermit,
) -> Response<Full<Bytes>> {
    let (caller, cp_permit, freshness) = match auth_and_handoff(&app, req, true, preauth).await {
        Ok(ok) => ok,
        Err(resp) => return *resp,
    };
    if let Err(e) = validate_cluster_id(cluster_id) {
        return store_error_response(e, req.req_id);
    }
    let ns = caller.namespace().to_owned();
    let arn = Arn::kvstore_cluster(&app.region, &ns, cluster_id).to_gamja_arn();
    let cp_permit = match app
        .authorize(
            caller,
            kvstore_actions::DELETE_CLUSTER,
            arn,
            req.transport,
            freshness,
            cp_permit,
        )
        .await
    {
        Ok(permit) => permit,
        Err(e) => return auth_error_response(e, req.req_id),
    };

    let store = Arc::clone(&app.store);
    let id = cluster_id.to_owned();
    match app
        .run_control_store(cp_permit, move || store.delete_cluster(&ns, &id))
        .await
    {
        Ok((Ok(rec), _cp_permit)) => json_ok(
            StatusCode::OK,
            &NativeClusterView::from_record(&app.region, rec),
            req.req_id,
        ),
        Ok((Err(e), _cp_permit)) => store_error_response(e, req.req_id),
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            "control store worker failed",
            req.req_id,
        ),
    }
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
    match err {
        ControlAuthError::Unauthenticated(msg) => {
            json_error(StatusCode::UNAUTHORIZED, "Unauthorized", &msg, req_id)
        }
        ControlAuthError::AccessDenied(msg) => {
            json_error(StatusCode::FORBIDDEN, "AccessDenied", &msg, req_id)
        }
        ControlAuthError::Unavailable(msg) => json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            &msg,
            req_id,
        ),
        ControlAuthError::Backend(msg) => {
            model::log::error(
                "gw-kvstore",
                "authorization backend failure",
                &[model::log::Field::str("error", &msg)],
            );
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                super::AUTHZ_BACKEND_ERROR_MSG,
                req_id,
            )
        }
    }
}

fn store_error_response(err: model::Error, req_id: &str) -> Response<Full<Bytes>> {
    match err.kind() {
        ErrorKind::InvalidArgument => json_error(
            StatusCode::BAD_REQUEST,
            "InvalidArgument",
            &err.to_string(),
            req_id,
        ),
        ErrorKind::Conflict => json_error(
            StatusCode::CONFLICT,
            "AlreadyExists",
            "KVStore cluster already exists",
            req_id,
        ),
        ErrorKind::ResourceExhausted => json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Throttling",
            &err.to_string(),
            req_id,
        ),
        ErrorKind::NotFound => json_error(
            StatusCode::NOT_FOUND,
            "NotFound",
            "KVStore cluster not found",
            req_id,
        ),
        _ => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            &err.to_string(),
            req_id,
        ),
    }
}

#[cfg(test)]
mod request_id_tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn access_denied_error_body_includes_request_id() {
        let req_id = contracts::RequestId::try_new().unwrap().to_string();
        let resp = auth_error_response(ControlAuthError::AccessDenied("denied".into()), &req_id);
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()
                .get("x-amzn-requestid")
                .and_then(|v| v.to_str().ok()),
            Some(req_id.as_str())
        );
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["RequestId"], req_id);
    }

    #[tokio::test]
    async fn backend_auth_error_returns_500_with_safe_message_and_logs_internal_detail() {
        let req_id = contracts::RequestId::try_new().unwrap().to_string();
        let secret = "internal-kvstore-authz-rpc-detail";
        let capture = model::log::LogCapture::new(model::log::LogLevel::Error);
        let resp = auth_error_response(ControlAuthError::Backend(secret.into()), &req_id);
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes);
        assert!(
            body.contains(super::super::AUTHZ_BACKEND_ERROR_MSG),
            "body={body}"
        );
        assert!(!body.contains(secret), "body must not leak internal detail");
        assert!(
            capture.snapshot().contains(secret),
            "internal backend error detail must be logged"
        );
    }
}
