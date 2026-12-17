//! HTTP/2 + HTTP/1.1 cluster mTLS listener and bounded body collection for `:8086` AWS RDS Data API
//! delegated to canonical [`gateway_kit::http`].

use super::RdsDataApiApp;
use bytes::{Buf, Bytes};
use contracts::controller::PeerRole;
use gateway_kit::http::{
    BodyByteBudget, BodyCollectError, BudgetedBody, ClusterTlsSlot, HttpServerConfig,
    collect_budgeted_body as kit_collect_budgeted_body, parse_content_length, serve_api_http,
};
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Body;
use model::Result;
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};

pub(super) fn ok_json_response(body: Vec<u8>, req_id: &str) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(v) = HeaderValue::from_str(req_id) {
        resp.headers_mut().insert("x-amzn-requestid", v);
    }
    resp
}

pub(super) async fn collect_budgeted_body<B>(
    body: B,
    headers: &HeaderMap,
    max_bytes: usize,
    budget: &Arc<BodyByteBudget>,
    timeout: Duration,
) -> std::result::Result<BudgetedBody, BodyCollectError>
where
    B: Body + Unpin,
    B::Data: Buf,
{
    let declared_len = parse_content_length(headers);
    kit_collect_budgeted_body(body, declared_len, max_bytes, budget, timeout).await
}

/// Serve `:8086` HTTP/2 + HTTP/1.1 RDS Data API connections (mTLS allowlist: `Edge`) until
/// `stopping` fires; `:5432` pgwire is served separately.
pub async fn serve_data_api(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    app: Arc<RdsDataApiApp>,
    max_connections: usize,
    header_timeout: Duration,
    drain_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    serve_api_http(
        listener,
        tls,
        HttpServerConfig::api(max_connections, header_timeout, drain_timeout)
            .with_allowed_roles([PeerRole::Edge]),
        stopping,
        move |req, _peer| {
            let app = Arc::clone(&app);
            async move { app.handle_http(req).await }
        },
    )
    .await
}
