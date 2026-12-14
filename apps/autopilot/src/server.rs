//! Hyper HTTP/2 + HTTP/1.1-over-mTLS API (`:8082`) and `:9090` OpenMetrics/probes server.

use crate::service::{
    ApproveRequest, AskRequest, AutopilotMetrics, AutopilotService, DecideRequest, RejectRequest,
    SetModeRequest, TicketIngestPayload,
};
use bytes::Bytes;
use contracts::{controller::PeerRole, validation::validate_segment_id};
use gateway_kit::http::{HttpServerConfig, serve_http_mtls};
use http::{Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use model::{Error, Result};
use pki::PeerPrincipal;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use transport::{
    BoxHttpBody, MetricsServerHandle,
    http_json::{gateway_error_response, text_response},
    json_response, parse_json_body, parse_optional_json_body, read_bounded_body,
};

const MAX_JSON_BODY: usize = 64 * 1024;
const MAX_CONNS: usize = 64;
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const FORBIDDEN_ACTOR_HEADER: &str = "x-gamja-actor";

const ALLOWED_PEER_ROLES: &[PeerRole] =
    &[PeerRole::Console, PeerRole::Controller, PeerRole::CliAdmin];

/// Running HTTP/1.1-over-mTLS server handle for the `:8082` API.
pub struct AutopilotHttpServer {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}

impl AutopilotHttpServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    pub async fn shutdown(self) -> Result<()> {
        let _ = self.stop.send(true);
        self.task
            .await
            .map_err(|_| Error::ResourceExhausted("autopilot http server failed".into()))?
    }
}

/// Start the `:8082` Autopilot HTTP/2 + HTTP/1.1-over-mTLS JSON API server using shared
/// `gateway_kit::http::serve_http_mtls` with the bounded `Http2Tuning::api()` preset.
pub async fn start_api_server(
    bind: SocketAddr,
    service: Arc<AutopilotService>,
    tls_slot: gateway_kit::http::ClusterTlsSlot,
    drain_timeout: Duration,
) -> Result<AutopilotHttpServer> {
    let listener = TcpListener::bind(bind).await.map_err(Error::backend)?;
    let address = listener.local_addr().map_err(Error::backend)?;
    let (stop, stopping) = watch::channel(false);
    let state = Arc::new(ApiState { service });
    let cfg = HttpServerConfig::api(MAX_CONNS, HEADER_TIMEOUT, drain_timeout);

    let task = tokio::spawn(async move {
        serve_http_mtls(listener, tls_slot, cfg, stopping, move |req, peer, _| {
            let state = Arc::clone(&state);
            async move { state.handle(req, peer).await }
        })
        .await
    });

    Ok(AutopilotHttpServer {
        address,
        stop,
        task,
    })
}

/// Start the `:9090` probes (`/livez`, `/readyz`) and OpenMetrics (`/metrics`) server.
pub fn start_ops_server(
    bind: SocketAddr,
    metrics: Arc<AutopilotMetrics>,
) -> Result<MetricsServerHandle> {
    transport::start_metrics_server(bind, metrics)
}

struct ApiState {
    service: Arc<AutopilotService>,
}

impl ApiState {
    async fn handle(&self, req: Request<Incoming>, peer: PeerPrincipal) -> Response<BoxHttpBody> {
        if !ALLOWED_PEER_ROLES.contains(&peer.role) {
            return text_response(403, "forbidden");
        }
        if req.headers().contains_key(FORBIDDEN_ACTOR_HEADER) {
            return gateway_error_response(&Error::InvalidArgument(
                "X-Gamja-Actor header is forbidden; operator identity comes from verified mTLS SPIFFE certificate".into(),
            ));
        }
        let actor = format!("{}:{}", peer.role.as_str(), peer.node_id);
        match self.dispatch(req, &actor).await {
            Ok(resp) => resp,
            Err(err @ Error::ResourceExhausted(_)) => {
                text_response(err.kind().rpc_status(), "autopilot unavailable")
            }
            Err(err) => gateway_error_response(&err),
        }
    }

    async fn dispatch(&self, req: Request<Incoming>, actor: &str) -> Result<Response<BoxHttpBody>> {
        let is_get = *req.method() == Method::GET;
        let is_post = *req.method() == Method::POST;
        let path = req.uri().path().to_owned();

        let body_bytes = if is_post {
            let bytes = read_bounded_body(req.into_body(), MAX_JSON_BODY).await?;
            reject_actor_body_field(&bytes)?;
            bytes
        } else {
            Bytes::new()
        };

        let value = match (is_get, is_post, path.as_str()) {
            (false, true, "/v1/autopilot/tickets") => {
                let payload: TicketIngestPayload = parse_json_body(&body_bytes)?;
                self.service.ingest_ticket(payload).await
            }
            (false, true, "/v1/autopilot/decide") => {
                let req: DecideRequest = parse_optional_json_body(&body_bytes)?;
                self.service.decide(req).await
            }
            (false, true, "/v1/autopilot/mode") => {
                let req: SetModeRequest = parse_json_body(&body_bytes)?;
                let reply = self.service.set_mode(req).await?;
                return json_response(StatusCode::OK, &reply);
            }
            (false, true, "/v1/autopilot/ask") => {
                let ask: AskRequest = parse_json_body(&body_bytes)?;
                self.service.ask_with_actor(ask, Some(actor)).await
            }
            (true, false, "/v1/autopilot/prescriptions") => {
                let reply = self.service.prescriptions().await?;
                return json_response(StatusCode::OK, &reply);
            }
            (true, false, "/v1/autopilot/status") => {
                let st = self.service.status().await?;
                return json_response(StatusCode::OK, &st);
            }
            (false, true, p) if p.starts_with("/v1/autopilot/approvals/") => {
                let rest = p.strip_prefix("/v1/autopilot/approvals/").unwrap_or("");
                if let Some(id) = rest.strip_suffix("/approve") {
                    validate_segment_id(id)?;
                    let _: ApproveRequest = parse_optional_json_body(&body_bytes)?;
                    self.service.approve_card(id, actor).await
                } else if let Some(id) = rest.strip_suffix("/reject") {
                    validate_segment_id(id)?;
                    let req: RejectRequest = parse_optional_json_body(&body_bytes)?;
                    let reason = req
                        .reason
                        .as_deref()
                        .unwrap_or("rejected by autopilot operator");
                    self.service.reject_card(id, actor, reason).await
                } else {
                    Err(Error::NotFound)
                }
            }
            _ => Err(Error::NotFound),
        }?;
        json_response(StatusCode::OK, &value)
    }
}

fn reject_actor_body_field(body_bytes: &[u8]) -> Result<()> {
    if body_bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    if let Ok(serde_json::Value::Object(obj)) =
        serde_json::from_slice::<serde_json::Value>(body_bytes)
        && obj.contains_key("actor")
    {
        return Err(Error::InvalidArgument(
            "actor field is forbidden in autopilot request body".into(),
        ));
    }
    Ok(())
}
