#![forbid(unsafe_code)]
//! Stateless HTTP/2 + HTTP/1.1-over-mTLS proxy to standalone Decision AI (`gamja-autopilot`, `:8082`).
//!
//! `gamja-console` holds zero embedded AI engines, zero LLM API keys (`GAMJA_AI_API_KEY`),
//! and zero external internet/LLM egress. When `GAMJA_AUTOPILOT_URL` is unconfigured (`None`),
//! `GET /console/api/autopilot/status` returns a clean `200` standalone-disabled JSON payload
//! (`tier2_approval_mode: "manual_only"`) and `POST` endpoints return `503 Service Unavailable`.

use crate::config::autopilot_target::parse_autopilot_url;
use bytes::Bytes;
use contracts::validation::validate_segment_id;
use gateway_kit::http::{ClusterHttpClient, ClusterHttpClientConfig, ClusterTlsSlot};
use http::{HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::Full;
use model::{Error, Result};
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_PROXY_RESPONSE_BYTES: usize = 1024 * 1024;
const UNCONFIGURED_REASON: &str =
    "Standalone gamja-autopilot service not configured (set GAMJA_AUTOPILOT_URL)";

/// Validated upstream HTTP response forwarded by [`AutopilotProxy`].
pub struct AutopilotProxyReply {
    pub status: StatusCode,
    pub content_type: HeaderValue,
    pub body: Bytes,
}

#[derive(Clone)]
struct AutopilotTarget {
    origin: String,
    base_path: String,
}

fn parse_autopilot_target(raw: &str) -> Result<AutopilotTarget> {
    let (origin, base_path) = parse_autopilot_url(raw)?;
    Ok(AutopilotTarget { origin, base_path })
}

/// Stateless cluster-mTLS proxy to an optional standalone `gamja-autopilot` HTTPS service.
#[derive(Clone)]
pub struct AutopilotProxy {
    target: Option<AutopilotTarget>,
    http: Option<ClusterHttpClient>,
}

impl AutopilotProxy {
    /// Construct a stateless mTLS proxy from optional `autopilot_url` and the shared cluster TLS slot.
    pub fn new(autopilot_url: Option<&str>, tls: Option<ClusterTlsSlot>) -> Result<Self> {
        let target = match autopilot_url.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(parse_autopilot_target(raw)?),
            None => None,
        };
        let http = match (&target, tls) {
            (Some(t), Some(slot)) => {
                let client = ClusterHttpClient::new(
                    Some(slot),
                    ClusterHttpClientConfig {
                        connect_timeout: CONNECT_TIMEOUT,
                        request_timeout: REQUEST_TIMEOUT,
                        max_response_bytes: MAX_PROXY_RESPONSE_BYTES,
                        ..ClusterHttpClientConfig::default()
                    },
                );
                let probe: Uri = format!("{}/", t.origin)
                    .parse()
                    .map_err(|_| Error::InvalidArgument("invalid GAMJA_AUTOPILOT_URL".into()))?;
                client.check_endpoint(&probe)?;
                Some(client)
            }
            (Some(_), None) => {
                return Err(Error::InvalidArgument(
                    "GAMJA_AUTOPILOT_URL requires cluster mTLS PKI credentials".into(),
                ));
            }
            (None, _) => None,
        };
        Ok(Self { target, http })
    }

    /// Dispatch a validated `/console/api/autopilot/*` request to standalone `gamja-autopilot`,
    /// or return clean standalone-disabled responses when `autopilot_url` is `None`.
    pub async fn forward_route(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        body_bytes: Bytes,
    ) -> Result<AutopilotProxyReply> {
        let (method, upstream_path) = map_autopilot_route(is_get, is_post, path)?;
        let Some(target) = &self.target else {
            return Ok(unconfigured_reply(&method));
        };
        let Some(http) = &self.http else {
            return Ok(unreachable_reply());
        };
        send_upstream(http, target, method, &upstream_path, body_bytes).await
    }
}

fn map_autopilot_route(is_get: bool, is_post: bool, path: &str) -> Result<(Method, String)> {
    match (is_get, is_post, path) {
        (true, false, "/console/api/autopilot/status") => {
            Ok((Method::GET, "/v1/autopilot/status".to_owned()))
        }
        (true, false, "/console/api/autopilot/prescriptions") => {
            Ok((Method::GET, "/v1/autopilot/prescriptions".to_owned()))
        }
        (false, true, "/console/api/autopilot/decide") => {
            Ok((Method::POST, "/v1/autopilot/decide".to_owned()))
        }
        (false, true, "/console/api/autopilot/tickets") => {
            Ok((Method::POST, "/v1/autopilot/tickets".to_owned()))
        }
        (false, true, "/console/api/autopilot/ask") => {
            Ok((Method::POST, "/v1/autopilot/ask".to_owned()))
        }
        (false, true, "/console/api/autopilot/mode") => {
            Ok((Method::POST, "/v1/autopilot/mode".to_owned()))
        }
        (false, true, p) if p.starts_with("/console/api/autopilot/approvals/") => {
            let rest = p
                .strip_prefix("/console/api/autopilot/approvals/")
                .unwrap_or("");
            if let Some(id) = rest.strip_suffix("/approve") {
                validate_segment_id(id)?;
                Ok((
                    Method::POST,
                    format!("/v1/autopilot/approvals/{id}/approve"),
                ))
            } else if let Some(id) = rest.strip_suffix("/reject") {
                validate_segment_id(id)?;
                Ok((Method::POST, format!("/v1/autopilot/approvals/{id}/reject")))
            } else {
                Err(Error::NotFound)
            }
        }
        _ => Err(Error::NotFound),
    }
}

fn unconfigured_reply(method: &Method) -> AutopilotProxyReply {
    if *method == Method::GET {
        json_reply(
            StatusCode::OK,
            serde_json::json!({
                "enabled": false,
                "configured": false,
                "native_decision_enabled": false,
                "llm_enabled": false,
                "standalone": true,
                "mode": "disabled",
                "tier2_approval_mode": "manual_only",
                "circuit_breaker": {
                    "count": 0,
                    "limit": 0,
                    "remaining": 0,
                    "tripped": false,
                },
                "reason": UNCONFIGURED_REASON,
                "incidents": [],
                "cards": [],
                "prescriptions": [],
                "prescriptions_count": 0,
                "total": 0,
                "pending_count": 0,
                "audit_entries": [],
                "audit_head_hash": "",
                "chain_valid": true,
            }),
        )
    } else {
        json_reply(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({
                "error": "service_unavailable",
                "enabled": false,
                "configured": false,
                "native_decision_enabled": false,
                "standalone": true,
                "tier2_approval_mode": "manual_only",
                "reason": UNCONFIGURED_REASON,
            }),
        )
    }
}

async fn send_upstream(
    http: &ClusterHttpClient,
    target: &AutopilotTarget,
    method: Method,
    upstream_path: &str,
    body_bytes: Bytes,
) -> Result<AutopilotProxyReply> {
    let url = format!("{}{}{}", target.origin, target.base_path, upstream_path);
    let mut builder = Request::builder().method(method.clone()).uri(url);
    if method == Method::POST {
        builder = builder.header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    let req = builder
        .body(Full::new(body_bytes))
        .map_err(|_| Error::InvalidArgument("invalid autopilot upstream request".into()))?;

    let resp = match http.send(req).await {
        Ok(reply) => reply,
        Err(_) => return Ok(unreachable_reply()),
    };
    let status = resp.status();
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        return Ok(json_reply(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({
                "error": "autopilot_auth_failed",
                "enabled": true,
                "standalone": true,
                "reason": "Upstream gamja-autopilot rejected console mTLS client certificate",
            }),
        ));
    }
    let content_type = resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .cloned()
        .unwrap_or_else(|| HeaderValue::from_static("application/json; charset=utf-8"));
    Ok(AutopilotProxyReply {
        status,
        content_type,
        body: resp.into_body(),
    })
}

fn unreachable_reply() -> AutopilotProxyReply {
    json_reply(
        StatusCode::SERVICE_UNAVAILABLE,
        serde_json::json!({
            "error": "autopilot_unavailable",
            "enabled": true,
            "standalone": true,
            "reason": "Standalone gamja-autopilot service is unreachable",
        }),
    )
}

fn json_reply(status: StatusCode, val: serde_json::Value) -> AutopilotProxyReply {
    let body =
        serde_json::to_vec(&val).unwrap_or_else(|_| br#"{"error":"serialization_error"}"#.to_vec());
    AutopilotProxyReply {
        status,
        content_type: HeaderValue::from_static("application/json; charset=utf-8"),
        body: Bytes::from(body),
    }
}
