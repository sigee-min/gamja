//! Shared bounded-body HTTP request reader, OOM-proof HTTP/2 + HTTP/1.1 server builders,
//! RFC 9113 §8.3.1 `:authority` -> `Host` normalizer, and graceful-drain mTLS listener loop
//! for stateless MSA gateways.

mod budget;
#[cfg(feature = "http-mtls")]
mod client;
#[cfg(feature = "http-mtls")]
mod cluster_tls;
mod deadline;
/// Forwarded-header trust SSOT: honor `X-Forwarded-*` only from verified `PeerRole::Edge` peers.
#[cfg(all(feature = "http-mtls", feature = "authority"))]
pub mod forwarded;
#[cfg(feature = "function-events")]
pub mod function_events;
mod h2;
#[cfg(feature = "http-mtls")]
mod id_vault_sts;
mod request_id;
mod server;
#[cfg(feature = "test-support")]
pub mod test_support;

pub use budget::{
    BodyBudgetGuard, BodyByteBudget, BodyCollectError, BodyReadError, BudgetedBody,
    collect_budgeted_body, parse_content_length,
};
#[cfg(feature = "http-mtls")]
pub use client::{
    ClusterHttpClient, ClusterHttpClientConfig, parse_and_validate_cluster_endpoint,
    validate_cluster_endpoint,
};
#[cfg(feature = "http-mtls")]
pub use cluster_tls::{
    ClusterTlsReloader, ClusterTlsSlot, ListenerTlsAcceptor, MAX_TLS_PEM_BYTES, VerifiedPeer,
    serve_api_http, verified_edge_peer, verified_peer,
};
pub use deadline::{DeadlineBody, DeadlineLease, GENERATED_ERROR_WRITE_BUDGET, PermitLease};
pub use h2::{Http2Tuning, build_http1_builder, build_http2_builder, normalize_h2_authority_host};
#[cfg(feature = "http-mtls")]
pub use id_vault_sts::{ID_VAULT_CONNECT_TIMEOUT, ID_VAULT_REQUEST_TIMEOUT, IdVaultStsClient};
#[cfg(feature = "http-mtls")]
pub use pki::{PeerPrincipal, PeerRole};
pub use request_id::{
    RequestIdSpan, request_id, request_id_unavailable_response, with_request_id_span,
};
pub use server::{Http1ServerConfig, HttpServerConfig, serve_http, serve_http1};
#[cfg(feature = "http-mtls")]
pub use server::{serve_http_mtls, serve_probe_https};

#[cfg(test)]
#[path = "../http_tests.rs"]
mod tests;

#[cfg(test)]
mod h2_tests;

#[cfg(test)]
mod server_tests;

#[cfg(test)]
mod h2_startup_tests;
