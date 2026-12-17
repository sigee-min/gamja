//! `gamja-operator` Kubernetes operator.
//!
//! Provides the kube-rs runtime, `coordination.k8s.io/v1` Lease leader election,
//! `:8080` `/healthz`, `/readyz`, and `/metrics` endpoints, and per-namespace
//! `TokenRequest` -> STS `WebIdentityProvider` credential management.
#![forbid(unsafe_code)]

pub mod config;
#[cfg(test)]
#[allow(clippy::expect_used)]
mod crd;
pub mod identity;
mod leader;
pub mod metrics;
pub mod preview_controller;
pub mod reconcile;
pub mod runtime;
pub mod secret_resolver;
pub mod server;
pub mod stack_controller;

pub use config::OperatorConfig;
pub use identity::{
    IDLE_EVICTION_SECS, IdentityError, NamespaceCredentials, OPERATOR_SERVICE_ACCOUNT,
    TOKEN_EXPIRATION_SECONDS,
};
pub use metrics::OperatorMetrics;
pub use runtime::{ControllerContext, ControllerSpec, OperatorRuntime};

use gateway_kit::CliSpec;
use model::{Error, Result};
use std::ffi::OsString;
use transport::public_client::public_http_client;

const USAGE: &str = "Usage:
  gamja-operator serve [config.toml]
  gamja-operator check-config [config.toml]
  gamja-operator probe <http://127.0.0.1:8080/readyz|healthz>

Gamja Kubernetes operator (kube-rs runtime, Lease leader election, per-namespace Web-Identity STS).";

const CLI_SPEC: CliSpec = CliSpec::new("gamja-operator", USAGE)
    .with_subcommand_usages(
        "usage: gamja-operator serve [config.toml]",
        "usage: gamja-operator check-config [config.toml]",
        "usage: gamja-operator probe <http://127.0.0.1:8080/readyz|healthz>",
    )
    .with_help_on_empty(true);

/// Execute the `gamja-operator` CLI (`serve` | `check-config` | `probe`).
pub fn run(args: &[OsString]) -> Result<()> {
    gateway_kit::run_cli(&CLI_SPEC, args, serve_blocking)
}

fn serve_blocking(config: OperatorConfig) -> Result<()> {
    let http_client = public_http_client(&config.gamja_endpoint, config.gamja_ca_file.as_deref())?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let client = kube::Client::try_default().await.map_err(|err| {
            Error::backend_message(format!("failed to initialize Kubernetes client: {err}"))
        })?;
        let runtime = OperatorRuntime::new(client, config, http_client);
        let cluster_uid = std::env::var("GAMJA_CLUSTER_UID")
            .map_err(|_| Error::InvalidArgument("GAMJA_CLUSTER_UID is required".into()))?;
        contracts::validation::validate_segment_id(&cluster_uid)?;
        runtime
            .run(vec![
                Box::new(stack_controller::StackController {
                    cluster_uid: cluster_uid.clone(),
                }),
                Box::new(preview_controller::PreviewController::new(cluster_uid)),
            ])
            .await
    })
}

#[cfg(test)]
#[test]
fn startup_rejects_unreadable_or_invalid_gamja_ca_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bad_ca = dir.path().join("bad.crt");
    model::fs::atomic_write(&bad_ca, b"not-a-cert", None).expect("write");

    for path in [dir.path().join("missing.crt"), bad_ca] {
        let cfg = OperatorConfig::from_toml_str(&format!(
            "gamja_endpoint = 'https://127.0.0.1:18443'\ngamja_ca_file = '{}'\n",
            path.display()
        ))
        .expect("parse config");
        assert!(
            serve_blocking(cfg).is_err(),
            "startup must reject invalid CA file {path:?}"
        );
    }
}
