//! Isolated embedded console preview backed by fixture telemetry and in-memory auth state.
use auth::PlatformTableClient;
use contracts_test_support::MemTable;
use dashboard::{
    Dashboard, Settings,
    model::{Service, Snapshot},
    provider::{Provider, now_ms},
};
use model::{Error, Result};
use std::{net::SocketAddr, sync::Arc};

struct PreviewProvider {
    bind: SocketAddr,
}

impl Provider for PreviewProvider {
    fn snapshot(&self) -> Result<Snapshot> {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("fixtures/overview.json")).map_err(Error::backend)?;
        snapshot.captured_at_ms = now_ms();
        snapshot.services = vec![Service {
            name: "Console / IAM".into(),
            state: "listening".into(),
            endpoint: Some(self.bind.to_string()),
            detail: "Shared auth listener".into(),
        }];
        snapshot.validate()?;
        Ok(snapshot)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mut bind: SocketAddr = "127.0.0.1:9797"
        .parse()
        .map_err(|_| Error::InvalidArgument("invalid default bind address".into()))?;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--bind") => {
                bind = args
                    .next()
                    .and_then(|s| s.into_string().ok())
                    .ok_or(Error::InvalidArgument("--bind requires an address".into()))?
                    .parse()
                    .map_err(|_| Error::InvalidArgument("invalid bind address".into()))?
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "usage: console [--bind 127.0.0.1:9797]".into(),
                ));
            }
        }
    }
    if !bind.ip().is_loopback() || bind.port() == 0 {
        return Err(Error::InvalidArgument(
            "example requires a fixed loopback port".into(),
        ));
    }
    let password = std::env::var(model::env::CONSOLE_PASSWORD).map_err(|_| {
        Error::InvalidArgument("set GAMJA_CONSOLE_PASSWORD for this isolated example".into())
    })?;
    let provider: Arc<dyn Provider> = Arc::new(PreviewProvider { bind });
    let ui = Dashboard::new(provider, Settings::default()).await?;
    let snapshot_bytes = auth::http::console::ConsoleUi::snapshot(ui.as_ref()).await?;
    let mut config = auth::Config::new(&format!("http://{bind}"))?;
    config.network.allow_insecure_loopback = true;
    config.providers.bootstrap_admin_password = Some(zeroize::Zeroizing::new(password));
    let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
    let authority = auth::Authority::new(tables, config).await?;
    let listener = authority.serve(bind).await?;
    eprintln!(
        "Preview snapshot ready ({} bytes); Auth listening at http://{}/",
        snapshot_bytes.len(),
        listener.local_addr()
    );
    tokio::signal::ctrl_c().await?;
    listener.shutdown().await?;
    Ok(())
}
