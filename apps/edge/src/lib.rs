#![forbid(unsafe_code)]
//! `gamja-edge` — Pure-Rust Pingora + `rustls` edge proxy binary & unified routing SSOT.

pub mod config;
mod listener;
pub mod probes;
pub mod proxy;
pub mod router;
pub mod security;
pub mod tcp_config;
pub mod tcp_frontdoor;
#[cfg(feature = "test-support")]
pub mod test_support;
pub mod tls;
pub mod upstream_tls;

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use model::{Error, Result};
use pingora_core::apps::HttpServerOptions;
use pingora_core::listeners::tls::TlsSettings;
use pingora_core::server::configuration::ServerConf;
use pingora_core::server::{RunArgs, Server, ShutdownSignal, ShutdownSignalWatch};
use pingora_proxy::HttpProxy;
use tokio::sync::{Notify, Semaphore};

use crate::config::{DownstreamTlsMode, EdgeConfig};
use crate::listener::{BoundProxyService, bind_serving_listener};
use crate::probes::{EdgeMetrics, start_probe_server};
use crate::proxy::EdgeProxy;
use crate::router::EdgeRole;
use crate::tcp_config::TcpProtocol;
use crate::tcp_frontdoor::{PerIpTracker, TcpFrontdoorService, TcpFrontdoorShared};
use crate::tls::{
    build_downstream_pg_direct_rustls_server_config, build_downstream_rustls_server_config,
    ensure_downstream_tls_files, install_rustls_ring_provider,
};
use gateway_kit::http::{ClusterTlsReloader, ClusterTlsSlot};

const USAGE: &str = "\
Usage:
  gamja-edge serve --role <control|data> [config.toml]
  gamja-edge check-config --role <control|data> [config.toml]
  gamja-edge probe <http://host:port/livez|readyz>
  gamja-edge control-paths
  gamja-edge --help";

#[derive(Debug)]
enum CliCommand {
    Serve {
        role: EdgeRole,
        config_path: Option<PathBuf>,
    },
    CheckConfig {
        role: EdgeRole,
        config_path: Option<PathBuf>,
    },
    Probe {
        url: String,
    },
    ControlPaths,
    Help,
}

/// CLI entrypoint invoked by `main.rs` via `gateway_kit::run_daemon`.
pub fn run(args: &[OsString]) -> Result<()> {
    match parse_cli(args)? {
        CliCommand::Help => {
            println!("{USAGE}");
            Ok(())
        }
        CliCommand::CheckConfig { role, config_path } => {
            let cfg = load_config(role, config_path.as_deref())?;
            println!(
                "gamja-edge config ok (role={}, bind={}, upstream_tls={})",
                cfg.role.as_str(),
                cfg.bind,
                cfg.upstream_tls
            );
            Ok(())
        }
        CliCommand::Probe { url } => run_probe(&url),
        CliCommand::ControlPaths => {
            print!("{}", router::render_control_paths());
            Ok(())
        }
        CliCommand::Serve { role, config_path } => {
            let cfg = load_config(role, config_path.as_deref())?;
            serve(cfg)
        }
    }
}

fn load_config(role: EdgeRole, config_path: Option<&std::path::Path>) -> Result<EdgeConfig> {
    match config_path {
        Some(path) => EdgeConfig::read(path, Some(role)),
        None => EdgeConfig::from_env(role),
    }
}

/// `args` excludes argv[0]: `gateway_kit::run_daemon` already strips the program name.
fn parse_cli(args: &[OsString]) -> Result<CliCommand> {
    let mut it = args.iter();
    let Some(cmd) = it.next().and_then(|s| s.to_str()) else {
        return Ok(CliCommand::Help);
    };
    match cmd {
        "-h" | "--help" | "help" => Ok(CliCommand::Help),
        "control-paths" => Ok(CliCommand::ControlPaths),
        "probe" => {
            let url = it.next().and_then(|s| s.to_str()).ok_or_else(|| {
                Error::InvalidArgument(format!("missing probe URL\n{USAGE}").into())
            })?;
            Ok(CliCommand::Probe {
                url: url.to_string(),
            })
        }
        "serve" | "check-config" => {
            let mut role: Option<EdgeRole> = None;
            let mut config_path: Option<PathBuf> = None;
            while let Some(arg) = it.next() {
                let s = arg.to_string_lossy();
                if s == "-h" || s == "--help" {
                    return Ok(CliCommand::Help);
                }
                if s == "--role" {
                    let val = it.next().and_then(|v| v.to_str()).ok_or_else(|| {
                        Error::InvalidArgument("--role requires `control` or `data`".into())
                    })?;
                    role = Some(parse_role_strict(val)?);
                } else if let Some(val) = s.strip_prefix("--role=") {
                    role = Some(parse_role_strict(val)?);
                } else if s.starts_with('-') {
                    return Err(Error::InvalidArgument(
                        format!("unknown flag `{s}`\n{USAGE}").into(),
                    ));
                } else if config_path.is_none() {
                    config_path = Some(PathBuf::from(arg));
                } else {
                    return Err(Error::InvalidArgument(
                        format!("unexpected argument `{s}`\n{USAGE}").into(),
                    ));
                }
            }
            let role = role.ok_or_else(|| {
                Error::InvalidArgument(
                    format!(
                        "--role <control|data> is mandatory (combined mode is forbidden)\n{USAGE}"
                    )
                    .into(),
                )
            })?;
            if cmd == "serve" {
                Ok(CliCommand::Serve { role, config_path })
            } else {
                Ok(CliCommand::CheckConfig { role, config_path })
            }
        }
        other => Err(Error::InvalidArgument(
            format!("unknown subcommand `{other}`\n{USAGE}").into(),
        )),
    }
}

fn parse_role_strict(raw: &str) -> Result<EdgeRole> {
    EdgeRole::parse(raw).ok_or_else(|| {
        Error::InvalidArgument(
            format!(
                "invalid --role `{raw}`: expected `control` or `data` (combined mode is forbidden)"
            )
            .into(),
        )
    })
}

fn run_probe(url: &str) -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::backend_message(format!("probe runtime: {e}")))?;
    rt.block_on(async {
        let uri: http::Uri = url.parse().map_err(|e| {
            Error::InvalidArgument(format!("invalid probe URL `{url}`: {e}").into())
        })?;
        let host = uri
            .host()
            .ok_or_else(|| Error::InvalidArgument("probe URL missing host".into()))?;
        let port = uri.port_u16().unwrap_or(80);
        let stream = tokio::net::TcpStream::connect((host, port))
            .await
            .map_err(|e| Error::backend_message(format!("probe connect {host}:{port}: {e}")))?;
        let io = hyper_util::rt::TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| Error::backend_message(format!("probe handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let path = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri(path)
            .header(http::header::HOST, host)
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .map_err(|e| Error::backend_message(format!("probe request: {e}")))?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| Error::backend_message(format!("probe send: {e}")))?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(Error::backend_message(format!(
                "probe `{url}` returned HTTP {}",
                resp.status()
            )))
        }
    })
}

/// Custom signal watch that maps BOTH `SIGTERM` and `SIGINT` (plus an optional test trigger)
/// to `ShutdownSignal::GracefulTerminate` and immediately clears `/readyz` before drain begins.
struct GracefulShutdownWatch {
    metrics: Arc<EdgeMetrics>,
    trigger: Option<Arc<Notify>>,
}

#[async_trait]
impl ShutdownSignalWatch for GracefulShutdownWatch {
    async fn recv(&self) -> ShutdownSignal {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            let mut sigint = signal(SignalKind::interrupt()).ok();
            let wait_sigterm = async {
                match sigterm.as_mut() {
                    Some(s) => {
                        let _ = s.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            let wait_sigint = async {
                match sigint.as_mut() {
                    Some(s) => {
                        let _ = s.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            if let Some(ref notify) = self.trigger {
                tokio::select! {
                    () = wait_sigterm => {}
                    () = wait_sigint => {}
                    () = notify.notified() => {}
                }
            } else {
                tokio::select! {
                    () = wait_sigterm => {}
                    () = wait_sigint => {}
                }
            }
        }
        #[cfg(not(unix))]
        {
            if let Some(ref notify) = self.trigger {
                notify.notified().await;
            } else {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
        self.metrics.set_ready(false);
        ShutdownSignal::GracefulTerminate
    }
}

/// Build a bootstrapped Pingora [`Server`] wired with [`EdgeProxy`] and the configured
/// downstream listener (TLS or plaintext h2c/http1.1).
///
/// The actual serving TCP socket is bound here once and moved directly into [`BoundProxyService`]
/// so bind conflicts fail startup cleanly and readiness reflects only this daemon's own listener.
pub fn build_proxy_server(
    cfg: &EdgeConfig,
    upstream_tls: Option<ClusterTlsSlot>,
    metrics: Arc<EdgeMetrics>,
) -> Result<Server> {
    build_bound_proxy_server(cfg, upstream_tls, metrics).map(|(server, _)| server)
}

fn build_bound_proxy_server(
    cfg: &EdgeConfig,
    upstream_tls: Option<ClusterTlsSlot>,
    metrics: Arc<EdgeMetrics>,
) -> Result<(Server, SocketAddr)> {
    install_rustls_ring_provider();
    if cfg.tcp.is_enabled() && cfg.role != EdgeRole::Data {
        return Err(Error::InvalidArgument(
            "TCP data front-door listeners are forbidden under --role control".into(),
        ));
    }
    let server_conf = ServerConf {
        threads: 2,
        grace_period_seconds: Some(cfg.drain_timeout_seconds),
        graceful_shutdown_timeout_seconds: Some(cfg.drain_timeout_seconds),
        ..Default::default()
    };

    let mut server = Server::new_with_opt_and_conf(None, server_conf);
    server.bootstrap();

    let proxy = EdgeProxy::new(cfg, upstream_tls.clone(), Arc::clone(&metrics));
    let mut http_proxy = HttpProxy::new(proxy, Arc::clone(&server.configuration));
    http_proxy.handle_init_modules();

    let (tls_acceptor, downstream_tls_files) = match &cfg.downstream_tls {
        DownstreamTlsMode::Plaintext => {
            let mut opts = HttpServerOptions::default();
            opts.h2c = true;
            http_proxy.server_options = Some(opts);
            (None, None)
        }
        DownstreamTlsMode::Tls {
            cert_path,
            key_path,
            auto_cert_dir,
        } => {
            let dns_sans = cfg.configured_dns_sans();
            let (cert_file, key_file) = ensure_downstream_tls_files(
                cert_path.as_deref(),
                key_path.as_deref(),
                auto_cert_dir,
                &dns_sans,
            )?;
            let cert_str = cert_file.to_str().ok_or_else(|| {
                Error::InvalidArgument("downstream cert path is not valid UTF-8".into())
            })?;
            let key_str = key_file.to_str().ok_or_else(|| {
                Error::InvalidArgument("downstream key path is not valid UTF-8".into())
            })?;
            let mut tls_settings = TlsSettings::intermediate(cert_str, key_str)
                .map_err(|e| Error::backend_message(format!("downstream TLS settings: {e}")))?;
            tls_settings.enable_h2();
            (
                Some(Arc::new(tls_settings.build())),
                Some((cert_file, key_file)),
            )
        }
    };

    let listener = bind_serving_listener(cfg.bind)?;
    let bound_addr = listener.local_addr().map_err(Error::backend)?;
    let service = BoundProxyService::new(
        "Pingora HTTP Proxy Service",
        bound_addr,
        listener,
        tls_acceptor,
        http_proxy,
        Arc::clone(&metrics),
    );
    server.add_service(service);

    if cfg.tcp.is_enabled() {
        let (tcp_cert, tcp_key) = match (&cfg.tcp.tls_cert_path, &cfg.tcp.tls_key_path) {
            (Some(c), Some(k)) => (c.clone(), k.clone()),
            _ => downstream_tls_files.ok_or_else(|| {
                Error::InvalidArgument(
                    "TCP front-door requires external TLS certificate/key".into(),
                )
            })?,
        };
        let server_tls = build_downstream_rustls_server_config(&tcp_cert, &tcp_key)?;
        let pg_direct_server_tls = if cfg.tcp.pgwire.is_some() {
            Some(build_downstream_pg_direct_rustls_server_config(
                &tcp_cert, &tcp_key,
            )?)
        } else {
            None
        };
        let upstream_tls = upstream_tls.clone().ok_or_else(|| {
            Error::InvalidArgument("TCP front-door requires the upstream cluster mTLS slot".into())
        })?;
        let semaphore = Arc::new(Semaphore::new(cfg.tcp.max_tcp_connections));
        let per_ip = PerIpTracker::new(cfg.tcp.max_conns_per_ip);
        for (protocol, listener_opt) in [
            (TcpProtocol::Pgwire, &cfg.tcp.pgwire),
            (TcpProtocol::Kvstore, &cfg.tcp.kvstore),
        ] {
            if let Some(listener_cfg) = listener_opt {
                let shared = Arc::new(TcpFrontdoorShared {
                    protocol,
                    listener_cfg: listener_cfg.clone(),
                    server_tls: Arc::clone(&server_tls),
                    pg_direct_server_tls: if protocol == TcpProtocol::Pgwire {
                        pg_direct_server_tls.clone()
                    } else {
                        None
                    },
                    upstream_tls: Arc::clone(&upstream_tls),
                    semaphore: Arc::clone(&semaphore),
                    per_ip: Arc::clone(&per_ip),
                    preauth_timeout: cfg.tcp.preauth_timeout(),
                    connect_timeout: cfg.tcp.connect_timeout(),
                    drain_timeout: Duration::from_secs(cfg.drain_timeout_seconds),
                    metrics: Arc::clone(&metrics),
                });
                let tcp_svc = TcpFrontdoorService::bind(cfg.role, shared)?;
                metrics.register_pending_listener();
                server.add_service(tcp_svc);
            }
        }
    }

    Ok((server, bound_addr))
}

/// Start the `gamja-edge` Pingora server (and optional `:9090` probe server) and block until
/// graceful shutdown on SIGTERM/SIGINT.
///
/// With `upstream_tls=true` the `PeerRole::Edge` upstream identity is enrolled with
/// `gamja-controller` via `transport` bootstrap (`GAMJA_CONTROLLER` + `GAMJA_JOIN_TOKEN` in
/// Compose, the `<fullname>-edge` ServiceAccount JWT in Kubernetes); renewals rotate the live
/// [`ClusterTlsSlot`] in memory for as long as the returned bootstrap handle lives.
pub fn serve(cfg: EdgeConfig) -> Result<()> {
    cfg.validate()?;
    install_rustls_ring_provider();
    let enrolled = if cfg.upstream_tls {
        Some(enroll_upstream_identity()?)
    } else {
        None
    };
    let upstream_tls = enrolled.as_ref().map(|(_, slot)| Arc::clone(slot));
    let result = serve_with_shutdown(cfg, upstream_tls, None);
    drop(enrolled);
    result
}

fn enroll_upstream_identity() -> Result<(transport::BootstrapHandle, ClusterTlsSlot)> {
    let boot_cfg = transport::BootstrapConfig::from_env()?;
    let reloader = ClusterTlsReloader::new();
    let handle = transport::bootstrap(boot_cfg, Some(reloader.callback()))?;
    let slot = reloader.install(&handle)?.ok_or_else(|| {
        Error::InvalidArgument(
            "gamja-edge upstream mTLS requires controller enrollment (GAMJA_CONTROLLER)".into(),
        )
    })?;
    Ok((handle, slot))
}

/// Same as [`serve`] with an already-installed upstream identity and an optional programmatic
/// shutdown trigger for lifecycle testing.
pub fn serve_with_shutdown(
    cfg: EdgeConfig,
    upstream_tls: Option<ClusterTlsSlot>,
    shutdown_trigger: Option<Arc<Notify>>,
) -> Result<()> {
    serve_with_shutdown_on_bound(cfg, upstream_tls, shutdown_trigger, |_, _| {})
}

/// Serve with a callback reporting the actual HTTP and optional metrics listener addresses
/// after both have bound and before entering the Pingora run loop. This also supports port 0.
pub fn serve_with_shutdown_on_bound(
    cfg: EdgeConfig,
    upstream_tls: Option<ClusterTlsSlot>,
    shutdown_trigger: Option<Arc<Notify>>,
    on_bound: impl FnOnce(SocketAddr, Option<SocketAddr>),
) -> Result<()> {
    cfg.validate()?;
    install_rustls_ring_provider();
    if cfg.upstream_tls && upstream_tls.is_none() {
        return Err(Error::InvalidArgument(
            "upstream_tls=true requires an enrolled upstream mTLS identity".into(),
        ));
    }

    // Start not-ready; `BoundProxyService` publishes ready only once its own bound
    // serving socket is registered and accepting connections.
    let metrics = EdgeMetrics::new(false, upstream_tls.clone());
    let (server, bound_addr) = build_bound_proxy_server(&cfg, upstream_tls, Arc::clone(&metrics))?;

    let probe_rt = if let Some(metrics_bind) = cfg.metrics_bind {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|e| Error::backend_message(format!("probe runtime: {e}")))?;
        let m = Arc::clone(&metrics);
        let handle = rt.block_on(start_probe_server(metrics_bind, m))?;
        let probe_addr = handle.addr();
        model::log::info(
            "gamja-edge",
            "probe server listening",
            &[
                model::log::Field::display("addr", &probe_addr),
                model::log::Field::str("role", cfg.role.as_str()),
            ],
        );
        Some((rt, handle))
    } else {
        None
    };

    model::log::info(
        "gamja-edge",
        "proxy listening",
        &[
            model::log::Field::display("bind", &bound_addr),
            model::log::Field::str("role", cfg.role.as_str()),
            model::log::Field::bool("upstream_tls", cfg.upstream_tls),
        ],
    );

    on_bound(
        bound_addr,
        probe_rt.as_ref().map(|(_, handle)| handle.addr()),
    );
    server.run(RunArgs {
        shutdown_signal: Box::new(GracefulShutdownWatch {
            metrics: Arc::clone(&metrics),
            trigger: shutdown_trigger,
        }),
    });

    metrics.set_ready(false);
    if let Some((rt, handle)) = probe_rt {
        rt.block_on(handle.shutdown());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn cli_requires_explicit_role_and_rejects_combined() {
        assert!(parse_cli(&argv(&["serve"])).is_err());
        assert!(parse_cli(&argv(&["serve", "--role", "both"])).is_err());
        assert!(matches!(
            parse_cli(&argv(&["check-config", "--role=control"])),
            Ok(CliCommand::CheckConfig {
                role: EdgeRole::Control,
                config_path: None
            })
        ));
    }

    /// Regression (#646 deploy smoke): `run_daemon` hands `run` the args without argv[0], so the
    /// Dockerfile CMD / Compose `command` / Helm `args` must parse as-is, never with `serve` dropped.
    #[test]
    fn cli_parses_deployed_argv_without_program_name() {
        assert!(matches!(
            parse_cli(&argv(&["serve", "--role", "data"])),
            Ok(CliCommand::Serve {
                role: EdgeRole::Data,
                config_path: None
            })
        ));
        match parse_cli(&argv(&[
            "serve",
            "--role",
            "data",
            "/etc/gamja/edge-data.toml",
        ])) {
            Ok(CliCommand::Serve {
                role: EdgeRole::Data,
                config_path: Some(path),
            }) => assert_eq!(path, PathBuf::from("/etc/gamja/edge-data.toml")),
            other => panic!("unexpected parse: {other:?}"),
        }
        assert!(matches!(parse_cli(&argv(&[])), Ok(CliCommand::Help)));
        assert!(matches!(
            parse_cli(&argv(&["probe", "http://127.0.0.1:9090/readyz"])),
            Ok(CliCommand::Probe { .. })
        ));
        assert!(parse_cli(&argv(&["--role", "data"])).is_err());
    }
}
