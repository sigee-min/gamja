#![forbid(unsafe_code)]
use gamja_csi::{DRIVER, config::ControllerConfig, controller::Controller, csi};
use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status, transport::Server};
use transport::metrics::{MetricsSnapshot, MetricsSource, start_metrics_server};
mod lane_rpc;

struct CsiMetricsSource {
    ready: Arc<AtomicBool>,
}

impl MetricsSource for CsiMetricsSource {
    fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            ready: self.ready.load(Ordering::Acquire),
            ..MetricsSnapshot::default()
        }
    }
}

struct Identity {
    controller: bool,
}

#[tonic::async_trait]
impl csi::identity_server::Identity for Identity {
    async fn get_plugin_info(
        &self,
        _: Request<csi::GetPluginInfoRequest>,
    ) -> Result<Response<csi::GetPluginInfoResponse>, Status> {
        Ok(Response::new(csi::GetPluginInfoResponse {
            name: DRIVER.into(),
            vendor_version: env!("CARGO_PKG_VERSION").into(),
            manifest: Default::default(),
        }))
    }
    async fn get_plugin_capabilities(
        &self,
        _: Request<csi::GetPluginCapabilitiesRequest>,
    ) -> Result<Response<csi::GetPluginCapabilitiesResponse>, Status> {
        use csi::plugin_capability::{Service, Type, service};
        Ok(Response::new(csi::GetPluginCapabilitiesResponse {
            capabilities: if self.controller {
                vec![csi::PluginCapability {
                    r#type: Some(Type::Service(Service {
                        r#type: service::Type::ControllerService as i32,
                    })),
                }]
            } else {
                Vec::new()
            },
        }))
    }
    async fn probe(
        &self,
        _: Request<csi::ProbeRequest>,
    ) -> Result<Response<csi::ProbeResponse>, Status> {
        Ok(Response::new(csi::ProbeResponse { ready: Some(true) }))
    }
}

// Keep the socket path exclusive during startup, including when replacing a stale socket.
struct CsiSocket {
    path: PathBuf,
    _owner: File,
}

impl CsiSocket {
    fn bind(path: &Path) -> io::Result<(Self, UnixListenerStream)> {
        if !path.is_absolute() {
            return Err(io::Error::other("CSI socket must be absolute"));
        }
        let owner = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path.with_extension("lock"))?;
        owner.try_lock().map_err(io::Error::other)?;
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_socket() => {
                match std::os::unix::net::UnixStream::connect(path) {
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                        fs::remove_file(path)?
                    }
                    _ => return Err(io::Error::other("CSI socket already has an active owner")),
                }
            }
            Ok(_) => return Err(io::Error::other("CSI socket path is occupied")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(path)?;
        let guard = Self {
            path: path.to_owned(),
            _owner: owner,
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok((guard, UnixListenerStream::new(listener)))
    }
}

impl Drop for CsiSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

async fn shutdown() {
    let result: io::Result<()> = async {
        #[cfg(unix)]
        {
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            tokio::select! {
                _ = terminate.recv() => Ok(()),
                res = tokio::signal::ctrl_c() => res,
            }
        }
        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c().await
        }
    }
    .await;
    if let Err(error) = result {
        model::log::error(
            "gamja-csi",
            "shutdown signal listener failed",
            &[model::log::Field::display("error", &error)],
        );
    }
}

async fn controller(config: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let config = ControllerConfig::read(config)?;
    let failover = config
        .failover_config
        .as_deref()
        .map(gamja_csi::failover::Failover::open)
        .transpose()?
        .map(Arc::new);
    let owner = Arc::new(Controller::open(&config, failover.clone())?);
    let (_socket, incoming) = CsiSocket::bind(&config.socket)?;
    let ready = Arc::new(AtomicBool::new(true));
    let metrics = if let Some(bind) = config.effective_metrics_bind()? {
        let source = Arc::new(CsiMetricsSource {
            ready: ready.clone(),
        });
        Some(start_metrics_server(bind, source)?)
    } else {
        None
    };
    let watcher = failover.map(|policy| tokio::spawn(policy.watch()));
    let result = Server::builder()
        .add_service(csi::identity_server::IdentityServer::new(Identity {
            controller: true,
        }))
        .add_service(
            csi::controller_server::ControllerServer::from_arc(owner.clone())
                .max_decoding_message_size(64 * 1024),
        )
        .add_service(
            gamja_csi::lane::lane_control_server::LaneControlServer::new(
                lane_rpc::Service::Controller(owner),
            )
            .max_decoding_message_size(lane_rpc::MESSAGE_LIMIT),
        )
        .serve_with_incoming_shutdown(incoming, shutdown())
        .await;
    ready.store(false, Ordering::Release);
    if let Some(watcher) = watcher {
        watcher.abort();
    }
    if let Some(metrics) = metrics {
        let _ = metrics.shutdown();
    }
    result?;
    Ok(())
}

#[cfg(target_os = "linux")]
async fn node(config: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let config: gamja_csi::node::WorkerConfig = gamja_csi::config::read_config(config)?;
    let path = config.socket.clone();
    let worker = Arc::new(gamja_csi::node::Node::open(config)?);
    let (_socket, incoming) = CsiSocket::bind(&path)?;
    Server::builder()
        .add_service(csi::identity_server::IdentityServer::new(Identity {
            controller: false,
        }))
        .add_service(
            csi::node_server::NodeServer::from_arc(worker.clone())
                .max_decoding_message_size(64 * 1024),
        )
        .add_service(
            gamja_csi::lane::lane_control_server::LaneControlServer::new(lane_rpc::Service::Node(
                worker,
            ))
            .max_decoding_message_size(lane_rpc::MESSAGE_LIMIT),
        )
        .serve_with_incoming_shutdown(incoming, shutdown())
        .await?;
    Ok(())
}

async fn live_relocation(
    role: &OsStr,
    config: &Path,
    intent: &Path,
    grant: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(not(target_os = "linux"))]
    let _ = grant;
    let intent = gamja_csi::config::read_config(intent)?;
    match role.to_str() {
        Some("fence-relocation") => {
            Controller::fence_relocation(&ControllerConfig::read(config)?, intent)?
        }
        Some("publish-live-relocation") => {
            let grant = Controller::finish_relocation(&ControllerConfig::read(config)?, intent)?;
            println!("{}", serde_json::to_string(&grant)?);
        }
        #[cfg(target_os = "linux")]
        Some("hold-relocation" | "hold-lane-relocation") => {
            let node = gamja_csi::node::Node::open(gamja_csi::config::read_config(config)?)?;
            node.hold_relocation(intent, role == "hold-lane-relocation")
                .await?;
        }
        #[cfg(target_os = "linux")]
        Some("resume-relocation") => {
            let node = gamja_csi::node::Node::open(gamja_csi::config::read_config(config)?)?;
            let grant =
                model::fs::read_bounded(grant.ok_or("missing successor grant")?, 16 * 1024)?;
            node.finish_relocation(intent, serde_json::from_slice(&grant)?)
                .await?;
        }
        _ => return Err("invalid CSI live relocation command".into()),
    }
    Ok(())
}

async fn run(args: &[std::ffi::OsString]) -> Result<(), Box<dyn std::error::Error>> {
    match args {
        [role, request @ ..] if role == "relocate-lane" => lane_rpc::command(request).await,
        [role, config, intent]
            if matches!(
                role.to_str(),
                Some(
                    "hold-relocation"
                        | "hold-lane-relocation"
                        | "fence-relocation"
                        | "publish-live-relocation"
                )
            ) =>
        {
            live_relocation(role, Path::new(config), Path::new(intent), None).await
        }
        [role, config, intent, grant] if role == "resume-relocation" => {
            live_relocation(
                role,
                Path::new(config),
                Path::new(intent),
                Some(Path::new(grant)),
            )
            .await
        }
        [cmd, url] if cmd == "probe" => {
            let url = url.to_str().ok_or("probe URL must be UTF-8")?;
            transport::probe_loopback(url)?;
            Ok(())
        }
        [cmd, role, config_path] if cmd == "check-config" && role == "controller" => {
            ControllerConfig::read(Path::new(config_path))?.effective_metrics_bind()?;
            println!("gamja-csi controller configuration is valid.");
            Ok(())
        }
        [role, configuration, relocation] if role == "publish-relocation" => {
            let config = ControllerConfig::read(Path::new(configuration))?;
            let change = gamja_csi::config::read_config(Path::new(relocation))?;
            Controller::rebind(&config, change)?;
            Ok(())
        }
        [role, config] => match role.to_str() {
            Some("controller") => controller(Path::new(config)).await,
            #[cfg(target_os = "linux")]
            Some("node") => node(Path::new(config)).await,
            _ => Err("expected CSI controller or Linux node role".into()),
        },
        _ => Err(
            "usage: gamja-csi controller|node <config.toml> | relocate-lane <socket> <prepare|catch-up|hold|cut-over|resume|complete> <document> [grant.json] | publish-relocation <config.toml> <move.toml> | hold-relocation|hold-lane-relocation|fence-relocation|publish-live-relocation <config.toml> <intent.toml> | resume-relocation <config.toml> <intent.toml> <grant.json>"
                .into(),
        ),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match run(&args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            model::log::error("gamja-csi", &error.to_string(), &[]);
            ExitCode::FAILURE
        }
    }
}
