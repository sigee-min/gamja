//! Standard stateless gateway CLI metadata and subcommand dispatch.

use crate::config::GatewayConfig;
use model::{Error, Result};
use std::{ffi::OsString, path::Path, process::ExitCode};
use transport::probe_loopback;

/// Static CLI metadata describing one MSA gateway or daemon binary.
#[derive(Clone, Copy, Debug)]
pub struct CliSpec {
    pub bin_name: &'static str,
    pub usage: &'static str,
    pub serve_usage: &'static str,
    pub check_config_usage: &'static str,
    pub probe_usage: &'static str,
    pub check_config_ok_message: Option<&'static str>,
    pub help_on_empty: bool,
}

impl CliSpec {
    /// Construct a CLI spec with uniform usage text across subcommands.
    pub const fn new(bin_name: &'static str, usage: &'static str) -> Self {
        Self {
            bin_name,
            usage,
            serve_usage: usage,
            check_config_usage: usage,
            probe_usage: usage,
            check_config_ok_message: None,
            help_on_empty: false,
        }
    }

    /// Override subcommand-specific usage error strings.
    pub const fn with_subcommand_usages(
        mut self,
        serve_usage: &'static str,
        check_config_usage: &'static str,
        probe_usage: &'static str,
    ) -> Self {
        self.serve_usage = serve_usage;
        self.check_config_usage = check_config_usage;
        self.probe_usage = probe_usage;
        self
    }

    /// Override the stdout confirmation printed by `check-config` on success.
    pub const fn with_ok_msg(mut self, message: &'static str) -> Self {
        self.check_config_ok_message = Some(message);
        self
    }

    /// Print `usage` and exit `Ok(())` when invoked with no arguments (instead of returning `InvalidArgument`).
    pub const fn with_help_on_empty(mut self, help_on_empty: bool) -> Self {
        self.help_on_empty = help_on_empty;
        self
    }
}

/// Standard binary entrypoint wrapper: skips `argv[0]`, dispatches `args`, logs errors to stderr,
/// and returns [`ExitCode::SUCCESS`] or [`ExitCode::FAILURE`].
pub fn run_daemon<F>(bin_name: &str, dispatch: F) -> ExitCode
where
    F: FnOnce(&[OsString]) -> Result<()>,
{
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match dispatch(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            model::log::error(bin_name, &error.to_string(), &[]);
            ExitCode::FAILURE
        }
    }
}

/// Execute the standard stateless gateway CLI:
/// `serve [config.toml]` | `check-config [config.toml]` | `probe <url>` | `help`.
pub fn run_cli<C, F>(spec: &CliSpec, args: &[OsString], serve: F) -> Result<()>
where
    C: GatewayConfig,
    F: FnOnce(C) -> Result<()>,
{
    if args.is_empty() {
        return if spec.help_on_empty {
            println!("{}", spec.usage);
            Ok(())
        } else {
            Err(Error::InvalidArgument(spec.usage.into()))
        };
    }

    match args.first().and_then(|arg| arg.to_str()) {
        Some("help" | "--help" | "-h") if args.len() == 1 => {
            println!("{}", spec.usage);
            Ok(())
        }
        Some("serve") => {
            let config = load_config_arg::<C>(args, spec.serve_usage)?;
            serve(config)
        }
        Some("check-config") => {
            let config = load_config_arg::<C>(args, spec.check_config_usage)?;
            config.validate()?;
            if let Some(message) = spec.check_config_ok_message {
                println!("{message}");
            } else {
                println!("{} configuration is valid.", spec.bin_name);
            }
            Ok(())
        }
        Some("probe") => {
            let [_, url] = args else {
                return Err(Error::InvalidArgument(spec.probe_usage.into()));
            };
            let url = url
                .to_str()
                .ok_or(Error::InvalidArgument("probe URL must be UTF-8".into()))?;
            probe_loopback(url)
        }
        _ => Err(Error::InvalidArgument(spec.usage.into())),
    }
}

fn load_config_arg<C: GatewayConfig>(args: &[OsString], usage: &'static str) -> Result<C> {
    match args.get(1) {
        Some(path) if args.len() == 2 => C::read(Path::new(path)),
        None => C::from_env(),
        _ => Err(Error::InvalidArgument(usage.into())),
    }
}

/// Connect a service's node and configuration to the standard gateway CLI.
/// The service supplies its listener, runtime and optional exit monitor.
#[macro_export]
macro_rules! gateway_entrypoint {
    ($config:ident, $node:ident, $label:literal, $addr:ident, |$cfg:ident| $runtime:expr $(, |$this:ident| $exit:expr)? $(,)?) => {
        $crate::gateway_entrypoint!(@cli $config, $node, serve_async_gateway);
        impl $crate::AsyncGateway for $node {
            type Config = $config;
            const SERVICE_NAME: &'static str = env!("CARGO_PKG_NAME");
            const ENDPOINT_LABEL: &'static str = $label;

            fn runtime($cfg: &$config) -> $crate::GatewayRuntime { $runtime }
            fn start(config: $config) -> impl std::future::Future<Output = model::Result<Self>> + Send {
                Self::start(config)
            }
            fn endpoint_addr(&self) -> std::net::SocketAddr { self.$addr() }
            fn metrics_addr(&self) -> Option<std::net::SocketAddr> { self.metrics_addr() }
            $(fn exit_future(&mut self) -> std::pin::Pin<Box<dyn std::future::Future<Output = model::Result<()>> + Send>> {
                let $this = self;
                $exit
            })?
            fn shutdown(self) -> impl std::future::Future<Output = model::Result<()>> + Send {
                self.shutdown()
            }
        }
    };
    (sync $config:ident, $node:ident) => {
        $crate::gateway_entrypoint!(@cli $config, $node, serve_sync_gateway);
    };
    (@cli $config:ident, $node:ident, $serve:ident) => {
        impl $crate::GatewayConfig for $config {
            fn read(path: &std::path::Path) -> model::Result<Self> { Self::read(path) }
            fn from_env() -> model::Result<Self> { Self::from_env() }
            fn validate(&self) -> model::Result<()> { self.validate() }
        }

        /// Execute serve, check-config or probe.
        pub fn run(args: &[std::ffi::OsString]) -> model::Result<()> {
            const SPEC: $crate::CliSpec = $crate::CliSpec::new(
                env!("CARGO_PKG_NAME"),
                concat!("usage: ", env!("CARGO_PKG_NAME"), " <serve [config.toml] | check-config [config.toml] | probe <url>>"),
            ).with_subcommand_usages(
                concat!("usage: ", env!("CARGO_PKG_NAME"), " serve [config.toml]"),
                concat!("usage: ", env!("CARGO_PKG_NAME"), " check-config [config.toml]"),
                concat!("usage: ", env!("CARGO_PKG_NAME"), " probe <http://127.0.0.1:9090/readyz|livez>"),
            );
            $crate::run_cli(&SPEC, args, $crate::$serve::<$node>)
        }
    };
}
