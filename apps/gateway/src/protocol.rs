//! Single typed protocol inventory driving unified `gamja-gateway` dispatch and role isolation.

use gateway_kit::{CliSpec, run_cli};
use model::{Error, Result};
use std::ffi::OsString;

/// Environment variable selecting the protocol role when `--role` is not passed on the CLI.
pub const GATEWAY_ROLE_ENV: &str = "GAMJA_GATEWAY_ROLE";

/// Every stateless protocol role supported by `gamja-gateway`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    S3,
    Sqs,
    Function,
    Rdb,
    Kvstore,
    Table,
    Nfs,
    Registry,
    Webdav,
}

impl Protocol {
    /// Complete protocol inventory in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::S3,
        Self::Sqs,
        Self::Function,
        Self::Rdb,
        Self::Kvstore,
        Self::Table,
        Self::Nfs,
        Self::Registry,
        Self::Webdav,
    ];

    /// Protocol roles compiled into this binary via Cargo feature flags.
    pub const COMPILED: &'static [Self] = &[
        #[cfg(feature = "s3")]
        Self::S3,
        #[cfg(feature = "sqs")]
        Self::Sqs,
        #[cfg(feature = "function")]
        Self::Function,
        #[cfg(feature = "rdb")]
        Self::Rdb,
        #[cfg(feature = "kvstore")]
        Self::Kvstore,
        #[cfg(feature = "table")]
        Self::Table,
        #[cfg(feature = "nfs")]
        Self::Nfs,
        #[cfg(feature = "registry")]
        Self::Registry,
        #[cfg(feature = "webdav")]
        Self::Webdav,
    ];

    /// Parse a CLI or environment protocol role slug.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "s3" => Ok(Self::S3),
            "sqs" => Ok(Self::Sqs),
            "function" => Ok(Self::Function),
            "rdb" => Ok(Self::Rdb),
            "kvstore" => Ok(Self::Kvstore),
            "table" => Ok(Self::Table),
            "nfs" => Ok(Self::Nfs),
            "registry" => Ok(Self::Registry),
            "webdav" => Ok(Self::Webdav),
            other => Err(Error::InvalidArgument(
                format!(
                    "unknown gateway role '{other}' (expected one of: s3, sqs, function, rdb, kvstore, table, nfs, registry, webdav)"
                )
                .into(),
            )),
        }
    }

    /// Short protocol slug (`"s3"`, `"sqs"`, ...).
    pub const fn slug(self) -> &'static str {
        match self {
            Self::S3 => "s3",
            Self::Sqs => "sqs",
            Self::Function => "function",
            Self::Rdb => "rdb",
            Self::Kvstore => "kvstore",
            Self::Table => "table",
            Self::Nfs => "nfs",
            Self::Registry => "registry",
            Self::Webdav => "webdav",
        }
    }

    /// External workload and service identity preserved across logs, TLS, and `check-config`.
    pub const fn service_name(self) -> &'static str {
        match self {
            Self::S3 => "gamja-gw-s3",
            Self::Sqs => "gamja-gw-sqs",
            Self::Function => "gamja-gw-function",
            Self::Rdb => "gamja-gw-rdb",
            Self::Kvstore => "gamja-gw-kvstore",
            Self::Table => "gamja-gw-table",
            Self::Nfs => "gamja-gw-nfs",
            Self::Registry => "gamja-gw-registry",
            Self::Webdav => "gamja-gw-webdav",
        }
    }

    /// Whether this protocol role was compiled into the current binary.
    pub const fn is_compiled(self) -> bool {
        match self {
            Self::S3 => cfg!(feature = "s3"),
            Self::Sqs => cfg!(feature = "sqs"),
            Self::Function => cfg!(feature = "function"),
            Self::Rdb => cfg!(feature = "rdb"),
            Self::Kvstore => cfg!(feature = "kvstore"),
            Self::Table => cfg!(feature = "table"),
            Self::Nfs => cfg!(feature = "nfs"),
            Self::Registry => cfg!(feature = "registry"),
            Self::Webdav => cfg!(feature = "webdav"),
        }
    }

    const fn cli_spec(self) -> CliSpec {
        let name = self.service_name();
        CliSpec::new(
            name,
            "usage: gamja-gateway [--role <role>] <serve [config.toml] | check-config [config.toml] | probe <url>>",
        )
        .with_subcommand_usages(
            "usage: gamja-gateway [--role <role>] serve [config.toml]",
            "usage: gamja-gateway [--role <role>] check-config [config.toml]",
            "usage: gamja-gateway probe <http://127.0.0.1:9090/readyz|livez>",
        )
    }
}

/// Resolve the active protocol role and remaining CLI arguments from process argv + environment.
///
/// Role selection is strictly operator/startup-controlled (`--role` or `GAMJA_GATEWAY_ROLE`),
/// never client-controlled. Single-role builds fail closed if asked to run any other role;
/// multi-role builds require an explicit role.
pub fn resolve_role_and_args<'a>(
    args: &'a [OsString],
    env_role: Option<&str>,
) -> Result<(Option<Protocol>, &'a [OsString])> {
    let (cli_role, rest) = extract_role_flag(args)?;
    let requested = match cli_role {
        Some(raw) => Some(Protocol::parse(&raw)?),
        None => match env_role.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(Protocol::parse(raw)?),
            None => None,
        },
    };

    // `probe <url>` with no explicit role is protocol-agnostic (probes loopback :9090/readyz).
    if requested.is_none() && rest.first().and_then(|a| a.to_str()) == Some("probe") {
        return Ok((None, rest));
    }

    let role = match requested {
        Some(role) => {
            if !role.is_compiled() {
                return Err(Error::InvalidArgument(
                    format!(
                        "gateway role '{}' is not compiled into this binary (compiled: {})",
                        role.slug(),
                        compiled_roles_list(),
                    )
                    .into(),
                ));
            }
            role
        }
        None => match Protocol::COMPILED {
            [only] => *only,
            [] => {
                return Err(Error::InvalidArgument(
                    "no gateway protocol feature is compiled into this binary".into(),
                ));
            }
            _ => {
                return Err(Error::InvalidArgument(
                    format!(
                        "multiple gateway roles are compiled in ({}); pass --role <role> or set {GATEWAY_ROLE_ENV}",
                        compiled_roles_list(),
                    )
                    .into(),
                ));
            }
        },
    };

    Ok((Some(role), rest))
}

fn extract_role_flag(args: &[OsString]) -> Result<(Option<String>, &[OsString])> {
    let Some(first) = args.first().and_then(|a| a.to_str()) else {
        return Ok((None, args));
    };
    if first == "--role" {
        let Some(value) = args.get(1).and_then(|a| a.to_str()) else {
            return Err(Error::InvalidArgument(
                "missing value for --role <role>".into(),
            ));
        };
        return Ok((Some(value.to_owned()), &args[2..]));
    }
    if let Some(value) = first.strip_prefix("--role=") {
        if value.is_empty() {
            return Err(Error::InvalidArgument(
                "missing value for --role=<role>".into(),
            ));
        }
        return Ok((Some(value.to_owned()), &args[1..]));
    }
    Ok((None, args))
}

fn compiled_roles_list() -> String {
    if Protocol::COMPILED.is_empty() {
        return "none".to_owned();
    }
    Protocol::COMPILED
        .iter()
        .map(|p| p.slug())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Dispatch `gamja-gateway` CLI arguments for the resolved protocol role.
pub fn run(args: &[OsString]) -> Result<()> {
    let env_role = std::env::var(GATEWAY_ROLE_ENV).ok();
    run_with_env(args, env_role.as_deref())
}

/// Dispatch `gamja-gateway` CLI arguments with an explicit optional `GAMJA_GATEWAY_ROLE` value.
pub fn run_with_env(args: &[OsString], env_role: Option<&str>) -> Result<()> {
    if args.first().and_then(|a| a.to_str()) == Some("_sandbox-worker") {
        return Err(Error::InvalidArgument(
            "_sandbox-worker is only supported in function gateway builds".into(),
        ));
    }

    let (role, rest) = resolve_role_and_args(args, env_role)?;
    let Some(role) = role else {
        let [_, url] = rest else {
            return Err(Error::InvalidArgument(
                "usage: gamja-gateway probe <http://127.0.0.1:9090/readyz|livez>".into(),
            ));
        };
        let url = url
            .to_str()
            .ok_or_else(|| Error::InvalidArgument("probe URL must be UTF-8".into()))?;
        return transport::probe_loopback(url);
    };

    dispatch_role(role, rest)
}

fn dispatch_role(role: Protocol, args: &[OsString]) -> Result<()> {
    let spec = role.cli_spec();
    match role {
        #[cfg(feature = "s3")]
        Protocol::S3 => run_cli(
            &spec,
            args,
            gateway_kit::serve_async_gateway::<crate::s3::S3GatewayNode>,
        ),
        #[cfg(feature = "sqs")]
        Protocol::Sqs => run_cli(
            &spec,
            args,
            gateway_kit::serve_async_gateway::<crate::sqs::SqsGatewayNode>,
        ),
        #[cfg(feature = "function")]
        Protocol::Function => run_cli(
            &spec,
            args,
            gateway_kit::serve_async_gateway::<crate::function::FunctionGatewayNode>,
        ),
        #[cfg(feature = "rdb")]
        Protocol::Rdb => run_cli(
            &spec,
            args,
            gateway_kit::serve_async_gateway::<crate::rdb::RdbGatewayNode>,
        ),
        #[cfg(feature = "kvstore")]
        Protocol::Kvstore => run_cli(
            &spec,
            args,
            gateway_kit::serve_async_gateway::<crate::kvstore::KvGatewayNode>,
        ),
        #[cfg(feature = "table")]
        Protocol::Table => run_cli(
            &spec,
            args,
            gateway_kit::serve_async_gateway::<crate::table::TableGatewayNode>,
        ),
        #[cfg(feature = "nfs")]
        Protocol::Nfs => run_cli(
            &spec,
            args,
            gateway_kit::serve_sync_gateway::<crate::nfs::NfsGatewayNode>,
        ),
        #[cfg(feature = "registry")]
        Protocol::Registry => run_cli(
            &spec,
            args,
            gateway_kit::serve_async_gateway::<crate::registry::RegistryGatewayNode>,
        ),
        #[cfg(feature = "webdav")]
        Protocol::Webdav => run_cli(
            &spec,
            args,
            gateway_kit::serve_async_gateway::<crate::webdav::WebdavGatewayNode>,
        ),
        #[allow(unreachable_patterns)]
        other => Err(Error::InvalidArgument(
            format!(
                "gateway role '{}' is not compiled into this binary",
                other.slug(),
            )
            .into(),
        )),
    }
}
