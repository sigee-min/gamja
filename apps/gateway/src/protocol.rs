//! Single typed protocol inventory driving unified `gamja-gateway` dispatch and role isolation.

use gateway_kit::CliSpec;
use model::{Error, Result};
use std::ffi::OsString;

/// Environment variable selecting the protocol role when `--role` is not passed on the CLI.
pub const GATEWAY_ROLE_ENV: &str = "GAMJA_GATEWAY_ROLE";

macro_rules! join_slugs {
    ($first:literal $(, $rest:literal)*) => {
        concat!($first $(, ", ", $rest)*)
    };
}

macro_rules! define_protocols {
    (
        $( $variant:ident => $slug:literal, $feature:literal, $service:literal, $serve:ident, $node:path; )+
    ) => {
        /// Every stateless protocol role supported by `gamja-gateway`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Protocol {
            $( $variant, )+
        }

        impl Protocol {
            /// Complete protocol inventory in canonical order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// Protocol roles compiled into this binary via Cargo feature flags.
            pub const COMPILED: &'static [Self] = &[
                $(#[cfg(feature = $feature)] Self::$variant,)+
            ];

            /// Parse a CLI or environment protocol role slug.
            pub fn parse(raw: &str) -> Result<Self> {
                let normalized = raw.trim();
                $(
                    if normalized.eq_ignore_ascii_case($slug) {
                        return Ok(Self::$variant);
                    }
                )+
                Err(Error::InvalidArgument(
                    format!(
                        "unknown gateway role '{}' (expected one of: {})",
                        normalized.to_ascii_lowercase(),
                        join_slugs!($($slug),+),
                    )
                    .into(),
                ))
            }

            /// Short protocol slug (`"s3"`, `"sqs"`, ...).
            pub const fn slug(self) -> &'static str {
                match self {
                    $(Self::$variant => $slug,)+
                }
            }

            /// External workload and service identity preserved across logs, TLS, and `check-config`.
            pub const fn service_name(self) -> &'static str {
                match self {
                    $(Self::$variant => $service,)+
                }
            }

            /// Whether this protocol role was compiled into the current binary.
            pub const fn is_compiled(self) -> bool {
                match self {
                    $(Self::$variant => cfg!(feature = $feature),)+
                }
            }
        }

        fn dispatch_role(role: Protocol, args: &[OsString]) -> Result<()> {
            let spec = role.cli_spec();
            let _ = (&spec, args);
            match role {
                $(
                    #[cfg(feature = $feature)]
                    Protocol::$variant => {
                        gateway_kit::run_cli(&spec, args, gateway_kit::$serve::<$node>)
                    }
                )+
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
    };
}

define_protocols! {
    S3 => "s3", "s3", "gamja-gw-s3", serve_async_gateway, crate::s3::S3GatewayNode;
    Sqs => "sqs", "sqs", "gamja-gw-sqs", serve_async_gateway, crate::sqs::SqsGatewayNode;
    Function => "function", "function", "gamja-gw-function", serve_async_gateway, crate::function::FunctionGatewayNode;
    Rdb => "rdb", "rdb", "gamja-gw-rdb", serve_async_gateway, crate::rdb::RdbGatewayNode;
    Kvstore => "kvstore", "kvstore", "gamja-gw-kvstore", serve_async_gateway, crate::kvstore::KvGatewayNode;
    Table => "table", "table", "gamja-gw-table", serve_async_gateway, crate::table::TableGatewayNode;
    Nfs => "nfs", "nfs", "gamja-gw-nfs", serve_sync_gateway, crate::nfs::NfsGatewayNode;
    Registry => "registry", "registry", "gamja-gw-registry", serve_async_gateway, crate::registry::RegistryGatewayNode;
    Webdav => "webdav", "webdav", "gamja-gw-webdav", serve_async_gateway, crate::webdav::WebdavGatewayNode;
}

impl Protocol {
    const fn cli_spec(self) -> CliSpec {
        CliSpec::new(
            self.service_name(),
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
        Some(raw) => Some(Protocol::parse(raw)?),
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
                        role_list(Protocol::COMPILED),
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
                        role_list(Protocol::COMPILED),
                    )
                    .into(),
                ));
            }
        },
    };

    Ok((Some(role), rest))
}

fn extract_role_flag(args: &[OsString]) -> Result<(Option<&str>, &[OsString])> {
    let Some(first) = args.first().and_then(|a| a.to_str()) else {
        return Ok((None, args));
    };
    if first == "--role" {
        let Some(value) = args.get(1).and_then(|a| a.to_str()) else {
            return Err(Error::InvalidArgument(
                "missing value for --role <role>".into(),
            ));
        };
        return Ok((Some(value), &args[2..]));
    }
    if let Some(value) = first.strip_prefix("--role=") {
        if value.is_empty() {
            return Err(Error::InvalidArgument(
                "missing value for --role=<role>".into(),
            ));
        }
        return Ok((Some(value), &args[1..]));
    }
    Ok((None, args))
}

fn role_list(roles: &[Protocol]) -> String {
    if roles.is_empty() {
        return "none".to_owned();
    }
    roles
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
