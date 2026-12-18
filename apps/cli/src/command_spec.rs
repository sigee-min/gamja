//! Canonical single source of truth (SSOT) for `gamja` CLI commands, help text,
//! shell completions, and direct handler dispatch.

use crate::{
    output::{GlobalFlags, OutputFormat},
    remote::ConnectionFlags,
    text,
};
use model::{Error, Result};
use std::{ffi::OsString, fmt::Write as _, process::ExitCode, sync::LazyLock};

/// Top-level help grouping for CLI commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandCategory {
    ClusterAdmin,
    OperabilityLifecycle,
}

impl CommandCategory {
    pub const ALL: &'static [Self] = &[Self::ClusterAdmin, Self::OperabilityLifecycle];

    pub const fn heading(self) -> &'static str {
        match self {
            Self::ClusterAdmin => "Cluster & Node Administration:",
            Self::OperabilityLifecycle => "Operability, Observability & Lifecycle:",
        }
    }
}

/// Invocation context passed to direct/local command handlers.
pub struct CliCall<'a> {
    pub args: &'a [OsString],
    pub global: &'a GlobalFlags,
    pub format: OutputFormat,
}

/// Direct execution binding for one top-level CLI command.
#[derive(Clone, Copy)]
pub enum CommandHandler {
    /// Local or hybrid handler receiving raw args, global flags, and resolved output format.
    Direct(fn(&CliCall<'_>) -> Result<ExitCode>),
    /// Remote handler receiving parsed [`ConnectionFlags`], remaining args, and resolved output format.
    Remote(fn(&ConnectionFlags, &[OsString], OutputFormat) -> Result<()>),
}

/// Single-source declaration for one top-level `gamja` command.
#[derive(Clone, Copy)]
pub struct CliCommandSpec {
    pub name: &'static str,
    pub category: CommandCategory,
    pub summary: &'static str,
    pub usage_lines: &'static [&'static str],
    pub subcommands: &'static [&'static str],
    pub default_output: OutputFormat,
    pub handler: CommandHandler,
}

impl CliCommandSpec {
    pub fn invoke(&self, call: &CliCall<'_>) -> Result<ExitCode> {
        match self.handler {
            CommandHandler::Direct(f) => f(call),
            CommandHandler::Remote(f) => {
                let (conn, rest) =
                    ConnectionFlags::parse_with_context(call.args, call.global.context.as_deref())?;
                f(&conn, &rest, call.format)?;
                Ok(ExitCode::SUCCESS)
            }
        }
    }
}

/// Value completion shape for a global CLI flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlagValueKind {
    None,
    Choices {
        label: &'static str,
        values: &'static [&'static str],
    },
    Text(&'static str),
    Directory(&'static str),
}

/// Single-source metadata record for a global CLI flag shared across shell completions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlobalFlagSpec {
    pub long: &'static str,
    pub short: Option<char>,
    pub description: &'static str,
    pub value: FlagValueKind,
}

macro_rules! global_flags {
    ($(
        $long:literal $(short $short:literal)? : $desc:literal => $value:expr
    ),+ $(,)?) => {
        pub const GLOBAL_FLAGS: &[GlobalFlagSpec] = &[
            $(
                GlobalFlagSpec {
                    long: $long,
                    short: global_flags!(@short $($short)?),
                    description: $desc,
                    value: $value,
                }
            ),+
        ];
    };
    (@short $short:literal) => { Some($short) };
    (@short) => { None };
}

global_flags! {
    "--output" short 'o' : "Output format" => FlagValueKind::Choices {
        label: "format",
        values: &["table", "json", "yaml"],
    },
    "--context" : "Context profile name" => FlagValueKind::Text("context"),
    "--ca-file" : "Extra PEM CA bundle for configured Gamja HTTPS origin (or GAMJA_CA_FILE)" => FlagValueKind::Text("path"),
    "--controller" : "Controller seed URLs" => FlagValueKind::Text("urls"),
    "--pki-dir" : "Controller mTLS PKI directory" => FlagValueKind::Directory("dir"),
    "--agent" : "Direct agent host:port" => FlagValueKind::Text("addr"),
    "--tls-dir" : "Agent TLS directory" => FlagValueKind::Directory("dir"),
    "--token" : "Bearer token" => FlagValueKind::Text("token"),
    "--autopilot-url" : "Autopilot mTLS HTTPS URL" => FlagValueKind::Text("url"),
    "--help" : "Show CLI usage" => FlagValueKind::None,
}

fn run_completions(call: &CliCall<'_>) -> Result<ExitCode> {
    match call.args {
        [shell] => {
            crate::completions::run(text(shell)?)?;
            Ok(ExitCode::SUCCESS)
        }
        _ => Err(Error::InvalidArgument(usage_text().into())),
    }
}

fn run_probe(call: &CliCall<'_>) -> Result<ExitCode> {
    match call.args {
        [url] => {
            crate::probe::run(text(url)?)?;
            Ok(ExitCode::SUCCESS)
        }
        _ => Err(Error::InvalidArgument(usage_text().into())),
    }
}

macro_rules! cli_commands {
    ($(
        $name:literal ($cat:ident, $out:ident) {
            summary: $summary:literal,
            usage: $usage:expr,
            $(subcommands: [$($sub:literal),* $(,)?],)?
            run: $kind:ident($handler:expr),
        }
    ),+ $(,)?) => {
        pub const CLI_COMMANDS: &[CliCommandSpec] = &[
            $(
                CliCommandSpec {
                    name: $name,
                    category: CommandCategory::$cat,
                    summary: $summary,
                    usage_lines: $usage,
                    subcommands: &[$($($sub),*)?],
                    default_output: OutputFormat::$out,
                    handler: cli_commands!(@handler $kind $handler),
                }
            ),+
        ];
    };
    (@handler direct $handler:expr) => { CommandHandler::Direct($handler) };
    (@handler local $handler:expr) => {
        CommandHandler::Direct(|call| {
            let f: fn(&CliCall<'_>) -> Result<()> = $handler;
            f(call)?;
            Ok(ExitCode::SUCCESS)
        })
    };
    (@handler remote $handler:expr) => { CommandHandler::Remote($handler) };
}

cli_commands! {
    // Cluster & Node Administration
    "stack" (ClusterAdmin, Table) {
        summary: "Plan, reconcile or export a declarative stack",
        usage: &[
            "stack plan [-f gamja.toml] [--target main|branch/<name>] [--format text|json] [--out plan.json]",
            "stack apply [-f gamja.toml] [--target main|branch/<name>] [--plan plan.json] [--yes] [--take-over]",
            "stack drift [-f gamja.toml] [--target main|branch/<name>] [--format text|json]",
            "stack destroy [-f gamja.toml] [--target main|branch/<name>] [--yes]",
            "stack status [-f gamja.toml] [--target main|branch/<name>]",
            "stack export [-f gamja.toml] --format k8s [--kind stack|preview] [--name NAME] [--k8s-namespace NS] [--role-arn ARN] [--package-bucket BUCKET] [--base STACK] [--branch BRANCH] [--app-service-account SA] [--ttl DURATION] [--check FILE]",
        ],
        subcommands: ["plan", "apply", "drift", "destroy", "status", "export"],
        run: direct(|c| crate::stack_cmd::run(false, c.args, c.global.context.as_deref(), c.global.ca_file.as_deref(), c.format)),
    },
    "deploy" (ClusterAdmin, Table) {
        summary: "Package local function code and apply a main or branch stack",
        usage: &[
            "deploy [-f gamja.toml] [--yes]",
            "deploy --branch <name> [--from main] [-f gamja.toml] [--yes]",
            "deploy --branch <name> --destroy [-f gamja.toml] [--yes]",
        ],
        run: direct(|c| crate::stack_cmd::run(true, c.args, c.global.context.as_deref(), c.global.ca_file.as_deref(), c.format)),
    },
    "status" (ClusterAdmin, Json) {
        summary: "Show cluster, direct agent, or local bootstrap stack status",
        usage: &[
            "status [--controller <url> --pki-dir <dir> | --agent <host:port>]",
            "status [--dir <state-dir>]",
        ],
        run: local(|c| crate::remote::cmd_status(c.args, c.global.context.as_deref(), c.format)),
    },
    "nodes" (ClusterAdmin, Json) {
        summary: "List controllers and storage agents",
        usage: &["nodes [--controller <url> --pki-dir <dir> | --agent <host:port>]"],
        run: remote(|conn, _, fmt| crate::remote::cmd_nodes(conn, fmt)),
    },
    "join-token" (ClusterAdmin, Json) {
        summary: "Manage one-time enrollment join tokens",
        usage: &[
            "join-token issue <role> [--node-id <id>] [--ttl <secs>] [--max-uses <n>]",
            "join-token list | revoke <token-32hex>",
        ],
        subcommands: ["issue", "list", "revoke"],
        run: remote(crate::remote::cmd_join_token),
    },
    "cert" (ClusterAdmin, Json) {
        summary: "Inspect and revoke issued peer certificates",
        usage: &[
            "cert list [--serial <n>] [--role <role>] [--node-id <id>] [--revoked|--active] [--after-serial <n>] [--limit <n>]",
            "cert revoke --serial <n> --issuer-pin <64hex> --role <role> --node-id <id> --fingerprint <32hex> [--reason <text>] [--request-id <id>]",
        ],
        subcommands: ["list", "revoke"],
        run: remote(crate::remote::cmd_cert),
    },
    "audit" (ClusterAdmin, Json) {
        summary: "Read immutable controller audit log",
        usage: &["audit [--after-seq <n>] [--limit <n>]"],
        run: remote(crate::remote::cmd_audit),
    },
    "node" (ClusterAdmin, Json) {
        summary: "Cordon, drain, or maintain a node",
        usage: &["node <cordon|uncordon|drain|maintenance> <node-id> [reason]"],
        subcommands: ["cordon", "uncordon", "drain", "maintenance"],
        run: remote(crate::remote::cmd_node),
    },
    "repl" (ClusterAdmin, Json) {
        summary: "Manage Tier-1 quorum replication",
        usage: &["repl <status|step-down|promote|reconcile|force-recover> ..."],
        subcommands: ["status", "step-down", "promote", "reconcile", "force-recover"],
        run: remote(crate::remote::cmd_repl),
    },
    "gc" (ClusterAdmin, Json) {
        summary: "Trigger online garbage collection",
        usage: &["gc <node-id> [--dry-run] [--timeout-ms <ms>]"],
        run: remote(crate::remote::cmd_gc),
    },
    "placement" (ClusterAdmin, Table) {
        summary: "Inspect cluster placement policy and erasure status",
        usage: &["placement policy [policy-id]"],
        subcommands: ["policy"],
        run: remote(crate::ops_cmd::run_placement),
    },
    "topology" (ClusterAdmin, Json) {
        summary: "Plan placement, quorum, or stripe topologies",
        usage: &["topology <plan|plan-quorum|plan-stripe> [inventory.json]"],
        subcommands: ["plan", "plan-quorum", "plan-stripe", "cluster"],
        run: remote(crate::remote::cmd_topology),
    },
    "table" (ClusterAdmin, Json) {
        summary: "Manage tables and partitions",
        usage: &["table <list|describe|split-partition|compact-vectors|vector> ..."],
        subcommands: ["list", "describe", "split-partition", "compact-vectors", "vector"],
        run: remote(crate::table_cmd::run_with_format),
    },
    "probe" (ClusterAdmin, Table) {
        summary: "Run HTTP /livez or /readyz loopback probe",
        usage: &["probe <http://127.0.0.1:9090/readyz|livez>"],
        run: direct(run_probe),
    },
    // Operability, Observability & Lifecycle
    "context" (OperabilityLifecycle, Table) {
        summary: "Manage multi-cluster CLI contexts",
        usage: &["context <list|use|set|delete> ..."],
        subcommands: ["list", "use", "set", "delete"],
        run: local(|c| crate::context::run(c.args, c.format)),
    },
    "completions" (OperabilityLifecycle, Table) {
        summary: "Generate shell completion scripts",
        usage: &["completions <bash|zsh|fish>"],
        subcommands: ["bash", "zsh", "fish"],
        run: direct(run_completions),
    },
    "preflight" (OperabilityLifecycle, Table) {
        summary: "Run local and cluster preflight checks",
        usage: &["preflight [--state-dir <dir>]"],
        run: remote(crate::diag::run_preflight),
    },
    "doctor" (OperabilityLifecycle, Table) {
        summary: "Run cluster and host health diagnostics",
        usage: &["doctor [--state-dir <dir>]"],
        run: remote(crate::diag::run_doctor),
    },
    "diag" (OperabilityLifecycle, Table) {
        summary: "Build redacted .tar.zst diagnostics bundle",
        usage: &["diag --out <bundle.tar.zst> [--state-dir <dir>] [--config <file>]"],
        run: remote(crate::diag::run_diag),
    },
    "top" (OperabilityLifecycle, Table) {
        summary: "Display live cluster telemetry summary",
        usage: &["top [--window 1m|5m|1h] [--once]"],
        run: remote(crate::ops_cmd::run_top),
    },
    "events" (OperabilityLifecycle, Table) {
        summary: "Watch control-plane CloudEvents stream",
        usage: &[
            "events watch [--since-seq <n>] [--severity info|warning|critical] [--type <prefix>] [--once] [--sse <url>]",
        ],
        subcommands: ["watch"],
        run: remote(crate::ops_cmd::run_events),
    },
    "hook" (OperabilityLifecycle, Table) {
        summary: "Manage alerting hooks and DLQ",
        usage: &["hook <list|add|delete|test|dlq|replay> ..."],
        subcommands: ["list", "add", "delete", "test", "dlq", "replay"],
        run: remote(crate::ops_cmd::run_hook),
    },
    "backup" (OperabilityLifecycle, Table) {
        summary: "Run, verify, restore, or schedule backups",
        usage: &["backup <run|verify|restore|schedule> ..."],
        subcommands: ["run", "verify", "restore", "schedule"],
        run: remote(crate::lifecycle_cmd::run_backup),
    },
    "quota" (OperabilityLifecycle, Table) {
        summary: "List or set tenant capacity and rate quotas",
        usage: &["quota <list|set> ..."],
        subcommands: ["list", "set"],
        run: remote(crate::lifecycle_cmd::run_quota),
    },
    "ilm" (OperabilityLifecycle, Table) {
        summary: "List or set information lifecycle policies",
        usage: &["ilm <list|set> ..."],
        subcommands: ["list", "set"],
        run: remote(crate::lifecycle_cmd::run_ilm),
    },
    "branch" (OperabilityLifecycle, Table) {
        summary: "Create, list, diff, merge, or delete zero-copy branches",
        usage: crate::branch::USAGE,
        subcommands: [
            "create", "list", "get", "diff", "merge",
            "promote", "rollback", "restore-point", "delete",
        ],
        run: local(|c| crate::branch::run(c.args, c.global.ca_file.as_deref(), c.format)),
    },
    "mount" (OperabilityLifecycle, Table) {
        summary: "Manage S3 and OCI zero-copy filesystem mounts",
        usage: &["mount <create|list|delete> ..."],
        subcommands: ["create", "list", "delete"],
        run: remote(crate::mount_cmd::run),
    },
    "rag" (OperabilityLifecycle, Table) {
        summary: "Manage Auto-RAG indexing policies",
        usage: &["rag <provider|create|list|status|delete|bucket> ..."],
        subcommands: ["create", "list", "status", "delete"],
        run: remote(crate::rag_cmd::run),
    },
    "shield" (OperabilityLifecycle, Table) {
        summary: "Manage ransomware shield, quarantine, and WORM locks",
        usage: &[
            "shield <status|policy|quarantine|unquarantine|worm-list|worm-seal|worm-restore> ...",
        ],
        subcommands: [
            "status", "policy", "quarantine", "unquarantine",
            "worm-list", "worm-seal", "worm-restore",
        ],
        run: remote(crate::shield_cmd::run),
    },
    "upgrade" (OperabilityLifecycle, Table) {
        summary: "Plan or verify rolling cluster upgrades",
        usage: &["upgrade <plan|verify> --target-version <ver>"],
        subcommands: ["plan", "verify"],
        run: remote(crate::lifecycle_cmd::run_upgrade),
    },
    "ask" (OperabilityLifecycle, Table) {
        summary: "Ask Autopilot an operational question",
        usage: &["ask \"<question>\" --autopilot-url <https://host:8082> [--pki-dir <dir>]"],
        run: remote(crate::ops_cmd::run_ask),
    },
    "iam" (ClusterAdmin, Json) {
        summary: "Read access denials using a Console session",
        usage: &[
            "iam denials list --addr <https://console-host> [--principal-arn <arn>] [--action <name>] [--since-ms <ms>] [--limit <count>] [--page <cursor>]",
            "iam denials get <request-id> --addr <https://console-host>",
        ],
        subcommands: ["denials"],
        run: local(|c| crate::iam::run(c.args, c.format)),
    },
    "authz" (ClusterAdmin, Json) {
        summary: "Manage pure role-only IAM authz policies and explain decisions",
        usage: &[
            "authz apply -f <manifest> [--validate] [--dry-run]",
            "authz explain [--role <arn> | --principal <arn>] --action <act> --resource <arn>",
        ],
        subcommands: ["apply", "explain"],
        run: remote(crate::authz::run),
    },
    "storage" (OperabilityLifecycle, Table) {
        summary: "Bootstrap storage devices and run live :7000 mTLS AgentAdmin maintenance",
        usage: &["storage <subcommand> [args...]"],
        subcommands: [
            "create-image", "format-device", "inspect-devices", "status", "info",
            "inspect-stripes", "gc", "join-image", "join-device", "grow-image",
            "grow-device", "replace-device", "remove-device", "drain", "block",
        ],
        run: local(|c| crate::storage::run(c.args)),
    },
    "function" (ClusterAdmin, Json) {
        summary: "Manage function schedule triggers through event source mappings",
        usage: crate::function_schedule::USAGE,
        subcommands: ["schedule"],
        run: local(|c| crate::function_schedule::run(c.args, c.global.ca_file.as_deref(), c.format)),
    },
    "vault" (ClusterAdmin, Json) {
        summary: "Manage gamja-id secrets, unseal, login, and env-injected runs",
        usage: &[
            "vault init [--threshold <k>] [--shares <n>] [--addr <url>]",
            "vault unseal <idx:b64_share> [--addr <url>]",
            "vault login [--role <role> --jwt <token> | --username <u> --password <p>]",
            "vault get <path> [--key <field>] [--addr <url>]",
            "vault put <path> <k=v>... [--json <json>] [--addr <url>]",
            "vault run --path <path> [--path <path>...] -- <cmd> [args...]",
        ],
        subcommands: ["init", "unseal", "login", "get", "put", "run"],
        run: local(|c| crate::vault_cmd::run(c.args, c.format)),
    },
    "kvstore" (ClusterAdmin, Json) {
        summary: "Manage KVStore clusters (RESP sessions namespace-scoped until #1452)",
        usage: &[
            "kvstore create <cluster-id> [--engine <kvstore|valkey>] [--tag <k=v>...] [--addr <url>]",
            "kvstore list [--limit <1..100>] [--next-token <token>] [--addr <url>]",
            "kvstore get <cluster-id> [--addr <url>]",
            "kvstore delete <cluster-id> [--addr <url>]",
        ],
        subcommands: ["create", "list", "get", "delete"],
        run: local(|c| crate::kvstore::run(c.args, c.format)),
    },
    "up" (OperabilityLifecycle, Table) {
        summary: "Bootstrap a local Docker Compose stack with automatic join tokens",
        usage: &[
            "up [--profile default|ha|direct|autopilot] [--dir <state-dir>] [--with kvstore,rdb,...]",
        ],
        run: local(|c| crate::up::run_up(c.args, c.format)),
    },
    "down" (OperabilityLifecycle, Table) {
        summary: "Stop a local Docker Compose stack and optionally remove volumes or state",
        usage: &["down [--volumes] [--purge] [--dir <state-dir>]"],
        run: local(|c| crate::up::run_down(c.args, c.format)),
    },
}

const USAGE_HEADER: &str = "Usage:\n  gamja [--output table|json|yaml] [--context <name>] [--ca-file <path>] <command> [args...]";

const USAGE_FOOTER: &str = "Note: `gamja native serve` and `gamja native check-config` have been hard-cut removed;
deploy standalone MSA binaries (`gamja-controller`, `gamja-agent`, `gamja-gw-*`,
`gamja-console-user`, `gamja-console-admin`, `gamja-autopilot`, `gamja-csi`) and validate configs with each binary's `check-config`.";

static RENDERED_USAGE: LazyLock<String> = LazyLock::new(render_usage);

/// Look up a top-level command spec by CLI command name.
pub fn find_command(name: &str) -> Option<&'static CliCommandSpec> {
    CLI_COMMANDS.iter().find(|spec| spec.name == name)
}

/// Render the canonical top-level CLI usage text directly from [`CLI_COMMANDS`].
pub fn render_usage() -> String {
    let mut out = String::from(USAGE_HEADER);
    for &category in CommandCategory::ALL {
        let _ = write!(out, "\n\n{}", category.heading());
        for spec in CLI_COMMANDS.iter().filter(|s| s.category == category) {
            for line in spec.usage_lines {
                let _ = write!(out, "\n  gamja {line}");
            }
        }
    }
    let _ = write!(out, "\n\n{USAGE_FOOTER}");
    out
}

/// Return the cached canonical top-level usage string with `'static` lifetime.
pub fn usage_text() -> &'static str {
    RENDERED_USAGE.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn command_table_has_unique_names_flags_and_valid_metadata() {
        let mut names = HashSet::new();
        for spec in CLI_COMMANDS {
            assert!(names.insert(spec.name), "duplicate command {}", spec.name);
            assert!(!spec.name.is_empty());
            assert!(
                !spec.summary.is_empty() && !spec.summary.contains('\''),
                "invalid summary for {}",
                spec.name
            );
            assert!(
                !spec.usage_lines.is_empty(),
                "missing usage lines for {}",
                spec.name
            );
            for line in spec.usage_lines {
                assert!(
                    line.starts_with(spec.name),
                    "usage line `{line}` must start with command name `{}`",
                    spec.name
                );
            }
            let mut seen_subs = HashSet::new();
            for &sub in spec.subcommands {
                assert!(!sub.is_empty() && !sub.contains('\''));
                assert!(
                    seen_subs.insert(sub),
                    "duplicate subcommand `{sub}` on `{}`",
                    spec.name
                );
            }
        }
        assert_eq!(CLI_COMMANDS.len(), 39);

        let mut flag_names = HashSet::new();
        for flag in GLOBAL_FLAGS {
            assert!(
                flag_names.insert(flag.long),
                "duplicate global flag {}",
                flag.long
            );
            assert!(flag.long.starts_with("--") && !flag.description.is_empty());
        }
    }

    #[test]
    fn usage_and_lookup_stay_consistent_with_command_table() {
        let usage = usage_text();
        assert!(usage.starts_with("Usage:"));
        for category in CommandCategory::ALL {
            assert!(usage.contains(category.heading()));
        }
        for spec in CLI_COMMANDS {
            assert_eq!(find_command(spec.name).map(|s| s.name), Some(spec.name));
            for line in spec.usage_lines {
                assert!(
                    usage.contains(&format!("  gamja {line}")),
                    "usage missing line for {}",
                    spec.name
                );
            }
        }
        assert!(find_command("native").is_none());
    }

    #[test]
    fn top_level_run_args_handles_help_and_rejects_unknown_or_bad_arity() -> model::Result<()> {
        let os = |xs: &[&str]| xs.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        for help_args in [&[][..], &["--help"], &["-h"], &["help"]] {
            crate::run_args(&os(help_args))?;
        }
        for bad_args in [
            &["native"][..],
            &["completions"],
            &["completions", "bash", "extra"],
            &["probe"],
        ] {
            let err = crate::run_args(&os(bad_args));
            assert!(
                matches!(err, Err(model::Error::InvalidArgument(msg)) if msg == usage_text()),
                "expected canonical usage error for {bad_args:?}"
            );
        }
        Ok(())
    }
}
