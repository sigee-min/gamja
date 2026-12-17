//! Canonical single source of truth (SSOT) for `gamja` CLI commands, help text,
//! shell completions, and dispatch routing.

use crate::output::OutputFormat;
use std::{fmt::Write as _, sync::LazyLock};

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

/// Local (offline or direct utility) CLI commands handled outside `remote`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LocalCommand {
    Stack,
    Deploy,
    Function,
    Branch,
    Completions,
    Context,
    Storage,
    Probe,
    Vault,
    Kvstore,
    Iam,
    Up,
    Down,
}

#[cfg(test)]
impl LocalCommand {
    pub const ALL: &'static [Self] = &[
        Self::Stack,
        Self::Deploy,
        Self::Function,
        Self::Branch,
        Self::Completions,
        Self::Context,
        Self::Storage,
        Self::Probe,
        Self::Vault,
        Self::Kvstore,
        Self::Iam,
        Self::Up,
        Self::Down,
    ];
}

/// Remote control-plane, agent, and autopilot commands routed via `remote`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RemoteCommand {
    Status,
    Nodes,
    JoinToken,
    Cert,
    Audit,
    Node,
    Repl,
    Gc,
    Placement,
    Topology,
    Table,
    Preflight,
    Doctor,
    Diag,
    Top,
    Events,
    Hook,
    Backup,
    Quota,
    Ilm,
    Authz,
    Mount,
    Rag,
    Shield,
    Upgrade,
    Ask,
}

#[cfg(test)]
impl RemoteCommand {
    pub const ALL: &'static [Self] = &[
        Self::Status,
        Self::Nodes,
        Self::JoinToken,
        Self::Cert,
        Self::Audit,
        Self::Node,
        Self::Repl,
        Self::Gc,
        Self::Placement,
        Self::Topology,
        Self::Table,
        Self::Preflight,
        Self::Doctor,
        Self::Diag,
        Self::Top,
        Self::Events,
        Self::Hook,
        Self::Backup,
        Self::Quota,
        Self::Ilm,
        Self::Authz,
        Self::Mount,
        Self::Rag,
        Self::Shield,
        Self::Upgrade,
        Self::Ask,
    ];
}

/// Canonical dispatch target for a top-level CLI command.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CommandDispatch {
    Local(LocalCommand),
    Remote(RemoteCommand),
}

/// Single-source metadata record for one top-level `gamja` command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CliCommandSpec {
    pub name: &'static str,
    pub category: CommandCategory,
    pub summary: &'static str,
    pub usage_lines: &'static [&'static str],
    pub subcommands: &'static [&'static str],
    pub default_output: OutputFormat,
    pub dispatch: CommandDispatch,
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

pub const GLOBAL_FLAGS: &[GlobalFlagSpec] = &[
    GlobalFlagSpec {
        long: "--output",
        short: Some('o'),
        description: "Output format",
        value: FlagValueKind::Choices {
            label: "format",
            values: &["table", "json", "yaml"],
        },
    },
    GlobalFlagSpec {
        long: "--context",
        short: None,
        description: "Context profile name",
        value: FlagValueKind::Text("context"),
    },
    GlobalFlagSpec {
        long: "--ca-file",
        short: None,
        description: "Extra PEM CA bundle for configured Gamja HTTPS origin (or GAMJA_CA_FILE)",
        value: FlagValueKind::Text("path"),
    },
    GlobalFlagSpec {
        long: "--controller",
        short: None,
        description: "Controller seed URLs",
        value: FlagValueKind::Text("urls"),
    },
    GlobalFlagSpec {
        long: "--pki-dir",
        short: None,
        description: "Controller mTLS PKI directory",
        value: FlagValueKind::Directory("dir"),
    },
    GlobalFlagSpec {
        long: "--agent",
        short: None,
        description: "Direct agent host:port",
        value: FlagValueKind::Text("addr"),
    },
    GlobalFlagSpec {
        long: "--tls-dir",
        short: None,
        description: "Agent TLS directory",
        value: FlagValueKind::Directory("dir"),
    },
    GlobalFlagSpec {
        long: "--token",
        short: None,
        description: "Bearer token",
        value: FlagValueKind::Text("token"),
    },
    GlobalFlagSpec {
        long: "--autopilot-url",
        short: None,
        description: "Autopilot mTLS HTTPS URL",
        value: FlagValueKind::Text("url"),
    },
    GlobalFlagSpec {
        long: "--help",
        short: None,
        description: "Show CLI usage",
        value: FlagValueKind::None,
    },
];

pub const CLI_COMMANDS: &[CliCommandSpec] = &[
    // Cluster & Node Administration
    CliCommandSpec {
        name: "stack",
        category: CommandCategory::ClusterAdmin,
        summary: "Plan, reconcile or export a declarative stack",
        usage_lines: &[
            "stack plan [-f gamja.toml] [--target main|branch/<name>] [--format text|json] [--out plan.json]",
            "stack apply [-f gamja.toml] [--target main|branch/<name>] [--plan plan.json] [--yes] [--take-over]",
            "stack drift [-f gamja.toml] [--target main|branch/<name>] [--format text|json]",
            "stack destroy [-f gamja.toml] [--target main|branch/<name>] [--yes]",
            "stack status [-f gamja.toml] [--target main|branch/<name>]",
            "stack export [-f gamja.toml] --format k8s [--kind stack|preview] [--name NAME] [--k8s-namespace NS] [--role-arn ARN] [--package-bucket BUCKET] [--base STACK] [--branch BRANCH] [--app-service-account SA] [--ttl DURATION] [--check FILE]",
        ],
        subcommands: &["plan", "apply", "drift", "destroy", "status", "export"],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Local(LocalCommand::Stack),
    },
    CliCommandSpec {
        name: "deploy",
        category: CommandCategory::ClusterAdmin,
        summary: "Package local function code and apply a main or branch stack",
        usage_lines: &[
            "deploy [-f gamja.toml] [--yes]",
            "deploy --branch <name> [--from main] [-f gamja.toml] [--yes]",
            "deploy --branch <name> --destroy [-f gamja.toml] [--yes]",
        ],
        subcommands: &[],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Local(LocalCommand::Deploy),
    },
    CliCommandSpec {
        name: "status",
        category: CommandCategory::ClusterAdmin,
        summary: "Show cluster, direct agent, or local bootstrap stack status",
        usage_lines: &[
            "status [--controller <url> --pki-dir <dir> | --agent <host:port>]",
            "status [--dir <state-dir>]",
        ],
        subcommands: &[],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Remote(RemoteCommand::Status),
    },
    CliCommandSpec {
        name: "nodes",
        category: CommandCategory::ClusterAdmin,
        summary: "List controllers and storage agents",
        usage_lines: &["nodes [--controller <url> --pki-dir <dir> | --agent <host:port>]"],
        subcommands: &[],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Remote(RemoteCommand::Nodes),
    },
    CliCommandSpec {
        name: "join-token",
        category: CommandCategory::ClusterAdmin,
        summary: "Manage one-time enrollment join tokens",
        usage_lines: &[
            "join-token issue <role> [--node-id <id>] [--ttl <secs>] [--max-uses <n>]",
            "join-token list | revoke <token-32hex>",
        ],
        subcommands: &["issue", "list", "revoke"],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Remote(RemoteCommand::JoinToken),
    },
    CliCommandSpec {
        name: "cert",
        category: CommandCategory::ClusterAdmin,
        summary: "Inspect and revoke issued peer certificates",
        usage_lines: &[
            "cert list [--serial <n>] [--role <role>] [--node-id <id>] [--revoked|--active] [--after-serial <n>] [--limit <n>]",
            "cert revoke --serial <n> --issuer-pin <64hex> --role <role> --node-id <id> --fingerprint <32hex> [--reason <text>] [--request-id <id>]",
        ],
        subcommands: &["list", "revoke"],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Remote(RemoteCommand::Cert),
    },
    CliCommandSpec {
        name: "audit",
        category: CommandCategory::ClusterAdmin,
        summary: "Read immutable controller audit log",
        usage_lines: &["audit [--after-seq <n>] [--limit <n>]"],
        subcommands: &[],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Remote(RemoteCommand::Audit),
    },
    CliCommandSpec {
        name: "node",
        category: CommandCategory::ClusterAdmin,
        summary: "Cordon, drain, or maintain a node",
        usage_lines: &["node <cordon|uncordon|drain|maintenance> <node-id> [reason]"],
        subcommands: &["cordon", "uncordon", "drain", "maintenance"],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Remote(RemoteCommand::Node),
    },
    CliCommandSpec {
        name: "repl",
        category: CommandCategory::ClusterAdmin,
        summary: "Manage Tier-1 quorum replication",
        usage_lines: &["repl <status|step-down|promote|reconcile|force-recover> ..."],
        subcommands: &[
            "status",
            "step-down",
            "promote",
            "reconcile",
            "force-recover",
        ],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Remote(RemoteCommand::Repl),
    },
    CliCommandSpec {
        name: "gc",
        category: CommandCategory::ClusterAdmin,
        summary: "Trigger online garbage collection",
        usage_lines: &["gc <node-id> [--dry-run] [--timeout-ms <ms>]"],
        subcommands: &[],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Remote(RemoteCommand::Gc),
    },
    CliCommandSpec {
        name: "placement",
        category: CommandCategory::ClusterAdmin,
        summary: "Inspect cluster placement policy and erasure status",
        usage_lines: &["placement policy [policy-id]"],
        subcommands: &["policy"],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Placement),
    },
    CliCommandSpec {
        name: "topology",
        category: CommandCategory::ClusterAdmin,
        summary: "Plan placement, quorum, or stripe topologies",
        usage_lines: &["topology <plan|plan-quorum|plan-stripe> [inventory.json]"],
        subcommands: &["plan", "plan-quorum", "plan-stripe", "cluster"],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Remote(RemoteCommand::Topology),
    },
    CliCommandSpec {
        name: "table",
        category: CommandCategory::ClusterAdmin,
        summary: "Manage tables and partitions",
        usage_lines: &["table <list|describe|split-partition|compact-vectors|vector> ..."],
        subcommands: &[
            "list",
            "describe",
            "split-partition",
            "compact-vectors",
            "vector",
        ],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Remote(RemoteCommand::Table),
    },
    CliCommandSpec {
        name: "probe",
        category: CommandCategory::ClusterAdmin,
        summary: "Run HTTP /livez or /readyz loopback probe",
        usage_lines: &["probe <http://127.0.0.1:9090/readyz|livez>"],
        subcommands: &[],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Local(LocalCommand::Probe),
    },
    // Operability, Observability & Lifecycle
    CliCommandSpec {
        name: "context",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Manage multi-cluster CLI contexts",
        usage_lines: &["context <list|use|set|delete> ..."],
        subcommands: &["list", "use", "set", "delete"],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Local(LocalCommand::Context),
    },
    CliCommandSpec {
        name: "completions",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Generate shell completion scripts",
        usage_lines: &["completions <bash|zsh|fish>"],
        subcommands: &["bash", "zsh", "fish"],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Local(LocalCommand::Completions),
    },
    CliCommandSpec {
        name: "preflight",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Run local and cluster preflight checks",
        usage_lines: &["preflight [--state-dir <dir>]"],
        subcommands: &[],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Preflight),
    },
    CliCommandSpec {
        name: "doctor",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Run cluster and host health diagnostics",
        usage_lines: &["doctor [--state-dir <dir>]"],
        subcommands: &[],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Doctor),
    },
    CliCommandSpec {
        name: "diag",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Build redacted .tar.zst diagnostics bundle",
        usage_lines: &["diag --out <bundle.tar.zst> [--state-dir <dir>] [--config <file>]"],
        subcommands: &[],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Diag),
    },
    CliCommandSpec {
        name: "top",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Display live cluster telemetry summary",
        usage_lines: &["top [--window 1m|5m|1h] [--once]"],
        subcommands: &[],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Top),
    },
    CliCommandSpec {
        name: "events",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Watch control-plane CloudEvents stream",
        usage_lines: &[
            "events watch [--since-seq <n>] [--severity info|warning|critical] [--type <prefix>] [--once] [--sse <url>]",
        ],
        subcommands: &["watch"],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Events),
    },
    CliCommandSpec {
        name: "hook",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Manage alerting hooks and DLQ",
        usage_lines: &["hook <list|add|delete|test|dlq|replay> ..."],
        subcommands: &["list", "add", "delete", "test", "dlq", "replay"],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Hook),
    },
    CliCommandSpec {
        name: "backup",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Run, verify, restore, or schedule backups",
        usage_lines: &["backup <run|verify|restore|schedule> ..."],
        subcommands: &["run", "verify", "restore", "schedule"],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Backup),
    },
    CliCommandSpec {
        name: "quota",
        category: CommandCategory::OperabilityLifecycle,
        summary: "List or set tenant capacity and rate quotas",
        usage_lines: &["quota <list|set> ..."],
        subcommands: &["list", "set"],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Quota),
    },
    CliCommandSpec {
        name: "ilm",
        category: CommandCategory::OperabilityLifecycle,
        summary: "List or set information lifecycle policies",
        usage_lines: &["ilm <list|set> ..."],
        subcommands: &["list", "set"],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Ilm),
    },
    CliCommandSpec {
        name: "branch",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Create, list, diff, merge, or delete zero-copy branches",
        usage_lines: crate::branch::USAGE,
        subcommands: &[
            "create",
            "list",
            "get",
            "diff",
            "merge",
            "promote",
            "rollback",
            "restore-point",
            "delete",
        ],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Local(LocalCommand::Branch),
    },
    CliCommandSpec {
        name: "mount",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Manage S3 and OCI zero-copy filesystem mounts",
        usage_lines: &["mount <create|list|delete> ..."],
        subcommands: &["create", "list", "delete"],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Mount),
    },
    CliCommandSpec {
        name: "rag",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Manage Auto-RAG indexing policies",
        usage_lines: &["rag <provider|create|list|status|delete|bucket> ..."],
        subcommands: &["create", "list", "status", "delete"],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Rag),
    },
    CliCommandSpec {
        name: "shield",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Manage ransomware shield, quarantine, and WORM locks",
        usage_lines: &[
            "shield <status|policy|quarantine|unquarantine|worm-list|worm-seal|worm-restore> ...",
        ],
        subcommands: &[
            "status",
            "policy",
            "quarantine",
            "unquarantine",
            "worm-list",
            "worm-seal",
            "worm-restore",
        ],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Shield),
    },
    CliCommandSpec {
        name: "upgrade",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Plan or verify rolling cluster upgrades",
        usage_lines: &["upgrade <plan|verify> --target-version <ver>"],
        subcommands: &["plan", "verify"],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Upgrade),
    },
    CliCommandSpec {
        name: "ask",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Ask Autopilot an operational question",
        usage_lines: &["ask \"<question>\" --autopilot-url <https://host:8082> [--pki-dir <dir>]"],
        subcommands: &[],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Remote(RemoteCommand::Ask),
    },
    CliCommandSpec {
        name: "iam",
        category: CommandCategory::ClusterAdmin,
        summary: "Read access denials using a Console session",
        usage_lines: &[
            "iam denials list --addr <https://console-host> [--principal-arn <arn>] [--action <name>] [--since-ms <ms>] [--limit <count>] [--page <cursor>]",
            "iam denials get <request-id> --addr <https://console-host>",
        ],
        subcommands: &["denials"],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Local(LocalCommand::Iam),
    },
    CliCommandSpec {
        name: "authz",
        category: CommandCategory::ClusterAdmin,
        summary: "Manage pure role-only IAM authz policies and explain decisions",
        usage_lines: &[
            "authz apply -f <manifest> [--validate] [--dry-run]",
            "authz explain [--role <arn> | --principal <arn>] --action <act> --resource <arn>",
        ],
        subcommands: &["apply", "explain"],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Remote(RemoteCommand::Authz),
    },
    CliCommandSpec {
        name: "storage",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Bootstrap storage devices and run live :7000 mTLS AgentAdmin maintenance",
        usage_lines: &["storage <subcommand> [args...]"],
        subcommands: &[
            "create-image",
            "format-device",
            "inspect-devices",
            "status",
            "info",
            "inspect-stripes",
            "gc",
            "join-image",
            "join-device",
            "grow-image",
            "grow-device",
            "replace-device",
            "remove-device",
            "drain",
            "block",
        ],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Local(LocalCommand::Storage),
    },
    CliCommandSpec {
        name: "function",
        category: CommandCategory::ClusterAdmin,
        summary: "Manage function schedule triggers through event source mappings",
        usage_lines: crate::function_schedule::USAGE,
        subcommands: &["schedule"],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Local(LocalCommand::Function),
    },
    CliCommandSpec {
        name: "vault",
        category: CommandCategory::ClusterAdmin,
        summary: "Manage gamja-id secrets, unseal, login, and env-injected runs",
        usage_lines: &[
            "vault init [--threshold <k>] [--shares <n>] [--addr <url>]",
            "vault unseal <idx:b64_share> [--addr <url>]",
            "vault login [--role <role> --jwt <token> | --username <u> --password <p>]",
            "vault get <path> [--key <field>] [--addr <url>]",
            "vault put <path> <k=v>... [--json <json>] [--addr <url>]",
            "vault run --path <path> [--path <path>...] -- <cmd> [args...]",
        ],
        subcommands: &["init", "unseal", "login", "get", "put", "run"],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Local(LocalCommand::Vault),
    },
    CliCommandSpec {
        name: "kvstore",
        category: CommandCategory::ClusterAdmin,
        summary: "Manage KVStore clusters (RESP sessions namespace-scoped until #1452)",
        usage_lines: &[
            "kvstore create <cluster-id> [--engine <kvstore|valkey>] [--tag <k=v>...] [--addr <url>]",
            "kvstore list [--limit <1..100>] [--next-token <token>] [--addr <url>]",
            "kvstore get <cluster-id> [--addr <url>]",
            "kvstore delete <cluster-id> [--addr <url>]",
        ],
        subcommands: &["create", "list", "get", "delete"],
        default_output: OutputFormat::Json,
        dispatch: CommandDispatch::Local(LocalCommand::Kvstore),
    },
    CliCommandSpec {
        name: "up",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Bootstrap a local Docker Compose stack with automatic join tokens",
        usage_lines: &[
            "up [--profile default|ha|direct|autopilot] [--dir <state-dir>] [--with kvstore,rdb,...]",
        ],
        subcommands: &[],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Local(LocalCommand::Up),
    },
    CliCommandSpec {
        name: "down",
        category: CommandCategory::OperabilityLifecycle,
        summary: "Stop a local Docker Compose stack and optionally remove volumes or state",
        usage_lines: &["down [--volumes] [--purge] [--dir <state-dir>]"],
        subcommands: &[],
        default_output: OutputFormat::Table,
        dispatch: CommandDispatch::Local(LocalCommand::Down),
    },
];

const USAGE_HEADER: &str = "Usage:\n  gamja [--output table|json|yaml] [--context <name>] [--ca-file <path>] <command> [args...]";

const USAGE_FOOTER: &str = "Note: `gamja native serve` and `gamja native check-config` have been hard-cut removed;
deploy standalone MSA binaries (`gamja-controller`, `gamja-agent`, `gamja-gw-*`,
`gamja-console-user`, `gamja-console-admin`, `gamja-autopilot`, `gamja-csi`) and validate configs with each binary's `check-config`.";

static RENDERED_USAGE: LazyLock<String> = LazyLock::new(render_usage);

/// Look up a top-level command spec by CLI command name.
pub fn find_command(name: &str) -> Option<&'static CliCommandSpec> {
    CLI_COMMANDS.iter().find(|spec| spec.name == name)
}

/// Look up a remote dispatch target by CLI command name.
#[cfg(test)]
pub fn find_remote_command(name: &str) -> Option<RemoteCommand> {
    match find_command(name)?.dispatch {
        CommandDispatch::Remote(cmd) => Some(cmd),
        CommandDispatch::Local(_) => None,
    }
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
    fn command_table_has_unique_names_valid_metadata_and_complete_dispatches() {
        let mut names = HashSet::new();
        let mut dispatches = HashSet::new();

        for spec in CLI_COMMANDS {
            assert!(names.insert(spec.name), "duplicate command {}", spec.name);
            assert!(
                dispatches.insert(spec.dispatch),
                "duplicate dispatch for {}",
                spec.name
            );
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

        for &local in LocalCommand::ALL {
            assert!(
                dispatches.contains(&CommandDispatch::Local(local)),
                "LocalCommand::{local:?} missing from CLI_COMMANDS"
            );
        }
        for &remote in RemoteCommand::ALL {
            assert!(
                dispatches.contains(&CommandDispatch::Remote(remote)),
                "RemoteCommand::{remote:?} missing from CLI_COMMANDS"
            );
        }
        assert_eq!(
            CLI_COMMANDS.len(),
            LocalCommand::ALL.len() + RemoteCommand::ALL.len()
        );
    }

    #[test]
    fn usage_and_lookup_stay_consistent_with_command_table() {
        let usage = usage_text();
        assert!(usage.starts_with("Usage:"));
        for category in CommandCategory::ALL {
            assert!(usage.contains(category.heading()));
        }
        for spec in CLI_COMMANDS {
            assert_eq!(find_command(spec.name), Some(spec));
            match spec.dispatch {
                CommandDispatch::Local(_) => assert_eq!(find_remote_command(spec.name), None),
                CommandDispatch::Remote(cmd) => {
                    assert_eq!(find_remote_command(spec.name), Some(cmd));
                }
            }
            for line in spec.usage_lines {
                assert!(
                    usage.contains(&format!("  gamja {line}")),
                    "usage missing line for {}",
                    spec.name
                );
            }
        }
        assert_eq!(find_command("native"), None);
        assert_eq!(find_remote_command("native"), None);
    }

    #[test]
    fn all_enum_variants_are_listed_in_all_slices() {
        for &cmd in LocalCommand::ALL {
            match cmd {
                LocalCommand::Stack | LocalCommand::Deploy => {}
                LocalCommand::Function | LocalCommand::Branch => {}
                LocalCommand::Completions
                | LocalCommand::Context
                | LocalCommand::Storage
                | LocalCommand::Probe
                | LocalCommand::Vault
                | LocalCommand::Kvstore
                | LocalCommand::Iam
                | LocalCommand::Up
                | LocalCommand::Down => {}
            }
        }
        for &cmd in RemoteCommand::ALL {
            match cmd {
                RemoteCommand::Status
                | RemoteCommand::Nodes
                | RemoteCommand::JoinToken
                | RemoteCommand::Cert
                | RemoteCommand::Audit
                | RemoteCommand::Node
                | RemoteCommand::Repl
                | RemoteCommand::Gc
                | RemoteCommand::Placement
                | RemoteCommand::Topology
                | RemoteCommand::Table
                | RemoteCommand::Preflight
                | RemoteCommand::Doctor
                | RemoteCommand::Diag
                | RemoteCommand::Top
                | RemoteCommand::Events
                | RemoteCommand::Hook
                | RemoteCommand::Backup
                | RemoteCommand::Quota
                | RemoteCommand::Ilm
                | RemoteCommand::Authz
                | RemoteCommand::Mount
                | RemoteCommand::Rag
                | RemoteCommand::Shield
                | RemoteCommand::Upgrade
                | RemoteCommand::Ask => {}
            }
        }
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
