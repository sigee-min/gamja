//! Remote cluster and agent operator commands for the slim `gamja` CLI.
//!
//! Connects to either:
//! - `gamja-controller:7443` via `GAMJA_CONTROLLER` (or `--controller <url,...>`) + mTLS PKI
//!   directory (`GAMJA_PKI_DIR` or `--pki-dir <dir>`), OR
//! - Direct `gamja-agent:7000` via `GAMJA_AGENT` (or `--agent <host:port>`) + mTLS
//!   `GAMJA_TLS_DIR` (`--tls-dir`) or `GAMJA_PKI_DIR` (`--pki-dir`).

mod cluster_ops;

#[cfg(test)]
use crate::command_spec;
use crate::{
    ArgCursor,
    command_spec::RemoteCommand,
    context::ContextsFile,
    decode_hex, encode_hex,
    output::{OutputFormat, env_non_empty, print_json_str, print_output},
    read_tls_dir, split_csv, text,
};
use cluster_ops::{cmd_gc, cmd_node, cmd_repl};
use contracts::{
    agent::AgentAdmin,
    controller::{
        AdminOpKind, AdminOpRequest, AgentRecord, AuditListRequest, IssuedCertListRequest,
        JoinTokenSpec, PeerRole, RevokeCertRequest, validate_node_id,
    },
};
use model::{Error, Result, env};
use std::{
    ffi::OsString,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use transport::{
    AgentClient, AgentEndpoint, AgentPool, AgentPoolConfig, ClientConfig, ControllerClient,
    DEFAULT_PKI_DIR, DirectPeerPool,
};

#[derive(Clone, Debug, Default)]
pub struct ConnectionFlags {
    pub controller_seeds: Vec<String>,
    pub pki_dir: Option<PathBuf>,
    pub agent_addr: Option<SocketAddr>,
    pub tls_dir: Option<PathBuf>,
    pub token: Option<String>,
    pub autopilot_url: Option<String>,
    pub operator: Option<String>,
}

pub enum RemoteTarget {
    Controller(ControllerClient),
    Agent(Box<AgentClient>),
}

impl ConnectionFlags {
    pub fn parse_with_context(
        args: &[OsString],
        context_name: Option<&str>,
    ) -> Result<(Self, Vec<OsString>)> {
        let (mut flags, positional) = Self::parse_cli_flags(args)?;
        flags.apply_env_defaults()?;
        flags.apply_context_defaults(context_name)?;
        Ok((flags, positional))
    }

    fn parse_cli_flags(args: &[OsString]) -> Result<(Self, Vec<OsString>)> {
        let mut flags = Self::default();
        let mut positional = Vec::with_capacity(args.len());
        let mut cursor = ArgCursor::new(args);
        while let Some(arg) = cursor.next_flag()? {
            match arg {
                "--controller" => {
                    let raw =
                        cursor.next_str("--controller requires a comma-separated URL list")?;
                    flags.controller_seeds.extend(split_csv(raw));
                }
                "--pki-dir" => {
                    flags.pki_dir = Some(cursor.next_path("--pki-dir requires a path")?);
                }
                "--agent" => {
                    flags.agent_addr =
                        Some(cursor.next_parsed("--agent requires host:port", |s| {
                            s.parse().map_err(|e| {
                                Error::invalid_input("invalid --agent socket address", e)
                            })
                        })?);
                }
                "--tls-dir" => {
                    flags.tls_dir = Some(cursor.next_path("--tls-dir requires a path")?);
                }
                "--token" => {
                    flags.token = Some(cursor.next_string("--token requires a bearer token")?);
                }
                "--autopilot-url" => {
                    flags.autopilot_url =
                        Some(cursor.next_string("--autopilot-url requires an https:// URL")?);
                }
                _ => positional.push(OsString::from(arg)),
            }
        }
        Ok((flags, positional))
    }

    fn apply_env_defaults(&mut self) -> Result<()> {
        if self.controller_seeds.is_empty()
            && self.agent_addr.is_none()
            && let Some(raw) = env_non_empty(env::CONTROLLER)
        {
            self.controller_seeds.extend(split_csv(&raw));
        }
        if self.pki_dir.is_none() {
            self.pki_dir = env_non_empty(env::PKI_DIR).map(PathBuf::from);
        }
        if self.agent_addr.is_none()
            && self.controller_seeds.is_empty()
            && let Some(raw) = env_non_empty(env::AGENT)
        {
            self.agent_addr = Some(
                raw.parse()
                    .map_err(|e| Error::invalid_input("invalid GAMJA_AGENT socket address", e))?,
            );
        }
        if self.tls_dir.is_none() {
            self.tls_dir = env_non_empty(env::TLS_DIR).map(PathBuf::from);
        }
        if self.autopilot_url.is_none() {
            self.autopilot_url = env_non_empty(env::AUTOPILOT_URL);
        }
        Ok(())
    }

    fn apply_context_defaults(&mut self, context_name: Option<&str>) -> Result<()> {
        let Some((_, prof)) = ContextsFile::load_default()?.resolve(context_name)? else {
            return Ok(());
        };
        if self.controller_seeds.is_empty() && self.agent_addr.is_none() {
            self.controller_seeds = prof.controller;
        }
        if self.pki_dir.is_none() {
            self.pki_dir = prof.pki_dir;
        }
        if self.agent_addr.is_none()
            && self.controller_seeds.is_empty()
            && let Some(addr_str) = prof.agent
        {
            self.agent_addr = Some(
                addr_str
                    .parse()
                    .map_err(|e| Error::invalid_input("invalid context agent address", e))?,
            );
        }
        if self.tls_dir.is_none() {
            self.tls_dir = prof.tls_dir;
        }
        if self.token.is_none() {
            self.token = prof.token;
        }
        if self.autopilot_url.is_none() {
            self.autopilot_url = prof.autopilot_url;
        }
        if self.operator.is_none() {
            self.operator = prof.operator;
        }
        Ok(())
    }

    pub fn has_controller(&self) -> bool {
        !self.controller_seeds.is_empty()
    }

    pub fn has_agent(&self) -> bool {
        self.agent_addr.is_some()
    }

    fn has_explicit_remote_flags(&self) -> bool {
        self.has_controller()
            || self.has_agent()
            || self.pki_dir.is_some()
            || self.tls_dir.is_some()
            || self.token.is_some()
            || self.autopilot_url.is_some()
    }

    pub fn operator_actor(&self) -> String {
        self.operator
            .clone()
            .unwrap_or_else(|| "gamja-cli".to_owned())
    }

    pub fn connect_target(&self) -> Result<RemoteTarget> {
        if self.has_controller() {
            Ok(RemoteTarget::Controller(self.connect_controller()?))
        } else if self.has_agent() {
            Ok(RemoteTarget::Agent(Box::new(self.connect_agent()?)))
        } else {
            Err(Error::InvalidArgument(
                "set GAMJA_CONTROLLER (--controller) or GAMJA_AGENT (--agent)".into(),
            ))
        }
    }

    pub fn connect_controller(&self) -> Result<ControllerClient> {
        if self.controller_seeds.is_empty() {
            return Err(Error::InvalidArgument(
                "command requires GAMJA_CONTROLLER or --controller <https://host:7443>".into(),
            ));
        }
        let pki_dir = self
            .pki_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_PKI_DIR));
        ControllerClient::connect_mtls_files(self.controller_seeds.clone(), &pki_dir)
    }

    pub fn connect_agent(&self) -> Result<AgentClient> {
        let addr = self.agent_addr.ok_or(Error::InvalidArgument(
            "direct agent mode requires GAMJA_AGENT or --agent <host:port>".into(),
        ))?;
        let dir = self.require_direct_tls_dir()?;
        let (ca, cert, key) = read_tls_dir(dir)?;
        let pool = DirectPeerPool::new_mtls(&ca, &cert, &key)?;
        pool.agent_client(addr, ClientConfig::mtls(addr).timeout)
    }

    pub fn mtls_dir(&self) -> PathBuf {
        self.tls_dir
            .clone()
            .or_else(|| self.pki_dir.clone())
            .unwrap_or_else(|| PathBuf::from(DEFAULT_PKI_DIR))
    }

    pub fn require_direct_tls_dir(&self) -> Result<&Path> {
        self.tls_dir
            .as_deref()
            .or(self.pki_dir.as_deref())
            .ok_or(Error::InvalidArgument(
                "direct --agent requires GAMJA_TLS_DIR (--tls-dir) or GAMJA_PKI_DIR (--pki-dir) mTLS certificates".into(),
            ))
    }

    pub fn build_controller_agent_pool(&self, ctrl: &ControllerClient) -> Result<AgentPool> {
        let snap = ctrl.cluster_snapshot()?;
        let pki_dir = self
            .pki_dir
            .as_deref()
            .unwrap_or(Path::new(DEFAULT_PKI_DIR));
        let (ca, cert, key) = read_tls_dir(pki_dir)?;
        let cfg = AgentPoolConfig::mtls(&ca, &cert, &key)?;
        let endpoints = endpoints_from_records(&snap.agents);
        if endpoints.is_empty() {
            return Err(Error::NotFound);
        }
        let pool = AgentPool::new(endpoints.clone(), cfg)?;
        pool.replace_topology(snap.revision, endpoints, &snap.replica_groups)?;
        Ok(pool)
    }

    pub fn build_direct_agent_pool(&self) -> Result<AgentPool> {
        let addr = self.agent_addr.ok_or(Error::InvalidArgument(
            "direct agent mode requires GAMJA_AGENT or --agent <host:port>".into(),
        ))?;
        let dir = self.require_direct_tls_dir()?;
        let (ca, cert, key) = read_tls_dir(dir)?;
        let cfg = AgentPoolConfig::mtls(&ca, &cert, &key)?;
        AgentPool::direct(AgentEndpoint::direct(addr), cfg)
    }

    pub fn connect_agent_pool(&self) -> Result<AgentPool> {
        if self.has_controller() {
            let ctrl = self.connect_controller()?;
            self.build_controller_agent_pool(&ctrl)
        } else if self.has_agent() {
            self.build_direct_agent_pool()
        } else {
            Err(Error::InvalidArgument(
                "set GAMJA_CONTROLLER (--controller <https://host:7443> --pki-dir <dir>) or GAMJA_AGENT (--agent <host:port> --tls-dir <dir>)".into(),
            ))
        }
    }
}

fn endpoints_from_records(agents: &[AgentRecord]) -> Vec<AgentEndpoint> {
    agents
        .iter()
        .filter_map(|rec| {
            let addr: SocketAddr = rec.rpc_addr.parse().ok()?;
            Some(AgentEndpoint {
                node_id: rec.node_id.clone(),
                replica_id: Some(rec.replica_id),
                address: addr,
                is_primary: true,
                ready: true,
            })
        })
        .collect()
}

#[cfg(test)]
pub fn run_with_options(
    command: &str,
    args: &[OsString],
    context_name: Option<&str>,
    format: OutputFormat,
) -> Result<()> {
    let remote_cmd = command_spec::find_remote_command(command)
        .ok_or(Error::InvalidArgument("unknown remote command".into()))?;
    run_command(remote_cmd, args, context_name, format)
}

pub fn run_command(
    command: RemoteCommand,
    args: &[OsString],
    context_name: Option<&str>,
    format: OutputFormat,
) -> Result<()> {
    if command == RemoteCommand::Status {
        return cmd_status(args, context_name, format);
    }
    let (conn, rest) = ConnectionFlags::parse_with_context(args, context_name)?;
    match command {
        RemoteCommand::Status => unreachable!("handled above"),
        RemoteCommand::Nodes => cmd_nodes(&conn, format),
        RemoteCommand::JoinToken => cmd_join_token(&conn, &rest, format),
        RemoteCommand::Cert => cmd_cert(&conn, &rest, format),
        RemoteCommand::Audit => cmd_audit(&conn, &rest, format),
        RemoteCommand::Node => cmd_node(&conn, &rest, format),
        RemoteCommand::Repl => cmd_repl(&conn, &rest, format),
        RemoteCommand::Gc => cmd_gc(&conn, &rest, format),
        RemoteCommand::Topology => cmd_topology(&conn, &rest, format),
        RemoteCommand::Table => crate::table_cmd::run_with_format(&conn, &rest, format),
        RemoteCommand::Preflight => crate::diag::run_preflight(&conn, &rest, format),
        RemoteCommand::Doctor => crate::diag::run_doctor(&conn, &rest, format),
        RemoteCommand::Diag => crate::diag::run_diag(&conn, &rest, format),
        RemoteCommand::Top => crate::ops_cmd::run_top(&conn, &rest, format),
        RemoteCommand::Events => crate::ops_cmd::run_events(&conn, &rest, format),
        RemoteCommand::Hook => crate::ops_cmd::run_hook(&conn, &rest, format),
        RemoteCommand::Placement => crate::ops_cmd::run_placement(&conn, &rest, format),
        RemoteCommand::Backup => crate::lifecycle_cmd::run_backup(&conn, &rest, format),
        RemoteCommand::Quota => crate::lifecycle_cmd::run_quota(&conn, &rest, format),
        RemoteCommand::Ilm => crate::lifecycle_cmd::run_ilm(&conn, &rest, format),
        RemoteCommand::Authz => crate::authz::run(&conn, &rest, format),
        RemoteCommand::Mount => crate::mount_cmd::run(&conn, &rest, format),
        RemoteCommand::Rag => crate::rag_cmd::run(&conn, &rest, format),
        RemoteCommand::Shield => crate::shield_cmd::run(&conn, &rest, format),
        RemoteCommand::Upgrade => crate::lifecycle_cmd::run_upgrade(&conn, &rest, format),
        RemoteCommand::Ask => crate::ops_cmd::run_ask(&conn, &rest, format),
    }
}

#[derive(Debug)]
enum StatusMode {
    Local(Vec<OsString>),
    Remote(Box<ConnectionFlags>),
}

fn resolve_status_mode_with<F, L>(
    args: &[OsString],
    context_name: Option<&str>,
    apply_ambient_defaults: F,
    has_default_local_state: L,
) -> Result<StatusMode>
where
    F: FnOnce(&mut ConnectionFlags, Option<&str>) -> Result<()>,
    L: FnOnce() -> bool,
{
    let (mut cli_conn, rest) = ConnectionFlags::parse_cli_flags(args)?;
    if !rest.is_empty() {
        if cli_conn.has_explicit_remote_flags() || context_name.is_some() {
            return Err(Error::InvalidArgument(
                "cannot combine remote --controller/--agent/--context with local status flags"
                    .into(),
            ));
        }
        return Ok(StatusMode::Local(rest));
    }

    apply_ambient_defaults(&mut cli_conn, context_name)?;
    if cli_conn.has_controller() || cli_conn.has_agent() {
        return Ok(StatusMode::Remote(Box::new(cli_conn)));
    }
    if has_default_local_state() {
        return Ok(StatusMode::Local(Vec::new()));
    }
    Err(Error::InvalidArgument(
        "set GAMJA_CONTROLLER (--controller) or GAMJA_AGENT (--agent), or run `gamja up` to start a local stack"
            .into(),
    ))
}

fn cmd_status(args: &[OsString], context_name: Option<&str>, format: OutputFormat) -> Result<()> {
    match resolve_status_mode_with(
        args,
        context_name,
        |conn, ctx| {
            conn.apply_env_defaults()?;
            conn.apply_context_defaults(ctx)?;
            Ok(())
        },
        crate::up::has_default_local_state,
    )? {
        StatusMode::Local(local_args) => crate::up::run_status(&local_args, format),
        StatusMode::Remote(conn) => match conn.connect_target()? {
            RemoteTarget::Controller(ctrl) => format.present(&ctrl.cluster_snapshot()?),
            RemoteTarget::Agent(agent) => format.present(&agent.status()?),
        },
    }
}

fn cmd_nodes(conn: &ConnectionFlags, format: OutputFormat) -> Result<()> {
    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => {
            let snap = ctrl.cluster_snapshot()?;
            format.present(&serde_json::json!({
                "cluster_id": snap.cluster_id,
                "controllers": snap.controllers,
                "agents": snap.agents,
            }))
        }
        RemoteTarget::Agent(agent) => {
            let status = agent.status()?;
            format.present(&serde_json::json!({
                "mode": "direct",
                "agents": [status],
            }))
        }
    }
}

fn parse_role(raw: &str) -> Result<PeerRole> {
    if let Some(role) = PeerRole::parse(raw) {
        return Ok(role);
    }
    match raw {
        "gw-s3" | "s3" => Ok(PeerRole::GatewayS3),
        "gw-nfs" | "nfs" => Ok(PeerRole::GatewayNfs),
        "gw-table" | "table" => Ok(PeerRole::GatewayTable),
        "gw-registry" | "registry" => Ok(PeerRole::GatewayRegistry),
        "gw-webdav" | "webdav" => Ok(PeerRole::GatewayWebdav),
        "gw-sqs" | "sqs" => Ok(PeerRole::GatewaySqs),
        "gw-rdb" | "rdb" => Ok(PeerRole::GatewayRdb),
        "gw-function" | "function" => Ok(PeerRole::GatewayFunction),
        "gw-kvstore" | "kvstore" => Ok(PeerRole::GatewayKvstore),
        "vault" => Ok(PeerRole::IdVault),
        "cli" | "admin" => Ok(PeerRole::CliAdmin),
        _ => Err(Error::InvalidArgument(
            "unknown role (expected agent, id-vault, autopilot, gateway-s3, gateway-nfs, gateway-table, gateway-registry, gateway-webdav, gateway-sqs, gateway-rdb, gateway-function, gateway-kvstore, console, csi-controller, csi-node, cli-admin)".into(),
        )),
    }
}

fn parse_join_token_issue_spec(role_arg: &OsString, rest: &[OsString]) -> Result<JoinTokenSpec> {
    let role = parse_role(text(role_arg)?)?;
    let mut node_hint: Option<String> = None;
    let mut ttl_secs: u64 = 900;
    let mut max_uses: u32 = 1;
    let mut cursor = ArgCursor::new(rest);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--node-id" => {
                let id = cursor.next_string("--node-id requires a value")?;
                validate_node_id(&id)?;
                node_hint = Some(id);
            }
            "--ttl" => ttl_secs = cursor.next_num("--ttl requires seconds")?,
            "--max-uses" => max_uses = cursor.next_num("--max-uses requires a count")?,
            _ => {
                return Err(Error::InvalidArgument(
                    "unknown join-token issue flag".into(),
                ));
            }
        }
    }
    Ok(JoinTokenSpec {
        role,
        node_hint,
        ttl_secs,
        max_uses,
    })
}

fn cmd_join_token(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    match args {
        [sub, role_arg, rest @ ..] if sub == "issue" => {
            let spec = parse_join_token_issue_spec(role_arg, rest)?;
            let issued = ctrl.issue_join_token(&spec)?;
            print_output(format, &issued)
        }
        [sub] if sub == "list" => {
            let tokens = ctrl.list_join_tokens()?;
            print_output(format, &tokens)
        }
        [sub, token_id_hex] if sub == "revoke" => {
            let token_id = decode_hex::<16>(text(token_id_hex)?, "invalid 32-hex join token ID")?;
            ctrl.revoke_join_token(token_id)?;
            print_output(
                format,
                &serde_json::json!({
                    "revoked": true,
                    "token_id": text(token_id_hex)?,
                }),
            )
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja join-token <issue <role> [--node-id id] [--ttl s] [--max-uses n] | list | revoke <token-32hex>>".into(),
        )),
    }
}

fn parse_cert_list_request(args: &[OsString]) -> Result<IssuedCertListRequest> {
    let mut req = IssuedCertListRequest::default();
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--serial" => {
                req.serial = Some(cursor.next_num("--serial requires a certificate serial")?)
            }
            "--role" => req.role = Some(parse_role(cursor.next_str("--role requires a role")?)?),
            "--node-id" => {
                let id = cursor.next_string("--node-id requires a value")?;
                validate_node_id(&id)?;
                req.node_id = Some(id);
            }
            "--revoked" => {
                if req.revoked == Some(false) {
                    return Err(Error::InvalidArgument(
                        "cannot combine --revoked and --active".into(),
                    ));
                }
                req.revoked = Some(true);
            }
            "--active" => {
                if req.revoked == Some(true) {
                    return Err(Error::InvalidArgument(
                        "cannot combine --revoked and --active".into(),
                    ));
                }
                req.revoked = Some(false);
            }
            "--after-serial" => {
                req.after_serial = cursor.next_num("--after-serial requires a serial number")?;
            }
            "--limit" => req.limit = cursor.next_num("--limit requires a count")?,
            _ => return Err(Error::InvalidArgument("unknown cert list flag".into())),
        }
    }
    req.validate()?;
    Ok(req)
}

fn parse_cert_revoke_args(args: &[OsString]) -> Result<(RevokeCertRequest, Option<String>)> {
    let mut serial: Option<u64> = None;
    let mut issuer_pin: Option<[u8; 32]> = None;
    let mut role: Option<PeerRole> = None;
    let mut node_id: Option<String> = None;
    let mut fingerprint: Option<[u8; 16]> = None;
    let mut reason: Option<String> = None;
    let mut request_id: Option<String> = None;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--serial" => serial = Some(cursor.next_num("--serial requires a certificate serial")?),
            "--issuer-pin" => {
                let raw = cursor.next_str("--issuer-pin requires a 64-hex CA SHA-256 pin")?;
                issuer_pin = Some(decode_hex::<32>(
                    raw,
                    "invalid 64-hex issuer CA SHA-256 pin",
                )?);
            }
            "--role" => role = Some(parse_role(cursor.next_str("--role requires a role")?)?),
            "--node-id" => {
                let id = cursor.next_string("--node-id requires a value")?;
                validate_node_id(&id)?;
                node_id = Some(id);
            }
            "--fingerprint" => {
                let raw =
                    cursor.next_str("--fingerprint requires a 32-hex certificate fingerprint")?;
                fingerprint = Some(decode_hex::<16>(
                    raw,
                    "invalid 32-hex certificate fingerprint",
                )?);
            }
            "--reason" => reason = Some(cursor.next_string("--reason requires text")?),
            "--request-id" => {
                let rid = cursor.next_string("--request-id requires a value")?;
                contracts::controller::validate_request_id(&rid)?;
                request_id = Some(rid);
            }
            _ => return Err(Error::InvalidArgument("unknown cert revoke flag".into())),
        }
    }
    let req = RevokeCertRequest {
        issuer_ca_sha256_pin: issuer_pin.ok_or(Error::InvalidArgument(
            "cert revoke requires --issuer-pin <64hex>".into(),
        ))?,
        serial: serial.ok_or(Error::InvalidArgument(
            "cert revoke requires --serial <n>".into(),
        ))?,
        role: role.ok_or(Error::InvalidArgument(
            "cert revoke requires --role <role>".into(),
        ))?,
        node_id: node_id.ok_or(Error::InvalidArgument(
            "cert revoke requires --node-id <id>".into(),
        ))?,
        fingerprint: fingerprint.ok_or(Error::InvalidArgument(
            "cert revoke requires --fingerprint <32hex>".into(),
        ))?,
        reason,
    };
    req.validate()?;
    Ok((req, request_id))
}

fn cmd_cert(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    match args {
        [sub, rest @ ..] if sub == "list" => {
            let req = parse_cert_list_request(rest)?;
            let reply = ctrl.list_issued_certs(&req)?;
            print_output(format, &reply)
        }
        [sub, rest @ ..] if sub == "revoke" => {
            let (req, request_id) = parse_cert_revoke_args(rest)?;
            let reply = match request_id.as_deref() {
                Some(rid) => ctrl.revoke_cert_with_request_id(&req, rid)?,
                None => ctrl.revoke_cert(&req)?,
            };
            print_output(format, &reply)
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja cert <list [--serial n] [--role role] [--node-id id] [--revoked|--active] [--after-serial n] [--limit n] | revoke --serial n --issuer-pin 64hex --role role --node-id id --fingerprint 32hex [--reason text] [--request-id id]>".into(),
        )),
    }
}

fn cmd_audit(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    let mut after_seq: u64 = 0;
    let mut limit: usize = 64;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--after-seq" => after_seq = cursor.next_num("--after-seq requires a number")?,
            "--limit" => limit = cursor.next_num("--limit requires a number")?,
            _ => return Err(Error::InvalidArgument("unknown audit flag".into())),
        }
    }
    let reply = ctrl.list_audit(&AuditListRequest { after_seq, limit })?;
    format.present(&reply)
}

pub(super) fn admin_op_request(conn: &ConnectionFlags, op: AdminOpKind) -> Result<AdminOpRequest> {
    let canonical = serde_json::to_vec(&op).map_err(Error::backend)?;
    let confirmation_digest = encode_hex(&model::ChunkId::from_bytes(&canonical).0);
    Ok(AdminOpRequest {
        on_behalf_of: conn.operator_actor(),
        confirmation_digest,
        op,
    })
}

fn cmd_topology(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    match args {
        [sub] if (sub == "plan" || sub == "cluster") && conn.has_controller() => {
            let ctrl = conn.connect_controller()?;
            format.present(&ctrl.topology_plan()?)
        }
        [sub, inventory] if sub == "plan" || sub == "plan-placement" => {
            print_json_str(format, &placement::plan_json(Path::new(inventory))?)
        }
        [sub, inventory] if sub == "plan-quorum" => print_json_str(
            format,
            &placement::replication::plan_quorum_json(Path::new(inventory))?,
        ),
        [sub, inventory] if sub == "plan-stripe" => print_json_str(
            format,
            &placement::replication::plan_stripe_json(Path::new(inventory))?,
        ),
        _ => Err(Error::InvalidArgument(
            "usage: gamja topology <plan|plan-quorum|plan-stripe> [inventory.json]".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command_spec::{CLI_COMMANDS, CommandDispatch};

    fn os(xs: &[&str]) -> Vec<OsString> {
        xs.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_cli_connection_flags_and_preserves_positionals() -> Result<()> {
        let (flags, positional) = ConnectionFlags::parse_cli_flags(&os(&[
            "list",
            "--controller",
            "https://10.0.0.1:7443, https://10.0.0.2:7443",
            "--pki-dir",
            "/etc/gamja/pki",
            "--token",
            "tok-123",
            "--autopilot-url",
            "https://127.0.0.1:8082",
            "extra",
        ]))?;
        assert_eq!(
            flags.controller_seeds,
            vec!["https://10.0.0.1:7443", "https://10.0.0.2:7443"]
        );
        assert_eq!(flags.pki_dir, Some(PathBuf::from("/etc/gamja/pki")));
        assert_eq!(flags.token.as_deref(), Some("tok-123"));
        assert_eq!(
            flags.autopilot_url.as_deref(),
            Some("https://127.0.0.1:8082")
        );
        assert_eq!(positional, os(&["list", "extra"]));
        assert!(ConnectionFlags::parse_cli_flags(&os(&["--agent", "not-a-socket"])).is_err());
        Ok(())
    }

    #[test]
    fn remote_dispatch_rejects_local_and_unknown_commands() {
        for spec in CLI_COMMANDS {
            if matches!(spec.dispatch, CommandDispatch::Local(_)) {
                let err = run_with_options(spec.name, &[], None, OutputFormat::Json);
                assert!(
                    matches!(
                        err,
                        Err(Error::InvalidArgument(std::borrow::Cow::Borrowed(
                            "unknown remote command"
                        )))
                    ),
                    "local command `{}` must not be accepted by remote::run_with_options",
                    spec.name
                );
            }
        }
        assert!(matches!(
            run_with_options("native", &[], None, OutputFormat::Json),
            Err(Error::InvalidArgument(std::borrow::Cow::Borrowed(
                "unknown remote command"
            )))
        ));
    }

    #[test]
    fn parses_join_token_issue_spec_and_role_aliases() -> Result<()> {
        let spec = parse_join_token_issue_spec(
            &OsString::from("gw-s3"),
            &os(&["--node-id", "gw-s3-01", "--ttl", "1800", "--max-uses", "3"]),
        )?;
        assert_eq!(spec.role, PeerRole::GatewayS3);
        assert_eq!(spec.node_hint.as_deref(), Some("gw-s3-01"));
        assert_eq!(spec.ttl_secs, 1800);
        assert_eq!(spec.max_uses, 3);
        assert_eq!(parse_role("gw-kvstore")?, PeerRole::GatewayKvstore);
        assert_eq!(parse_role("kvstore")?, PeerRole::GatewayKvstore);
        assert_eq!(parse_role("gateway-kvstore")?, PeerRole::GatewayKvstore);
        assert!(parse_role("unknown-role").is_err());
        assert!(
            parse_join_token_issue_spec(&OsString::from("s3"), &os(&["--bogus", "1"])).is_err()
        );
        Ok(())
    }

    #[test]
    fn parses_cert_list_and_revoke_cli_flags() -> Result<()> {
        let list = parse_cert_list_request(&os(&[
            "--serial",
            "7",
            "--role",
            "gw-s3",
            "--node-id",
            "gw-s3-1",
            "--revoked",
            "--limit",
            "16",
        ]))?;
        assert_eq!(list.serial, Some(7));
        assert_eq!(list.role, Some(PeerRole::GatewayS3));
        assert_eq!(list.node_id.as_deref(), Some("gw-s3-1"));
        assert_eq!(list.revoked, Some(true));
        assert_eq!(list.limit, 16);
        assert!(parse_cert_list_request(&os(&["--revoked", "--active"])).is_err());

        let pin_hex = "aa".repeat(32);
        let fp_hex = "bb".repeat(16);
        let (revoke, rid) = parse_cert_revoke_args(&os(&[
            "--serial",
            "9",
            "--issuer-pin",
            &pin_hex,
            "--role",
            "agent",
            "--node-id",
            "agent-01",
            "--fingerprint",
            &fp_hex,
            "--reason",
            "host retired",
            "--request-id",
            "rev-req-9",
        ]))?;
        assert_eq!(revoke.serial, 9);
        assert_eq!(revoke.issuer_ca_sha256_pin, [0xaa; 32]);
        assert_eq!(revoke.role, PeerRole::Agent);
        assert_eq!(revoke.node_id, "agent-01");
        assert_eq!(revoke.fingerprint, [0xbb; 16]);
        assert_eq!(revoke.reason.as_deref(), Some("host retired"));
        assert_eq!(rid.as_deref(), Some("rev-req-9"));

        // Missing any required target identifier fails closed.
        assert!(
            parse_cert_revoke_args(&os(&[
                "--serial",
                "9",
                "--issuer-pin",
                &pin_hex,
                "--role",
                "agent",
                "--node-id",
                "agent-01",
            ]))
            .is_err()
        );
        assert!(parse_cert_revoke_args(&os(&["--unknown", "1"])).is_err());
        Ok(())
    }

    #[test]
    fn status_explicit_local_flags_override_ambient_remote_env_and_context() -> Result<()> {
        // Even when ambient env/context defaults would populate a remote controller, explicit
        // local flags (`--dir`, `--compose-dir`, `--project`) resolve to local mode without
        // invoking or conflicting with ambient remote defaults.
        for local_args in [
            &["--dir", "/tmp/local-stack"][..],
            &["--compose-dir", "/tmp/compose"][..],
            &["--project", "my-local"][..],
        ] {
            let mode = resolve_status_mode_with(
                &os(local_args),
                None,
                |conn, _| {
                    conn.controller_seeds
                        .push("https://ambient-controller:7443".to_owned());
                    Ok(())
                },
                || false,
            )?;
            match mode {
                StatusMode::Local(rest) => assert_eq!(rest, os(local_args)),
                StatusMode::Remote(_) => {
                    panic!("expected local mode for {local_args:?}, got remote")
                }
            }
        }
        Ok(())
    }

    #[test]
    fn status_rejects_explicit_remote_and_local_flag_conflicts() {
        let cases: &[(&[&str], Option<&str>)] = &[
            (
                &["--controller", "https://ctrl:7443", "--dir", "/tmp/stack"],
                None,
            ),
            (
                &["--agent", "127.0.0.1:7000", "--project", "local-proj"],
                None,
            ),
            (&["--dir", "/tmp/stack"], Some("prod")),
            (
                &["--pki-dir", "/etc/gamja/pki", "--compose-dir", "/tmp/c"],
                None,
            ),
        ];
        for &(argv, ctx) in cases {
            let err = resolve_status_mode_with(&os(argv), ctx, |_, _| Ok(()), || false)
                .expect_err("explicit remote + local flags must fail");
            assert!(
                matches!(err, Error::InvalidArgument(_)),
                "unexpected error for {argv:?} (ctx={ctx:?}): {err:?}"
            );
        }
    }

    #[test]
    fn status_preserves_remote_only_and_default_local_resolution() -> Result<()> {
        // Remote via ambient env/context defaults when no local flags are passed.
        let mode = resolve_status_mode_with(
            &[],
            None,
            |conn, _| {
                conn.controller_seeds
                    .push("https://ambient-ctrl:7443".to_owned());
                Ok(())
            },
            || true,
        )?;
        match mode {
            StatusMode::Remote(conn) => {
                assert_eq!(conn.controller_seeds, vec!["https://ambient-ctrl:7443"]);
            }
            StatusMode::Local(_) => panic!("expected remote mode when ambient controller is set"),
        }

        // Explicit remote `--controller`.
        let mode = resolve_status_mode_with(
            &os(&["--controller", "https://explicit-ctrl:7443"]),
            None,
            |_, _| Ok(()),
            || true,
        )?;
        match mode {
            StatusMode::Remote(conn) => {
                assert_eq!(conn.controller_seeds, vec!["https://explicit-ctrl:7443"]);
            }
            StatusMode::Local(_) => panic!("expected remote mode for explicit --controller"),
        }

        // Fallback to default local state when no remote target is configured.
        let mode = resolve_status_mode_with(&[], None, |_, _| Ok(()), || true)?;
        assert!(matches!(mode, StatusMode::Local(ref args) if args.is_empty()));

        // Helpful error when neither remote nor local state exists.
        assert!(resolve_status_mode_with(&[], None, |_, _| Ok(()), || false).is_err());
        Ok(())
    }
}
