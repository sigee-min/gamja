use super::{ConnectionFlags, RemoteTarget, admin_op_request};
use crate::{ArgCursor, decode_hex, number, output::OutputFormat, text};
use contracts::{
    agent::{
        AgentAdmin, NodeState, NodeStateRequest, OnlineGcRequest, PromoteTermRequest,
        StepDownRequest,
    },
    controller::{AdminOpKind, AgentRecord, ForceRecoverRequest, validate_node_id},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use model::{Error, Result};
use serde::Serialize;
use std::ffi::OsString;
use transport::AgentClient;

const NODE_USAGE: &str = "usage: gamja node <cordon|uncordon|drain|maintenance> <node-id> [reason]";
const REPL_USAGE: &str = "usage: gamja repl <status [node-id] | reconcile <node-id> | step-down <node-id> <group-32hex> <expected-term> | promote <node-id> <group-32hex> <new-term> <min-order> | force-recover --group <id> --target <replica-id> --confirm-subquorum-recovery>";
const REPL_STEP_DOWN_USAGE: &str =
    "usage: gamja repl step-down <node-id> <group-32hex> <expected-term> [--timeout-ms <ms>]";
const REPL_FORCE_RECOVER_USAGE: &str = "usage: gamja repl force-recover --group <id> --target <replica-id> --confirm-subquorum-recovery [--reason <text>]";
const GC_USAGE: &str = "usage: gamja gc <node-id> [--dry-run] [--timeout-ms <ms>]";
const DEFAULT_STEP_DOWN_TIMEOUT_MS: u64 = 10_000;

pub(crate) fn cmd_node(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let (target_node_id, request) = parse_node_args(args)?;
    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => {
            let op = AdminOpKind::SetNodeState {
                target_node_id,
                request,
            };
            let reply = ctrl.admin_execute(&admin_op_request(conn, op)?)?;
            format.present(&reply)
        }
        RemoteTarget::Agent(agent) => {
            let next = agent.set_node_state(request)?;
            format.present(&serde_json::json!({
                "node_id": target_node_id,
                "node_state": next,
            }))
        }
    }
}

pub(crate) fn cmd_repl(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let [sub_os, rest @ ..] = args else {
        return Err(Error::InvalidArgument(REPL_USAGE.into()));
    };
    match text(sub_os)? {
        "status" => cmd_repl_status(conn, rest, format),
        "reconcile" => cmd_repl_reconcile(conn, rest, format),
        "step-down" => cmd_repl_step_down(conn, rest, format),
        "promote" => cmd_repl_promote(conn, rest, format),
        "force-recover" => cmd_repl_force_recover(conn, rest, format),
        _ => Err(Error::InvalidArgument(REPL_USAGE.into())),
    }
}

pub(crate) fn cmd_gc(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let (target_node_id, request) = parse_gc_args(args)?;
    execute_admin_or_agent(
        conn,
        format,
        request,
        |request| AdminOpKind::TriggerOnlineGc {
            target_node_id,
            request,
        },
        AgentAdmin::trigger_online_gc,
    )
}

fn cmd_repl_status(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    if args.len() > 1 {
        return Err(Error::InvalidArgument(REPL_USAGE.into()));
    }
    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => {
            let snap = ctrl.cluster_snapshot()?;
            if let Some(node_os) = args.first() {
                let target = text(node_os)?;
                let agent = snap
                    .agents
                    .into_iter()
                    .find(|agent| agent.node_id == target)
                    .ok_or(Error::NotFound)?;
                return format.present(&agent_replication_view(agent));
            }
            let agents: Vec<_> = snap
                .agents
                .into_iter()
                .map(agent_replication_view)
                .collect();
            format.present(&serde_json::json!({
                "replica_groups": snap.replica_groups,
                "agents": agents,
            }))
        }
        RemoteTarget::Agent(agent) => format.present(&agent.replication_status()?),
    }
}

fn cmd_repl_reconcile(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let [node_os] = args else {
        return Err(Error::InvalidArgument(REPL_USAGE.into()));
    };
    let target_node_id = parse_node_target(node_os)?;
    execute_admin_or_agent(
        conn,
        format,
        (),
        |()| AdminOpKind::TriggerReconcile { target_node_id },
        |agent, ()| agent.trigger_reconcile(),
    )
}

fn cmd_repl_step_down(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let (target_node_id, request) = parse_step_down_args(args)?;
    execute_admin_or_agent(
        conn,
        format,
        request,
        |request| AdminOpKind::PlannedStepDown {
            target_node_id,
            request,
        },
        AgentAdmin::planned_step_down,
    )
}

fn cmd_repl_promote(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let (target_node_id, request) = parse_promote_args(args)?;
    execute_admin_or_agent(
        conn,
        format,
        request,
        |request| AdminOpKind::PromoteTerm {
            target_node_id,
            request,
        },
        AgentAdmin::promote_term,
    )
}

fn cmd_repl_force_recover(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let req = parse_force_recover_args(args, conn.operator_actor())?;
    let ctrl = conn.connect_controller()?;
    format.present(&ctrl.force_recover(&req)?)
}

fn execute_admin_or_agent<T, R>(
    conn: &ConnectionFlags,
    format: OutputFormat,
    payload: T,
    into_admin_op: impl FnOnce(T) -> AdminOpKind,
    direct: impl FnOnce(&AgentClient, T) -> Result<R>,
) -> Result<()>
where
    R: Serialize,
{
    if conn.has_controller() {
        let ctrl = conn.connect_controller()?;
        let reply = ctrl.admin_execute(&admin_op_request(conn, into_admin_op(payload))?)?;
        return format.present(&reply);
    }
    let agent = conn.connect_agent()?;
    format.present(&direct(&agent, payload)?)
}

fn agent_replication_view(agent: AgentRecord) -> serde_json::Value {
    serde_json::json!({
        "node_id": agent.node_id,
        "role": agent.role,
        "replication": agent.last_status.and_then(|status| status.replication),
    })
}

fn parse_node_target(node_os: &OsString) -> Result<String> {
    let target_node_id = text(node_os)?.to_owned();
    validate_node_id(&target_node_id)?;
    Ok(target_node_id)
}

fn parse_node_action(action: &str) -> Result<NodeState> {
    match action {
        "cordon" => Ok(NodeState::Cordoned),
        "uncordon" => Ok(NodeState::Active),
        "drain" => Ok(NodeState::Draining),
        "maintenance" => Ok(NodeState::Maintenance),
        _ => Err(Error::InvalidArgument(
            "node action must be cordon, uncordon, drain, or maintenance".into(),
        )),
    }
}

fn parse_node_args(args: &[OsString]) -> Result<(String, NodeStateRequest)> {
    let [action_os, node_os, rest @ ..] = args else {
        return Err(Error::InvalidArgument(NODE_USAGE.into()));
    };
    let state = parse_node_action(text(action_os)?)?;
    let target_node_id = parse_node_target(node_os)?;
    let reason = rest.iter().map(text).collect::<Result<Vec<_>>>()?.join(" ");
    Ok((target_node_id, NodeStateRequest { state, reason }))
}

fn parse_group_id(raw: &str) -> Result<ReplicaGroupId> {
    Ok(ReplicaGroupId(decode_hex::<16>(
        raw,
        "invalid 32-hex replica group ID",
    )?))
}

fn parse_replica_id(raw: &str) -> Result<ReplicaId> {
    Ok(ReplicaId(decode_hex::<16>(
        raw,
        "invalid 32-hex replica ID",
    )?))
}

fn parse_step_down_args(args: &[OsString]) -> Result<(String, StepDownRequest)> {
    let [node_os, group_os, term_os, rest @ ..] = args else {
        return Err(Error::InvalidArgument(REPL_USAGE.into()));
    };
    let target_node_id = parse_node_target(node_os)?;
    let group = parse_group_id(text(group_os)?)?;
    let expected_term = AuthorityTerm(number(term_os)?);
    let drain_timeout_ms = match rest {
        [] => DEFAULT_STEP_DOWN_TIMEOUT_MS,
        [flag, ms] => {
            if text(flag)? != "--timeout-ms" {
                return Err(Error::InvalidArgument("expected --timeout-ms <ms>".into()));
            }
            number(ms)?
        }
        _ => return Err(Error::InvalidArgument(REPL_STEP_DOWN_USAGE.into())),
    };
    Ok((
        target_node_id,
        StepDownRequest {
            group,
            expected_term,
            drain_timeout_ms,
        },
    ))
}

fn parse_promote_args(args: &[OsString]) -> Result<(String, PromoteTermRequest)> {
    let [node_os, group_os, term_os, min_order_os] = args else {
        return Err(Error::InvalidArgument(REPL_USAGE.into()));
    };
    let target_node_id = parse_node_target(node_os)?;
    let group = parse_group_id(text(group_os)?)?;
    Ok((
        target_node_id,
        PromoteTermRequest {
            group,
            new_term: AuthorityTerm(number(term_os)?),
            min_required_order: number(min_order_os)?,
            peers: Vec::new(),
            force_subquorum: false,
        },
    ))
}

fn parse_force_recover_args(args: &[OsString], actor: String) -> Result<ForceRecoverRequest> {
    let mut group: Option<ReplicaGroupId> = None;
    let mut target: Option<ReplicaId> = None;
    let mut confirm_subquorum_recovery = false;
    let mut reason = String::new();
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--group" => {
                group =
                    Some(cursor.next_parsed("--group requires a 32-hex group ID", parse_group_id)?);
            }
            "--target" => {
                target = Some(
                    cursor
                        .next_parsed("--target requires a 32-hex replica ID", parse_replica_id)?,
                );
            }
            "--confirm-subquorum-recovery" => confirm_subquorum_recovery = true,
            "--reason" => reason = cursor.next_string("--reason requires a value")?,
            _ => return Err(Error::InvalidArgument(REPL_FORCE_RECOVER_USAGE.into())),
        }
    }
    let group_id = group.ok_or(Error::InvalidArgument(
        "force-recover requires --group <32-hex-group-id>".into(),
    ))?;
    let target_replica = target.ok_or(Error::InvalidArgument(
        "force-recover requires --target <32-hex-replica-id>".into(),
    ))?;
    if !confirm_subquorum_recovery {
        return Err(Error::InvalidArgument(
            "force-recover requires explicit --confirm-subquorum-recovery flag".into(),
        ));
    }
    Ok(ForceRecoverRequest {
        group_id,
        target_replica,
        confirm_subquorum_recovery,
        actor,
        reason,
    })
}

fn parse_gc_args(args: &[OsString]) -> Result<(String, OnlineGcRequest)> {
    let [node_os, rest @ ..] = args else {
        return Err(Error::InvalidArgument(GC_USAGE.into()));
    };
    let target_node_id = parse_node_target(node_os)?;
    let mut request = OnlineGcRequest::default();
    let mut cursor = ArgCursor::new(rest);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--dry-run" => request.dry_run = true,
            "--timeout-ms" => {
                request.mark_timeout_ms = cursor.next_num("--timeout-ms requires milliseconds")?;
            }
            _ => return Err(Error::InvalidArgument("unknown gc flag".into())),
        }
    }
    Ok((target_node_id, request))
}
