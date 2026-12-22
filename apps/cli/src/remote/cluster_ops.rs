use super::{ConnectionFlags, RemoteTarget, admin_op_request};
use crate::{ArgCursor, decode_hex, number, output::OutputFormat, text};
use contracts::{
    agent::{
        AgentAdmin, NodeState, NodeStateRequest, OnlineGcRequest, PromoteTermRequest,
        StepDownRequest,
    },
    controller::{AdminOpKind, ForceRecoverRequest, validate_node_id},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use model::{Error, Result};
use std::ffi::OsString;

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
    let [action_os, node_os, rest @ ..] = args else {
        return Err(Error::InvalidArgument(NODE_USAGE.into()));
    };
    let state = match text(action_os)? {
        "cordon" => NodeState::Cordoned,
        "uncordon" => NodeState::Active,
        "drain" => NodeState::Draining,
        "maintenance" => NodeState::Maintenance,
        _ => {
            return Err(Error::InvalidArgument(
                "node action must be cordon, uncordon, drain, or maintenance".into(),
            ));
        }
    };
    let target_node_id = parse_node_target(node_os)?;
    let reason = rest.iter().map(text).collect::<Result<Vec<_>>>()?.join(" ");
    let op = AdminOpKind::SetNodeState {
        target_node_id,
        request: NodeStateRequest { state, reason },
    };
    execute_mutation(conn, op, format)
}

pub(crate) fn cmd_gc(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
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
    execute_mutation(
        conn,
        AdminOpKind::TriggerOnlineGc {
            target_node_id,
            request,
        },
        format,
    )
}

pub(crate) fn cmd_repl(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let [sub_os, rest @ ..] = args else {
        return Err(Error::InvalidArgument(REPL_USAGE.into()));
    };
    let op = match text(sub_os)? {
        "status" => return cmd_repl_status(conn, rest, format),
        "force-recover" => {
            let req = parse_force_recover_args(rest, conn.operator_actor())?;
            return format.present(&conn.connect_controller()?.force_recover(&req)?);
        }
        "reconcile" => {
            let [node_os] = rest else {
                return Err(Error::InvalidArgument(REPL_USAGE.into()));
            };
            AdminOpKind::TriggerReconcile {
                target_node_id: parse_node_target(node_os)?,
            }
        }
        "step-down" => parse_repl_term_op(false, rest)?,
        "promote" => parse_repl_term_op(true, rest)?,
        _ => return Err(Error::InvalidArgument(REPL_USAGE.into())),
    };
    execute_mutation(conn, op, format)
}

fn cmd_repl_status(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    if args.len() > 1 {
        return Err(Error::InvalidArgument(REPL_USAGE.into()));
    }
    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => {
            let snap = ctrl.cluster_snapshot()?;
            let view = |agent: contracts::controller::AgentRecord| {
                serde_json::json!({
                    "node_id": agent.node_id,
                    "role": agent.role,
                    "replication": agent.last_status.and_then(|s| s.replication),
                })
            };
            if let Some(node_os) = args.first() {
                let target = text(node_os)?;
                let agent = snap
                    .agents
                    .into_iter()
                    .find(|agent| agent.node_id == target)
                    .ok_or(Error::NotFound)?;
                return format.present(&view(agent));
            }
            let agents: Vec<_> = snap.agents.into_iter().map(view).collect();
            format.present(&serde_json::json!({
                "replica_groups": snap.replica_groups,
                "agents": agents,
            }))
        }
        RemoteTarget::Agent(agent) => match args.first() {
            Some(node_os) => {
                let target = parse_node_target(node_os)?;
                format.present(&agent.call_for_node(&target, |c| c.replication_status())?)
            }
            None => format.present(&agent.replication_status()?),
        },
    }
}

fn execute_mutation(conn: &ConnectionFlags, op: AdminOpKind, format: OutputFormat) -> Result<()> {
    let target = if !conn.has_controller()
        && !conn.has_agent()
        && !matches!(op, AdminOpKind::SetNodeState { .. })
    {
        RemoteTarget::Agent(Box::new(conn.connect_agent()?))
    } else {
        conn.connect_target()?
    };
    match target {
        RemoteTarget::Controller(ctrl) => {
            format.present(&ctrl.admin_execute(&admin_op_request(conn, op)?)?)
        }
        RemoteTarget::Agent(agent) => match op {
            AdminOpKind::SetNodeState {
                target_node_id,
                request,
            } => {
                let node_state =
                    agent.call_for_node(&target_node_id, |c| c.set_node_state(request))?;
                format.present(&serde_json::json!({
                    "node_id": target_node_id,
                    "node_state": node_state,
                }))
            }
            AdminOpKind::TriggerOnlineGc {
                target_node_id,
                request,
            } => format
                .present(&agent.call_for_node(&target_node_id, |c| c.trigger_online_gc(request))?),
            AdminOpKind::TriggerReconcile { target_node_id } => {
                format.present(&agent.call_for_node(&target_node_id, |c| c.trigger_reconcile())?)
            }
            AdminOpKind::PlannedStepDown {
                target_node_id,
                request,
            } => format
                .present(&agent.call_for_node(&target_node_id, |c| c.planned_step_down(request))?),
            AdminOpKind::PromoteTerm {
                target_node_id,
                request,
            } => {
                format.present(&agent.call_for_node(&target_node_id, |c| c.promote_term(request))?)
            }
            _ => unreachable!("execute_mutation only accepts cluster mutation ops"),
        },
    }
}

fn parse_node_target(node_os: &OsString) -> Result<String> {
    let target_node_id = text(node_os)?.to_owned();
    validate_node_id(&target_node_id)?;
    Ok(target_node_id)
}

fn parse_group_id(raw: &str) -> Result<ReplicaGroupId> {
    Ok(ReplicaGroupId(decode_hex::<16>(
        raw,
        "invalid 32-hex replica group ID",
    )?))
}

fn parse_repl_term_op(promote: bool, args: &[OsString]) -> Result<AdminOpKind> {
    if promote && args.len() != 4 {
        return Err(Error::InvalidArgument(REPL_USAGE.into()));
    }
    let [node_os, group_os, term_os, rest @ ..] = args else {
        return Err(Error::InvalidArgument(REPL_USAGE.into()));
    };
    let target_node_id = parse_node_target(node_os)?;
    let group = parse_group_id(text(group_os)?)?;
    let term = AuthorityTerm(number(term_os)?);
    if promote {
        let [min_order_os] = rest else {
            return Err(Error::InvalidArgument(REPL_USAGE.into()));
        };
        return Ok(AdminOpKind::PromoteTerm {
            target_node_id,
            request: PromoteTermRequest {
                group,
                new_term: term,
                min_required_order: number(min_order_os)?,
                peers: Vec::new(),
                force_subquorum: false,
            },
        });
    }
    let drain_timeout_ms = match rest {
        [] => DEFAULT_STEP_DOWN_TIMEOUT_MS,
        [flag, ms] if text(flag)? == "--timeout-ms" => number(ms)?,
        [_, _] => return Err(Error::InvalidArgument("expected --timeout-ms <ms>".into())),
        _ => return Err(Error::InvalidArgument(REPL_STEP_DOWN_USAGE.into())),
    };
    Ok(AdminOpKind::PlannedStepDown {
        target_node_id,
        request: StepDownRequest {
            group,
            expected_term: term,
            drain_timeout_ms,
        },
    })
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
                let raw = cursor.next_str("--group requires a 32-hex group ID")?;
                group = Some(parse_group_id(raw)?);
            }
            "--target" => {
                let raw = cursor.next_str("--target requires a 32-hex replica ID")?;
                target = Some(ReplicaId(decode_hex::<16>(
                    raw,
                    "invalid 32-hex replica ID",
                )?));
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
