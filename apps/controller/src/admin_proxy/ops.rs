//! Controller-local audited administrative operations.

use super::{AdminExecuteError, AdminOpMeta};
use crate::{
    ca::JoinTokenRecord,
    consensus::{ConsensusEngine, ProposeError},
    store::{ControllerCommand, DeduplicatedCommand},
};
use contracts::{
    agent::NodeState,
    controller::{AdminOpReply, IssuedJoinToken, JoinTokenSpec, derive_join_token_id},
    replication::ReplicaId,
};
use model::{Error, Result};
use pki::JoinToken;
use transport::{control::RebalanceThrottleRecord, control::ScrubIopsLimitRecord};

fn commit_audited_command(
    consensus: &ConsensusEngine,
    meta: &AdminOpMeta,
    cmd: ControllerCommand,
    missing_audit_msg: &'static str,
    cache_payload: bool,
    build_payload: impl FnOnce() -> Result<Option<String>>,
) -> std::result::Result<AdminOpReply, ProposeError> {
    let payload_json = build_payload()?;
    let cmd = match &meta.dedup {
        Some((rid, digest)) => ControllerCommand::Deduplicated(Box::new(DeduplicatedCommand {
            request_id: rid.clone(),
            request_digest: Some(*digest),
            reply_json: if cache_payload {
                payload_json.clone()
            } else {
                None
            },
            command: cmd,
        })),
        None => cmd,
    };
    let outcome = consensus.propose(cmd)?;
    let (_, entry) = outcome.into_result()?;
    let entry = entry.ok_or_else(|| Error::Corruption(missing_audit_msg.into()))?;
    Ok(AdminOpReply {
        ok: true,
        audit_seq: entry.seq,
        audit_hash: entry.entry_hash,
        outcome: "ok".into(),
        detail: entry.detail,
        payload_json,
    })
}

fn encode_payload<T: serde::Serialize>(value: &T) -> Result<Option<String>> {
    serde_json::to_string(value)
        .map(Some)
        .map_err(Error::backend)
}

pub(super) fn handle_issue_join_token(
    consensus: &ConsensusEngine,
    meta: &AdminOpMeta,
    spec: JoinTokenSpec,
) -> std::result::Result<AdminOpReply, AdminExecuteError> {
    spec.validate()?;
    crate::api_pki::authorize_join_token_issue(meta.actor_role, spec.role)
        .map_err(AdminExecuteError::Forbidden)?;
    let ca = consensus
        .store()
        .get_ca_root()?
        .ok_or_else(|| ProposeError::NoQuorum("controller Root CA is not initialized".into()))?;
    let mut token = JoinToken::generate(ca.ca_sha256_pin)?;
    if let Some((rid, _)) = &meta.dedup {
        let det_id = derive_join_token_id(rid)?;
        if consensus.store().get_join_token(&det_id)?.is_some() {
            return Err(ProposeError::Other(Error::Conflict(
                "join token already issued for request_id".into(),
            ))
            .into());
        }
        token.token_id = det_id;
    }
    let expires_at_ms = meta
        .now_ms
        .saturating_add(spec.ttl_secs.saturating_mul(1_000));
    let summary = contracts::controller::JoinTokenSummary {
        token_id: token.token_id,
        role: spec.role,
        node_hint: spec.node_hint.clone(),
        created_by: meta.actor.clone(),
        created_at_ms: meta.now_ms,
        expires_at_ms,
        max_uses: spec.max_uses,
        used_count: 0,
        revoked: false,
    };
    let record = JoinTokenRecord {
        summary: summary.clone(),
        secret_hash: token.secret_hash(),
        enrollments: Vec::new(),
    };
    let audit = meta.audit(
        "ok",
        format!("issued join token for role={}", spec.role.as_str()),
    );
    Ok(commit_audited_command(
        consensus,
        meta,
        ControllerCommand::IssueJoinToken {
            record: Box::new(record),
            audit: Box::new(audit),
        },
        "missing audit entry after IssueJoinToken commit",
        false,
        || {
            let issued = IssuedJoinToken {
                token: token.encode().to_string(),
                summary,
            };
            encode_payload(&issued)
        },
    )?)
}

pub(super) fn handle_revoke_join_token(
    consensus: &ConsensusEngine,
    meta: &AdminOpMeta,
    token_id: [u8; 16],
) -> std::result::Result<AdminOpReply, ProposeError> {
    let audit = meta.audit("ok", "join token revoked");
    commit_audited_command(
        consensus,
        meta,
        ControllerCommand::RevokeJoinToken {
            token_id,
            audit: Box::new(audit),
        },
        "missing audit entry after RevokeJoinToken commit",
        true,
        || Ok(None),
    )
}

pub(super) fn handle_adjust_scrub_iops(
    consensus: &ConsensusEngine,
    meta: &AdminOpMeta,
    target_node_id: String,
    iops_limit: u32,
) -> std::result::Result<AdminOpReply, ProposeError> {
    let config = ScrubIopsLimitRecord {
        target_node_id: target_node_id.clone(),
        iops_limit,
        updated_at_ms: meta.now_ms,
    };
    let audit = meta.audit(
        "ok",
        format!("scrub iops limit set to {iops_limit} for {target_node_id}"),
    );
    commit_audited_command(
        consensus,
        meta,
        ControllerCommand::SetScrubIops {
            config: config.clone(),
            audit: Box::new(audit),
        },
        "missing audit entry after AdjustScrubIops commit",
        true,
        || encode_payload(&config),
    )
}

pub(super) fn handle_set_rebalance_throttle(
    consensus: &ConsensusEngine,
    meta: &AdminOpMeta,
    target: String,
    mbps: u32,
) -> std::result::Result<AdminOpReply, ProposeError> {
    let config = RebalanceThrottleRecord {
        target: target.clone(),
        mbps,
        updated_at_ms: meta.now_ms,
    };
    let audit = meta.audit(
        "ok",
        format!("rebalance throttle set to {mbps} MB/s for {target}"),
    );
    commit_audited_command(
        consensus,
        meta,
        ControllerCommand::SetRebalanceThrottle {
            config: config.clone(),
            audit: Box::new(audit),
        },
        "missing audit entry after SetRebalanceThrottle commit",
        true,
        || encode_payload(&config),
    )
}

pub(super) fn handle_drain_rack(
    consensus: &ConsensusEngine,
    meta: &AdminOpMeta,
    rack_id: String,
    reason: String,
) -> std::result::Result<AdminOpReply, ProposeError> {
    let agents = consensus.store().agents_snapshot();
    let matching: Vec<_> = agents.iter().filter(|a| a.rack == rack_id).collect();
    if matching.is_empty() {
        return Err(ProposeError::Other(Error::NotFound));
    }
    let updates: Vec<(ReplicaId, NodeState)> = matching
        .iter()
        .map(|a| (a.replica_id, NodeState::Draining))
        .collect();
    let drained_nodes: Vec<String> = matching.into_iter().map(|a| a.node_id.clone()).collect();
    let trimmed_reason = reason.trim();
    let detail = if trimmed_reason.is_empty() {
        format!("drained {} node(s) in rack {rack_id}", drained_nodes.len())
    } else {
        format!(
            "drained {} node(s) in rack {rack_id}: {trimmed_reason}",
            drained_nodes.len()
        )
    };
    let audit = meta.audit("ok", detail);
    commit_audited_command(
        consensus,
        meta,
        ControllerCommand::SetAgentsState {
            updates,
            audit: Some(Box::new(audit)),
        },
        "missing audit entry after DrainRack commit",
        true,
        || {
            encode_payload(&serde_json::json!({
                "rack_id": rack_id,
                "drained_nodes": drained_nodes,
                "count": drained_nodes.len(),
                "reason": trimmed_reason,
            }))
        },
    )
}
