mod agents;
mod autopilot;
mod cluster;
mod dedup;
mod events;
pub(in crate::store) mod ops;
mod pki;
mod platform_ids;
mod rag;
pub(in crate::store) mod shield;
mod table_generations;
mod tables;

use self::{
    agents::{apply_commit_failover_update, apply_restore_group_quorum, apply_upsert_agent},
    autopilot::{
        apply_admin_audit_and_state, apply_advance_cluster_epoch, apply_record_promotion_audit,
        apply_set_agents_state, apply_update_erasure_policy, apply_upsert_placement_policy,
    },
    cluster::apply_upsert_replica_group,
    dedup::apply_deduplicated_command,
    ops::apply_ops_command,
    tables::apply_tables_command,
};
use super::{
    COMMAND_MUTATION_TAG, StoreInner,
    commands::{ApplyOutcome, ControllerCommand, RaftMeta, RejectedKind},
    hook_progress::LoggedCommand,
    save_raft_meta,
    snapshot::{ControllerReadSnapshot, SnapshotDelta},
};
use arc_swap::ArcSwap;
use contracts::events::OutboxEventRecord;
use model::{Error, Result};
use std::sync::Arc;
use volume::kv::Database;

impl ApplyOutcome {
    pub(super) fn rejected(
        kind: RejectedKind,
        message: impl Into<String>,
    ) -> (Self, SnapshotDelta) {
        (
            Self::Rejected {
                kind,
                message: message.into(),
            },
            SnapshotDelta::default(),
        )
    }

    pub(super) fn invalid_arg(message: impl Into<String>) -> (Self, SnapshotDelta) {
        Self::rejected(RejectedKind::InvalidArgument, message)
    }
}

pub(super) struct ApplyRejection {
    pub(super) kind: RejectedKind,
    pub(super) message: String,
}

impl ApplyRejection {
    pub(super) fn new(kind: RejectedKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub(super) fn invalid_arg(message: impl Into<String>) -> Self {
        Self::new(RejectedKind::InvalidArgument, message)
    }

    pub(super) fn invalid(err: impl std::fmt::Display) -> Self {
        Self::invalid_arg(err.to_string())
    }

    pub(super) fn not_found(message: impl Into<String>) -> Self {
        Self::new(RejectedKind::NotFound, message)
    }

    pub(super) fn conflict(message: impl Into<String>) -> Self {
        Self::new(RejectedKind::Conflict, message)
    }

    pub(super) fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(RejectedKind::Unauthorized, message)
    }

    pub(super) fn resource_exhausted(message: impl Into<String>) -> Self {
        Self::new(RejectedKind::ResourceExhausted, message)
    }
}

pub(super) enum ApplyError {
    Fatal(Error),
    Rejected(ApplyRejection),
}

impl From<Error> for ApplyError {
    fn from(err: Error) -> Self {
        Self::Fatal(err)
    }
}

impl From<ApplyRejection> for ApplyError {
    fn from(rej: ApplyRejection) -> Self {
        Self::Rejected(rej)
    }
}

pub(super) type ApplyResult<T = (ApplyOutcome, SnapshotDelta)> = std::result::Result<T, ApplyError>;

fn finish_apply(res: ApplyResult) -> Result<(ApplyOutcome, SnapshotDelta)> {
    match res {
        Ok(ok) => Ok(ok),
        Err(ApplyError::Fatal(err)) => Err(err),
        Err(ApplyError::Rejected(rej)) => Ok(ApplyOutcome::rejected(rej.kind, rej.message)),
    }
}

#[derive(Clone, Copy)]
pub(super) struct ApplyContext<'a> {
    // Both projections start at the committed snapshot and track earlier
    // commands in this transaction, including removals.
    dlq_bytes: &'a std::cell::Cell<usize>,
    hook_batch: &'a std::cell::RefCell<super::snapshot::PersistentMap<u64, Arc<OutboxEventRecord>>>,
    pub(super) loopback_admitted: bool,
    pub(super) max_dedup_entries: usize,
}

pub(super) fn apply_locked(
    db: &Database,
    snapshot: &ArcSwap<ControllerReadSnapshot>,
    outbox_tx: &tokio::sync::broadcast::Sender<u64>,
    guard: &mut StoreInner,
    target_commit: u64,
) -> Result<Vec<(u64, ApplyOutcome)>> {
    let mut results = Vec::new();
    if target_commit > guard.meta.committed_order {
        guard.meta.committed_order = target_commit;
    }
    while guard.meta.applied_order < target_commit {
        let next_order = guard.meta.applied_order + 1;
        let batch = guard.log.get_batch(next_order)?.ok_or_else(|| {
            Error::Corruption(
                format!("missing committed batch at order {next_order} in catchup log").into(),
            )
        })?;
        let entry = batch.entries.first().ok_or_else(|| {
            Error::Corruption("empty ReplicatedBatch in controller catchup log".into())
        })?;
        if entry.mutation.as_slice() != COMMAND_MUTATION_TAG {
            return Err(Error::Corruption(
                "unexpected mutation tag in controller catchup log".into(),
            ));
        }
        let LoggedCommand {
            command: cmd,
            loopback_admitted,
        } = LoggedCommand::<ControllerCommand>::CODEC.decode(&entry.payload)?;
        let hook_batch = std::cell::RefCell::new(snapshot.load().ops.hook_batch.clone());
        let dlq_bytes = std::cell::Cell::new(snapshot.load().ops.dlq_bytes);
        let ctx = ApplyContext {
            dlq_bytes: &dlq_bytes,
            hook_batch: &hook_batch,
            loopback_admitted,
            max_dedup_entries: guard.max_dedup_entries,
        };

        let tx = db.begin_write()?;
        let pre_apply_meta = guard.meta.clone();
        let mut next_meta = pre_apply_meta.clone();
        next_meta.committed_order = next_meta.committed_order.max(target_commit);
        next_meta.applied_order = next_order;
        next_meta.applied_term = batch.entry_term.0;

        let is_top_level_leaf = !matches!(
            cmd,
            ControllerCommand::Batch { .. } | ControllerCommand::Deduplicated(_)
        );
        let (outcome, delta) = apply_command_in_tx(&tx, &mut next_meta, cmd, ctx)?;
        let prior_head = pre_apply_meta.outbox_head_seq;
        if is_top_level_leaf && matches!(outcome, ApplyOutcome::Rejected { .. }) {
            // Structural rollback guarantee: discard any staged writes in `tx` and commit only
            // the advanced Raft applied cursor with unmodified state-machine metadata.
            drop(tx);
            let mut clean_meta = pre_apply_meta;
            clean_meta.committed_order = next_meta.committed_order;
            clean_meta.applied_order = next_order;
            clean_meta.applied_term = batch.entry_term.0;
            let meta_tx = db.begin_write()?;
            save_raft_meta(&meta_tx, &clean_meta)?;
            meta_tx.commit()?;
            next_meta = clean_meta;
        } else {
            // The first group in Raft apply order owns the decision namespace.
            // Persist the binding atomically with membership, including batch apply.
            if next_meta.decision_home.is_none()
                && let Some(group) = delta.topology.replica_groups.first()
            {
                next_meta.decision_home = Some((group.group_id, next_meta.revision));
            }
            save_raft_meta(&tx, &next_meta)?;
            tx.commit()?;
        }
        guard.meta = next_meta;
        let next_snap = snapshot.load().apply_delta(&guard.meta, &guard.log, delta);
        snapshot.store(Arc::new(next_snap));
        for prev in prior_head..guard.meta.outbox_head_seq {
            let _ = outbox_tx.send(prev + 1);
        }
        results.push((next_order, outcome));
    }
    Ok(results)
}

fn apply_command_in_tx(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
    ctx: ApplyContext<'_>,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    // Batch sub-commands carry independent outcomes, so validate only leaf commands upfront.
    if !matches!(cmd, ControllerCommand::Batch { .. })
        && let Err((kind, message)) = cmd.validate_payload()
    {
        return Ok(ApplyOutcome::rejected(kind, message));
    }

    let saved_meta = meta.clone();
    let (outcome, delta) = match cmd {
        ControllerCommand::Noop => (
            ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            },
            SnapshotDelta::default(),
        ),
        ControllerCommand::Deduplicated(dedup) => {
            apply_deduplicated_command(tx, meta, *dedup, ctx)?
        }
        ControllerCommand::Batch { commands: cmds } => {
            let mut outcomes = Vec::with_capacity(cmds.len());
            let mut combined_delta = SnapshotDelta::default();
            for sub in cmds {
                let (outcome, sub_delta) = apply_command_in_tx(tx, meta, sub, ctx)?;
                outcomes.push(outcome);
                combined_delta.merge(sub_delta);
            }
            (ApplyOutcome::Batch(outcomes), combined_delta)
        }
        ControllerCommand::InitCa { root } => finish_apply(pki::apply_init_ca(tx, meta, *root))?,
        ControllerCommand::IssueJoinToken { record, audit } => {
            finish_apply(pki::apply_issue_join_token(tx, meta, *record, *audit))?
        }
        ControllerCommand::RevokeJoinToken { token_id, audit } => {
            finish_apply(pki::apply_revoke_join_token(tx, meta, token_id, *audit))?
        }
        ControllerCommand::EnrollCert {
            token_id,
            now_ms,
            cert_record,
            audit,
        } => finish_apply(pki::apply_enroll_cert(
            tx,
            meta,
            token_id,
            now_ms,
            *cert_record,
            *audit,
        ))?,
        ControllerCommand::RenewCert {
            cert_record,
            source_cert,
            audit,
        } => finish_apply(pki::apply_renew_cert(
            tx,
            meta,
            *cert_record,
            source_cert.map(|src| *src),
            *audit,
        ))?,
        ControllerCommand::RevokeCert(cmd) => finish_apply(pki::apply_revoke_cert(tx, meta, *cmd))?,
        ControllerCommand::UpsertAgent { record } => {
            finish_apply(apply_upsert_agent(tx, meta, record, false))?
        }
        ControllerCommand::ClearAgentFence { record } => {
            finish_apply(apply_upsert_agent(tx, meta, record, true))?
        }
        ControllerCommand::UpsertReplicaGroup { record } => {
            finish_apply(apply_upsert_replica_group(tx, meta, *record))?
        }
        ControllerCommand::AdminAuditAndState {
            audit,
            agent_state_update,
            group_update,
        } => finish_apply(apply_admin_audit_and_state(
            tx,
            meta,
            *audit,
            agent_state_update,
            group_update.map(|g| *g),
        ))?,
        ControllerCommand::CommitFailoverUpdate {
            group_update,
            agent_updates,
            audit,
        } => finish_apply(apply_commit_failover_update(
            tx,
            meta,
            group_update.map(|g| *g),
            agent_updates,
            audit.map(|a| *a),
        ))?,
        ControllerCommand::RestoreGroupQuorum(cmd) => {
            finish_apply(apply_restore_group_quorum(tx, meta, *cmd))?
        }
        ControllerCommand::AdvanceClusterEpoch(cmd) => finish_apply(apply_advance_cluster_epoch(
            tx,
            meta,
            cmd.failed_agents,
            cmd.reason,
            cmd.now_ms,
            cmd.audit,
        ))?,
        ControllerCommand::RecordPromotionAudit(cmd) => {
            finish_apply(apply_record_promotion_audit(
                tx,
                meta,
                cmd.epoch,
                cmd.promotions,
                cmd.reported_at_ms,
                cmd.audit,
            ))?
        }
        ControllerCommand::UpdateErasurePolicy { update, audit } => {
            finish_apply(apply_update_erasure_policy(tx, meta, *update, *audit))?
        }
        ControllerCommand::UpsertPlacementPolicy { policy, audit } => {
            finish_apply(apply_upsert_placement_policy(tx, meta, *policy, *audit))?
        }
        ControllerCommand::SetAgentsState { updates, audit } => {
            finish_apply(apply_set_agents_state(tx, meta, updates, audit.map(|a| *a)))?
        }
        cmd @ (ControllerCommand::TablePublication { .. }
        | ControllerCommand::CreateTable { .. }
        | ControllerCommand::UpdateTableSchema { .. }
        | ControllerCommand::CompleteTableSchemaPublication { .. }
        | ControllerCommand::DeleteTable { .. }
        | ControllerCommand::CreatePlatformTable { .. }
        | ControllerCommand::ReservePlatformTableIds { .. }
        | ControllerCommand::BeginTableSplit { .. }
        | ControllerCommand::SealTableSplit { .. }
        | ControllerCommand::AbortTableSplit { .. }
        | ControllerCommand::CompleteTableSplit { .. }
        | ControllerCommand::FlipPartitionDirectory { .. }
        | ControllerCommand::CreateGenerationTable(_)
        | ControllerCommand::DropBoundRagGeneration { .. }
        | ControllerCommand::SwapTableGeneration { .. }
        | ControllerCommand::DropGenerationTable { .. }) => {
            finish_apply(apply_tables_command(tx, meta, cmd))?
        }
        cmd @ (ControllerCommand::RecordOutboxEvent { .. }
        | ControllerCommand::PinHookBatch { .. }
        | ControllerCommand::SetOutboxDispatchCursor { .. }
        | ControllerCommand::UpsertHook { .. }
        | ControllerCommand::DeleteHook { .. }
        | ControllerCommand::CompleteHookTarget { .. }
        | ControllerCommand::UpsertHookDlq { .. }
        | ControllerCommand::RemoveHookDlq { .. }
        | ControllerCommand::UpsertTenantQuota { .. }
        | ControllerCommand::UpsertIlmPolicy { .. }
        | ControllerCommand::UpsertSnapshotSchedule { .. }
        | ControllerCommand::UpdateFeatureGate { .. }
        | ControllerCommand::UpsertExternalAuth { .. }
        | ControllerCommand::RotateScimToken(_)
        | ControllerCommand::SetScrubIops { .. }
        | ControllerCommand::SetRebalanceThrottle { .. }) => {
            finish_apply(apply_ops_command(tx, meta, cmd, ctx))?
        }
        ControllerCommand::UpsertShieldPolicy {
            expected_policy_revision,
            policy,
            audit,
        } => finish_apply(shield::apply_upsert_shield_policy(
            tx,
            meta,
            expected_policy_revision,
            *policy,
            *audit,
        ))?,
        ControllerCommand::SealWormSnapshot { lock, audit } => {
            finish_apply(shield::apply_seal_worm_snapshot(tx, meta, *lock, *audit))?
        }
        ControllerCommand::DeleteWormSnapshot {
            lock_id,
            now_ms,
            audit,
        } => finish_apply(shield::apply_delete_worm_snapshot(
            tx, meta, lock_id, now_ms, *audit,
        ))?,
        ControllerCommand::RestoreWormSnapshot(cmd) => {
            finish_apply(shield::apply_restore_worm_snapshot(tx, meta, *cmd))?
        }
        ControllerCommand::QuarantinePrincipal { record, audit } => finish_apply(
            shield::apply_quarantine_principal(tx, meta, *record, *audit),
        )?,
        ControllerCommand::UnquarantinePrincipal {
            principal_id,
            now_ms,
            audit,
        } => finish_apply(shield::apply_unquarantine_principal(
            tx,
            meta,
            principal_id,
            now_ms,
            *audit,
        ))?,
    };
    if matches!(outcome, ApplyOutcome::Rejected { .. }) {
        *meta = saved_meta;
        return Ok((outcome, SnapshotDelta::default()));
    }
    Ok((outcome, delta))
}
