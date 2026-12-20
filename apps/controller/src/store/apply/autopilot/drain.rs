//! Failover cluster-epoch advancement and promotion audit apply handlers.

use super::super::{
    ApplyResult,
    agents::{is_effectively_available, is_effectively_fenced},
    ops::append_outbox_event_in_tx,
};
use super::promotion::{PromotionRejection, validate_promotion_batch};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AGENTS_TABLE, AUDIT_LOG, REPLICA_GROUPS_TABLE,
    apply::events::{ClusterEpochAdvancedPayload, PromotionRecordedPayload, encode_event_data},
    commands::{ApplyOutcome, RaftMeta},
    snapshot::SnapshotDelta,
};
use contracts::{
    agent::NodeState,
    controller::ReplicaGroupRecord,
    events::{CloudEvent, EventSeverity},
    replication::{AuthorityTerm, ReplicaId, ReplicaRole, quorum_size},
};
use std::collections::{BTreeMap, BTreeSet};
use transport::control::GroupPromotionResult;

const MAX_AUDIT_CHANGED_GROUP_IDS: usize = 16;

fn format_epoch_advance_audit_detail(
    prev_epoch: u64,
    next_epoch: u64,
    min_term: AuthorityTerm,
    failed_agents: usize,
    groups_scanned: usize,
    changed_groups: &[ReplicaGroupRecord],
) -> String {
    let mut ids = String::new();
    for (idx, grp) in changed_groups
        .iter()
        .take(MAX_AUDIT_CHANGED_GROUP_IDS)
        .enumerate()
    {
        if idx > 0 {
            ids.push(',');
        }
        ids.push_str(&grp.group_id.to_hex());
    }
    if changed_groups.len() > MAX_AUDIT_CHANGED_GROUP_IDS {
        use std::fmt::Write;
        let _ = write!(
            ids,
            ",+{} more",
            changed_groups.len() - MAX_AUDIT_CHANGED_GROUP_IDS
        );
    }
    format!(
        "1-commit epoch advance E={prev_epoch}->{next_epoch} min_term={} failed_agents={failed_agents} groups_scanned={groups_scanned} affected_groups={} changed_groups=[{ids}]",
        min_term.0,
        changed_groups.len(),
    )
}

pub(in crate::store) fn apply_advance_cluster_epoch(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    failed_agents: Vec<ReplicaId>,
    reason: String,
    now_ms: u64,
    mut audit: AuditInput,
) -> ApplyResult {
    let mut delta = SnapshotDelta::default();
    let prev_epoch = meta.cluster_epoch;
    meta.cluster_epoch = meta.cluster_epoch.saturating_add(1);
    let next_epoch = meta.cluster_epoch;
    let min_term = AuthorityTerm(next_epoch.max(1));
    let failed_set: BTreeSet<ReplicaId> = failed_agents.iter().copied().collect();

    // 1. Mark all newly failed agents Fenced in AGENTS in one pass, and build live availability sets.
    let mut unavailable_set = BTreeSet::new();
    let mut eligible_set = BTreeSet::new();
    {
        let mut agents_tbl = tx.open_table(AGENTS_TABLE.def())?;
        let all_agents = AGENTS_TABLE.scan(&agents_tbl)?;
        for mut rec in all_agents {
            let is_pending_fence = crate::store::pending_fence(&rec);
            let is_fenced = is_effectively_fenced(&rec);
            if failed_set.contains(&rec.replica_id) {
                if !is_fenced || rec.role == ReplicaRole::Primary {
                    if !is_pending_fence {
                        rec.node_state = NodeState::Fenced;
                    }
                    if rec.role != ReplicaRole::Standalone {
                        rec.role = ReplicaRole::Follower;
                    }
                    if let Some(st) = rec.last_status.as_mut() {
                        st.node_state = NodeState::Fenced;
                        st.role = rec.role;
                    }
                    AGENTS_TABLE.put_into(
                        &mut agents_tbl,
                        rec.replica_id.as_bytes().as_slice(),
                        &rec,
                    )?;
                    delta.topology.agents.push(rec.clone());
                }
                unavailable_set.insert(rec.replica_id);
            } else if is_effectively_available(&rec) {
                eligible_set.insert(rec.replica_id);
            } else {
                unavailable_set.insert(rec.replica_id);
            }
        }
    }
    delta.topology.unavailable_replicas = unavailable_set.iter().copied().collect();

    // 2. Scan ALL ReplicaGroupRecords in this single transaction, updating affected groups at min_term = E+1
    //    or marking sub-quorum groups fail-closed (0 serial probes, 1 Raft commit for 50+ groups).
    let mut seen_members = BTreeSet::new();
    let groups_scanned;
    {
        let mut grp_tbl = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
        let groups = REPLICA_GROUPS_TABLE.scan(&grp_tbl)?;
        groups_scanned = groups.len();
        for mut grp in groups {
            if grp.members.len() <= 1 {
                continue;
            }
            let quorum = quorum_size(grp.members.len());
            seen_members.clear();
            let surviving = grp
                .members
                .iter()
                .filter(|id| seen_members.insert(**id) && eligible_set.contains(id))
                .count();
            let leader_down = !eligible_set.contains(&grp.leader_replica);
            let mut changed = false;

            if surviving < quorum {
                if !grp.sub_quorum_fail_closed {
                    grp.sub_quorum_fail_closed = true;
                    changed = true;
                }
            } else if leader_down {
                if grp.term < min_term {
                    grp.term = min_term;
                    changed = true;
                }
                if grp.sub_quorum_fail_closed {
                    grp.sub_quorum_fail_closed = false;
                    changed = true;
                }
            } else if grp.sub_quorum_fail_closed {
                grp.sub_quorum_fail_closed = false;
                changed = true;
            }

            if changed {
                REPLICA_GROUPS_TABLE.put_into(
                    &mut grp_tbl,
                    grp.group_id.as_bytes().as_slice(),
                    &grp,
                )?;
                delta.topology.replica_groups.push(grp);
            }
        }
    }

    let failed_hex: Vec<String> = failed_agents.iter().map(|id| id.to_hex()).collect();
    let epoch_evt = CloudEvent::new(
        format!("epoch-{}-{now_ms}", meta.cluster_epoch),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.cluster.epoch_advanced",
        now_ms,
        format!("epoch-{}", meta.cluster_epoch),
        EventSeverity::Warning,
        encode_event_data(&ClusterEpochAdvancedPayload {
            epoch: meta.cluster_epoch,
            min_term: meta.cluster_epoch.max(1),
            failed_agents: failed_hex,
            reason: &reason,
        })?,
    );
    append_outbox_event_in_tx(tx, meta, &mut delta, epoch_evt, now_ms)?;

    if audit.target.is_empty() {
        audit.target = format!("epoch:{prev_epoch}->{next_epoch}");
    }
    let summary = format_epoch_advance_audit_detail(
        prev_epoch,
        next_epoch,
        min_term,
        failed_agents.len(),
        groups_scanned,
        &delta.topology.replica_groups,
    );
    if audit.detail.is_empty() {
        audit.detail = summary;
    } else {
        audit.detail = format!("{} | {summary}", audit.detail);
    }

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(in crate::store) fn apply_record_promotion_audit(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    epoch: u64,
    promotions: Vec<GroupPromotionResult>,
    reported_at_ms: u64,
    audit: AuditInput,
) -> ApplyResult {
    let mut delta = SnapshotDelta::default();
    let groups = match validate_promotion_batch(tx, meta, epoch, &promotions, &audit)? {
        Ok(groups) => groups,
        Err(PromotionRejection { kind, message }) => {
            return Ok((ApplyOutcome::Rejected { kind, message }, delta));
        }
    };
    let mut agent_roles: BTreeMap<ReplicaId, (ReplicaRole, AuthorityTerm, u64)> = BTreeMap::new();

    {
        let mut grp_tbl = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
        for (promo, mut grp) in promotions.into_iter().zip(groups) {
            grp.leader_replica = promo.new_leader;
            grp.term = promo.term;
            grp.last_promotion_ms = reported_at_ms.max(grp.last_promotion_ms).max(1);
            grp.sub_quorum_fail_closed = false;
            REPLICA_GROUPS_TABLE.put_into(
                &mut grp_tbl,
                grp.group_id.as_bytes().as_slice(),
                &grp,
            )?;

            agent_roles.insert(
                promo.new_leader,
                (ReplicaRole::Primary, promo.term, promo.durable_order),
            );
            for &member in &grp.members {
                if member != promo.new_leader {
                    agent_roles.entry(member).or_insert((
                        ReplicaRole::Follower,
                        promo.term,
                        promo.durable_order,
                    ));
                }
            }
            delta.topology.replica_groups.push(grp);
        }
    }

    if !agent_roles.is_empty() {
        let mut agents_tbl = tx.open_table(AGENTS_TABLE.def())?;
        for (replica_id, (role, term, ord)) in agent_roles {
            if let Some(mut rec) =
                AGENTS_TABLE.get_from(&agents_tbl, replica_id.as_bytes().as_slice())?
            {
                rec.role = role;
                let activate = role == ReplicaRole::Primary
                    && !crate::store::operator_restricted(rec.node_state);
                if activate {
                    rec.node_state = NodeState::Active;
                }
                if let Some(st) = rec.last_status.as_mut() {
                    st.role = role;
                    if activate {
                        st.node_state = NodeState::Active;
                    }
                    st.last_term = st.last_term.max(term);
                    st.last_order = st.last_order.max(ord);
                    st.committed_order = st.committed_order.max(ord);
                    st.applied_order = st.applied_order.max(ord);
                    if let Some(repl) = st.replication.as_mut() {
                        repl.role = role;
                        repl.term = repl.term.max(term);
                    }
                }
                AGENTS_TABLE.put_into(&mut agents_tbl, replica_id.as_bytes().as_slice(), &rec)?;
                delta.topology.agents.push(rec);
            }
        }
    }

    let promo_evt = CloudEvent::new(
        format!("promo-{epoch}-{reported_at_ms}"),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.failover.promotion_recorded",
        reported_at_ms,
        format!("epoch-{epoch}"),
        EventSeverity::Info,
        encode_event_data(&PromotionRecordedPayload {
            epoch,
            promoted_groups: delta.topology.replica_groups.len(),
        })?,
    );
    append_outbox_event_in_tx(tx, meta, &mut delta, promo_evt, reported_at_ms)?;

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}
