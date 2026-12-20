//! Single authority validating promotion-audit evidence against authoritative quorum state.
//!
//! A reported promotion changes topology only when, inside the apply transaction, it carries the
//! current cluster epoch, names a current group member reported by that member's own Agent
//! principal, matches the controller-authorized group term exactly, and lists distinct current
//! group members that satisfy quorum (including the new leader). Any failure rejects the whole
//! batch before a group, agent, outbox, or audit record is written.

use crate::audit::AuditInput;
use crate::store::{
    AGENTS_TABLE, REPLICA_GROUPS_TABLE, RaftMeta, RejectedKind, ReplicaTermPolicy,
    apply::agents::is_effectively_available,
};
use contracts::{
    controller::{PeerRole, ReplicaGroupRecord},
    replication::{ReplicaId, quorum_size},
};
use model::Result;
use std::collections::BTreeSet;
use transport::control::GroupPromotionResult;

/// Fail-closed rejection of a promotion-audit batch.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PromotionRejection {
    pub(super) kind: RejectedKind,
    pub(super) message: String,
}

impl PromotionRejection {
    fn new(kind: RejectedKind, message: String) -> Self {
        Self { kind, message }
    }
}

/// Validates every promotion of a batch and returns the current group record of each one in
/// request order, or the first rejection. Read-only: performs no writes.
pub(super) fn validate_promotion_batch(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &RaftMeta,
    epoch: u64,
    promotions: &[GroupPromotionResult],
    audit: &AuditInput,
) -> Result<std::result::Result<Vec<ReplicaGroupRecord>, PromotionRejection>> {
    let current_epoch = meta.cluster_epoch.max(1);
    if epoch != current_epoch {
        return Ok(Err(PromotionRejection::new(
            RejectedKind::Conflict,
            format!(
                "promotion audit epoch {epoch} does not match current cluster epoch {current_epoch}"
            ),
        )));
    }
    let agent_reporter = match audit.actor_role {
        PeerRole::Agent => Some(audit.actor.as_str()),
        PeerRole::Controller => None,
        role => {
            return Ok(Err(PromotionRejection::new(
                RejectedKind::Unauthorized,
                format!("promotion audit reporter role {role:?} is not permitted"),
            )));
        }
    };

    let grp_tbl = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
    let agents_tbl = tx.open_table(AGENTS_TABLE.def())?;
    let mut seen_groups = BTreeSet::new();
    let mut groups = Vec::with_capacity(promotions.len());
    for promo in promotions {
        let group_hex = promo.group_id.to_hex();
        if !seen_groups.insert(promo.group_id) {
            return Ok(Err(PromotionRejection::new(
                RejectedKind::InvalidArgument,
                format!("promotion audit reports group {group_hex} more than once"),
            )));
        }
        let Some(grp) =
            REPLICA_GROUPS_TABLE.get_from(&grp_tbl, promo.group_id.as_bytes().as_slice())?
        else {
            return Ok(Err(PromotionRejection::new(
                RejectedKind::NotFound,
                format!("promotion audit group {group_hex} does not exist"),
            )));
        };
        if !grp.members.contains(&promo.new_leader) {
            return Ok(Err(PromotionRejection::new(
                RejectedKind::InvalidArgument,
                format!(
                    "promotion audit leader {} is not a member of group {group_hex}",
                    promo.new_leader.to_hex()
                ),
            )));
        }
        let authorized = ReplicaTermPolicy::authorized_term(Some(&grp), meta.cluster_epoch);
        if promo.term != authorized {
            return Ok(Err(PromotionRejection::new(
                RejectedKind::Conflict,
                format!(
                    "promotion audit term {} for group {group_hex} does not match authorized term {}",
                    promo.term.0, authorized.0
                ),
            )));
        }
        let leader = AGENTS_TABLE.get_from(&agents_tbl, promo.new_leader.as_bytes().as_slice())?;
        if let Some(reporter) = agent_reporter
            && leader.as_ref().map(|rec| rec.node_id.as_str()) != Some(reporter)
        {
            return Ok(Err(PromotionRejection::new(
                RejectedKind::Unauthorized,
                format!(
                    "agent {reporter} is not the reported leader {} of group {group_hex}",
                    promo.new_leader.to_hex()
                ),
            )));
        }
        if !leader.as_ref().is_some_and(is_effectively_available) {
            return Ok(Err(PromotionRejection::new(
                RejectedKind::Conflict,
                format!(
                    "promotion audit leader {} of group {group_hex} is not eligible",
                    promo.new_leader.to_hex()
                ),
            )));
        }
        let survivors = distinct_member_survivors(&grp.members, &promo.surviving_members);
        let quorum = quorum_size(grp.members.len());
        if !survivors.contains(&promo.new_leader) {
            return Ok(Err(PromotionRejection::new(
                RejectedKind::Conflict,
                format!(
                    "promotion audit for group {group_hex} must include leader {} in surviving members",
                    promo.new_leader.to_hex()
                ),
            )));
        }
        let mut eligible_survivors = 0usize;
        for id in &survivors {
            let eligible = if *id == promo.new_leader {
                true
            } else {
                AGENTS_TABLE
                    .get_from(&agents_tbl, id.as_bytes().as_slice())?
                    .as_ref()
                    .is_some_and(is_effectively_available)
            };
            if eligible {
                eligible_survivors += 1;
            }
        }
        if eligible_survivors < quorum {
            return Ok(Err(PromotionRejection::new(
                RejectedKind::Conflict,
                format!(
                    "promotion audit for group {group_hex} lists {eligible_survivors} eligible \
                     distinct surviving member(s) including the leader; quorum requires {quorum}"
                ),
            )));
        }
        groups.push(grp);
    }
    Ok(Ok(groups))
}

/// Distinct reported survivors that are current group members; duplicates and non-members never
/// count toward quorum.
fn distinct_member_survivors(members: &[ReplicaId], reported: &[ReplicaId]) -> BTreeSet<ReplicaId> {
    reported
        .iter()
        .copied()
        .filter(|id| members.contains(id))
        .collect()
}
