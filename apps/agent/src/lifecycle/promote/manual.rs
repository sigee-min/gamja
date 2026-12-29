use super::super::cluster::ReplicationCluster;

use contracts::agent::{PromoteTermReply, PromoteTermRequest, StepDownReply, StepDownRequest};
use model::{Error, Result};
use std::time::Duration;

impl ReplicationCluster {
    // Local handoff primitives only. External callers must use the admin
    // service so enrolled groups can commit the new term via the controller.
    pub(crate) fn planned_step_down(&self, req: StepDownRequest) -> Result<StepDownReply> {
        req.validate()?;
        if req.group != self.meta.config.group_id {
            return Err(Error::InvalidArgument("step-down group_id mismatch".into()));
        }
        let coords = self.require_active_primary()?;
        let drain_timeout = Duration::from_millis(req.drain_timeout_ms);
        let mut primary_reply = None;
        for (shard_id, coord) in &coords {
            let (fenced_term, final_order) =
                coord.planned_step_down(req.expected_term, drain_timeout)?;
            if *shard_id == 0 {
                primary_reply = Some((fenced_term, final_order));
            }
        }
        let (fenced_term, final_order) = primary_reply.ok_or_else(|| {
            Error::Conflict("primary shard 0 coordinator missing during step-down".into())
        })?;
        Ok(StepDownReply {
            fenced_term,
            final_order,
        })
    }

    /// Catch up to the required order and win the election before switching roles.
    pub(crate) fn promote_term(&self, req: PromoteTermRequest) -> Result<PromoteTermReply> {
        req.validate()?;
        if req.group != self.meta.config.group_id {
            return Err(Error::InvalidArgument(
                "promote_term group_id mismatch".into(),
            ));
        }
        let _promote_guard = self.locks.promote_lock.lock();

        self.reconcile_deposed();
        let quorum_endpoints: Vec<_> = self
            .role
            .role_state
            .load()
            .peers
            .iter()
            .filter(|p| p.config.quorum)
            .cloned()
            .collect();
        for hint in &req.peers {
            if !quorum_endpoints
                .iter()
                .any(|peer| peer.config.replica_id == hint.replica && peer.config.node == hint.node)
            {
                return Err(Error::conflict(
                    "promotion peer outside the voter configuration",
                ));
            }
        }
        let primary_applier = &self.primary_lane().applier;
        let mut missing = Error::conflict("promotion requires a longer committed log");
        for peer in &quorum_endpoints {
            if primary_applier.applied_order() >= req.min_required_order {
                break;
            }
            if let Err(error) = primary_applier.catch_up_from(peer.client.as_ref()) {
                missing = error;
            }
        }
        if primary_applier.applied_order() < req.min_required_order {
            return Err(missing);
        }
        if !self.may_stand() {
            return Err(Error::conflict("ineligible election target"));
        }
        if self.role() != crate::config::ReplicationRole::Primary {
            self.elect_named(&quorum_endpoints, true)?;
        }
        let term = self.primary_term()?;
        Ok(PromoteTermReply {
            term,
            leader: self.meta.config.replica_id,
            durable_order: primary_applier.applied_order(),
        })
    }
}
