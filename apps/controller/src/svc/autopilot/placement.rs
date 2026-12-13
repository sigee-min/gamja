//! Administrative placement policy writes and snapshot reads.

use crate::{
    api::{
        GuardedMutation, error_response, guarded_op::GuardedReply, ok_json, propose_error_response,
        run_guarded_op,
    },
    consensus::ConsensusEngine,
    store::{ApplyOutcome, ControllerCommand},
};
use contracts::controller::{ErasurePolicyUpdate, PlacementPolicyRecord};
use model::Error;
use pki::PeerPrincipal;
use transport::{ControllerHttpResponse, control::PlacementPolicyGetRequest};

/// Serve `POST /v1/ctrl/placement-policy` persisting a `PlacementPolicyRecord`.
pub(crate) fn handle_upsert_placement_policy(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    policy: PlacementPolicyRecord,
) -> ControllerHttpResponse {
    run_guarded_op(
        consensus,
        peer,
        policy,
        |p| p.validate(),
        |ctx, mut p| {
            if p.updated_at_ms == 0 {
                p.updated_at_ms = ctx.now_ms;
            }
            let audit = ctx.audit(
                "placement_policy_upsert",
                p.policy_id.clone(),
                format!("erasure_policy={:?}", p.erasure_policy),
            );
            Ok(GuardedMutation::new(
                ControllerCommand::UpsertPlacementPolicy {
                    policy: Box::new(p.clone()),
                    audit: Box::new(audit),
                },
                p,
            ))
        },
        |_, _| {},
    )
}

/// Return the committed placement snapshot, including constraints merged during apply.
pub(crate) fn handle_update_erasure_policy(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    update: ErasurePolicyUpdate,
) -> ControllerHttpResponse {
    run_guarded_op(
        consensus,
        peer,
        update,
        |u| u.validate(),
        |ctx, update| {
            let audit = ctx.audit(
                "update_erasure_policy",
                update.policy_id.clone(),
                format!("erasure_policy={:?}", update.erasure_policy),
            );
            Ok(GuardedMutation::new(
                ControllerCommand::UpdateErasurePolicy {
                    update: Box::new(update),
                    audit: Box::new(audit),
                },
                CommittedPlacement,
            ))
        },
        |_, _| {},
    )
}

struct CommittedPlacement;

impl GuardedReply for CommittedPlacement {
    fn respond(&self, committed: &ApplyOutcome) -> ControllerHttpResponse {
        match committed {
            ApplyOutcome::Placement { policy, .. } => ok_json(policy),
            _ => error_response(Error::OutcomeUnknown("missing placement receipt".into())),
        }
    }
}

/// Serve `POST /v1/ctrl/placement-policy/get` from wait-free snapshot (Leader & healthy Followers).
pub(crate) fn handle_get_placement_policy(
    consensus: &ConsensusEngine,
    req: PlacementPolicyGetRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_read(crate::consensus::ReadConsistency::Linearizable) {
        return propose_error_response(err);
    }
    let Some(id) = req
        .policy_id
        .as_deref()
        .filter(|id| *id != PlacementPolicyRecord::DEFAULT_ID)
    else {
        return ok_json(&*consensus.store().default_placement_policy());
    };
    match consensus.store().get_placement_policy(id) {
        Ok(Some(policy)) => ok_json(&*policy),
        Ok(None) => error_response(Error::NotFound),
        Err(err) => error_response(err),
    }
}
