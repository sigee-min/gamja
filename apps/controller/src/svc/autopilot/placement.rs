//! Administrative placement policy writes and snapshot reads.

use crate::{
    api::{
        GuardedMutation, error_response, guarded_op::AdminOpContext, ok_json,
        propose_error_response, run_guarded_op,
    },
    consensus::ConsensusEngine,
    store::ControllerCommand,
};
use contracts::{
    controller::{ErasurePolicyUpdate, PlacementPolicyRecord},
    replication::ErasurePolicy,
};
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
    if let Err(err) = update.validate() {
        return error_response(err);
    }
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    let ctx = AdminOpContext::new(consensus, peer);
    let policy_id = update.policy_id.clone();
    let audit = ctx.audit(
        "update_erasure_policy",
        policy_id.clone(),
        format!("erasure_policy={:?}", update.erasure_policy),
    );
    let command = ControllerCommand::UpdateErasurePolicy {
        update: Box::new(update),
        audit: Box::new(audit),
    };
    let outcome = match consensus.propose(command) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = outcome.into_result() {
        return error_response(err);
    }
    match consensus.store().get_placement_policy(&policy_id) {
        Ok(Some(policy)) => ok_json(&*policy),
        Ok(None) => error_response(Error::NotFound),
        Err(err) => error_response(err),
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
    let id = req.policy_id.as_deref().unwrap_or("default");
    match consensus.store().get_placement_policy(id) {
        Ok(Some(policy)) => ok_json(&*policy),
        Ok(None) if id == "default" => ok_json(&PlacementPolicyRecord {
            policy_id: "default".into(),
            erasure_policy: ErasurePolicy::Auto,
            ..PlacementPolicyRecord::default()
        }),
        Ok(None) => error_response(Error::NotFound),
        Err(err) => error_response(err),
    }
}
