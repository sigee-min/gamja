//! Event outbox, webhook configuration, and DLQ lifecycle handlers.

use super::{OPS_ADMIN_ROLES, require_read, require_readable};
use crate::{
    api::{
        error_json, error_response, ok_json, ok_json_arcs, propose_error_response, require_roles,
    },
    consensus::{ConsensusEngine, ReadConsistency},
};
use contracts::{controller::PeerRole, events::OutboxReplayRequest};
use std::sync::Arc;
use transport::{
    ControllerHttpRequest, ControllerHttpResponse,
    control::{HookDlqReplayRequest, HookIdRequest, HookTestRequest, OutboxListRequest},
};

const fn is_autopilot_latest_seq_request(req: &OutboxListRequest) -> bool {
    req.newest && req.since_seq == 0 && req.limit == 1
}

pub(crate) async fn handle_outbox(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    let Some(peer) = req.peer_principal() else {
        return error_json(401, "mTLS SPIFFE peer certificate required");
    };
    if peer.role == PeerRole::Autopilot {
        // Registered Autopilot mTLS peers may repeatedly read only the latest
        // numeric outbox sequence (`newest=true, since_seq=0, limit=1`).
        // Ongoing event subscription (`After` polling) and all broader queries
        // remain unauthorized.
        let body: OutboxListRequest =
            match transport::http_json::parse_optional_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
        if !is_autopilot_latest_seq_request(&body) {
            return error_json(
                403,
                "Autopilot peers may only read the latest outbox sequence (newest=true, since_seq=0, limit=1)",
            );
        }
        if let Err(resp) = require_read(consensus, ReadConsistency::Linearizable).await {
            return resp;
        }
        let store = consensus.store();
        if !store.is_registered_autopilot_peer(peer, pki::now_ms()) {
            return error_json(403, "unregistered Autopilot peer certificate");
        }
        return ok_json(&store.latest_outbox_seq());
    }
    if let Err(resp) = require_roles(Some(peer), OPS_ADMIN_ROLES) {
        return resp;
    }
    let body: OutboxListRequest = match transport::http_json::parse_optional_json_body(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    if let Err(err) = body.validate() {
        return error_response(err);
    }
    if let Err(resp) = require_read(consensus, ReadConsistency::Linearizable).await {
        return resp;
    }
    let store = consensus.store();
    if body.newest {
        return ok_json_arcs(&store.list_newest_outbox_events(body.since_seq, body.limit));
    }
    match store.list_outbox_events(body.since_seq, body.limit) {
        Ok(events) => ok_json_arcs(&events),
        Err(err) => error_response(err),
    }
}

pub(crate) async fn handle_replay_outbox(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    if let Err(resp) = require_roles(req.peer_principal(), OPS_ADMIN_ROLES) {
        return resp;
    }
    let body: OutboxReplayRequest = match transport::http_json::parse_optional_json_body(&req.body)
    {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    if let Err(err) = body.validate() {
        return error_response(err);
    }
    // A dispatching replay is a leader-only side effect: resolve the
    // authorizing term up front so a follower redirects instead of
    // reporting success without a delivery attempt.
    let authority = match body.hook_id {
        Some(_) => match consensus.require_leader() {
            Ok(term) => Some(term),
            Err(err) => return propose_error_response(err),
        },
        None => match require_read(consensus, ReadConsistency::Linearizable).await {
            Ok(()) => None,
            Err(resp) => return resp,
        },
    };
    let records =
        match consensus
            .store()
            .replay_outbox_events(body.from_seq, body.to_seq, body.limit)
        {
            Ok(recs) => recs,
            Err(err) => return error_response(err),
        };
    if let Some(authority) = authority
        && let Err(err) = consensus
            .ephemeral()
            .hooks()
            .dispatch_outbox_records(consensus, authority, &records, body.hook_id.as_deref())
            .await
    {
        return error_response(err);
    }
    ok_json_arcs(&records)
}

pub(crate) async fn handle_list_hook_dlq(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    if let Err(resp) = require_readable(consensus, &req, OPS_ADMIN_ROLES).await {
        return resp;
    }
    let query = match transport::http_json::parse_json_body(&req.body) {
        Ok(q) => q,
        Err(err) => return error_response(err),
    };
    match consensus.store().list_hook_dlq(query) {
        Ok(page) => ok_json(&page),
        Err(err) => error_response(err),
    }
}

pub(crate) async fn handle_replay_hook_dlq(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    if let Err(resp) = require_roles(req.peer_principal(), OPS_ADMIN_ROLES) {
        return resp;
    }
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    let body: HookDlqReplayRequest = match transport::http_json::parse_json_body(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    if let Err(err) = body.validate() {
        return error_response(err);
    }
    match consensus
        .ephemeral()
        .hooks()
        .replay_dlq(consensus, &body.entry_id)
        .await
    {
        Ok(record) => ok_json(&record),
        Err(err) => error_response(err),
    }
}

pub(crate) async fn handle_test_hook(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    if let Err(resp) = require_roles(req.peer_principal(), OPS_ADMIN_ROLES) {
        return resp;
    }
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    let body: HookTestRequest = match transport::http_json::parse_json_body(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let check = HookIdRequest {
        hook_id: body.hook_id.clone(),
    };
    if let Err(err) = check.validate() {
        return error_response(err);
    }
    match consensus
        .ephemeral()
        .hooks()
        .test_hook(consensus, &body.hook_id, body.event)
        .await
    {
        Ok(record) => ok_json(&record),
        Err(err) => error_response(err),
    }
}
