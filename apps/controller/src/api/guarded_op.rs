//! Cohesive Guarded Admin Op pipeline (`Validate -> Authorize -> Execute -> Audit/Event`)
//! shared across controller administrative HTTP routes and proxy operations.

use super::response::{error_response, ok_json, propose_error_response};
use crate::{
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::{ApplyOutcome, ControllerCommand, DeduplicatedCommand},
};
use model::{ChunkId, Error, Result};
use pki::{PeerPrincipal, now_ms};
use serde::Serialize;
use transport::ControllerHttpResponse;

/// Context passed into each stage of a guarded administrative operation.
pub(crate) struct AdminOpContext<'a> {
    pub(crate) consensus: &'a ConsensusEngine,
    pub(crate) peer: &'a PeerPrincipal,
    pub(crate) now_ms: u64,
    pub(crate) request_id: Option<String>,
}

impl<'a> AdminOpContext<'a> {
    pub(crate) fn new(consensus: &'a ConsensusEngine, peer: &'a PeerPrincipal) -> Self {
        Self::with_request_id(consensus, peer, None)
    }

    pub(crate) fn with_request_id(
        consensus: &'a ConsensusEngine,
        peer: &'a PeerPrincipal,
        request_id: Option<String>,
    ) -> Self {
        Self {
            consensus,
            peer,
            now_ms: now_ms(),
            request_id,
        }
    }

    pub(crate) fn audit(
        &self,
        action: impl Into<String>,
        target: impl Into<String>,
        detail: impl Into<String>,
    ) -> AuditInput {
        self.audit_with_outcome(action, target, None, "ok", detail)
    }

    pub(crate) fn audit_with_outcome(
        &self,
        action: impl Into<String>,
        target: impl Into<String>,
        confirmation_digest: Option<String>,
        outcome: impl Into<String>,
        detail: impl Into<String>,
    ) -> AuditInput {
        AuditInput {
            timestamp_ms: self.now_ms,
            actor: self.peer.node_id.clone(),
            actor_role: self.peer.role,
            action: action.into(),
            target: target.into(),
            confirmation_digest,
            outcome: outcome.into(),
            detail: detail.into(),
        }
    }
}

/// Most replies are prepared up front. Merged records must come from apply.
pub(crate) trait GuardedReply {
    fn respond(&self, committed: &ApplyOutcome) -> ControllerHttpResponse;

    fn cache_json(&self) -> Result<Option<String>> {
        Ok(None)
    }
}

impl<T: Serialize> GuardedReply for T {
    fn respond(&self, _: &ApplyOutcome) -> ControllerHttpResponse {
        ok_json(self)
    }

    fn cache_json(&self) -> Result<Option<String>> {
        serde_json::to_string(self)
            .map(Some)
            .map_err(Error::backend)
    }
}

/// Prepared deterministic mutation produced by the Execute stage of [`run_guarded_op`].
pub(crate) struct GuardedMutation<Resp> {
    pub(crate) command: ControllerCommand,
    pub(crate) reply: Resp,
    pub(crate) cache_reply: bool,
}

impl<Resp> GuardedMutation<Resp> {
    pub(crate) fn new(command: ControllerCommand, reply: Resp) -> Self {
        Self {
            command,
            reply,
            cache_reply: true,
        }
    }

    pub(crate) fn without_reply_cache(mut self) -> Self {
        self.cache_reply = false;
        self
    }
}

/// Request envelope for [`run_guarded_op_dedup`].
pub(crate) struct GuardedOpInput<'a, Req> {
    pub(crate) consensus: &'a ConsensusEngine,
    pub(crate) peer: &'a PeerPrincipal,
    pub(crate) req: Req,
    pub(crate) request_id: Option<String>,
}

/// Run the canonical 4-stage Guarded Admin Op pipeline:
/// `Validate -> Authorize -> Execute -> Audit/Event`.
pub(crate) fn run_guarded_op<Req, Resp>(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    mut req: Req,
    validate: impl FnOnce(&mut Req) -> Result<()>,
    execute: impl FnOnce(
        &AdminOpContext<'_>,
        Req,
    ) -> std::result::Result<GuardedMutation<Resp>, ProposeError>,
    after_commit: impl FnOnce(&AdminOpContext<'_>, &ApplyOutcome),
) -> ControllerHttpResponse
where
    Resp: GuardedReply,
{
    // 1. Validate
    if let Err(err) = validate(&mut req) {
        return error_response(err);
    }
    // 2. Authorize (active leader lease)
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    let ctx = AdminOpContext::new(consensus, peer);
    // 3. Execute (build command + audit + optional event)
    let mutation = match execute(&ctx, req) {
        Ok(m) => m,
        Err(err) => return propose_error_response(err),
    };
    commit_guarded_mutation(&ctx, mutation.command, &mutation.reply, after_commit)
}

/// Run [`run_guarded_op`] with optional client `request_id` deduplication in `ControllerStore`.
pub(crate) fn run_guarded_op_dedup<Req, Resp>(
    mut input: GuardedOpInput<'_, Req>,
    validate: impl FnOnce(&mut Req) -> Result<()>,
    execute: impl FnOnce(
        &AdminOpContext<'_>,
        Req,
    ) -> std::result::Result<GuardedMutation<Resp>, ProposeError>,
    after_commit: impl FnOnce(&AdminOpContext<'_>, &ApplyOutcome),
) -> ControllerHttpResponse
where
    Req: Serialize,
    Resp: GuardedReply,
{
    if let Err(err) = validate(&mut input.req) {
        return error_response(err);
    }
    if let Err(err) = input.consensus.require_leader() {
        return propose_error_response(err);
    }

    let dedup_digest = if let Some(ref rid) = input.request_id {
        if let Err(err) = contracts::controller::validate_request_id(rid) {
            return error_response(err);
        }
        let req_bytes = match serde_json::to_vec(&input.req) {
            Ok(bytes) => bytes,
            Err(err) => return error_response(Error::backend(err)),
        };
        let digest = ChunkId::from_bytes(&req_bytes).0;
        if let Some(resp) = lookup_dedup_http_response(input.consensus, rid, digest) {
            return resp;
        }
        Some(digest)
    } else {
        None
    };

    let ctx =
        AdminOpContext::with_request_id(input.consensus, input.peer, input.request_id.clone());
    let mutation = match execute(&ctx, input.req) {
        Ok(m) => m,
        Err(err) => return propose_error_response(err),
    };
    let command = match (input.request_id, dedup_digest) {
        (Some(rid), Some(digest)) => {
            let reply_json = if mutation.cache_reply {
                match mutation.reply.cache_json() {
                    Ok(json) => json,
                    Err(err) => return error_response(err),
                }
            } else {
                None
            };
            ControllerCommand::Deduplicated(Box::new(DeduplicatedCommand {
                request_id: rid,
                request_digest: Some(digest),
                reply_json,
                command: mutation.command,
            }))
        }
        _ => mutation.command,
    };
    commit_guarded_mutation(&ctx, command, &mutation.reply, after_commit)
}

pub(crate) fn lookup_dedup_http_response(
    consensus: &ConsensusEngine,
    request_id: &str,
    req_digest: [u8; 32],
) -> Option<ControllerHttpResponse> {
    let cached = match consensus.store().get_client_dedup(request_id) {
        Ok(Some(rec)) => rec,
        Ok(None) => return None,
        Err(err) => return Some(error_response(err)),
    };
    if cached.request_digest != req_digest {
        return Some(error_response(Error::Conflict(
            "request_id already used for a different request".into(),
        )));
    }
    if let Err(err) = cached.outcome.ensure_success() {
        return Some(error_response(err));
    }
    if let ApplyOutcome::CertRevoked {
        status,
        cert,
        audit,
        ..
    } = cached.outcome
    {
        return Some(ok_json(&contracts::controller::RevokeCertReply {
            status,
            cert: *cert,
            audit_seq: audit.as_ref().map(|entry| entry.seq),
            audit_hash: audit.as_ref().map(|entry| entry.entry_hash),
        }));
    }
    Some(match cached.reply_json {
        Some(json) => ControllerHttpResponse::json(200, json.into_bytes()),
        None => error_response(Error::Conflict("request_id already applied".into())),
    })
}

fn commit_guarded_mutation<Resp: GuardedReply>(
    ctx: &AdminOpContext<'_>,
    command: ControllerCommand,
    reply: &Resp,
    after_commit: impl FnOnce(&AdminOpContext<'_>, &ApplyOutcome),
) -> ControllerHttpResponse {
    // 4. Audit / Event commit
    let committed = match ctx.consensus.propose(command) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.ensure_success() {
        return error_response(err);
    }
    after_commit(ctx, &committed);
    reply.respond(&committed)
}
