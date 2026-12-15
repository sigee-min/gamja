use crate::{
    api::{GuardedMutation, error_response, ok_json, propose_error_response, run_guarded_op},
    consensus::ConsensusEngine,
    store::{ControllerCommand, RotateScimTokenCmd},
    svc::shield::ShieldService,
};
use contracts::{
    SecretString,
    events::{CloudEvent, HookUpsertRequest, OutboxEventRecord, mask_secret},
    ops::{
        ControllerExternalAuthUpsertReq, IlmPolicy, ScimRotateTokenResp, SnapshotSchedule,
        TenantQuota,
    },
    security_shield::{QuarantineTarget, RANSOMWARE_EVENT, RansomwareAlertPayload},
};
use pki::{PeerPrincipal, PeerRole};
use serde::Deserialize;
use std::{sync::Arc, time::Duration};
use transport::{ControllerHttpResponse, control::HookIdRequest};
use zeroize::Zeroizing;

#[derive(Debug, Default, Deserialize)]
struct SseStreamRequest {
    #[serde(default)]
    since_seq: u64,
    #[serde(default)]
    wait_ms: u64,
}

fn parse_sse_request(body: &[u8]) -> std::result::Result<SseStreamRequest, ControllerHttpResponse> {
    transport::http_json::parse_optional_json_body(body).map_err(error_response)
}

pub(super) async fn handle_events_sse(
    consensus: &Arc<ConsensusEngine>,
    query: Option<&str>,
    body: &[u8],
) -> ControllerHttpResponse {
    let mut params = match parse_sse_request(body) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "since_seq" {
                    if let Ok(seq) = v.parse::<u64>() {
                        params.since_seq = seq;
                    }
                } else if k == "wait_ms"
                    && let Ok(ms) = v.parse::<u64>()
                {
                    params.wait_ms = ms;
                }
            }
        }
    }
    let mut rx = consensus.store().subscribe_outbox();
    let window = || consensus.store().list_outbox_events(params.since_seq, 256);
    let mut records = match window() {
        Ok(rows) => rows,
        Err(e) => return crate::api::error_response(e),
    };

    if records.is_empty() && params.wait_ms > 0 {
        let wait = Duration::from_millis(params.wait_ms.min(15_000));
        if let Ok(Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) =
            tokio::time::timeout(wait, rx.recv()).await
        {
            records = match window() {
                Ok(rows) => rows,
                Err(e) => return crate::api::error_response(e),
            };
        }
    }

    ControllerHttpResponse {
        status: 200,
        content_type: "text/event-stream",
        body: format_sse_stream_iter(records.iter().map(Arc::as_ref), true),
        leader_hint: None,
    }
}

fn format_sse_stream_iter<'a>(
    records: impl IntoIterator<Item = &'a OutboxEventRecord>,
    include_keepalive: bool,
) -> Vec<u8> {
    let mut out = String::new();
    for rec in records {
        if let Ok(json) = rec.event.to_json() {
            out.push_str(&format!(
                "id: {}\nevent: {}\ndata: {}\n\n",
                rec.seq, rec.event.event_type, json
            ));
        }
    }
    if include_keepalive {
        out.push_str(": keepalive\n\n");
    }
    out.into_bytes()
}

pub(super) fn handle_ingest_outbox_event(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    event: CloudEvent,
) -> ControllerHttpResponse {
    if let Err(err) = event.validate() {
        return error_response(err);
    }
    let now_ms = model::time::now_ms();
    let event_id = event.id.clone();
    let outcome = match consensus.propose(ControllerCommand::RecordOutboxEvent {
        event: Box::new(event.clone()),
        created_at_ms: now_ms,
    }) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = outcome.into_result() {
        return error_response(err);
    }
    if event.event_type == RANSOMWARE_EVENT {
        let policy = consensus.store().shield_policy();
        if policy.auto_quarantine_principal
            && let Ok(payload) = RansomwareAlertPayload::from_cloud_event(&event)
            && !payload.principal_id.is_empty()
            && payload.principal_id != "agent:data-plane"
            && !policy.is_exempt(&payload.principal_id, &payload.bucket)
        {
            let shield_svc = ShieldService::new(consensus, peer.node_id.clone(), peer.role);
            let _ = shield_svc.quarantine_principal(&transport::QuarantineRequest {
                target: QuarantineTarget {
                    principal_id: payload.principal_id,
                    reason: format!(
                        "auto-quarantined on ransomware alert (bucket={}, burst_ops={})",
                        payload.bucket, payload.burst_ops
                    ),
                    worm_lock_id: None,
                },
                incident_id: Some(event_id.clone()),
                quarantined_by: Some("gamja-shield".to_owned()),
            });
        }
    }
    let record = consensus
        .store()
        .find_outbox_event_by_id(&event_id)
        .map(|arc| (*arc).clone())
        .unwrap_or(OutboxEventRecord {
            seq: 0,
            event,
            created_at_ms: now_ms,
        });
    ok_json(&record)
}

pub(super) fn handle_upsert_hook(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: HookUpsertRequest,
) -> ControllerHttpResponse {
    use crate::{api::guarded_op::AdminOpContext, store::ApplyOutcome};

    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    // Submit the original patch. Only the transaction knows which registration
    // (if any) still exists when this command reaches the head of the log.
    let audit = AdminOpContext::new(consensus, &peer).audit(
        "hook_upsert",
        req.id.clone(),
        format!("preset={} enabled={}", req.preset, req.enabled),
    );
    match consensus.propose(ControllerCommand::UpsertHook {
        hook: Box::new(req),
        audit: Box::new(audit),
    }) {
        Ok(ApplyOutcome::HookUpserted { config, .. }) => {
            let _ = consensus
                .ephemeral()
                .hooks()
                .sync_from_store(consensus.store());
            ok_json(&config)
        }
        Ok(ApplyOutcome::Rejected { kind, message }) => error_response(kind.into_error(message)),
        Ok(_) => error_response(model::Error::OutcomeUnknown(
            "missing hook apply result".into(),
        )),
        Err(err) => propose_error_response(err),
    }
}

pub(super) fn handle_delete_hook(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: HookIdRequest,
) -> ControllerHttpResponse {
    run_guarded_op(
        consensus,
        &peer,
        req,
        |r| r.validate(),
        |ctx, r| {
            let audit = ctx.audit(
                "hook_delete",
                r.hook_id.clone(),
                "deleted webhook configuration",
            );
            let hook_id = r.hook_id;
            Ok(GuardedMutation::new(
                ControllerCommand::DeleteHook {
                    hook_id: hook_id.clone(),
                    audit: Box::new(audit),
                },
                serde_json::json!({ "deleted": true, "hook_id": hook_id }),
            ))
        },
        |ctx, _| {
            let _ = ctx
                .consensus
                .ephemeral()
                .hooks()
                .sync_from_store(ctx.consensus.store());
        },
    )
}

pub(super) fn handle_upsert_quota(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    quota: TenantQuota,
) -> ControllerHttpResponse {
    run_guarded_op(
        consensus,
        &peer,
        quota,
        |q| q.validate(),
        |ctx, q| {
            let audit = ctx.audit(
                "quota_upsert",
                q.tenant_id.clone(),
                format!("soft={} hard={}", q.limits.soft_bytes, q.limits.hard_bytes),
            );
            Ok(GuardedMutation::new(
                ControllerCommand::UpsertTenantQuota {
                    quota: Box::new(q.clone()),
                    audit: Box::new(audit),
                },
                q,
            ))
        },
        |_, _| {},
    )
}

pub(super) fn handle_upsert_external_auth(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: ControllerExternalAuthUpsertReq,
) -> ControllerHttpResponse {
    let peer_role = peer.role;
    let result = run_guarded_op(
        consensus,
        &peer,
        req,
        |r| {
            if (r.bootstrap_secrets.is_some() || r.primary_decision.is_some())
                && peer_role != PeerRole::Console
            {
                return Err(model::Error::Unauthorized);
            }
            r.clone()
                .merge_at_writer(
                    consensus.store().external_auth_runtime_config(),
                    0,
                    peer_role == PeerRole::Console,
                )
                .map(|_| ())
        },
        |ctx, r| {
            let audit = ctx.audit(
                "external_auth_upsert",
                "external_auth",
                format!("expected_revision={}", r.expected_revision),
            );
            Ok(GuardedMutation::new(
                ControllerCommand::UpsertExternalAuth {
                    config: Box::new(r),
                    audit: Box::new(audit),
                },
                (),
            ))
        },
        |_, _| {},
    );
    if result.status != 200 {
        return result;
    }
    ok_json(&consensus.store().external_auth_config())
}

pub(super) fn handle_rotate_scim_token(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
) -> ControllerHttpResponse {
    let mut raw = Zeroizing::new([0u8; 32]);
    if let Err(err) = getrandom::fill(raw.as_mut()) {
        return error_response(model::Error::backend(err));
    }
    let encoded = Zeroizing::new(model::hex::encode(raw.as_ref()));
    let mut hex_buf = Zeroizing::new(String::with_capacity(69));
    hex_buf.push_str("scim_");
    hex_buf.push_str(&encoded);
    let token_hash = blake3::hash(hex_buf.as_bytes()).to_hex().to_string();
    let token_masked = mask_secret(&hex_buf);

    run_guarded_op(
        consensus,
        &peer,
        (),
        |_| Ok(()),
        |ctx, ()| {
            let resp = ScimRotateTokenResp {
                token: hex_buf.as_str().to_owned(),
                token_masked: token_masked.clone(),
            };
            let audit = ctx.audit(
                "scim_token_rotate",
                "scim",
                format!("rotated SCIM bearer token ({token_masked})"),
            );
            Ok(GuardedMutation::new(
                ControllerCommand::RotateScimToken(Box::new(RotateScimTokenCmd {
                    token_hash,
                    token_masked,
                    static_bearer_token: Some(SecretString::new(hex_buf.as_str())),
                    updated_at_ms: ctx.now_ms,
                    audit,
                })),
                resp,
            ))
        },
        |_, _| {},
    )
}

pub(super) fn handle_upsert_ilm(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    policy: IlmPolicy,
) -> ControllerHttpResponse {
    run_guarded_op(
        consensus,
        &peer,
        policy,
        |p| p.validate(),
        |ctx, mut p| {
            if p.updated_at_ms == 0 {
                p.updated_at_ms = ctx.now_ms;
            }
            let audit = ctx.audit(
                "ilm_policy_upsert",
                p.policy_id.clone(),
                format!("dataset={} rules={}", p.dataset, p.rules.len()),
            );
            Ok(GuardedMutation::new(
                ControllerCommand::UpsertIlmPolicy {
                    policy: Box::new(p.clone()),
                    audit: Box::new(audit),
                },
                p,
            ))
        },
        |_, _| {},
    )
}

pub(super) fn handle_upsert_schedule(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    schedule: SnapshotSchedule,
) -> ControllerHttpResponse {
    run_guarded_op(
        consensus,
        &peer,
        schedule,
        |s| s.validate(),
        |ctx, s| {
            let audit = ctx.audit(
                "backup_schedule_upsert",
                s.schedule_id.clone(),
                format!("dataset={} interval_secs={}", s.dataset, s.interval_secs),
            );
            Ok(GuardedMutation::new(
                ControllerCommand::UpsertSnapshotSchedule {
                    schedule: Box::new(s.clone()),
                    audit: Box::new(audit),
                },
                s,
            ))
        },
        |_, _| {},
    )
}

#[cfg(test)]
mod tests {
    use super::parse_sse_request;

    #[test]
    fn sse_request_defaults_on_empty_body_and_rejects_malformed_json() {
        let empty = parse_sse_request(b"").unwrap();
        assert_eq!((empty.since_seq, empty.wait_ms), (0, 0));

        let valid = parse_sse_request(br#"{"since_seq":42,"wait_ms":500}"#).unwrap();
        assert_eq!((valid.since_seq, valid.wait_ms), (42, 500));

        let err_resp = parse_sse_request(b"{not-valid-json").unwrap_err();
        assert_eq!(err_resp.status, 400);
        let err = transport::http_json::decode_domain_error(err_resp.status, &err_resp.body);
        assert!(matches!(err, model::Error::InvalidArgument(_)));
    }
}
