//! Conversational Tier-2 confirmation/rejection parsing, 60s window, and `AskResponse` DTOs.

use crate::service::AutopilotService;
use autopilot::{
    ApprovalCardStatus, AutopilotEngine, DecisionPrescription, HumanApprovalCard, OperatorAnswer,
    ScrubReport, now_ms,
};
use model::{Error, Result};
use serde::Serialize;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

pub(crate) const CONVERSATIONAL_CONFIRM_WINDOW_MS: u64 = 60_000;

/// Parsed conversational operator confirmation or rejection directive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ConversationalDirective {
    Confirm { target_id: String },
    Reject { target_id: String, reason: String },
}

/// Canonical JSON response returned by `POST /v1/autopilot/ask`.
#[derive(Clone, Debug, Serialize)]
pub struct AskResponse {
    pub configured: bool,
    pub native_decision_enabled: bool,
    pub llm_enabled: bool,
    pub mode: &'static str,
    pub answer: String,
    pub model_used: Option<String>,
    pub escalated_to_deep: bool,
    pub steps_taken: usize,
    pub step_cap_reached: bool,
    pub blocked_cards: Vec<HumanApprovalCard>,
    pub rejected_forbidden_tools: Vec<String>,
    pub scrub_report: ScrubReport,
    pub suggested_prompts: Vec<String>,
    pub prescriptions_referenced: Vec<String>,
    pub audit_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card: Option<HumanApprovalCard>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_result: Option<serde_json::Value>,
}

impl AskResponse {
    pub(crate) fn from_engine(
        engine: &AutopilotEngine,
        answer: String,
        prescriptions_referenced: Vec<String>,
        audit_seq: Option<u64>,
    ) -> Self {
        let llm_enabled = engine.is_llm_enabled();
        let pending = engine.pending_cards();
        let rx_list = engine.prescriptions();
        Self {
            configured: true,
            native_decision_enabled: true,
            llm_enabled,
            mode: pilot_mode(llm_enabled),
            answer,
            model_used: None,
            escalated_to_deep: false,
            steps_taken: 0,
            step_cap_reached: false,
            blocked_cards: Vec::new(),
            rejected_forbidden_tools: Vec::new(),
            scrub_report: Default::default(),
            suggested_prompts: build_suggested_prompts(&pending, rx_list, llm_enabled),
            prescriptions_referenced,
            audit_seq,
            decision_status: None,
            card: None,
            execution_result: None,
        }
    }

    pub(crate) fn from_operator_answer(
        engine: &AutopilotEngine,
        question: &str,
        ans: OperatorAnswer,
    ) -> Self {
        let referenced =
            collect_referenced_prescriptions(engine.prescriptions(), question, &ans.answer);
        let mut resp = Self::from_engine(
            engine,
            ans.answer,
            referenced,
            engine.audit_log().head_seq(),
        );
        resp.model_used = Some(ans.model_used);
        resp.escalated_to_deep = ans.escalated_to_deep;
        resp.steps_taken = ans.steps_taken;
        resp.step_cap_reached = ans.step_cap_reached;
        resp.blocked_cards = ans.blocked_cards;
        resp.rejected_forbidden_tools = ans.rejected_forbidden_tools;
        resp.scrub_report = ans.scrub_report;
        resp
    }
}

pub(crate) fn parse_conversational_directive(question: &str) -> Option<ConversationalDirective> {
    let mut parts = question.split_whitespace();
    let verb = parts.next()?;
    let target = parts.next()?.trim();
    if target.is_empty() || target.len() > 128 {
        return None;
    }
    let rest: Vec<&str> = parts.collect();
    if verb.eq_ignore_ascii_case("confirm") || verb == "승인" {
        if rest.is_empty() {
            return Some(ConversationalDirective::Confirm {
                target_id: target.to_owned(),
            });
        }
        return None;
    }
    if verb.eq_ignore_ascii_case("reject") || verb == "거절" {
        let reason = if rest.is_empty() {
            "rejected via conversational pilot".to_owned()
        } else {
            rest.join(" ")
        };
        return Some(ConversationalDirective::Reject {
            target_id: target.to_owned(),
            reason,
        });
    }
    None
}

pub(crate) fn find_matching_pending_card<'a>(
    cards: &'a [Arc<HumanApprovalCard>],
    target_id: &str,
) -> Option<&'a HumanApprovalCard> {
    if let Some(exact) = cards
        .iter()
        .rev()
        .find(|c| c.status == ApprovalCardStatus::Pending && c.card_id == target_id)
    {
        return Some(exact);
    }
    cards
        .iter()
        .rev()
        .map(Arc::as_ref)
        .find(|c| c.status == ApprovalCardStatus::Pending && c.action.matches_target(target_id))
}

pub(crate) fn build_suggested_prompts(
    pending_cards: &[&HumanApprovalCard],
    prescriptions: &VecDeque<Arc<DecisionPrescription>>,
    llm_enabled: bool,
) -> Vec<String> {
    let mut prompts = Vec::new();
    for card in pending_cards.iter().take(2) {
        prompts.push(format!("confirm {}", card.card_id));
        prompts.push(format!("reject {}", card.card_id));
    }
    for rx in prescriptions.iter().rev().take(2) {
        prompts.push(format!("Explain {}", rx.prescription_id));
    }
    if prompts.is_empty() {
        if llm_enabled {
            prompts.push("Check cluster health and quorum status".to_owned());
            prompts.push("Summarize recent maintenance and scrub activity".to_owned());
        } else {
            prompts.push("Check pending Tier 2 approval cards".to_owned());
            prompts.push("Verify cluster telemetry and scrub status".to_owned());
        }
    }
    prompts
}

pub(crate) fn collect_referenced_prescriptions(
    prescriptions: &VecDeque<Arc<DecisionPrescription>>,
    question: &str,
    answer: &str,
) -> Vec<String> {
    let mut mentions: HashSet<_> = [question, answer]
        .into_iter()
        .flat_map(|text| text.split(|c: char| !c.is_alphanumeric() && !matches!(c, '-' | '_')))
        .filter(|token| token.starts_with("rx-"))
        .collect();
    let mut ids = Vec::new();
    // Keep the eight most recent context rows after explicit references.
    let mut recent = Vec::new();
    let mut seen_recent = HashSet::new();
    for (index, rx) in prescriptions.iter().rev().enumerate() {
        let id = rx.prescription_id.as_str();
        let first_recent = index < 8 && seen_recent.insert(id);
        if mentions.remove(id) {
            ids.push(id.to_owned());
        } else if first_recent {
            recent.push(id.to_owned());
        }
    }
    ids.extend(recent);
    ids
}

fn card_prescriptions(
    prescriptions: &VecDeque<Arc<DecisionPrescription>>,
    card_id: &str,
) -> Vec<String> {
    prescriptions
        .iter()
        .rev()
        .filter(|rx| rx.approval_card_id.as_deref() == Some(card_id))
        .map(|rx| rx.prescription_id.clone())
        .collect()
}

pub(crate) async fn execute_conversational_directive(
    service: &AutopilotService,
    directive: ConversationalDirective,
    actor: Option<&str>,
) -> Result<serde_json::Value> {
    let mut engine = service.engine_lock().await;
    engine.require_leader()?;
    service.record_ask_metric();
    let actor_name = actor
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .unwrap_or("autopilot-operator");
    let now_ms = now_ms();

    let target_id = match &directive {
        ConversationalDirective::Confirm { target_id }
        | ConversationalDirective::Reject { target_id, .. } => target_id.clone(),
    };
    let Some(card) = find_matching_pending_card(engine.approval_cards(), &target_id).cloned()
    else {
        return directive_not_found_response(&engine, &target_id);
    };

    match directive {
        ConversationalDirective::Confirm { .. } => {
            execute_confirm_directive(service, &mut engine, &card, actor_name, now_ms).await
        }
        ConversationalDirective::Reject { reason, .. } => {
            execute_reject_directive(service, &mut engine, &card, actor_name, &reason, now_ms)
        }
    }
}

async fn execute_confirm_directive(
    service: &AutopilotService,
    engine: &mut AutopilotEngine,
    card: &HumanApprovalCard,
    actor_name: &str,
    now_ms: u64,
) -> Result<serde_json::Value> {
    if !service.is_card_window_valid(card, now_ms) {
        let expired_card = engine.reject_card(
            &card.card_id,
            actor_name,
            "60s confirmation window expired",
            now_ms,
        )?;
        service.publish_snapshot_and_metrics(engine);
        let audit_seq = engine.audit_log().head_seq();
        return build_directive_response(
            engine,
            format!(
                "Confirmation window (60s) expired for '{}' ({}). Card closed and audited (#{}).",
                card.card_id,
                card.action_name,
                audit_seq.unwrap_or(0)
            ),
            "expired",
            Some(expired_card),
            None,
            audit_seq,
        );
    }
    let exec = match engine.approve_card(&card.card_id, actor_name, now_ms).await {
        Ok(exec) => exec,
        Err(err) => {
            if !matches!(err, autopilot::AutopilotError::Unavailable(_)) {
                service.publish_snapshot_and_metrics(engine);
            }
            return Err(err.into());
        }
    };
    service.publish_snapshot_and_metrics(engine);
    let local_seq = engine.audit_log().head_seq();
    let ctrl_seq = exec
        .execution_result
        .get("audit_seq")
        .and_then(|v| v.as_u64());
    let audit_seq = ctrl_seq.or(local_seq);
    build_directive_response(
        engine,
        format!(
            "Approved and executed Tier 2 action '{}' for '{}' (audit #{}).",
            exec.card.action_name,
            exec.card.card_id,
            audit_seq.unwrap_or(0)
        ),
        "approved",
        Some(exec.card),
        Some(exec.execution_result),
        audit_seq,
    )
}

fn execute_reject_directive(
    service: &AutopilotService,
    engine: &mut AutopilotEngine,
    card: &HumanApprovalCard,
    actor_name: &str,
    reason: &str,
    now_ms: u64,
) -> Result<serde_json::Value> {
    let rejected = engine.reject_card(&card.card_id, actor_name, reason, now_ms)?;
    service.publish_snapshot_and_metrics(engine);
    let audit_seq = engine.audit_log().head_seq();
    build_directive_response(
        engine,
        format!(
            "Rejected Tier 2 action '{}' for '{}' (audit #{}).",
            rejected.action_name,
            rejected.card_id,
            audit_seq.unwrap_or(0)
        ),
        "rejected",
        Some(rejected),
        None,
        audit_seq,
    )
}

fn directive_not_found_response(
    engine: &AutopilotEngine,
    target_id: &str,
) -> Result<serde_json::Value> {
    let mut resp = AskResponse::from_engine(
        engine,
        format!("No pending Tier 2 approval card matched '{target_id}'."),
        collect_referenced_prescriptions(engine.prescriptions(), target_id, ""),
        None,
    );
    resp.decision_status = Some("not_found");
    serde_json::to_value(resp).map_err(Error::backend)
}

fn build_directive_response(
    engine: &AutopilotEngine,
    answer: String,
    decision_status: &'static str,
    card: Option<HumanApprovalCard>,
    execution_result: Option<serde_json::Value>,
    audit_seq: Option<u64>,
) -> Result<serde_json::Value> {
    let prescriptions_referenced = card
        .as_ref()
        .map(|c| card_prescriptions(engine.prescriptions(), &c.card_id))
        .unwrap_or_default();
    let mut resp = AskResponse::from_engine(engine, answer, prescriptions_referenced, audit_seq);
    resp.decision_status = Some(decision_status);
    resp.card = card;
    resp.execution_result = execution_result;
    serde_json::to_value(resp).map_err(Error::backend)
}

pub(crate) const fn pilot_mode(llm_enabled: bool) -> &'static str {
    if llm_enabled {
        "assisted"
    } else {
        "native_only"
    }
}
