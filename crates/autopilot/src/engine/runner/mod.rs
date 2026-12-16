//! LLM agent loop runner and policy-gated tool-call dispatch for [`AutopilotEngine`].

mod context;
mod strategies;
#[cfg(test)]
mod tests;

pub(super) use context::{build_grounded_native_context, build_native_fallback_answer};
pub(super) use strategies::{ApprovalCardDraft, PendingAuditEvent};

use super::AutopilotError;
use crate::{
    audit::AuditLog,
    playbooks::ClusterBackend,
    policy::{ActionTier, HumanApprovalCard, PolicyGate, ToolDefinition},
    provider::{
        ChatCompletionResponse, ChatMessage, LlmClient, ModelTier, ProviderError, ToolCall,
    },
    scrubber::{ScrubReport, scrub_outbound},
};
use std::sync::Arc;
use strategies::{RunnerHost, UnlockedRunnerHost};

pub(super) struct LlmLoopPlan {
    pub(super) client: Arc<LlmClient>,
    pub(super) backend: Arc<dyn ClusterBackend>,
    pub(super) incident_id: Option<String>,
    pub(super) system_prompt: &'static str,
    pub(super) user_prompt: String,
    pub(super) tools: Vec<ToolDefinition>,
    pub(super) initial_tier: ModelTier,
    pub(super) readonly_only: bool,
    pub(super) maintenance_active: bool,
    pub(super) now_ms: u64,
}

pub(super) struct UnlockedLoopOutcome {
    pub(super) model_used: String,
    pub(super) escalated_to_deep: bool,
    pub(super) steps_taken: usize,
    pub(super) step_cap_reached: bool,
    pub(super) final_text: String,
    pub(super) rejected_forbidden_tools: Vec<String>,
    pub(super) scrub_report: ScrubReport,
    pub(super) pending_audits: Vec<PendingAuditEvent>,
    pub(super) pending_cards: Vec<ApprovalCardDraft>,
}

pub(super) struct LoopRunContext<'a> {
    pub(super) incident_id: Option<Arc<str>>,
    pub(super) evidence_summary: Option<Arc<str>>,
    pub(super) user_prompt: &'a str,
    pub(super) readonly_only: bool,
    pub(super) maintenance_active: bool,
    pub(super) now_ms: u64,
    pub(super) blocked_cards: Vec<HumanApprovalCard>,
    pub(super) rejected_forbidden_tools: Vec<String>,
    pub(super) total_scrub: ScrubReport,
}

/// Phase 2 (unlocked): run the multi-step LLM + read-only tool loop without holding any engine lock.
pub(super) async fn execute_unlocked_llm_loop(
    plan: LlmLoopPlan,
) -> Result<UnlockedLoopOutcome, AutopilotError> {
    run_loop(plan, LlmClient::chat_completion).await
}

async fn run_loop(
    plan: LlmLoopPlan,
    mut complete: impl AsyncFnMut(
        &LlmClient,
        ModelTier,
        &[ChatMessage],
        &[ToolDefinition],
    ) -> Result<(ChatCompletionResponse, ScrubReport), ProviderError>,
) -> Result<UnlockedLoopOutcome, AutopilotError> {
    let LlmLoopPlan {
        client,
        backend,
        incident_id,
        system_prompt,
        user_prompt,
        tools,
        initial_tier,
        readonly_only,
        maintenance_active,
        now_ms,
    } = plan;

    let max_steps = client.config().effective_max_steps();
    let mut tier = initial_tier;
    let mut escalated_to_deep = tier == ModelTier::Deep;
    let mut messages = vec![
        ChatMessage::system(system_prompt),
        ChatMessage::user(user_prompt.as_str()),
    ];
    let mut host = UnlockedRunnerHost::new(backend);
    let mut ctx = LoopRunContext {
        incident_id: incident_id.as_deref().map(Arc::from),
        evidence_summary: None,
        user_prompt: &user_prompt,
        readonly_only,
        maintenance_active,
        now_ms,
        blocked_cards: Vec::new(),
        rejected_forbidden_tools: Vec::new(),
        total_scrub: ScrubReport::default(),
    };
    let mut steps_taken = 0;
    let mut final_text = String::new();
    let mut step_cap_reached = false;

    while steps_taken < max_steps {
        steps_taken += 1;
        let actor = AuditLog::autopilot_actor(tier.model_name(client.config()));

        let (resp, req_scrub) = complete(&client, tier, &messages, &tools).await?;
        ctx.total_scrub.merge(&req_scrub);

        let Some(choice) = resp.choices.into_iter().next() else {
            return Err(AutopilotError::Provider(
                "LLM response contained zero choices".to_owned(),
            ));
        };

        let assistant_msg = choice.message;
        let has_calls = assistant_msg
            .tool_calls
            .as_ref()
            .is_some_and(|c| !c.is_empty());

        if !has_calls {
            let content_ref = assistant_msg.content.as_deref().unwrap_or("");
            if tier == ModelTier::Fast
                && requests_deep_escalation(content_ref)
                && steps_taken < max_steps
            {
                tier = ModelTier::Deep;
                escalated_to_deep = true;
                record_deep_escalation(&mut host, now_ms, &actor);
                messages.push(assistant_msg);
                messages.push(ChatMessage::user(
                    "Escalated to deep RCA model. Provide final root-cause analysis and safe recommendation.",
                ));
                continue;
            }
            final_text = scrub_outbound(content_ref).sanitized;
            break;
        }

        let calls = assistant_msg.tool_calls.clone().unwrap_or_default();
        messages.push(assistant_msg);

        for tc in calls {
            if tc.function.name == "escalate_deep_rca" {
                tier = ModelTier::Deep;
                escalated_to_deep = true;
                record_deep_escalation(&mut host, now_ms, &actor);
                messages.push(ChatMessage::tool_result(
                    tc.id,
                    tc.function.name,
                    r#"{"status":"escalated_to_deep"}"#,
                ));
                continue;
            }
            let result_msg = dispatch_tool_call_on(&mut host, tc, &actor, &mut ctx).await;
            messages.push(result_msg);
        }

        if steps_taken == max_steps {
            step_cap_reached = true;
            let cap_actor = AuditLog::autopilot_actor(tier.model_name(client.config()));
            host.append_audit(
                now_ms,
                &cap_actor,
                ActionTier::Tier0ReadOnly,
                "agent_loop".to_owned(),
                "step_cap_reached",
            );
            let unit = if max_steps == 1 { "step" } else { "steps" };
            final_text = format!("Autopilot stopped at maximum step cap ({max_steps} {unit}).");
        }
    }

    let model_used = tier.model_name(client.config()).to_owned();
    Ok(UnlockedLoopOutcome {
        model_used,
        escalated_to_deep,
        steps_taken,
        step_cap_reached,
        final_text,
        rejected_forbidden_tools: ctx.rejected_forbidden_tools,
        scrub_report: ctx.total_scrub,
        pending_audits: host.pending_audits,
        pending_cards: host.pending_cards,
    })
}

fn record_deep_escalation<H: RunnerHost>(host: &mut H, now_ms: u64, actor: &str) {
    host.append_audit(
        now_ms,
        actor,
        ActionTier::Tier0ReadOnly,
        "escalate_deep_rca".to_owned(),
        "escalated_to_deep",
    );
}

async fn dispatch_tool_call_on<H: RunnerHost + Send>(
    host: &mut H,
    tc: ToolCall,
    actor: &str,
    ctx: &mut LoopRunContext<'_>,
) -> ChatMessage {
    let raw_name = tc.function.name;
    let parsed_args: serde_json::Value = serde_json::from_str(&tc.function.arguments)
        .unwrap_or_else(|_| serde_json::json!({ "raw": tc.function.arguments }));
    let decision = PolicyGate::evaluate(&raw_name, &parsed_args, ctx.maintenance_active);
    let payload = strategies::dispatch_policy_decision(host, decision, actor, ctx).await;
    ChatMessage::tool_result(tc.id, raw_name, payload)
}

#[cfg(test)]
impl super::AutopilotEngine {
    pub(super) async fn dispatch_tool_call(
        &mut self,
        tc: ToolCall,
        actor: &str,
        ctx: &mut LoopRunContext<'_>,
    ) -> ChatMessage {
        dispatch_tool_call_on(self, tc, actor, ctx).await
    }

    pub(crate) async fn dispatch_tool_call_for_test(
        &mut self,
        name: &str,
        args: &serde_json::Value,
    ) -> String {
        let mut ctx = LoopRunContext {
            incident_id: Some(Arc::from("inc-test")),
            user_prompt: "test-prompt",
            evidence_summary: None,
            now_ms: 1_000,
            maintenance_active: false,
            readonly_only: false,
            rejected_forbidden_tools: Vec::new(),
            blocked_cards: Vec::new(),
            total_scrub: ScrubReport::default(),
        };
        let tc = ToolCall {
            id: "tc-test".to_owned(),
            call_type: "function".to_owned(),
            function: crate::provider::ToolCallFunction {
                name: name.to_owned(),
                arguments: args.to_string(),
            },
        };
        dispatch_tool_call_on(self, tc, "autopilot:test", &mut ctx)
            .await
            .content
            .unwrap_or_default()
    }
}

fn requests_deep_escalation(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    lower.contains("escalate_deep_rca")
        || lower.contains("\"needs_deep_rca\":true")
        || lower.contains("\"needs_deep_rca\": true")
}
