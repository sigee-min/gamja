//! Decision AI Tier-2 JSON review schema, prompt builder, parser, and hourly circuit breaker.

use super::dossier::Tier2EvidenceDossier;
use crate::{policy::Tier2Action, provider::ChatMessage, scrubber::scrub_outbound};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Sliding window duration for [`HourlyCircuitBreaker`] (3600 seconds in milliseconds).
pub const CIRCUIT_BREAKER_WINDOW_MS: u64 = 3_600_000;

/// Structured Decision AI verdict returned for a Tier-2 [`HumanApprovalCard`](crate::HumanApprovalCard).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewVerdict {
    Approve,
    Reject,
    EscalateToHuman,
}

impl ReviewVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::EscalateToHuman => "escalate_to_human",
        }
    }
}

impl fmt::Display for ReviewVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Scrubbed Decision AI Tier-2 review attached to [`HumanApprovalCard`](crate::HumanApprovalCard)
/// and [`DecisionPrescription`](crate::DecisionPrescription).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier2AiReview {
    pub decision: ReviewVerdict,
    pub confidence_pct: u8,
    pub reasoning: String,
    pub risk_checks: Vec<String>,
    pub model: String,
    pub actor: String,
    pub evidence_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
}

/// Snapshot of the [`HourlyCircuitBreaker`] sliding window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerStatus {
    pub count: u32,
    pub limit: u32,
    pub remaining: u32,
    pub tripped: bool,
}

/// Only consumption is durable. Each leader applies its configured limit.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalWindow {
    reservations: Vec<(Option<String>, u64)>,
    unknown_since_ms: Option<u64>,
}

impl ApprovalWindow {
    fn live(now_ms: u64) -> impl Fn(u64) -> bool {
        move |ts| now_ms.saturating_sub(ts) < CIRCUIT_BREAKER_WINDOW_MS
    }

    pub(crate) fn unknown(now_ms: u64) -> Self {
        Self {
            reservations: Vec::new(),
            unknown_since_ms: Some(now_ms),
        }
    }
}

/// Sliding 3600s circuit breaker bounding Decision AI automatic Tier-2 approvals per hour.
#[derive(Clone, Debug, Default)]
pub struct HourlyCircuitBreaker {
    limit: u32,
    pub(crate) window: ApprovalWindow,
}

impl HourlyCircuitBreaker {
    pub fn new(limit: u32) -> Self {
        Self {
            limit,
            window: ApprovalWindow::default(),
        }
    }

    pub fn limit(&self) -> u32 {
        self.limit
    }

    /// Prune approval timestamps outside the sliding 3600s window ending at `now_ms`.
    pub fn prune(&mut self, now_ms: u64) {
        // Epoch samples can arrive out of order after a clock correction.
        let live = ApprovalWindow::live(now_ms);
        self.window.reservations.retain(|(_, ts)| live(*ts));
        self.window.unknown_since_ms = self.window.unknown_since_ms.filter(|ts| live(*ts));
    }

    /// Compute non-mutating circuit breaker status.
    pub fn status(&self, now_ms: u64) -> CircuitBreakerStatus {
        let live = ApprovalWindow::live(now_ms);
        let count = if self.window.unknown_since_ms.is_some_and(&live) {
            self.limit
        } else {
            self.window
                .reservations
                .iter()
                .filter(|(_, ts)| live(*ts))
                .count() as u32
        };
        let remaining = self.limit.saturating_sub(count);
        CircuitBreakerStatus {
            count,
            limit: self.limit,
            remaining,
            tripped: count >= self.limit,
        }
    }

    /// Attempt to record one automatic Tier-2 approval at `now_ms`.
    pub fn try_acquire(
        &mut self,
        now_ms: u64,
    ) -> Result<CircuitBreakerStatus, CircuitBreakerStatus> {
        self.reserve(None, now_ms)
    }

    pub(crate) fn reserve(
        &mut self,
        card: Option<&str>,
        now_ms: u64,
    ) -> Result<CircuitBreakerStatus, CircuitBreakerStatus> {
        self.prune(now_ms);
        let current = self.status(now_ms);
        if current.tripped
            || (card.is_some()
                && self
                    .window
                    .reservations
                    .iter()
                    .any(|(id, _)| id.as_deref() == card))
        {
            return Err(current);
        }
        self.window
            .reservations
            .push((card.map(str::to_owned), now_ms));
        Ok(self.status(now_ms))
    }
}

/// Build scrubbed system + user prompts requesting strict JSON [`ReviewVerdict`] output.
pub fn build_tier2_review_messages(
    action: &Tier2Action,
    rule_id: &str,
    rule_title: &str,
    dossier: &Tier2EvidenceDossier,
) -> Vec<ChatMessage> {
    let system_prompt = concat!(
        "You are Gamja Decision AI, an automated Tier-2 operational safety reviewer. ",
        "Analyze the scrubbed Tier2EvidenceDossier and proposed Tier-2 action. ",
        "Respond ONLY with a valid JSON object matching this exact schema: ",
        "{\"decision\": \"approve\" | \"reject\" | \"escalate_to_human\", ",
        "\"confidence_pct\": <integer 0..=100>, ",
        "\"reasoning\": \"<concise technical rationale>\", ",
        "\"risk_checks\": [\"<check 1>\", \"<check 2>\"]}. ",
        "Escalate to human whenever maintenance conflicts exist, quorum/blast-radius risk is ambiguous, or evidence is insufficient."
    );

    let scrubbed_action = scrub_outbound(&format!("{action:?}")).sanitized;
    let scrubbed_rule = scrub_outbound(&format!("{rule_id}: {rule_title}")).sanitized;
    let dossier_json = dossier.to_scrubbed_json();
    let user_prompt = format!(
        "Proposed Tier-2 Action: {action_name}\nAction Details: {scrubbed_action}\nMatched Rule: {scrubbed_rule}\nEvidence Hash: {hash}\nScrubbed Tier2EvidenceDossier JSON:\n{dossier_json}",
        action_name = action.name(),
        hash = dossier.evidence_hash,
    );

    vec![
        ChatMessage::system(system_prompt),
        ChatMessage::user(user_prompt),
    ]
}

#[derive(Debug, Deserialize)]
struct RawReviewPayload {
    decision: ReviewVerdict,
    confidence_pct: serde_json::Value,
    reasoning: String,
    #[serde(default)]
    risk_checks: Vec<String>,
}

/// Parse and scrub a Decision AI JSON review response from OpenRouter / OpenAI-compatible models.
pub fn parse_tier2_review_response(
    raw_content: &str,
    model: &str,
    actor: &str,
    evidence_hash: &str,
) -> Result<Tier2AiReview, String> {
    let json_slice = extract_json_object(raw_content)
        .ok_or_else(|| "Decision AI response did not contain a JSON object".to_owned())?;
    let parsed: RawReviewPayload = serde_json::from_str(json_slice)
        .map_err(|e| format!("invalid Decision AI review JSON: {e}"))?;

    let confidence_pct = parse_confidence_pct(&parsed.confidence_pct)?;
    let reasoning = scrub_outbound(parsed.reasoning.trim()).sanitized;
    if reasoning.is_empty() {
        return Err("Decision AI review reasoning must not be empty".to_owned());
    }
    let risk_checks = parsed
        .risk_checks
        .into_iter()
        .map(|item| scrub_outbound(item.trim()).sanitized)
        .filter(|s| !s.is_empty())
        .collect();

    Ok(Tier2AiReview {
        decision: parsed.decision,
        confidence_pct,
        reasoning,
        risk_checks,
        model: model.to_owned(),
        actor: actor.to_owned(),
        evidence_hash: evidence_hash.to_owned(),
        fallback_reason: None,
    })
}

fn parse_confidence_pct(val: &serde_json::Value) -> Result<u8, String> {
    if let Some(n) = val.as_u64() {
        return u8::try_from(n)
            .ok()
            .filter(|&p| p <= 100)
            .ok_or_else(|| format!("confidence_pct {n} out of bounds 0..=100"));
    }
    Err("confidence_pct must be an integer in 0..=100".to_owned())
}

fn extract_json_object(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        return Some(trimmed);
    }
    let start = trimmed.find('{')?;
    let end = trimmed.rfind('}')?;
    (end >= start).then(|| &trimmed[start..=end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restored_reservations_expire_individually_even_after_clock_rollback() {
        let mut breaker = HourlyCircuitBreaker::new(2);
        breaker.reserve(Some("card-1"), 200).unwrap();
        assert!(breaker.reserve(Some("card-1"), 200).is_err());
        breaker.reserve(Some("card-2"), 100).unwrap();
        let encoded = serde_json::to_vec(&breaker.window).unwrap();
        let mut restored = HourlyCircuitBreaker::new(2);
        restored.window = serde_json::from_slice(&encoded).unwrap();
        assert!(restored.status(0).tripped);
        let expiry = 100 + CIRCUIT_BREAKER_WINDOW_MS;
        assert!(restored.reserve(Some("card-3"), expiry - 1).is_err());
        assert!(restored.reserve(Some("card-3"), expiry).unwrap().tripped);
        assert_eq!(restored.window.reservations.len(), 2);
        assert_eq!(restored.status(expiry + 100).remaining, 1);
        restored.prune(expiry + CIRCUIT_BREAKER_WINDOW_MS);
        assert_eq!(restored.window, ApprovalWindow::default());
    }

    #[test]
    fn hourly_circuit_breaker_sliding_window_enforces_limit_and_expires() {
        let mut breaker = HourlyCircuitBreaker::new(2);
        let t0 = 10_000_000;
        let s1 = breaker.try_acquire(t0).unwrap();
        assert_eq!(s1.count, 1);
        assert_eq!(s1.remaining, 1);
        assert!(!s1.tripped);

        let s2 = breaker.try_acquire(t0 + 60_000).unwrap();
        assert_eq!(s2.count, 2);
        assert_eq!(s2.remaining, 0);
        assert!(s2.tripped);

        let err = breaker.try_acquire(t0 + 120_000).unwrap_err();
        assert!(err.tripped);
        assert_eq!(err.count, 2);

        // Once t0 falls outside the 3600s window, one slot opens again.
        let s3 = breaker.try_acquire(t0 + CIRCUIT_BREAKER_WINDOW_MS).unwrap();
        assert_eq!(s3.count, 2);
        assert!(s3.tripped);
    }

    #[test]
    fn parse_review_handles_fences_scrubs_and_rejects_bad_confidence() {
        let fenced = "```json\n{\"decision\":\"approve\",\"confidence_pct\":94,\"reasoning\":\"Quorum safe; token=secret123\",\"risk_checks\":[\"quorum_ok\"]}\n```";
        let review = parse_tier2_review_response(
            fenced,
            "anthropic/claude-sonnet-4",
            "decision-ai:openrouter:anthropic/claude-sonnet-4",
            "deadbeef",
        )
        .unwrap();
        assert_eq!(review.decision, ReviewVerdict::Approve);
        assert_eq!(review.confidence_pct, 94);
        assert!(!review.reasoning.contains("secret123"));
        assert_eq!(review.risk_checks, vec!["quorum_ok"]);

        assert!(
            parse_tier2_review_response(
                r#"{"decision":"approve","confidence_pct":150,"reasoning":"bad"}"#,
                "m",
                "a",
                "h",
            )
            .is_err()
        );
    }

    #[test]
    fn tier2_ai_review_requires_risk_checks_while_raw_parser_allows_omission() {
        let empty = Tier2AiReview {
            decision: ReviewVerdict::EscalateToHuman,
            confidence_pct: 60,
            reasoning: "insufficient quorum evidence".into(),
            risk_checks: Vec::new(),
            model: "anthropic/claude-sonnet-4".into(),
            actor: "decision-ai:openrouter:anthropic/claude-sonnet-4".into(),
            evidence_hash: "deadbeef".into(),
            fallback_reason: None,
        };
        let populated = Tier2AiReview {
            risk_checks: vec!["quorum_ok".into(), "no_maintenance".into()],
            fallback_reason: Some("rate_limited".into()),
            ..empty.clone()
        };
        for review in [empty.clone(), populated] {
            let encoded = serde_json::to_value(&review).unwrap();
            let decoded: Tier2AiReview = serde_json::from_value(encoded).unwrap();
            assert_eq!(decoded, review);
        }

        let review_json = serde_json::to_value(&empty).unwrap();
        assert!(review_json.get("fallback_reason").is_none());
        let mut omitted = review_json.clone();
        assert!(
            omitted
                .as_object_mut()
                .unwrap()
                .remove("risk_checks")
                .is_some()
        );
        assert!(serde_json::from_value::<Tier2AiReview>(omitted).is_err());

        let mut null_checks = review_json;
        null_checks["risk_checks"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<Tier2AiReview>(null_checks).is_err());

        // Separate LLM response parser at RawReviewPayload still accepts omitted risk_checks.
        let parsed = parse_tier2_review_response(
            r#"{"decision":"approve","confidence_pct":90,"reasoning":"quorum healthy"}"#,
            "m",
            "a",
            "h",
        )
        .unwrap();
        assert!(parsed.risk_checks.is_empty());
    }
}
