//! Configuration and zeroized credential handling for Gamja Autopilot.

pub use contracts::secret::SecretString;
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};
use url::Url;

/// Default fast triage model for OpenRouter / OpenAI-compatible routing.
pub const DEFAULT_FAST_MODEL: &str = "google/gemini-2.5-flash";

/// Default deep RCA escalation model for OpenRouter / OpenAI-compatible routing.
pub const DEFAULT_DEEP_MODEL: &str = "anthropic/claude-sonnet-4";

/// Hard upper bound on autonomous agent tool-use steps per ticket or operator query.
pub const MAX_AGENT_STEPS: usize = 8;

/// Default incident coalescing window in seconds.
pub const DEFAULT_COALESCE_WINDOW_SECS: u64 = 60;

/// Default OpenRouter API base URL.
pub const DEFAULT_OPENROUTER_BASE_URL: &str = "https://openrouter.ai/api/v1";

/// Default local OpenAI-compatible (Ollama/vLLM) API base URL.
pub const DEFAULT_OPENAI_COMPAT_BASE_URL: &str = "http://127.0.0.1:11434/v1";

/// Default HTTP request timeout in seconds.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Default minimum confidence (`0..=100`) required for Decision AI Tier-2 auto-approval.
pub const DEFAULT_TIER2_MIN_CONFIDENCE: u8 = 85;

/// Default sliding-window hourly cap on Decision AI Tier-2 automatic approvals.
pub const DEFAULT_TIER2_MAX_AUTO_APPROVALS_PER_HOUR: u32 = 12;

/// Environment variable overriding [`AutopilotConfig::tier2_approval_mode`].
pub const ENV_DECISION_AI_TIER2_MODE: &str = "GAMJA_DECISION_AI_TIER2_MODE";

/// Environment variable overriding [`AutopilotConfig::tier2_auto_approve_min_confidence`].
pub const ENV_DECISION_AI_MIN_CONFIDENCE: &str = "GAMJA_DECISION_AI_MIN_CONFIDENCE";

/// Environment variable overriding [`AutopilotConfig::tier2_max_auto_approvals_per_hour`].
pub const ENV_DECISION_AI_HOURLY_CAP: &str = "GAMJA_DECISION_AI_HOURLY_CAP";

/// Supported LLM API providers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProvider {
    #[default]
    OpenRouter,
    OpenAiCompat,
}

/// Decision AI governance mode for Tier-2 high-impact actions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier2ApprovalMode {
    /// Decision AI evaluates the scrubbed [`Tier2EvidenceDossier`](crate::Tier2EvidenceDossier)
    /// and auto-approves/executes when confidence and the hourly circuit breaker allow.
    #[default]
    AutoApprove,
    /// Decision AI attaches a scrubbed [`Tier2AiReview`](crate::Tier2AiReview) to the card,
    /// keeping the card `Pending` for explicit human click.
    Advisory,
    /// Skip Decision AI review for Tier-2 cards and require direct human approval.
    ManualOnly,
}

impl Tier2ApprovalMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AutoApprove => "auto_approve",
            Self::Advisory => "advisory",
            Self::ManualOnly => "manual_only",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto_approve" | "auto-approve" => Some(Self::AutoApprove),
            "advisory" => Some(Self::Advisory),
            "manual_only" | "manual-only" => Some(Self::ManualOnly),
            _ => None,
        }
    }
}

impl fmt::Display for Tier2ApprovalMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Tier2ApprovalMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            format!(
                "invalid tier2_approval_mode '{s}'; expected auto_approve, advisory, or manual_only"
            )
        })
    }
}

const fn default_max_steps() -> usize {
    MAX_AGENT_STEPS
}

const fn default_coalesce_window_secs() -> u64 {
    DEFAULT_COALESCE_WINDOW_SECS
}

const fn default_request_timeout_secs() -> u64 {
    DEFAULT_REQUEST_TIMEOUT_SECS
}

fn default_fast_model() -> String {
    DEFAULT_FAST_MODEL.to_owned()
}

fn default_deep_model() -> String {
    DEFAULT_DEEP_MODEL.to_owned()
}

fn default_base_url() -> String {
    DEFAULT_OPENROUTER_BASE_URL.to_owned()
}

const fn default_tier2_min_confidence() -> u8 {
    DEFAULT_TIER2_MIN_CONFIDENCE
}

const fn default_tier2_max_auto_approvals_per_hour() -> u32 {
    DEFAULT_TIER2_MAX_AUTO_APPROVALS_PER_HOUR
}

/// Configuration for the console-only AI Ops Harness (`crates/autopilot`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutopilotConfig {
    #[serde(default)]
    pub provider: LlmProvider,
    #[serde(default)]
    pub api_key: Option<SecretString>,
    #[serde(default = "default_base_url")]
    pub base_url: String,
    #[serde(default = "default_fast_model")]
    pub fast_model: String,
    #[serde(default = "default_deep_model")]
    pub deep_model: String,
    #[serde(default = "default_max_steps")]
    pub max_steps: usize,
    #[serde(default = "default_coalesce_window_secs")]
    pub coalesce_window_secs: u64,
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default)]
    pub http_referer: Option<String>,
    #[serde(default)]
    pub x_title: Option<String>,
    /// Must be `true` when using `OpenAiCompat` with a key-less local Ollama/vLLM URL.
    #[serde(default)]
    pub allow_keyless_local: bool,
    /// Decision AI governance mode for Tier-2 high-impact actions (`auto_approve` by default).
    #[serde(default)]
    pub tier2_approval_mode: Tier2ApprovalMode,
    /// Minimum Decision AI confidence (`0..=100`) required to auto-approve a Tier-2 action.
    #[serde(default = "default_tier2_min_confidence")]
    pub tier2_auto_approve_min_confidence: u8,
    /// Sliding 3600s cap on Decision AI automatic Tier-2 approvals.
    #[serde(default = "default_tier2_max_auto_approvals_per_hour")]
    pub tier2_max_auto_approvals_per_hour: u32,
}

impl Default for AutopilotConfig {
    fn default() -> Self {
        Self {
            provider: LlmProvider::OpenRouter,
            api_key: None,
            base_url: DEFAULT_OPENROUTER_BASE_URL.to_owned(),
            fast_model: DEFAULT_FAST_MODEL.to_owned(),
            deep_model: DEFAULT_DEEP_MODEL.to_owned(),
            max_steps: MAX_AGENT_STEPS,
            coalesce_window_secs: DEFAULT_COALESCE_WINDOW_SECS,
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            http_referer: Some("https://gamja.local".to_owned()),
            x_title: Some("Gamja Autopilot".to_owned()),
            allow_keyless_local: false,
            tier2_approval_mode: Tier2ApprovalMode::AutoApprove,
            tier2_auto_approve_min_confidence: DEFAULT_TIER2_MIN_CONFIDENCE,
            tier2_max_auto_approvals_per_hour: DEFAULT_TIER2_MAX_AUTO_APPROVALS_PER_HOUR,
        }
    }
}

impl AutopilotConfig {
    /// Apply Decision AI Tier-2 governance env overrides (`GAMJA_DECISION_AI_*`).
    pub fn apply_decision_ai_env(
        &mut self,
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<(), String> {
        if let Some(raw_mode) = get(ENV_DECISION_AI_TIER2_MODE)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
        {
            self.tier2_approval_mode = raw_mode.parse()?;
        }
        if let Some(raw_conf) = get(ENV_DECISION_AI_MIN_CONFIDENCE)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
        {
            let pct: u8 = raw_conf
                .parse()
                .map_err(|_| format!("invalid {ENV_DECISION_AI_MIN_CONFIDENCE}: '{raw_conf}'"))?;
            if pct > 100 {
                return Err(format!(
                    "{ENV_DECISION_AI_MIN_CONFIDENCE} must be in 0..=100, got {pct}"
                ));
            }
            self.tier2_auto_approve_min_confidence = pct;
        }
        if let Some(raw_cap) = get(ENV_DECISION_AI_HOURLY_CAP)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
        {
            self.tier2_max_auto_approvals_per_hour = raw_cap
                .parse()
                .map_err(|_| format!("invalid {ENV_DECISION_AI_HOURLY_CAP}: '{raw_cap}'"))?;
        }
        Ok(())
    }

    /// Apply Decision AI Tier-2 governance overrides from process environment variables.
    pub fn apply_process_decision_ai_env(&mut self) -> Result<(), String> {
        self.apply_decision_ai_env(|k| std::env::var(k).ok())
    }
    /// Returns `true` if `api_key` is present and non-empty, or if `OpenAiCompat` is
    /// explicitly configured with a local loopback URL (Ollama/vLLM) and `allow_keyless_local`.
    pub fn is_llm_enabled(&self) -> bool {
        if self.api_key.as_ref().is_some_and(|k| !k.is_empty()) {
            return true;
        }
        self.provider == LlmProvider::OpenAiCompat
            && self.allow_keyless_local
            && is_explicit_local_url(&self.base_url)
    }

    pub fn effective_max_steps(&self) -> usize {
        self.max_steps.clamp(1, MAX_AGENT_STEPS)
    }

    pub fn validate(&self) -> Result<(), String> {
        let parsed = Url::parse(self.base_url.trim())
            .map_err(|e| format!("invalid autopilot base_url: {e}"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err("autopilot base_url scheme must be http or https".to_owned());
        }
        if parsed.host_str().is_none() {
            return Err("autopilot base_url must include a host".to_owned());
        }
        if self.fast_model.trim().is_empty() {
            return Err("autopilot fast_model must not be empty".to_owned());
        }
        if self.deep_model.trim().is_empty() {
            return Err("autopilot deep_model must not be empty".to_owned());
        }
        if self.max_steps == 0 || self.max_steps > MAX_AGENT_STEPS {
            return Err(format!(
                "autopilot max_steps must be in 1..={MAX_AGENT_STEPS}"
            ));
        }
        if self.coalesce_window_secs == 0 {
            return Err("autopilot coalesce_window_secs must be > 0".to_owned());
        }
        if self.request_timeout_secs == 0 {
            return Err("autopilot request_timeout_secs must be > 0".to_owned());
        }
        if self.allow_keyless_local
            && (self.provider != LlmProvider::OpenAiCompat
                || !is_explicit_local_url(&self.base_url))
        {
            return Err(
                "allow_keyless_local requires OpenAiCompat with a loopback base_url".to_owned(),
            );
        }
        if self.tier2_auto_approve_min_confidence > 100 {
            return Err(
                "autopilot tier2_auto_approve_min_confidence must be in 0..=100".to_owned(),
            );
        }
        Ok(())
    }
}

/// Returns `true` only when `raw_url` parses as HTTP/HTTPS targeting localhost / loopback.
pub fn is_explicit_local_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    matches!(
        parsed.host_str(),
        Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
    )
}
