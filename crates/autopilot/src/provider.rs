//! OpenRouter 1st-class + OpenAI-compatible/Ollama JSON client with mandatory outbound scrubbing.

use crate::{
    config::{AutopilotConfig, LlmProvider},
    policy::ToolDefinition,
    scrubber::{ScrubReport, scrub_json_value_in_place, scrub_outbound},
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use transport::http_client::{HttpClient, HttpClientConfig, HttpClientError, HttpRequest, TlsMode};

const MAX_PROVIDER_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// 2-tier model routing selector (fast triage -> deep RCA escalation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTier {
    Fast,
    Deep,
}

impl ModelTier {
    pub fn model_name(self, cfg: &AutopilotConfig) -> &str {
        match self {
            Self::Fast => cfg.fast_model.as_str(),
            Self::Deep => cfg.deep_model.as_str(),
        }
    }
}

/// Strategy trait encapsulating provider-specific endpoint and HTTP header decoration.
pub trait ProviderStrategy: Send + Sync {
    fn endpoint(&self, cfg: &AutopilotConfig) -> String {
        format!("{}/chat/completions", cfg.base_url.trim_end_matches('/'))
    }

    fn decorate_request(
        &self,
        req: HttpRequest,
        cfg: &AutopilotConfig,
    ) -> Result<HttpRequest, ProviderError> {
        if let Some(api_key) = &cfg.api_key
            && !api_key.is_empty()
        {
            return Ok(req.bearer_auth(api_key.expose_secret())?);
        }
        Ok(req)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct OpenRouterStrategy;

#[derive(Clone, Copy, Debug, Default)]
struct OpenAiCompatStrategy;

static OPENROUTER_STRATEGY: OpenRouterStrategy = OpenRouterStrategy;
static OPENAI_COMPAT_STRATEGY: OpenAiCompatStrategy = OpenAiCompatStrategy;

impl ProviderStrategy for OpenRouterStrategy {
    fn decorate_request(
        &self,
        mut req: HttpRequest,
        cfg: &AutopilotConfig,
    ) -> Result<HttpRequest, ProviderError> {
        if let Some(api_key) = &cfg.api_key
            && !api_key.is_empty()
        {
            req = req.bearer_auth(api_key.expose_secret())?;
        }
        if let Some(referer) = &cfg.http_referer {
            req = req.header("HTTP-Referer", referer)?;
        }
        if let Some(title) = &cfg.x_title {
            req = req.header("X-Title", title)?;
        }
        Ok(req)
    }
}

impl ProviderStrategy for OpenAiCompatStrategy {}

impl LlmProvider {
    /// Resolve the [`ProviderStrategy`] implementation for this configured provider.
    pub fn strategy(self) -> &'static dyn ProviderStrategy {
        match self {
            Self::OpenRouter => &OPENROUTER_STRATEGY,
            Self::OpenAiCompat => &OPENAI_COMPAT_STRATEGY,
        }
    }
}

/// Chat message matching OpenAI/OpenRouter chat-completions schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ToolCall>>,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: "system".to_owned(),
            content: Some(content.into()),
            name: None,
            tool_call_id: None,
            tool_calls: None,
        }
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".to_owned(),
            content: Some(content.into()),
            name: None,
            tool_call_id: None,
            tool_calls: None,
        }
    }

    pub fn tool_result(
        tool_call_id: impl Into<String>,
        name: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role: "tool".to_owned(),
            content: Some(content.into()),
            name: Some(name.into()),
            tool_call_id: Some(tool_call_id.into()),
            tool_calls: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    #[serde(rename = "type", default = "default_function_type")]
    pub call_type: String,
    pub function: ToolCallFunction,
}

fn default_function_type() -> String {
    "function".to_owned()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallFunction {
    pub name: String,
    pub arguments: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseFormat {
    #[serde(rename = "type")]
    pub format_type: String,
}

impl ResponseFormat {
    pub fn json_object() -> Self {
        Self {
            format_type: "json_object".to_owned(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChatCompletionRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<ToolDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_format: Option<ResponseFormat>,
}

#[derive(Serialize)]
struct BorrowedChatCompletionRequest<'a> {
    model: &'a str,
    messages: &'a [ChatMessage],
    #[serde(skip_serializing_if = "<[ToolDefinition]>::is_empty")]
    tools: &'a [ToolDefinition],
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_choice: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_format: Option<&'a ResponseFormat>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ChatCompletionResponse {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub choices: Vec<ChatChoice>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ChatChoice {
    #[serde(default)]
    pub index: usize,
    pub message: ChatMessage,
    #[serde(default)]
    pub finish_reason: Option<String>,
}

/// Errors returned by [`LlmClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderError {
    Disabled,
    Config(String),
    Http(String),
    Decode(String),
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => f.write_str("autopilot LLM execution is disabled"),
            Self::Config(msg) => write!(f, "autopilot provider config error: {msg}"),
            Self::Http(msg) => write!(f, "autopilot HTTP error: {msg}"),
            Self::Decode(msg) => write!(f, "autopilot decode error: {msg}"),
        }
    }
}

impl std::error::Error for ProviderError {}

/// Single authority for outbound HTTP failures: every transport-level fault
/// is a provider `Http` error carrying the client's `Display` text. Request
/// payload serialization stays an explicit `Decode` at its call site.
impl From<HttpClientError> for ProviderError {
    fn from(err: HttpClientError) -> Self {
        Self::Http(err.to_string())
    }
}

/// OpenRouter / OpenAI-compatible HTTP JSON client using `transport::http_client`.
pub struct LlmClient {
    config: AutopilotConfig,
    http: Option<HttpClient>,
}

impl LlmClient {
    pub fn new(config: AutopilotConfig) -> Result<Self, ProviderError> {
        config.validate().map_err(ProviderError::Config)?;
        let http = if config.is_llm_enabled() {
            let client = HttpClient::new(HttpClientConfig {
                tls: TlsMode::WebPki,
                request_timeout: Duration::from_secs(config.request_timeout_secs),
                max_response_bytes: MAX_PROVIDER_RESPONSE_BYTES,
                ..HttpClientConfig::default()
            })
            .map_err(|e| ProviderError::Http(e.to_string()))?;
            Some(client)
        } else {
            None
        };
        Ok(Self { config, http })
    }

    pub fn config(&self) -> &AutopilotConfig {
        &self.config
    }

    pub fn is_enabled(&self) -> bool {
        self.http.is_some() && self.config.is_llm_enabled()
    }

    /// Execute one chat completion request after scrubbing ALL outbound messages & serialized JSON.
    pub async fn chat_completion(
        &self,
        tier: ModelTier,
        messages: &[ChatMessage],
        tools: &[ToolDefinition],
    ) -> Result<(ChatCompletionResponse, ScrubReport), ProviderError> {
        self.send_completion(tier, messages, tools, None).await
    }

    /// Execute one tier-routed completion request (with optional strict JSON object mode)
    /// after scrubbing ALL outbound messages & serialized JSON.
    pub async fn complete_tier(
        &self,
        tier: ModelTier,
        messages: &[ChatMessage],
        json_mode: bool,
    ) -> Result<(ChatCompletionResponse, ScrubReport), ProviderError> {
        let fmt = json_mode.then(ResponseFormat::json_object);
        self.send_completion(tier, messages, &[], fmt.as_ref())
            .await
    }

    async fn send_completion(
        &self,
        tier: ModelTier,
        messages: &[ChatMessage],
        tools: &[ToolDefinition],
        response_format: Option<&ResponseFormat>,
    ) -> Result<(ChatCompletionResponse, ScrubReport), ProviderError> {
        let Some(http) = &self.http else {
            return Err(ProviderError::Disabled);
        };
        if !self.config.is_llm_enabled() {
            return Err(ProviderError::Disabled);
        }

        let (final_json, total_report) = prepare_completion(
            tier.model_name(&self.config),
            messages,
            tools,
            response_format,
        )?;
        let strategy = self.config.provider.strategy();
        let endpoint = strategy.endpoint(&self.config);
        let req = HttpRequest::post(&endpoint)
            .json(&final_json)
            .map_err(|e| ProviderError::Decode(e.to_string()))?;
        drop(final_json);
        let req = strategy.decorate_request(req, &self.config)?;

        let resp = http.send(req).await?;
        let status = resp.status;
        let body_text = resp.text()?;
        if !status.is_success() {
            let safe_err = scrub_outbound(body_text).sanitized;
            return Err(ProviderError::Http(format!("HTTP {status}: {safe_err}")));
        }
        let parsed: ChatCompletionResponse =
            serde_json::from_str(body_text).map_err(|e| ProviderError::Decode(e.to_string()))?;
        Ok((parsed, total_report))
    }
}

fn prepare_completion(
    model: &str,
    messages: &[ChatMessage],
    tools: &[ToolDefinition],
    response_format: Option<&ResponseFormat>,
) -> Result<(serde_json::Value, ScrubReport), ProviderError> {
    let mut total_report = ScrubReport::default();
    let scrubbed_messages: Vec<ChatMessage> = messages
        .iter()
        .map(|m| scrub_message(m, &mut total_report))
        .collect();

    let req_payload = BorrowedChatCompletionRequest {
        model,
        messages: &scrubbed_messages,
        tools,
        tool_choice: (!tools.is_empty()).then_some("auto"),
        response_format,
    };

    let mut final_json =
        serde_json::to_value(&req_payload).map_err(|e| ProviderError::Decode(e.to_string()))?;
    drop(scrubbed_messages);
    scrub_json_value_in_place(&mut final_json, &mut total_report);

    Ok((final_json, total_report))
}

fn scrub_message(msg: &ChatMessage, report: &mut ScrubReport) -> ChatMessage {
    let content = msg.content.as_deref().map(|c| {
        let out = scrub_outbound(c);
        report.merge(&out.report);
        out.sanitized
    });
    let name = msg.name.as_deref().map(|n| {
        let out = scrub_outbound(n);
        report.merge(&out.report);
        out.sanitized
    });
    let tool_calls = msg.tool_calls.as_ref().map(|calls| {
        calls
            .iter()
            .map(|tc| {
                let args_out = scrub_outbound(&tc.function.arguments);
                report.merge(&args_out.report);
                ToolCall {
                    id: tc.id.clone(),
                    call_type: tc.call_type.clone(),
                    function: ToolCallFunction {
                        name: tc.function.name.clone(),
                        arguments: args_out.sanitized,
                    },
                }
            })
            .collect()
    });
    ChatMessage {
        role: msg.role.clone(),
        content,
        name,
        tool_call_id: msg.tool_call_id.clone(),
        tool_calls,
    }
}
