//! Deterministic outbound secret & PII scrubber (`[REDACTED:<KIND>]`) for LLM payloads.

mod patterns;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Categories of secrets or PII scrubbed before any payload leaves to an LLM endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RedactionKind {
    PemPrivateKey,
    UrlUserinfo,
    BearerToken,
    Jwt,
    ApiKey,
    GithubToken,
    AwsKey,
    Secret,
    Email,
    Ssn,
    CreditCard,
}

impl RedactionKind {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::PemPrivateKey => "[REDACTED:PEM_PRIVATE_KEY]",
            Self::UrlUserinfo => "[REDACTED:URL_USERINFO]",
            Self::BearerToken => "[REDACTED:BEARER_TOKEN]",
            Self::Jwt => "[REDACTED:JWT]",
            Self::ApiKey => "[REDACTED:API_KEY]",
            Self::GithubToken => "[REDACTED:GITHUB_TOKEN]",
            Self::AwsKey => "[REDACTED:AWS_KEY]",
            Self::Secret => "[REDACTED:SECRET]",
            Self::Email => "[REDACTED:EMAIL]",
            Self::Ssn => "[REDACTED:SSN]",
            Self::CreditCard => "[REDACTED:CREDIT_CARD]",
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::PemPrivateKey => "PEM_PRIVATE_KEY",
            Self::UrlUserinfo => "URL_USERINFO",
            Self::BearerToken => "BEARER_TOKEN",
            Self::Jwt => "JWT",
            Self::ApiKey => "API_KEY",
            Self::GithubToken => "GITHUB_TOKEN",
            Self::AwsKey => "AWS_KEY",
            Self::Secret => "SECRET",
            Self::Email => "EMAIL",
            Self::Ssn => "SSN",
            Self::CreditCard => "CREDIT_CARD",
        }
    }
}

/// Summary of redactions applied to an outbound diagnostic or prompt payload.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubReport {
    pub total_redactions: usize,
    pub counts_by_kind: BTreeMap<String, usize>,
}

impl ScrubReport {
    pub fn record(&mut self, kind: RedactionKind, count: usize) {
        if count == 0 {
            return;
        }
        self.total_redactions += count;
        *self
            .counts_by_kind
            .entry(kind.name().to_owned())
            .or_insert(0) += count;
    }

    pub fn merge(&mut self, other: &Self) {
        self.total_redactions += other.total_redactions;
        for (k, v) in &other.counts_by_kind {
            *self.counts_by_kind.entry(k.clone()).or_insert(0) += *v;
        }
    }

    pub fn had_redactions(&self) -> bool {
        self.total_redactions > 0
    }
}

/// Result of running [`scrub_outbound`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubOutcome {
    pub sanitized: String,
    pub report: ScrubReport,
}

/// Deterministically redact credentials, tokens, keys, URL userinfo, JWTs, and PII
/// into `[REDACTED:<KIND>]` placeholders before any payload can leave to an LLM client.
pub fn scrub_outbound(input: &str) -> ScrubOutcome {
    let mut report = ScrubReport::default();
    let mut text = patterns::redact_pem_private_keys(input, &mut report);
    text = patterns::redact_url_userinfo(&text, &mut report);
    text = patterns::redact_bearer_tokens(&text, &mut report);
    text = patterns::redact_jwts(&text, &mut report);
    text = patterns::redact_prefixed_keys(&text, &mut report);
    text = patterns::redact_kv_secrets(&text, &mut report);
    text = patterns::redact_emails(&text, &mut report);
    text = patterns::redact_ssns(&text, &mut report);
    text = patterns::redact_credit_cards(&text, &mut report);
    ScrubOutcome {
        sanitized: text,
        report,
    }
}

/// Recursively scrub all string values inside a JSON value.
pub fn scrub_json_value(value: &serde_json::Value) -> (serde_json::Value, ScrubReport) {
    let mut report = ScrubReport::default();
    let mut scrubbed = value.clone();
    scrub_json_value_in_place(&mut scrubbed, &mut report);
    (scrubbed, report)
}

/// Scrub an owned payload into the caller's cumulative report.
pub(crate) fn scrub_json_value_in_place(value: &mut serde_json::Value, report: &mut ScrubReport) {
    scrub_json_inner(value, report, false);
}

fn scrub_json_inner(value: &mut serde_json::Value, report: &mut ScrubReport, sensitive: bool) {
    use serde_json::Value;
    match value {
        Value::String(s) if sensitive => {
            if !s.is_empty() && !s.starts_with("[REDACTED:") {
                report.record(RedactionKind::Secret, 1);
                *s = RedactionKind::Secret.tag().to_owned();
            }
        }
        Value::String(s) => {
            let outcome = scrub_outbound(s);
            report.merge(&outcome.report);
            if outcome.report.had_redactions() {
                *s = outcome.sanitized;
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_json_inner(item, report, sensitive);
            }
        }
        Value::Object(map) => {
            let mut renamed = Vec::new();
            for (index, (key, item)) in map.iter_mut().enumerate() {
                let outcome = scrub_outbound(key);
                report.merge(&outcome.report);
                if outcome.report.had_redactions() {
                    renamed.push((index, outcome.sanitized));
                }
                scrub_json_inner(item, report, is_sensitive_json_key(key));
            }
            // Replay only maps with changed keys in original order so the last collision wins.
            if !renamed.is_empty() {
                let mut names = renamed.into_iter().peekable();
                for (index, (key, item)) in std::mem::take(map).into_iter().enumerate() {
                    let name = names
                        .next_if(|(i, _)| *i == index)
                        .map_or(key, |(_, name)| name);
                    map.insert(name, item);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn is_sensitive_json_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "secret"
            | "token"
            | "api_key"
            | "apikey"
            | "authorization"
            | "private_key"
            | "access_key"
            | "secret_key"
            | "client_secret"
            | "bearer_token"
    )
}
