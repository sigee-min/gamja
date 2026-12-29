#![forbid(unsafe_code)]
//! Preset payload formatters for [`HookTargetPreset`].

use contracts::events::{CloudEvent, EventSeverity, HookTargetPreset};
use model::{Error, Result, text::truncate_utf8};
use serde_json::{Value, json};

/// Format a [`CloudEvent`] into the target preset's JSON payload, applying configured
/// preset routing metadata (e.g., PagerDuty `routing_key` from `event.data` or `secret`).
pub fn format_hook_payload_with_secret(
    preset: HookTargetPreset,
    event: &CloudEvent,
    secret: Option<&str>,
) -> Result<Value> {
    event.validate()?;
    match preset {
        HookTargetPreset::Webhook => serde_json::to_value(event)
            .map_err(|e| Error::invalid_input("failed to serialize CloudEvent", e)),
        HookTargetPreset::Slack => Ok(format_slack(event)),
        HookTargetPreset::Discord => Ok(format_discord(event)),
        HookTargetPreset::Teams => Ok(format_teams(event)),
        HookTargetPreset::PagerDuty => format_pagerduty(event, secret),
        HookTargetPreset::Opsgenie => Ok(format_opsgenie(event)),
    }
}

/// Resolve the PagerDuty Events API v2 `routing_key` from `event.data["routing_key"]` or `secret`.
pub(crate) fn resolve_pagerduty_routing_key<'a>(
    event: &'a CloudEvent,
    secret: Option<&'a str>,
) -> Option<&'a str> {
    event
        .data
        .get("routing_key")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| secret.filter(|s| !s.trim().is_empty()))
}

/// Shared derived envelope fields avoiding duplicated formatting boilerplate across targets.
struct EventEnvelope<'a> {
    event: &'a CloudEvent,
    summary: String,
    data_json: String,
}

impl<'a> EventEnvelope<'a> {
    fn new(event: &'a CloudEvent) -> Self {
        let summary = if event.subject.is_empty() {
            format!("[{}] {}", event.severity, event.event_type)
        } else {
            format!(
                "[{}] {} ({})",
                event.severity, event.event_type, event.subject
            )
        };
        let data_json = serde_json::to_string(&event.data).unwrap_or_else(|_| "{}".to_owned());
        Self {
            event,
            summary,
            data_json,
        }
    }

    fn subject_or(&self, fallback: &'a str) -> &'a str {
        if self.event.subject.is_empty() {
            fallback
        } else {
            &self.event.subject
        }
    }

    fn is_resolve(&self) -> bool {
        if self.event.data.get("resolved").and_then(Value::as_bool) == Some(true) {
            return true;
        }
        self.event.event_type.ends_with(".resolved")
            || self.event.event_type.ends_with(".recovered")
            || self.event.event_type.ends_with(".cleared")
    }
}

fn format_slack(event: &CloudEvent) -> Value {
    let env = EventEnvelope::new(event);
    json!({
        "text": env.summary,
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": format!("Gamja Alert: {}", event.event_type),
                    "emoji": false
                }
            },
            {
                "type": "section",
                "fields": [
                    { "type": "mrkdwn", "text": format!("*Severity:*\n{}", event.severity) },
                    { "type": "mrkdwn", "text": format!("*Subject:*\n{}", event.subject) },
                    { "type": "mrkdwn", "text": format!("*Source:*\n{}", event.source) },
                    { "type": "mrkdwn", "text": format!("*Event ID:*\n{}", event.id) }
                ]
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!("```{}```", env.data_json)
                }
            }
        ]
    })
}

fn format_discord(event: &CloudEvent) -> Value {
    let env = EventEnvelope::new(event);
    json!({
        "content": env.summary,
        "embeds": [
            {
                "title": event.event_type,
                "description": env.data_json,
                "color": discord_color(event.severity),
                "fields": [
                    { "name": "Severity", "value": event.severity.as_str(), "inline": true },
                    { "name": "Subject", "value": env.subject_or("-"), "inline": true },
                    { "name": "Source", "value": event.source, "inline": true }
                ],
                "footer": { "text": format!("gamja event {} @ {}ms", event.id, event.time_ms) }
            }
        ]
    })
}

fn format_teams(event: &CloudEvent) -> Value {
    let env = EventEnvelope::new(event);
    json!({
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": Value::Null,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "size": "Medium",
                            "weight": "Bolder",
                            "text": env.summary
                        },
                        {
                            "type": "FactSet",
                            "facts": [
                                { "title": "Event ID", "value": event.id },
                                { "title": "Severity", "value": event.severity.as_str() },
                                { "title": "Source", "value": event.source },
                                { "title": "Subject", "value": event.subject }
                            ]
                        },
                        {
                            "type": "TextBlock",
                            "wrap": true,
                            "text": env.data_json
                        }
                    ]
                }
            }
        ]
    })
}

fn format_pagerduty(event: &CloudEvent, secret: Option<&str>) -> Result<Value> {
    let env = EventEnvelope::new(event);
    let routing_key = resolve_pagerduty_routing_key(event, secret)
        .ok_or_else(|| Error::InvalidArgument("missing PagerDuty routing key".into()))?;
    let action = if env.is_resolve() {
        "resolve"
    } else {
        "trigger"
    };
    Ok(json!({
        "routing_key": routing_key,
        "event_action": action,
        "dedup_key": derive_dedup_key(event),
        "payload": {
            "summary": env.summary,
            "source": event.source,
            "severity": pagerduty_severity(event.severity),
            "component": event.subject,
            "custom_details": event.data
        }
    }))
}

fn format_opsgenie(event: &CloudEvent) -> Value {
    let env = EventEnvelope::new(event);
    let message = truncate_utf8(&env.summary, 130);
    json!({
        "message": message,
        "alias": derive_dedup_key(event),
        "description": env.data_json,
        "priority": opsgenie_priority(event.severity),
        "source": event.source,
        "tags": ["gamja", event.severity.as_str(), event.event_type],
        "details": {
            "event_id": event.id,
            "event_type": event.event_type,
            "subject": event.subject,
            "time_ms": event.time_ms.to_string()
        }
    })
}

/// Derive a deterministic dedup key so trigger and resolve events correlate cleanly.
pub fn derive_dedup_key(event: &CloudEvent) -> String {
    if let Some(explicit) = event.data.get("dedup_key").and_then(Value::as_str)
        && !explicit.is_empty()
    {
        return explicit.to_owned();
    }
    let base_type = event
        .event_type
        .strip_suffix(".resolved")
        .or_else(|| event.event_type.strip_suffix(".recovered"))
        .or_else(|| event.event_type.strip_suffix(".cleared"))
        .unwrap_or(&event.event_type);
    format!("gamja:{base_type}:{}", event.subject)
}

fn discord_color(severity: EventSeverity) -> u32 {
    match severity {
        EventSeverity::Info => 0x2F80ED,
        EventSeverity::Warning => 0xF2994A,
        EventSeverity::Critical => 0xEB5757,
    }
}

fn pagerduty_severity(severity: EventSeverity) -> &'static str {
    match severity {
        EventSeverity::Info => "info",
        EventSeverity::Warning => "warning",
        EventSeverity::Critical => "critical",
    }
}

fn opsgenie_priority(severity: EventSeverity) -> &'static str {
    match severity {
        EventSeverity::Critical => "P1",
        EventSeverity::Warning => "P3",
        EventSeverity::Info => "P5",
    }
}
