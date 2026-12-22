//! CloudEvents 1.0, webhook target configuration, delivery record, and transactional outbox DTOs.

use crate::{
    secret::{SecretString, mask_secret},
    serde_defaults::default_true,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Canonical CloudEvents specification version emitted and accepted by Gamja.
pub const CLOUD_EVENT_SPEC_VERSION: &str = "1.0";

/// Maximum length of CloudEvents metadata string attributes (`id`, `source`, `type`, `subject`).
pub const MAX_EVENT_FIELD_BYTES: usize = 256;

/// Maximum serialized JSON byte size permitted for a `CloudEvent::data` payload (64 KiB).
pub const MAX_EVENT_DATA_BYTES: usize = 64 * 1024;

/// Maximum number of patterns permitted in a single [`HookEventFilter`].
pub const MAX_HOOK_FILTER_PATTERNS: usize = 64;

/// Maximum dedup window for hook alert suppression (24 hours).
pub const MAX_HOOK_DEDUP_WINDOW_SECS: u64 = 86_400;

/// Maximum outbox replay batch limit.
pub const MAX_OUTBOX_REPLAY_LIMIT: usize = 4096;

/// Canonical hook ID namespace prefix for tenant/user-scoped webhooks.
pub const USER_HOOK_ID_PREFIX: &str = "u.";

/// Canonical user-space event type prefixes permitted on tenant-scoped webhooks.
pub const USER_ALLOWED_EVENT_PREFIXES: &[&str] = &[
    "object.",
    "s3.",
    "file.",
    "files.",
    "table.",
    "registry.",
    "volume.",
    "snapshot.",
];

/// Reserved infrastructure subject prefixes forbidden on tenant-scoped webhooks.
pub const ADMIN_RESERVED_SUBJECT_PREFIXES: &[&str] =
    &["node:", "cluster:", "controller:", "admin:"];

/// Returns `true` when `hook_id` belongs to the tenant/user-scoped hook namespace (`u.*`).
pub fn is_user_scoped_hook_id(hook_id: &str) -> bool {
    hook_id.starts_with(USER_HOOK_ID_PREFIX)
}

/// Deterministic user-scoped hook ID prefix (`u.<16-hex-sha256>.`) bound to `tenant_principal`.
pub fn user_hook_prefix(tenant_principal: &str) -> String {
    let digest = model::crypto::sha256(tenant_principal.as_bytes());
    let tag = model::hex::encode(&digest[..8]);
    format!("{USER_HOOK_ID_PREFIX}{tag}.")
}

/// Construct a validated tenant-scoped hook ID (`u.<16-hex-sha256>.<raw_id>`).
pub fn scope_user_hook_id(tenant_principal: &str, raw_id: &str) -> Result<String> {
    if tenant_principal.is_empty()
        || tenant_principal.len() > MAX_EVENT_FIELD_BYTES
        || tenant_principal.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument("invalid hook tenant_scope".into()));
    }
    crate::validation::validate_identifier(
        raw_id,
        crate::validation::MAX_IDENTIFIER_BYTES,
        "invalid hook identifier",
    )?;
    let scoped = format!("{}{raw_id}", user_hook_prefix(tenant_principal));
    if scoped.len() > 128 {
        return Err(Error::InvalidArgument(
            "hook identifier exceeds 109 chars".into(),
        ));
    }
    Ok(scoped)
}

/// Canonical data-plane CloudEvent `type` strings shared across gateways, Auto-RAG, and webhooks.
pub mod data_plane_events {
    pub const OBJECT_CREATED: &str = "object.created";
    pub const OBJECT_DELETED: &str = "object.deleted";
    pub const FILE_WRITTEN: &str = "file.written";
    pub const FILE_DELETED: &str = "file.deleted";
    pub const TABLE_ITEM_PUT: &str = "table.item.put";
    pub const TABLE_ITEM_DELETED: &str = "table.item.deleted";
    pub const REGISTRY_IMAGE_PUSHED: &str = "registry.image.pushed";
    pub const VOLUME_CREATED: &str = "volume.created";
    pub const SNAPSHOT_CREATED: &str = "snapshot.created";
}

const fn default_specversion() -> String {
    String::new()
}

const fn default_outbox_replay_limit() -> usize {
    128
}

macro_rules! wire_enum {
    ($(#[$meta:meta])* pub enum $name:ident {
        $($(#[$vmeta:meta])* $var:ident => $text:literal,)+
    }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $name {
            $($(#[$vmeta])* #[serde(rename = $text)] $var,)+
        }
        impl $name {
            pub const fn as_str(self) -> &'static str { match self { $(Self::$var => $text,)+ } }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
        }
    };
}

wire_enum! {
    /// Severity level attached to a Gamja control-plane [`CloudEvent`].
    #[derive(PartialOrd, Ord)]
    pub enum EventSeverity {
        #[default] Info => "info",
        Warning => "warning",
        Critical => "critical",
    }
}

/// Canonical CloudEvents 1.0 JSON event envelope for cluster lifecycle, failover, and audit events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudEvent {
    #[serde(default = "default_specversion")]
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub time_ms: u64,
    pub subject: String,
    pub severity: EventSeverity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub data: serde_json::Value,
}

impl CloudEvent {
    /// Construct a validated CloudEvents 1.0 event envelope (`specversion = "1.0"`).
    pub fn new(
        id: impl Into<String>,
        source: impl Into<String>,
        event_type: impl Into<String>,
        time_ms: u64,
        subject: impl Into<String>,
        severity: EventSeverity,
        data: serde_json::Value,
    ) -> Self {
        Self {
            specversion: CLOUD_EVENT_SPEC_VERSION.to_owned(),
            id: id.into(),
            source: source.into(),
            event_type: event_type.into(),
            time_ms,
            subject: subject.into(),
            severity,
            tenant_id: None,
            data,
        }
    }

    /// Attach canonical tenant ownership metadata to this [`CloudEvent`].
    #[must_use]
    pub fn with_tenant_id(mut self, tenant_id: impl Into<String>) -> Self {
        self.tenant_id = Some(tenant_id.into());
        self
    }

    /// Serialize a typed `data` payload into JSON, construct a [`CloudEvent`],
    /// and validate it fail-closed before returning.
    pub fn from_typed<T: Serialize>(
        id: impl Into<String>,
        source: impl Into<String>,
        event_type: impl Into<String>,
        time_ms: u64,
        subject: impl Into<String>,
        severity: EventSeverity,
        data: &T,
    ) -> Result<Self> {
        let value = serde_json::to_value(data).map_err(|_| {
            Error::InvalidArgument("failed to serialize CloudEvent typed data".into())
        })?;
        let event = Self::new(id, source, event_type, time_ms, subject, severity, value);
        event.validate()?;
        Ok(event)
    }

    /// Validate and encode this event into canonical CloudEvents 1.0 JSON string.
    pub fn to_json(&self) -> Result<String> {
        self.validate()?;
        serde_json::to_string(self)
            .map_err(|_| Error::InvalidArgument("failed to encode CloudEvent JSON".into()))
    }

    /// Validate and encode this event into canonical CloudEvents 1.0 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec(self)
            .map_err(|_| Error::InvalidArgument("failed to encode CloudEvent JSON bytes".into()))
    }

    /// Decode and validate a CloudEvents 1.0 JSON byte slice.
    pub fn from_json_bytes(input: &[u8]) -> Result<Self> {
        let event: Self = serde_json::from_slice(input)
            .map_err(|_| Error::InvalidArgument("invalid CloudEvent JSON bytes".into()))?;
        event.validate()?;
        Ok(event)
    }
}

wire_enum! {
    /// Supported webhook delivery target formatting presets.
    pub enum HookTargetPreset {
        #[default] Webhook => "webhook",
        Slack => "slack",
        Discord => "discord",
        Teams => "teams",
        PagerDuty => "pager_duty",
        Opsgenie => "opsgenie",
    }
}

/// Event matching criteria attached to a configured webhook target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookEventFilter {
    #[serde(default)]
    pub event_types: Vec<String>,
    #[serde(default)]
    pub min_severity: EventSeverity,
    #[serde(default)]
    pub subjects: Vec<String>,
    /// Canonical authenticated tenant principal bound to a non-admin user-scoped webhook.
    ///
    /// `None` denotes an admin/cluster-scoped hook. When `Some`, the filter is tenant-scoped:
    /// empty `event_types`, empty `subjects`, or wildcard resource prefixes fail closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_scope: Option<String>,
}

/// Publicly inspectable webhook configuration with secret masked (`secret_masked`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub preset: HookTargetPreset,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_masked: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub dedup_window_secs: u64,
    #[serde(default)]
    pub filter: HookEventFilter,
}

impl fmt::Display for HookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "hook(id={}, name={}, preset={}, enabled={}, secret={})",
            self.id,
            self.name,
            self.preset,
            self.enabled,
            self.secret_masked.as_deref().unwrap_or("<none>")
        )
    }
}

/// Create/update request for registering a webhook target; `Debug` redacts `secret`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookUpsertRequest {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub preset: HookTargetPreset,
    pub url: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::secret::serialize_option_exposed"
    )]
    pub secret: Option<SecretString>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub dedup_window_secs: u64,
    #[serde(default)]
    pub filter: HookEventFilter,
}

impl HookUpsertRequest {
    /// Convert to a public [`HookConfig`] with the secret masked.
    pub fn to_masked_config(&self) -> HookConfig {
        HookConfig {
            id: self.id.clone(),
            name: self.name.clone(),
            preset: self.preset,
            url: self.url.clone(),
            secret_masked: self.secret.as_ref().map(|s| mask_secret(s.expose_secret())),
            enabled: self.enabled,
            dedup_window_secs: self.dedup_window_secs,
            filter: self.filter.clone(),
        }
    }
}

wire_enum! {
    /// Delivery lifecycle state for an individual webhook dispatch.
    pub enum HookDeliveryStatus {
        #[default] Pending => "pending",
        Delivered => "delivered",
        Retrying => "retrying",
        DeadLetter => "dead_letter",
    }
}

/// Per-delivery status record tracked by the hook dispatcher.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookDeliveryRecord {
    pub delivery_id: String,
    pub hook_id: String,
    pub event_id: String,
    pub event_type: String,
    pub status: HookDeliveryStatus,
    pub attempt: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub updated_at_ms: u64,
}

/// Dead-letter queue entry captured after bounded hook delivery retries are exhausted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookDlqEntry<E = CloudEvent> {
    /// Creation revision, preserved across edits.
    pub incarnation: u64,
    pub entry_id: String,
    pub hook_id: String,
    pub event: E,
    pub attempts: u32,
    pub last_error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_http_status: Option<u16>,
    pub failed_at_ms: u64,
}

impl<E> HookDlqEntry<E> {
    /// Preserve failure metadata while replacing the event by its pinned reference
    /// for replication, or resolving that reference for durable DLQ storage.
    pub fn map_event<T>(self, map: impl FnOnce(E) -> T) -> HookDlqEntry<T> {
        HookDlqEntry {
            incarnation: self.incarnation,
            entry_id: self.entry_id,
            hook_id: self.hook_id,
            event: map(self.event),
            attempts: self.attempts,
            last_error: self.last_error,
            last_http_status: self.last_http_status,
            failed_at_ms: self.failed_at_ms,
        }
    }
}

/// Only the event identity is retained in the list index. Replay reads the durable body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookEventSummary {
    pub id: String,
    #[serde(rename = "type")]
    pub event_type: String,
}

impl From<CloudEvent> for HookEventSummary {
    fn from(event: CloudEvent) -> Self {
        Self {
            id: event.id,
            event_type: event.event_type,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HookDlqQuery {
    pub cursor: Option<String>,
    pub hook_prefix: String,
    pub entry_id: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct HookDlqPage {
    pub entries: Vec<HookDlqEntry<HookEventSummary>>,
    pub next_cursor: Option<String>,
}

/// Sequenced transactional outbox record pairing a monotonically increasing sequence with an event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxEventRecord {
    pub seq: u64,
    pub event: CloudEvent,
    pub created_at_ms: u64,
}

/// Bounded request to replay events from the transactional outbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxReplayRequest {
    #[serde(default)]
    pub from_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_seq: Option<u64>,
    /// When set, the replayed records are re-dispatched to this hook. Dispatch is a
    /// leader-only side effect fenced to the current leadership term: a follower
    /// answers with a leader redirect and never reports success without delivery.
    /// When unset, the replay is a read-only listing servable by readable followers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_id: Option<String>,
    #[serde(default = "default_outbox_replay_limit")]
    pub limit: usize,
}

impl Default for OutboxReplayRequest {
    fn default() -> Self {
        Self {
            from_seq: 0,
            to_seq: None,
            hook_id: None,
            limit: default_outbox_replay_limit(),
        }
    }
}

#[cfg(test)]
#[test]
fn event_hook_vocab() {
    use {EventSeverity as S, HookDeliveryStatus as D, HookTargetPreset as P};
    fn ck<T: Copy + fmt::Display + PartialEq + Serialize + for<'a> Deserialize<'a>>(
        rows: &[(T, &str, &str, usize)],
    ) {
        for (i, &(v, c, s, t)) in rows.iter().enumerate() {
            let j = format!("\"{s}\"");
            assert!(t == i && c == s && v.to_string() == s);
            assert_eq!(serde_json::to_string(&v).ok(), Some(j.clone()));
            assert!(serde_json::from_str::<T>(&j).ok() == Some(v));
        }
        for b in r#""","Info","pagerDuty","ops_genie","deadLetter"," warn""#.split(',') {
            assert!(serde_json::from_str::<T>(b).is_err());
        }
    }
    macro_rules! r {
        ($($v:expr => $s:literal),+) => {
            ck(&[$(($v, const { $v.as_str() }, $s, $v as usize)),+]);
        };
    }
    let defs = (S::default(), P::default(), D::default());
    assert!(
        defs == (S::Info, P::Webhook, D::Pending)
            && S::Info < S::Warning
            && S::Warning < S::Critical
    );
    r!(S::Info => "info", S::Warning => "warning", S::Critical => "critical");
    r!(P::Webhook => "webhook", P::Slack => "slack", P::Discord => "discord",
        P::Teams => "teams", P::PagerDuty => "pager_duty", P::Opsgenie => "opsgenie");
    r!(D::Pending => "pending", D::Delivered => "delivered",
        D::Retrying => "retrying", D::DeadLetter => "dead_letter");
}
