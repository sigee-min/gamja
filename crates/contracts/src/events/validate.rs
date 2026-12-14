//! Fail-closed validation rules for CloudEvents, webhook configs/URLs, and outbox requests.

use super::types::{
    ADMIN_RESERVED_SUBJECT_PREFIXES, CLOUD_EVENT_SPEC_VERSION, CloudEvent, HookConfig,
    HookEventFilter, HookUpsertRequest, MAX_EVENT_DATA_BYTES, MAX_EVENT_FIELD_BYTES,
    MAX_HOOK_DEDUP_WINDOW_SECS, MAX_HOOK_FILTER_PATTERNS, MAX_OUTBOX_REPLAY_LIMIT,
    OutboxEventRecord, OutboxReplayRequest, USER_ALLOWED_EVENT_PREFIXES, is_user_scoped_hook_id,
    user_hook_prefix,
};
use model::{Error, Result};

fn validate_tenant_id_str(tenant: &str, message: &'static str) -> Result<()> {
    if tenant.is_empty()
        || tenant.len() > MAX_EVENT_FIELD_BYTES
        || tenant.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument(message.into()));
    }
    Ok(())
}

/// Returns `true` when `pattern` starts with one of [`USER_ALLOWED_EVENT_PREFIXES`].
pub fn is_user_allowed_event_type(pattern: &str) -> bool {
    USER_ALLOWED_EVENT_PREFIXES
        .iter()
        .any(|prefix| pattern.starts_with(prefix))
}

/// Validate a single subject pattern for a tenant-scoped webhook filter.
///
/// Rejects admin-reserved prefixes (`node:`, `cluster:`, `controller:`, `admin:`),
/// wildcard-only patterns (`*`, `*/*`), and wildcards in the leading resource segment
/// (e.g. `bucket-*`, `bucket-a*/foo`, `*:latest`).
pub fn validate_tenant_subject_pattern(pattern: &str) -> Result<()> {
    if pattern.is_empty()
        || pattern.len() > MAX_EVENT_FIELD_BYTES
        || pattern.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument("invalid hook filter pattern".into()));
    }
    if ADMIN_RESERVED_SUBJECT_PREFIXES
        .iter()
        .any(|prefix| pattern.starts_with(prefix))
    {
        return Err(Error::InvalidArgument(
            "admin-only subject filter rejected for tenant-scoped hook".into(),
        ));
    }
    if let Some((resource, rest)) = pattern.split_once('/') {
        if resource.is_empty() || resource.contains(['*', '?']) || rest.is_empty() {
            return Err(Error::InvalidArgument(
                "tenant-scoped hook subject must specify a concrete resource prefix".into(),
            ));
        }
    } else if let Some((resource, rest)) = pattern.split_once(':') {
        if resource.is_empty() || resource.contains(['*', '?']) || rest.is_empty() {
            return Err(Error::InvalidArgument(
                "tenant-scoped hook subject must specify a concrete resource prefix".into(),
            ));
        }
    } else if pattern.contains(['*', '?']) {
        return Err(Error::InvalidArgument(
            "tenant-scoped hook subject must specify a concrete resource prefix".into(),
        ));
    }
    Ok(())
}

/// Canonical fail-closed validator for a tenant-scoped [`HookEventFilter`].
pub fn validate_tenant_scoped_filter(filter: &HookEventFilter) -> Result<()> {
    validate_filter_patterns(filter)?;
    let Some(tenant) = filter.tenant_scope.as_deref() else {
        return Err(Error::InvalidArgument(
            "tenant-scoped hook filter requires tenant_scope".into(),
        ));
    };
    validate_tenant_id_str(tenant, "invalid hook tenant_scope")?;
    if filter.event_types.is_empty() {
        return Err(Error::InvalidArgument(
            "tenant-scoped hook filter must specify user-space event_types".into(),
        ));
    }
    for pat in &filter.event_types {
        if !is_user_allowed_event_type(pat) {
            return Err(Error::InvalidArgument(
                "admin-only or wildcard event filter rejected for tenant-scoped hook".into(),
            ));
        }
    }
    if filter.subjects.is_empty() {
        return Err(Error::InvalidArgument(
            "tenant-scoped hook filter must specify non-empty subjects".into(),
        ));
    }
    for subj in &filter.subjects {
        validate_tenant_subject_pattern(subj)?;
    }
    Ok(())
}

/// Enforce canonical 1-to-1 alignment between a hook's ID namespace (`u.<tag>.*`)
/// and its [`HookEventFilter::tenant_scope`].
pub fn validate_hook_scope_binding(hook_id: &str, filter: &HookEventFilter) -> Result<()> {
    match filter.tenant_scope.as_deref() {
        Some(tenant) => {
            validate_tenant_scoped_filter(filter)?;
            let expected_prefix = user_hook_prefix(tenant);
            if !hook_id.starts_with(&expected_prefix) {
                return Err(Error::InvalidArgument(
                    "user-scoped hook id does not match filter tenant_scope".into(),
                ));
            }
        }
        None => {
            if is_user_scoped_hook_id(hook_id) {
                return Err(Error::InvalidArgument(
                    "user-scoped hook id requires filter tenant_scope".into(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_filter_patterns(filter: &HookEventFilter) -> Result<()> {
    if filter.event_types.len() > MAX_HOOK_FILTER_PATTERNS
        || filter.subjects.len() > MAX_HOOK_FILTER_PATTERNS
    {
        return Err(Error::InvalidArgument(
            "hook filter exceeds maximum pattern count".into(),
        ));
    }
    for pat in filter.event_types.iter().chain(&filter.subjects) {
        if pat.is_empty() || pat.len() > MAX_EVENT_FIELD_BYTES {
            return Err(Error::InvalidArgument("invalid hook filter pattern".into()));
        }
    }
    Ok(())
}

/// `outbox-{sequence}-{generation}-{hook_id}` with two decimal u64 fields.
pub const MAX_HOOK_DLQ_ENTRY_ID_BYTES: usize = "outbox---".len()
    + 2 * (u64::MAX.ilog10() as usize + 1)
    + crate::validation::MAX_IDENTIFIER_BYTES;

/// Replay accepts both engine-issued and outbox-issued dead-letter identifiers.
pub fn validate_hook_dlq_entry_id(id: &str) -> Result<()> {
    crate::validation::validate_identifier(
        id,
        MAX_HOOK_DLQ_ENTRY_ID_BYTES,
        "invalid hook DLQ entry_id",
    )
}

fn validate_hook_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > crate::validation::MAX_IDENTIFIER_BYTES
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument("invalid hook identifier".into()));
    }
    Ok(())
}

/// Validate a webhook target URL against SSRF vectors (loopback disallowed by default).
pub fn validate_hook_url(url: &str) -> Result<()> {
    validate_hook_url_with_loopback(url, false)
}

/// Validate a webhook target URL against SSRF vectors, permitting loopback only when
/// `allow_loopback` is explicitly enabled for local development or mock tests.
pub fn validate_hook_url_with_loopback(url: &str, allow_loopback: bool) -> Result<()> {
    crate::ssrf::validate_external_url(url, allow_loopback)
}

impl CloudEvent {
    pub fn validate(&self) -> Result<()> {
        if self.specversion != CLOUD_EVENT_SPEC_VERSION {
            return Err(Error::InvalidArgument(
                "CloudEvent specversion must be \"1.0\"".into(),
            ));
        }
        if self.id.is_empty() || self.id.len() > MAX_EVENT_FIELD_BYTES {
            return Err(Error::InvalidArgument("invalid CloudEvent id".into()));
        }
        if self.source.is_empty() || self.source.len() > MAX_EVENT_FIELD_BYTES {
            return Err(Error::InvalidArgument("invalid CloudEvent source".into()));
        }
        if self.event_type.is_empty() || self.event_type.len() > MAX_EVENT_FIELD_BYTES {
            return Err(Error::InvalidArgument("invalid CloudEvent type".into()));
        }
        if self.subject.len() > MAX_EVENT_FIELD_BYTES {
            return Err(Error::InvalidArgument(
                "CloudEvent subject exceeds max len".into(),
            ));
        }
        if let Some(tenant_id) = self.tenant_id.as_deref() {
            validate_tenant_id_str(tenant_id, "invalid CloudEvent tenant_id")?;
        }
        let data_bytes = serde_json::to_vec(&self.data)
            .map_err(|_| Error::InvalidArgument("failed to serialize CloudEvent data".into()))?;
        if data_bytes.len() > MAX_EVENT_DATA_BYTES {
            return Err(Error::InvalidArgument(
                "CloudEvent data exceeds 64 KiB cap".into(),
            ));
        }
        Ok(())
    }
}

impl HookEventFilter {
    pub fn validate(&self) -> Result<()> {
        validate_filter_patterns(self)?;
        if self.tenant_scope.is_some() {
            validate_tenant_scoped_filter(self)?;
        }
        Ok(())
    }
}

impl HookConfig {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_loopback(false)
    }

    pub fn validate_with_loopback(&self, allow_loopback: bool) -> Result<()> {
        validate_hook_id(&self.id)?;
        if self.name.is_empty() || self.name.len() > 128 {
            return Err(Error::InvalidArgument("invalid hook name".into()));
        }
        validate_hook_url_with_loopback(&self.url, allow_loopback)?;
        if self.dedup_window_secs > MAX_HOOK_DEDUP_WINDOW_SECS {
            return Err(Error::InvalidArgument(
                "hook dedup_window_secs exceeds 24h cap".into(),
            ));
        }
        if let Some(masked) = &self.secret_masked
            && masked.len() > 128
        {
            return Err(Error::InvalidArgument(
                "invalid secret_masked length".into(),
            ));
        }
        self.filter.validate()?;
        validate_hook_scope_binding(&self.id, &self.filter)
    }
}

impl HookUpsertRequest {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_loopback(false)
    }

    pub fn validate_with_loopback(&self, allow_loopback: bool) -> Result<()> {
        validate_hook_id(&self.id)?;
        if self.name.is_empty() || self.name.len() > 128 {
            return Err(Error::InvalidArgument("invalid hook name".into()));
        }
        validate_hook_url_with_loopback(&self.url, allow_loopback)?;
        if let Some(secret) = &self.secret
            && (secret.expose_secret().is_empty() || secret.len() > 1024)
        {
            return Err(Error::InvalidArgument("invalid hook secret length".into()));
        }
        if self.dedup_window_secs > MAX_HOOK_DEDUP_WINDOW_SECS {
            return Err(Error::InvalidArgument(
                "hook dedup_window_secs exceeds 24h cap".into(),
            ));
        }
        self.filter.validate()?;
        validate_hook_scope_binding(&self.id, &self.filter)
    }
}

impl OutboxEventRecord {
    pub fn validate(&self) -> Result<()> {
        if self.seq == 0 {
            return Err(Error::InvalidArgument("outbox seq must be >= 1".into()));
        }
        self.event.validate()
    }
}

impl OutboxReplayRequest {
    pub fn validate(&self) -> Result<()> {
        if self.limit == 0 || self.limit > MAX_OUTBOX_REPLAY_LIMIT {
            return Err(Error::InvalidArgument(
                "outbox replay limit must be within 1..=4096".into(),
            ));
        }
        if let Some(to_seq) = self.to_seq
            && to_seq < self.from_seq
        {
            return Err(Error::InvalidArgument(
                "outbox replay to_seq must be >= from_seq".into(),
            ));
        }
        if let Some(hook_id) = &self.hook_id {
            validate_hook_id(hook_id)?;
        }
        Ok(())
    }
}
