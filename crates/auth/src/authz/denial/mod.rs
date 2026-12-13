//! Rate-limited `io.gamja.authz.denied` `CloudEvent` emission and bounded persistent
//! `_gamja.auth.denials` access-denial store/writer.

pub mod store;
pub mod writer;

pub use store::{
    AccessDenialPage, AccessDenialStore, DEFAULT_DENIAL_PAGE_LIMIT, DenialStoragePort,
    ListDenialsQuery, MAX_DENIAL_PAGE_LIMIT,
};
pub use writer::{
    DENIAL_PRINCIPAL_RATE_LIMIT_PER_SEC, DENIAL_QUEUE_CAPACITY, DenialWriter, DenialWriterMetrics,
    DenialWriterMetricsSnapshot, EnqueueOutcome,
};

use super::types::AuthzRequest;
use contracts::{
    RequestId,
    authz::{DenyKind, DenyReason, EvalTrace, Principal, canonical_service},
    events::{CloudEvent, EventSeverity},
    table::denial::AccessDenialRecord,
};
use model::{
    cache::ShardedTtlClockCache,
    time::{Clock, SystemClock},
};
use serde::Serialize;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

const DENIAL_EVENT_TYPE: &str = "io.gamja.authz.denied";
const DENIAL_EVENT_SOURCE: &str = "gamja-auth";
const DENIAL_CACHE_CAPACITY: usize = 4_096;

/// Callback sink receiving rate-limited `io.gamja.authz.denied` [`CloudEvent`]s.
pub type DenialEventSink = Arc<dyn Fn(CloudEvent) + Send + Sync>;

/// Infallible non-blocking sink receiving structured [`AccessDenialRecord`] entries from `Authorizer`.
pub trait DenialRecordSink: Send + Sync {
    fn record(&self, principal_arn: &str, build: &mut dyn FnMut() -> AccessDenialRecord);
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DenialRateKey {
    principal_arn: String,
    action: String,
    reason: DenyKind,
}

#[derive(Clone, Debug, Serialize)]
struct AuthzDeniedData<'a> {
    principal_arn: &'a str,
    namespace: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    role_name: Option<&'a str>,
    auth_method: &'static str,
    action: &'a str,
    resource: &'a str,
    reason: DenyKind,
}

/// Rate-limited emitter for `io.gamja.authz.denied` audit CloudEvents and optional persistent
/// structured denial records (via [`DenialRecordSink`]).
pub struct DenialEmitter {
    limiter: ShardedTtlClockCache<DenialRateKey, ()>,
    sink: Option<DenialEventSink>,
    record_sink: Option<Arc<dyn DenialRecordSink>>,
    clock: Arc<dyn Clock>,
    seq: AtomicU64,
}

impl DenialEmitter {
    pub fn new(ttl: Duration, sink: Option<DenialEventSink>) -> Self {
        Self::with_clock(ttl, sink, Arc::new(SystemClock))
    }

    pub fn with_clock(ttl: Duration, sink: Option<DenialEventSink>, clock: Arc<dyn Clock>) -> Self {
        Self {
            limiter: ShardedTtlClockCache::new(DENIAL_CACHE_CAPACITY, ttl),
            sink,
            record_sink: None,
            clock,
            seq: AtomicU64::new(1),
        }
    }

    /// Attach a non-blocking structured [`DenialRecordSink`] (e.g., [`DenialWriter`]).
    pub fn with_record_sink(mut self, record_sink: Arc<dyn DenialRecordSink>) -> Self {
        self.record_sink = Some(record_sink);
        self
    }

    pub fn record_sink(&self) -> Option<&Arc<dyn DenialRecordSink>> {
        self.record_sink.as_ref()
    }

    /// Emit a rate-limited, trace-redacted `io.gamja.authz.denied` CloudEvent to the event sink.
    pub fn emit(&self, principal: &Principal, action: &str, resource: &str, reason: &DenyReason) {
        let Some(ref sink) = self.sink else {
            return;
        };
        let key = DenialRateKey {
            principal_arn: principal.arn().to_owned(),
            action: action.to_owned(),
            reason: reason.kind,
        };
        if !self.limiter.insert_if_absent(key, ()) {
            return;
        }
        let now_ms = self.clock.now_ms();
        let seq = self.seq.fetch_add(1, Ordering::AcqRel);
        let severity = match reason.kind {
            DenyKind::Quarantine | DenyKind::Staleness => EventSeverity::Critical,
            _ => EventSeverity::Warning,
        };
        let data = AuthzDeniedData {
            principal_arn: principal.arn(),
            namespace: principal.namespace(),
            role_name: principal.role_name(),
            auth_method: principal.auth_method().as_str(),
            action,
            resource,
            reason: reason.kind,
        };
        let event_id = format!("authz-deny-{now_ms}-{seq}");
        if let Ok(event) = CloudEvent::from_typed(
            event_id,
            DENIAL_EVENT_SOURCE,
            DENIAL_EVENT_TYPE,
            now_ms,
            principal.arn(),
            severity,
            &data,
        ) {
            sink(event);
        }
    }

    /// Single authorization-deny telemetry hook invoked by `Authorizer::authorize_with_freshness`.
    ///
    /// Emits the redacted CloudEvent (if configured) and, when a [`DenialRecordSink`] is attached,
    /// defers trace construction and [`AccessDenialRecord`] assembly until after sink admission so
    /// rejected denials perform no trace or record allocation and admitted traces move directly
    /// into the sink without cloning. Never blocks or fails.
    pub fn record_denial(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
        deny_reason: DenyKind,
        at_ms: u64,
        mut build_trace: impl FnMut() -> EvalTrace,
    ) {
        self.emit(
            principal,
            req.action,
            req.resource,
            &DenyReason::new(deny_reason),
        );
        if let Some(ref record_sink) = self.record_sink {
            record_sink.record(principal.arn(), &mut || {
                let trace = build_trace();
                record_from_deny(principal, req, deny_reason, trace, at_ms)
            });
        }
    }

    #[cfg(test)]
    pub(crate) fn limiter_len(&self) -> usize {
        self.limiter.len()
    }

    #[cfg(test)]
    pub(crate) fn clear_limiter(&self) {
        self.limiter.clear();
    }
}

/// Bundled access-denial store and bounded async writer owned by [`crate::Authority`].
pub(crate) struct AuthorityDenials {
    pub(crate) store: Arc<AccessDenialStore>,
    pub(crate) writer: Arc<DenialWriter>,
}

impl AuthorityDenials {
    /// Assemble the default authority access-denial store, bounded async writer, and emitter.
    pub(crate) fn assemble(
        tables: contracts::table::PlatformTableClient,
        event_sink: Option<DenialEventSink>,
        record_sink_override: Option<Arc<dyn DenialRecordSink>>,
    ) -> (Self, Arc<DenialEmitter>) {
        let store = Arc::new(AccessDenialStore::new(tables));
        let writer = Arc::new(DenialWriter::spawn(store.clone()));
        let record_sink: Arc<dyn DenialRecordSink> =
            record_sink_override.unwrap_or_else(|| writer.clone());
        let emitter = Arc::new(
            DenialEmitter::new(
                Duration::from_secs(super::types::DEFAULT_DENIAL_EVENT_TTL_SECS),
                event_sink,
            )
            .with_record_sink(record_sink),
        );
        (Self { store, writer }, emitter)
    }
}

impl crate::Authority {
    /// Return the persistent `_gamja.auth.denials` [`AccessDenialStore`].
    pub fn denial_store(&self) -> &Arc<AccessDenialStore> {
        &self.denials.store
    }

    /// Return the bounded async [`DenialWriter`].
    pub fn denial_writer(&self) -> &Arc<DenialWriter> {
        &self.denials.writer
    }

    /// Render Prometheus metrics for the access-denial writer (`authz_denials_dropped_total`, etc.).
    pub fn render_denial_metrics(&self) -> String {
        self.denials.writer.metrics().render_prometheus()
    }
}

/// Construct a denial record from an evaluated authorization denial, taking ownership of the
/// [`EvalTrace`] without cloning.
fn record_from_deny(
    principal: &Principal,
    req: &AuthzRequest<'_>,
    deny_reason: DenyKind,
    trace: EvalTrace,
    at_ms: u64,
) -> AccessDenialRecord {
    let request_id = req
        .request_id
        .or_else(|| {
            model::log::current_request_id().and_then(|id| RequestId::parse_strict(&id).ok())
        })
        .or_else(|| RequestId::try_new().ok())
        .map(|id| id.to_string())
        .unwrap_or_else(|| format!("req-{at_ms}"));
    let service = req
        .action
        .split_once(':')
        .map(|(svc, _)| canonical_service(svc).to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    let truncated = trace.truncated;
    AccessDenialRecord {
        account: principal.namespace().to_owned(),
        request_id,
        at_ms,
        principal_arn: principal.arn().to_owned(),
        owner_id: denial_owner_id(principal),
        action: req.action.to_owned(),
        resource: req.resource.to_owned(),
        service,
        deny_reason,
        trace,
        truncated,
        source_ip: req.source_ip.map(|ip| ip.to_string()),
        context: Some(contracts::table::denial::DenialContext {
            secure_transport: req.secure_transport,
            s3_prefix: req.s3_prefix.map(str::to_owned),
            s3_delimiter: req.s3_delimiter.map(str::to_owned),
            session_policy: req.session_policy_json.is_some(),
            resource_policy: req.resource_policy_json.is_some(),
            resource_tags: !req.resource_tags.is_empty() || !req.existing_object_tags.is_empty(),
            incomplete: req.source_arn.is_some()
                || req.source_account.is_some()
                || req.passed_to_service.is_some()
                || !req.request_tags.is_empty()
                || req.s3_max_keys.is_some()
                || !req.leading_keys.is_empty()
                || req.inline_policy_json.is_some()
                || req.allow_console_admin.is_some()
                || req.email_verified.is_some(),
        }),
        ttl: AccessDenialRecord::ttl_for_at_ms(at_ms),
    }
}

/// Use authenticated issuer and subject across session and credential types. Keys without
/// a federated identity only match the exact credential, and anonymous denials have no owner.
pub(crate) fn denial_owner_id(principal: &Principal) -> Option<String> {
    if !principal.is_authenticated() {
        return None;
    }
    let identity = match (principal.issuer(), principal.sub()) {
        (Some(issuer), Some(sub)) => ("subject", issuer, sub),
        _ => ("access_key", "", principal.access_key_id()?),
    };
    // Length framing keeps distinct issuer/subject tuples distinct even with delimiters in claims.
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(b"gamja-denial-owner-v1\0");
    digest.update(identity.0.as_bytes());
    digest.update(&(identity.1.len() as u64).to_be_bytes());
    digest.update(identity.1.as_bytes());
    digest.update(identity.2.as_bytes());
    Some(model::hex::encode(digest.finish().as_ref()))
}
