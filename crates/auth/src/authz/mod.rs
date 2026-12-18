//! Pure role-only IAM authorization engine, store, bounded cache, denial emitter, and bootstrap.

pub mod authorizer;
pub mod bootstrap;
pub mod cache;
mod context;
pub mod denial;
pub mod http;
pub mod pure_eval;
pub mod service_invoke;
pub mod store;
pub mod types;

#[cfg(test)]
mod denial_tests;

pub use authorizer::{ActiveIssuerCheck, Authorizer, CredentialRevokedCheck};
pub use bootstrap::{
    AuthzManifest, BootstrapReport, ManifestNamespace, ManifestPolicy, ManifestResourcePolicy,
    ManifestRole, PolicyDocInput, apply_manifest, bootstrap_from_file,
};
pub use cache::{CachedEffectiveSet, EffectiveCacheKey, EffectiveSetCache};
pub use contracts::authz::parse_json_or_yaml;
pub use denial::{
    AccessDenialPage, AccessDenialStore, DEFAULT_DENIAL_PAGE_LIMIT,
    DENIAL_PRINCIPAL_RATE_LIMIT_PER_SEC, DENIAL_QUEUE_CAPACITY, DenialEmitter, DenialEventSink,
    DenialRecordSink, DenialStoragePort, DenialWriter, DenialWriterMetrics,
    DenialWriterMetricsSnapshot, EnqueueOutcome, ListDenialsQuery, MAX_DENIAL_PAGE_LIMIT,
};
pub use http::ops::resolve_explain_principal;
pub(crate) use http::ops::{build_session_principal, principal_claims};
pub use service_invoke::{
    ServiceInvocationClaims, VerifiedServiceInvocation, has_service_invocation_headers,
    mint_service_principal, sign_service_invocation_headers, verify_service_invocation_headers,
};
pub use store::{
    AUTHZ_EPOCH_KEY, AUTHZ_NS_COUNT_KEY, AuthzStore, decode_authz_epoch, verify_no_legacy_rbac_keys,
};
pub use types::{
    ActorAuthority, AuthzConfig, AuthzRequest, BucketOwnerRecord, BucketOwnerState,
    CapabilityResult, DEFAULT_DENIAL_EVENT_TTL_SECS, DEFAULT_EFFECTIVE_CACHE_BYTES,
    DEFAULT_SECURITY_MAX_STALENESS_SECS, DEFAULT_SESSION_SECS, LazyResourceContext, LazyTagLoader,
    MAX_ATTACHED_POLICIES, MAX_AUTHZ_RECORD_BYTES, MAX_CAPABILITIES_BATCH, MAX_SESSION_SECS,
    MIN_SESSION_SECS, ManagedPolicyRecord, MutateReply, NamespaceCounts, NamespaceRecord,
    PageResult, PolicyRef, ResolvedRoleBundle, ResourcePolicyRecord, RoleRecord,
    UpsertNamespaceInput, UpsertPolicyInput, UpsertResourcePolicyInput, UpsertRoleInput,
    is_shared_root_policy_name,
};
