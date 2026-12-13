#![forbid(unsafe_code)]
//! `gamja-id` domain engine: platform-managed `_gamja.{idp,vault}.*` tables (`Arc<dyn TablePort>`),
//! envelope encryption, fail-closed BLAKE3 audit chain, OIDC 1.0/OAuth 2.1 + verified email,
//! AWS STS, AWS Secrets Manager, AWS KMS, and Dynamic PKI/SSH CA.

pub mod audit;
pub mod authz_bridge;
pub mod crypto;
pub mod http;
pub mod idp;
mod json_fields;
pub mod kms;
pub mod kms_crypto;
mod kms_ops;
pub mod pki_ssh;
pub mod secrets;
mod secrets_ops;
pub mod shamir;
pub mod sts;
mod sts_peer;
mod sts_xml;
pub mod tables;

use ::http::{HeaderMap, Method, Response};
use audit::AuditLog;
use auth::Authority;
use authz_bridge::IamBridge;
use bytes::Bytes;
use crypto::{KeyHierarchy, UnsealProvider};
use gateway_kit::{http::BodyByteBudget, security::SecuritySyncTracker};
use http_body_util::Full;
use idp::{DirectoryService, OidcIdp, verify_email::EmailVerifier};
use kms::KmsService;
use model::Result;
use pki_ssh::PkiSshService;
use secrets::SecretsManager;
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use sts::StsService;
use tables::VaultStore;
use zeroize::Zeroizing;

pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_MAX_INFLIGHT_BODY_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
pub struct IdVaultConfig {
    pub issuer: String,
    pub region: String,
    pub admin_token: Option<Zeroizing<String>>,
    pub allow_loopback_webhooks: bool,
    pub max_http_body_bytes: usize,
    pub max_inflight_body_bytes: usize,
    pub body_read_timeout: Duration,
}

impl Default for IdVaultConfig {
    fn default() -> Self {
        Self {
            issuer: "http://127.0.0.1:8084".to_owned(),
            region: "us-east-1".to_owned(),
            admin_token: None,
            allow_loopback_webhooks: false,
            max_http_body_bytes: DEFAULT_MAX_HTTP_BODY_BYTES,
            max_inflight_body_bytes: DEFAULT_MAX_INFLIGHT_BODY_BYTES,
            body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
        }
    }
}

/// Manual Shamir recovery requires a reachable initialized service while sealed.
/// Auto-unseal replicas instead need their crypto capability before joining the shared Service.
#[derive(Clone, Copy)]
enum ReadinessPolicy {
    ManualUnseal,
    AutoUnseal,
}

impl ReadinessPolicy {
    fn for_provider(provider: &dyn UnsealProvider) -> Self {
        if provider.mode_auto_unseal() {
            Self::AutoUnseal
        } else {
            Self::ManualUnseal
        }
    }

    fn is_ready(self, sealed: bool) -> bool {
        match self {
            Self::ManualUnseal => true,
            Self::AutoUnseal => !sealed,
        }
    }
}

/// A single seal-state observation for both readiness and probe diagnostics.
pub struct ServiceReadiness {
    pub ready: bool,
    pub sealed: bool,
}

/// Complete `id-vault` service wired uniformly over `VaultStore` (`Arc<dyn TablePort>`).
#[derive(Clone)]
pub struct IdVaultService {
    stack_pool: Option<transport::AgentPool>,
    pub store: VaultStore,
    pub authority: Arc<Authority>,
    pub keys: Arc<KeyHierarchy>,
    pub audit: Arc<AuditLog>,
    pub dir: DirectoryService,
    pub iam: Arc<IamBridge>,
    pub email_verifier: Arc<EmailVerifier>,
    pub idp: Arc<OidcIdp>,
    pub sts: Arc<StsService>,
    pub secrets: Arc<SecretsManager>,
    pub kms: Arc<KmsService>,
    pub pki_ssh: Arc<PkiSshService>,
    pub password_guard: Arc<idp::password_guard::PasswordGuard>,
    pub http_body_budget: Arc<BodyByteBudget>,
    pub max_http_body_bytes: usize,
    pub body_read_timeout: Duration,
    pub admin_token: Option<Zeroizing<String>>,
    pub ready_flag: Arc<AtomicBool>,
    readiness_policy: ReadinessPolicy,
}

impl IdVaultService {
    pub fn new(
        store: VaultStore,
        authority: Arc<Authority>,
        unseal: Arc<dyn UnsealProvider>,
        cfg: IdVaultConfig,
        override_mail_sender: Option<Arc<dyn idp::MailSender>>,
    ) -> Arc<Self> {
        Self::new_with_sync_tracker(store, authority, unseal, cfg, override_mail_sender, None)
    }

    pub fn new_with_sync_tracker(
        store: VaultStore,
        authority: Arc<Authority>,
        unseal: Arc<dyn UnsealProvider>,
        cfg: IdVaultConfig,
        override_mail_sender: Option<Arc<dyn idp::MailSender>>,
        sync_tracker: Option<Arc<SecuritySyncTracker>>,
    ) -> Arc<Self> {
        let _ = authority.activate_local_idp_issuer(&cfg.issuer);
        let readiness_policy = ReadinessPolicy::for_provider(unseal.as_ref());
        let keys = Arc::new(KeyHierarchy::new(store.clone(), unseal));
        let audit = Arc::new(AuditLog::new(store.clone()));
        let dir = DirectoryService::new(
            store.clone(),
            Arc::clone(&keys),
            Arc::clone(&authority),
            cfg.issuer.clone(),
        );
        let mut iam_inner = IamBridge::new(Arc::clone(&authority), &cfg.region);
        if let Some(tracker) = sync_tracker {
            iam_inner = iam_inner.with_sync_tracker(tracker);
        }
        let iam = Arc::new(iam_inner);
        let email_verifier = Arc::new(EmailVerifier::new(
            store.clone(),
            dir.clone(),
            Arc::clone(&audit),
            cfg.issuer.clone(),
            override_mail_sender,
        ));
        let mut idp_inner = OidcIdp::new(
            cfg.issuer,
            store.clone(),
            Arc::clone(&keys),
            dir.clone(),
            Arc::clone(&audit),
        );
        idp_inner.allow_loopback_webhooks = cfg.allow_loopback_webhooks;
        let idp = Arc::new(idp_inner);
        let sts = Arc::new(StsService::new(
            Arc::clone(&iam),
            Arc::clone(&idp),
            Arc::clone(&audit),
        ));
        let secrets = Arc::new(SecretsManager::new(
            store.clone(),
            Arc::clone(&keys),
            Arc::clone(&iam),
            Arc::clone(&audit),
            &cfg.region,
        ));
        let kms = Arc::new(KmsService::new(
            store.clone(),
            Arc::clone(&keys),
            Arc::clone(&iam),
            Arc::clone(&audit),
            &cfg.region,
        ));
        let pki_ssh = Arc::new(PkiSshService::new(
            store.clone(),
            Arc::clone(&keys),
            Arc::clone(&iam),
            Arc::clone(&audit),
            &cfg.region,
        ));
        let max_http_body_bytes = cfg.max_http_body_bytes.max(1);
        let budget_limit = cfg.max_inflight_body_bytes.max(max_http_body_bytes);
        let body_read_timeout = if cfg.body_read_timeout.is_zero() {
            DEFAULT_BODY_READ_TIMEOUT
        } else {
            cfg.body_read_timeout
        };
        Arc::new(Self {
            stack_pool: None,
            store,
            authority,
            keys,
            audit,
            dir,
            iam,
            email_verifier,
            idp,
            sts,
            secrets,
            kms,
            pki_ssh,
            password_guard: Arc::new(idp::password_guard::PasswordGuard::default()),
            http_body_budget: Arc::new(BodyByteBudget::new(budget_limit)),
            max_http_body_bytes,
            body_read_timeout,
            admin_token: cfg.admin_token,
            ready_flag: Arc::new(AtomicBool::new(true)),
            readiness_policy,
        })
    }

    /// Bind the enrolled ID Vault peer to the registry extension.
    pub fn with_stack_pool(mut self: Arc<Self>, pool: transport::AgentPool) -> Arc<Self> {
        Arc::make_mut(&mut self).stack_pool = Some(pool);
        self
    }

    /// Shared readiness authority for the in-process dispatcher and daemon probes.
    /// This is admission to the Service, not authorization to use sealed crypto routes.
    pub fn readiness(&self) -> ServiceReadiness {
        let sealed = self.keys.is_sealed();
        ServiceReadiness {
            ready: self.ready_flag.load(Ordering::Acquire)
                && self.readiness_policy.is_ready(sealed),
            sealed,
        }
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready_flag.store(ready, Ordering::Release);
    }

    pub fn bootstrap_auto_unseal(&self) -> Result<crypto::SealStatus> {
        self.keys.try_bootstrap_auto_unseal()
    }

    pub async fn handle_raw(
        &self,
        method: &Method,
        path_and_query: &str,
        headers: &HeaderMap,
        body: Bytes,
        remote_ip: Option<IpAddr>,
    ) -> Response<Full<Bytes>> {
        self.handle_raw_from_peer(method, path_and_query, headers, body, remote_ip, None)
            .await
    }

    /// [`Self::handle_raw`] for a request whose direct peer presented the verified cluster mTLS
    /// identity `principal`; forwarded headers are trusted only from `PeerRole::Edge`.
    pub async fn handle_raw_from_peer(
        &self,
        method: &Method,
        path_and_query: &str,
        headers: &HeaderMap,
        body: Bytes,
        remote_ip: Option<IpAddr>,
        principal: Option<&pki::PeerPrincipal>,
    ) -> Response<Full<Bytes>> {
        let remote =
            gateway_kit::http::forwarded::resolve_edge_transport(remote_ip, principal, headers);
        self.handle_resolved(method, path_and_query, headers, body, remote)
            .await
    }

    pub(crate) async fn handle_resolved(
        &self,
        method: &Method,
        path_and_query: &str,
        headers: &HeaderMap,
        body: Bytes,
        remote: auth::http::front_door::FrontDoorTransport,
    ) -> Response<Full<Bytes>> {
        http::dispatch_raw(self, method, path_and_query, headers, body, remote).await
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_auth_front_door;
#[cfg(test)]
mod tests_cluster;
#[cfg(test)]
mod tests_http_budget;
#[cfg(test)]
mod tests_peer_rpc;
#[cfg(test)]
mod tests_security;
#[cfg(test)]
mod tests_security_round2;
#[cfg(test)]
mod tests_sts_replicas;
#[cfg(test)]
mod tests_verify_email;
