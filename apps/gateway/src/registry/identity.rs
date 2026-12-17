//! OCI Registry Role-First JWT / WebIdentity and ECR login-token entry, enforcing
//! `auth::authz::Authorizer` over canonical `arn:gamja:registry:{region}:{ns}:...` ARNs.

use crate::registry::{
    config::RegistryGatewayConfig,
    ecr_auth::{EcrAuth, login_token},
};
use auth::http::{
    front_door::{CsrfOriginGuard, FrontDoorTransport},
    role_session::RoleSessionResolver,
};
use contracts::{authz::Arn, iam_actions::ecr};
use gateway_kit::{
    http::forwarded::resolve_edge_transport, security::SecuritySyncTracker,
    sigv4::GatewaySigV4Error,
};
use http::HeaderMap;
use model::{Error, Result, time::now_ms};
use registry::{Action, Authorizer, ClientPeer, EcrAuthzRequest, EcrGrant};
use std::sync::Arc;

/// Verified public-origin host + edge-pinned transport front door shared by OCI v2 and ECR
/// callers. Forwarded headers are honored only from a verified `PeerRole::Edge` peer.
#[derive(Clone)]
pub(crate) struct FrontDoor {
    host: String,
    origin: CsrfOriginGuard,
    insecure_loopback: bool,
}

impl FrontDoor {
    fn new(config: &RegistryGatewayConfig) -> Result<Self> {
        let origin = config.origin_url()?;
        Ok(Self {
            host: origin[url::Position::BeforeHost..url::Position::AfterPort].to_owned(),
            origin: CsrfOriginGuard::new(origin.as_str())?,
            insecure_loopback: config.origin.allow_insecure_loopback
                && config.base.bind.ip().is_loopback(),
        })
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    /// Validate `Host` against the public origin and admit only an HTTPS client transport
    /// (verified Edge `X-Forwarded-Proto: https` or direct mTLS) or an opted-in loopback fixture.
    pub(crate) fn transport(
        &self,
        peer: &ClientPeer,
        headers: &HeaderMap,
    ) -> Result<FrontDoorTransport> {
        self.origin
            .verify_host(headers)
            .map_err(|_| Error::InvalidArgument("Host does not match public origin".into()))?;
        resolve_edge_transport(Some(peer.ip), peer.principal.as_ref(), headers)
            .require_https_or_loopback(self.insecure_loopback)
            .map_err(|_| {
                Error::InvalidArgument("credentials require a trusted HTTPS transport".into())
            })
    }
}

/// Canonical registry resource ARN (`arn:gamja:registry:{region}:{ns}:repository/{repo}` or
/// `...:catalog`) used for every OCI v2 and ECR `Authorizer` call.
pub(crate) fn registry_arn(region: &str, ns: &str, repository: Option<&str>) -> String {
    match repository {
        Some(repo) => Arn::registry_repo(region, ns, repo).to_gamja_arn(),
        None => Arn::registry_catalog(region, ns).to_gamja_arn(),
    }
}

/// Native `registry:*` action plus the equivalent `ecr:*` actions accepted for callers
/// authenticated by an ECR `GetAuthorizationToken` login token.
fn oci_actions(action: Action) -> (&'static str, &'static [&'static str]) {
    match action {
        Action::Discover => ("registry:Discover", &[ecr::GET_AUTHORIZATION_TOKEN]),
        Action::Catalog => ("registry:Catalog", &[ecr::DESCRIBE_REPOSITORIES]),
        Action::Pull => (
            "registry:Pull",
            &[ecr::BATCH_GET_IMAGE, ecr::GET_DOWNLOAD_URL_FOR_LAYER],
        ),
        Action::Push => ("registry:Push", &[ecr::PUT_IMAGE, ecr::UPLOAD_LAYER_PART]),
        Action::Delete => ("registry:Delete", &[ecr::BATCH_DELETE_IMAGE]),
    }
}

pub struct IdentityAuthorizer {
    roles: RoleSessionResolver<gateway_kit::http::IdVaultStsClient>,
    front_door: FrontDoor,
    region: String,
    ecr: Arc<EcrAuth>,
    sync_tracker: Arc<SecuritySyncTracker>,
}

impl IdentityAuthorizer {
    pub fn new(
        authority: Arc<auth::Authority>,
        config: &RegistryGatewayConfig,
        sync_tracker: Arc<SecuritySyncTracker>,
        vault: gateway_kit::http::IdVaultStsClient,
    ) -> Result<Self> {
        let front_door = FrontDoor::new(config)?;
        let ecr = Arc::new(EcrAuth::new(
            Arc::clone(&authority),
            config.region.clone(),
            front_door.clone(),
            Arc::clone(&sync_tracker),
        ));
        Ok(Self {
            roles: RoleSessionResolver::new(
                authority,
                config.authz.role_claim.clone(),
                "gw-registry",
                vault,
            ),
            front_door,
            region: config.region.clone(),
            ecr,
            sync_tracker,
        })
    }

    /// ECR hook sharing this authorizer's SigV4 verifier and login-token bridge.
    pub(crate) fn ecr_hook(&self) -> Arc<EcrAuth> {
        Arc::clone(&self.ecr)
    }

    async fn authorize_login(
        &self,
        token: &str,
        repository: Option<&str>,
        action: Action,
        transport: FrontDoorTransport,
    ) -> Result<Option<String>> {
        let Some(verified) = self.ecr.verify_login(token, action).await? else {
            return Ok(None);
        };
        let resource = registry_arn(&self.region, verified.namespace(), repository);
        let (native, ecr_actions) = oci_actions(action);
        match self
            .ecr
            .allow_any(&verified, native, ecr_actions, resource, transport)
            .await
        {
            Ok(()) => Ok(Some(verified.principal_name().to_owned())),
            Err(GatewaySigV4Error::Backend(msg)) => Err(Error::OutcomeUnknown(msg.into())),
            Err(_) => Err(Error::Unauthorized),
        }
    }
}

#[async_trait::async_trait]
impl Authorizer for IdentityAuthorizer {
    async fn authorize(
        &self,
        peer: &ClientPeer,
        headers: &HeaderMap,
        repository: Option<&str>,
        action: Action,
    ) -> Result<Option<String>> {
        let transport = self.front_door.transport(peer, headers)?;
        if self.sync_tracker.is_stale_configured(now_ms()) {
            return Ok(None);
        }
        if let Some(token) = login_token(headers) {
            return self
                .authorize_login(&token, repository, action, transport)
                .await;
        }
        let is_write = matches!(action, Action::Push | Action::Delete);
        let Some(session) = self.roles.authenticate(headers, is_write).await? else {
            return Ok(None);
        };
        let sensitive = matches!(action, Action::Delete);
        if sensitive {
            gateway_kit::streaming::verify_role(self.roles.authority(), &session).await?;
        }
        let resource = registry_arn(&self.region, session.principal.namespace(), repository);
        let action_name = oci_actions(action).0;
        let principal = session.principal.clone();
        let authorizer = self.roles.authority().authorizer().clone();
        let source_ip = transport.source_ip;
        let secure_transport = transport.secure_transport;
        let decision = self
            .roles
            .authority()
            .run_authz_blocking(move || {
                let mut req = auth::authz::AuthzRequest::new(action_name, &resource);
                req.source_ip = source_ip;
                req.secure_transport = secure_transport;
                authorizer.authorize_with_freshness(
                    &principal,
                    &req,
                    crate::registry::plane::freshness(sensitive),
                )
            })
            .await?;
        if decision.is_allow() {
            return Ok(Some(session.principal_id.clone()));
        }
        Err(Error::Unauthorized)
    }

    fn challenge(&self, _repository: Option<&str>, _action: Action) -> String {
        "Basic realm=\"Gamja Registry\", charset=\"UTF-8\"".into()
    }

    async fn admit_ecr(&self, peer: &ClientPeer, headers: &HeaderMap) -> Result<bool> {
        self.ecr.admit(peer, headers).await
    }

    async fn authorize_ecr(
        &self,
        peer: &ClientPeer,
        headers: &HeaderMap,
        request: &EcrAuthzRequest<'_>,
    ) -> Result<Option<EcrGrant>> {
        self.ecr.authorize_ecr(peer, headers, request).await
    }
}
