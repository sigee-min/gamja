//! Internal cluster-mTLS `id-vault` (`gamja-id`) peer RPC contract.
//!
//! One declarative route-role table ([`IdVaultRpc`]), one pre-body `PEER_POLICIES`
//! authorization gate ([`authorize`]), typed JSON wire DTOs, and one server-side dispatcher
//! ([`dispatch`]) drive every id-vault peer RPC. These routes are internal transport routes,
//! never the public SigV4/OIDC AWS Query XML endpoints.
//!
//! Extension point: a new id-vault peer RPC
//! adds one [`IdVaultRpc`] variant (path + admitted roles, checked exhaustively at compile
//! time), its `peer:RpcInvoke` grant in `PEER_POLICIES`, one wire DTO pair, and one
//! [`IdVaultRpcHandler`] method. Authorization is never per-method: [`authorize`] is the only
//! way to obtain the [`AuthorizedIdVaultRpc`] token that [`dispatch`] requires.

mod server;
mod wire;

pub use server::{IdVaultRpcHandler, dispatch};
pub use wire::{
    AssumeRoleAsServiceRequest, AssumeRoleWithWebIdentityRequest, ImportAutoRagSecretRequest,
    ImportedAutoRagSecret, ResolveServiceSecretRequest, ResolvedServiceSecret,
    RevokeStsCredentialRequest, Service, ServiceStsCredentials,
};

use contracts::authz::{BEDROCK_SERVICE_PRINCIPAL, LAMBDA_SERVICE_PRINCIPAL};
use model::{Error, Result};
use pki::{PeerPrincipal, PeerRole};

/// Path prefix owned exclusively by the id-vault peer RPC router.
pub const PATH_PREFIX: &str = "/v1/internal/id-vault/";
pub const PATH_STS_ASSUME_ROLE_AS_SERVICE: &str =
    "/v1/internal/id-vault/sts/assume-role-as-service";
pub const PATH_WEB_IDENTITY: &str = "/v1/internal/id-vault/sts/assume-role-with-web-identity";
pub const PATH_STS_REVOKE_CREDENTIAL: &str = "/v1/internal/id-vault/sts/revoke-credential";
pub const PATH_RESOLVE_SERVICE_SECRET: &str =
    "/v1/internal/id-vault/auto-rag/resolve-service-secret";
pub const PATH_IMPORT_AUTO_RAG_SECRET: &str = "/v1/internal/id-vault/auto-rag/import-secret";

/// Upper bound for one peer RPC request body.
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// Upper bound for one peer RPC response body.
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024;

const ROLES_GATEWAY_FUNCTION: &[PeerRole] = &[PeerRole::GatewayFunction];
const ROLES_AGENT: &[PeerRole] = &[PeerRole::Agent];

/// Exhaustive id-vault peer RPC route-role table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdVaultRpc {
    /// Mint an execution-role STS session on behalf of a service principal.
    AssumeRoleAsService,
    /// Revoke an STS session minted by [`Self::AssumeRoleAsService`].
    RevokeStsCredential,
    /// Resolve one secret under the Auto-RAG execution role, without minting credentials.
    ResolveServiceSecret,
    /// One-way migration of a legacy Auto-RAG embedding key.
    ImportAutoRagSecret,
    AssumeRoleWithWebIdentity,
}

/// Required mint port for gateways accepting web-identity credentials.
pub trait WebIdentityPort: Send + Sync {
    fn assume_role_with_web_identity(
        &self,
        request: &AssumeRoleWithWebIdentityRequest,
    ) -> impl Future<Output = Result<ServiceStsCredentials>> + Send;
}

impl IdVaultRpc {
    pub const ALL: [Self; 5] = [
        Self::AssumeRoleAsService,
        Self::RevokeStsCredential,
        Self::ResolveServiceSecret,
        Self::ImportAutoRagSecret,
        Self::AssumeRoleWithWebIdentity,
    ];

    pub const fn path(self) -> &'static str {
        match self {
            Self::AssumeRoleAsService => PATH_STS_ASSUME_ROLE_AS_SERVICE,
            Self::RevokeStsCredential => PATH_STS_REVOKE_CREDENTIAL,
            Self::ResolveServiceSecret => PATH_RESOLVE_SERVICE_SECRET,
            Self::AssumeRoleWithWebIdentity => PATH_WEB_IDENTITY,
            Self::ImportAutoRagSecret => PATH_IMPORT_AUTO_RAG_SECRET,
        }
    }

    /// Peer roles admitted to this route. It must equal the `PEER_POLICIES` `peer:RpcInvoke`
    /// grants on [`Self::path`] (enforced by tests); the listener admission set derives from it.
    pub const fn peer_roles(self) -> &'static [PeerRole] {
        match self {
            Self::AssumeRoleAsService | Self::RevokeStsCredential => ROLES_GATEWAY_FUNCTION,
            Self::AssumeRoleWithWebIdentity => {
                &[PeerRole::GatewayRegistry, PeerRole::GatewayWebdav]
            }
            Self::ResolveServiceSecret | Self::ImportAutoRagSecret => ROLES_AGENT,
        }
    }

    pub fn from_path(path: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|rpc| rpc.path() == path)
    }
}

/// Whether `path` belongs to the id-vault peer RPC router (known or not).
pub fn is_rpc_path(path: &str) -> bool {
    path.starts_with(PATH_PREFIX)
}

/// Every peer role admitted by at least one id-vault peer RPC route.
pub fn admitted_peer_roles() -> Vec<PeerRole> {
    let mut roles: Vec<PeerRole> = Vec::new();
    for role in IdVaultRpc::ALL.iter().flat_map(|rpc| rpc.peer_roles()) {
        if !roles.contains(role) {
            roles.push(*role);
        }
    }
    roles
}

/// Service principal of a calling peer. RPC admission, not this mapping, determines which
/// operations the peer may invoke; Agent is never admitted to the STS routes.
pub const fn service_principal(role: PeerRole) -> Option<&'static str> {
    match role {
        PeerRole::GatewayFunction => Some(LAMBDA_SERVICE_PRINCIPAL),
        PeerRole::Agent => Some(BEDROCK_SERVICE_PRINCIPAL),
        _ => None,
    }
}

/// Proof that a verified mTLS peer passed [`authorize`] for one route. Only [`authorize`]
/// constructs it, so [`dispatch`] can never run an unauthorized request.
#[derive(Clone, Debug)]
pub struct AuthorizedIdVaultRpc {
    rpc: IdVaultRpc,
    caller: PeerPrincipal,
}

impl AuthorizedIdVaultRpc {
    pub fn rpc(&self) -> IdVaultRpc {
        self.rpc
    }

    pub fn caller(&self) -> &PeerPrincipal {
        &self.caller
    }
}

/// Pre-body authorization: resolve the route and evaluate `PEER_POLICIES` `peer:RpcInvoke` for
/// the verified mTLS peer. Unknown paths are `NotFound`; a missing peer identity or a denied
/// role is `Unauthorized` (fail closed).
pub fn authorize(path: &str, principal: Option<&PeerPrincipal>) -> Result<AuthorizedIdVaultRpc> {
    let rpc = IdVaultRpc::from_path(path).ok_or(Error::NotFound)?;
    let caller = principal.ok_or(Error::Unauthorized)?;
    crate::server::rbac::authorize_peer_rpc_invoke(caller, rpc.path())?;
    Ok(AuthorizedIdVaultRpc {
        rpc,
        caller: caller.clone(),
    })
}

#[cfg(test)]
mod tests;
