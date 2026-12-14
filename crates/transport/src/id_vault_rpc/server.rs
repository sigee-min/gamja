//! Server-side dispatcher shared by id-vault and its test doubles.

use super::{
    AssumeRoleAsServiceRequest, AuthorizedIdVaultRpc, IdVaultRpc, ImportAutoRagSecretRequest,
    ImportedAutoRagSecret, MAX_REQUEST_BYTES, ResolveServiceSecretRequest, ResolvedServiceSecret,
    RevokeStsCredentialRequest, ServiceStsCredentials, service_principal,
};
use crate::rpc::http_json::{encode_domain_error, encode_json_bytes, parse_json_body};
use model::{Error, Result};
use pki::PeerPrincipal;
use std::future::Future;

/// Domain implementation of every id-vault peer RPC. Implementations only see requests that
/// already passed [`super::authorize`].
pub trait IdVaultRpcHandler: Send + Sync {
    fn assume_role_with_web_identity(
        &self,
        _caller: &PeerPrincipal,
        _request: super::AssumeRoleWithWebIdentityRequest,
    ) -> impl Future<Output = Result<ServiceStsCredentials>> + Send {
        std::future::ready(Err(Error::Unauthorized))
    }

    /// Mint a session for `service_principal` (derived from the caller's peer role).
    fn assume_role_as_service(
        &self,
        caller: &PeerPrincipal,
        service_principal: &'static str,
        request: AssumeRoleAsServiceRequest,
    ) -> impl Future<Output = Result<ServiceStsCredentials>> + Send;

    fn revoke_sts_credential(
        &self,
        caller: &PeerPrincipal,
        request: RevokeStsCredentialRequest,
    ) -> impl Future<Output = Result<()>> + Send;

    fn resolve_service_secret(
        &self,
        caller: &PeerPrincipal,
        request: ResolveServiceSecretRequest,
    ) -> impl Future<Output = Result<ResolvedServiceSecret>> + Send;

    fn import_auto_rag_secret(
        &self,
        caller: &PeerPrincipal,
        request: ImportAutoRagSecretRequest,
    ) -> impl Future<Output = Result<ImportedAutoRagSecret>> + Send;
}

/// Decode, run, and encode one authorized peer RPC as `(HTTP status, JSON body)`. Failures use
/// the canonical typed error envelope (`model::ErrorKind::rpc_status`).
pub async fn dispatch<H: IdVaultRpcHandler>(
    handler: &H,
    authorized: &AuthorizedIdVaultRpc,
    body: &[u8],
) -> (u16, Vec<u8>) {
    match run(handler, authorized, body).await {
        Ok(body) => (200, body),
        Err(error) => encode_domain_error(&error),
    }
}

async fn run<H: IdVaultRpcHandler>(
    handler: &H,
    authorized: &AuthorizedIdVaultRpc,
    body: &[u8],
) -> Result<Vec<u8>> {
    if body.len() > MAX_REQUEST_BYTES {
        return Err(Error::InvalidArgument(
            "id-vault peer RPC body too large".into(),
        ));
    }
    let caller = authorized.caller();
    match authorized.rpc() {
        IdVaultRpc::AssumeRoleWithWebIdentity => {
            let request = parse_json_body(body)?;
            encode_json_bytes(
                &handler
                    .assume_role_with_web_identity(caller, request)
                    .await?,
            )
        }
        IdVaultRpc::AssumeRoleAsService => {
            let principal = service_principal(caller.role).ok_or(Error::Unauthorized)?;
            let request: AssumeRoleAsServiceRequest = parse_json_body(body)?;
            let credentials = handler
                .assume_role_as_service(caller, principal, request)
                .await?;
            encode_json_bytes(&credentials)
        }
        IdVaultRpc::RevokeStsCredential => {
            let request: RevokeStsCredentialRequest = parse_json_body(body)?;
            handler.revoke_sts_credential(caller, request).await?;
            Ok(b"{}".to_vec())
        }
        IdVaultRpc::ResolveServiceSecret => {
            let request = parse_json_body(body)?;
            encode_json_bytes(&handler.resolve_service_secret(caller, request).await?)
        }
        IdVaultRpc::ImportAutoRagSecret => {
            let request = parse_json_body(body)?;
            encode_json_bytes(&handler.import_auto_rag_secret(caller, request).await?)
        }
    }
}
