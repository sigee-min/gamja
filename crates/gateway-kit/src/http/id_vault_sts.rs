//! Typed cluster-mTLS client for the id-vault STS peer RPC routes (`transport::id_vault_rpc`).
//!
//! Bounded connect/request timeouts and response size; every failure is fail-closed. Transport
//! faults (dial, TLS, timeout) surface as retriable `ResourceExhausted` so callers never fall back
//! to minting locally.

use super::{ClusterHttpClient, ClusterHttpClientConfig, ClusterTlsSlot};
use bytes::Bytes;
use http::{Method, Request, StatusCode, Uri, header};
use http_body_util::Full;
use model::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::time::Duration;
use transport::{
    JSON_CONTENT_TYPE,
    http_json::{decode_domain_error, encode_json_bytes, parse_json_body},
    id_vault_rpc::{
        AssumeRoleAsServiceRequest, IdVaultRpc, ImportAutoRagSecretRequest, ImportedAutoRagSecret,
        MAX_RESPONSE_BYTES, ResolveServiceSecretRequest, ResolvedServiceSecret,
        RevokeStsCredentialRequest, ServiceStsCredentials,
    },
};

/// TCP connect + TLS handshake deadline per new id-vault connection.
pub const ID_VAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Transport bound per id-vault peer RPC. Callers with an invocation deadline (execution-role
/// credential fills) are bounded by that deadline first; this only caps a stalled peer otherwise.
pub const ID_VAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct IdVaultStsClient {
    client: ClusterHttpClient,
    origin: String,
}

impl IdVaultStsClient {
    /// `endpoint_url` is the id-vault `https://host:port` origin. Cluster mTLS is mandatory: the
    /// routes authorize the caller by its verified peer role.
    pub fn new(endpoint_url: &str, tls: Option<ClusterTlsSlot>) -> Result<Self> {
        if tls.is_none() {
            return Err(Error::InvalidArgument(
                "id-vault STS peer RPC requires cluster mTLS".into(),
            ));
        }
        let origin = Self::endpoint_origin(endpoint_url)?;
        let client = ClusterHttpClient::new(
            tls,
            ClusterHttpClientConfig {
                connect_timeout: ID_VAULT_CONNECT_TIMEOUT,
                request_timeout: ID_VAULT_REQUEST_TIMEOUT,
                max_response_bytes: MAX_RESPONSE_BYTES,
                ..ClusterHttpClientConfig::default()
            },
        );
        client.check_endpoint(&rpc_uri(&origin, IdVaultRpc::AssumeRoleAsService)?)?;
        Ok(Self { client, origin })
    }

    /// Validate the shared id-vault endpoint configuration without opening a connection.
    pub fn validate_endpoint(endpoint_url: &str) -> Result<()> {
        Self::endpoint_origin(endpoint_url).map(|_| ())
    }

    fn endpoint_origin(endpoint_url: &str) -> Result<String> {
        let (parsed, _) = super::parse_and_validate_cluster_endpoint(endpoint_url, Some(true))?;
        if parsed.path_and_query != "/" {
            return Err(Error::InvalidArgument(
                "id-vault endpoint must be an HTTPS origin".into(),
            ));
        }
        Ok(parsed.origin)
    }

    pub async fn assume_role_as_service(
        &self,
        request: &AssumeRoleAsServiceRequest,
    ) -> Result<ServiceStsCredentials> {
        self.call(IdVaultRpc::AssumeRoleAsService, request).await
    }

    pub async fn revoke_sts_credential(&self, access_key_id: &str) -> Result<()> {
        let request = RevokeStsCredentialRequest {
            access_key_id: access_key_id.to_owned(),
        };
        let _: serde_json::Value = self.call(IdVaultRpc::RevokeStsCredential, &request).await?;
        Ok(())
    }

    pub async fn resolve_service_secret(
        &self,
        request: &ResolveServiceSecretRequest,
    ) -> Result<ResolvedServiceSecret> {
        self.call(IdVaultRpc::ResolveServiceSecret, request).await
    }

    pub async fn import_auto_rag_secret(
        &self,
        request: &ImportAutoRagSecretRequest,
    ) -> Result<ImportedAutoRagSecret> {
        self.call(IdVaultRpc::ImportAutoRagSecret, request).await
    }

    async fn call<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        rpc: IdVaultRpc,
        request: &Req,
    ) -> Result<Resp> {
        let body = encode_json_bytes(request)?;
        if rpc == IdVaultRpc::AssumeRoleWithWebIdentity
            && body.len() > transport::id_vault_rpc::MAX_REQUEST_BYTES
        {
            return Err(Error::ResourceExhausted(
                "web identity exceeds vault request bound".into(),
            ));
        }
        let request = Request::builder()
            .method(Method::POST)
            .uri(rpc_uri(&self.origin, rpc)?)
            .header(header::CONTENT_TYPE, JSON_CONTENT_TYPE)
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| Error::InvalidArgument("invalid id-vault peer RPC request".into()))?;
        let response = self.client.send(request).await.map_err(|error| {
            Error::ResourceExhausted(format!("id-vault STS peer RPC unavailable: {error}").into())
        })?;
        let status = response.status();
        if status == StatusCode::OK {
            parse_json_body(response.body())
        } else {
            Err(decode_domain_error(status.as_u16(), response.body()))
        }
    }
}

impl transport::id_vault_rpc::WebIdentityPort for IdVaultStsClient {
    async fn assume_role_with_web_identity(
        &self,
        request: &transport::id_vault_rpc::AssumeRoleWithWebIdentityRequest,
    ) -> Result<ServiceStsCredentials> {
        self.call(IdVaultRpc::AssumeRoleWithWebIdentity, request)
            .await
    }
}

fn rpc_uri(origin: &str, rpc: IdVaultRpc) -> Result<Uri> {
    format!("{origin}{}", rpc.path())
        .parse()
        .map_err(|_| Error::InvalidArgument("invalid id-vault endpoint".into()))
}
