//! In-process vault for gateway integration tests using the authenticated RPC router.
use crate::http::{ClusterTlsSlot, HttpServerConfig, PeerPrincipal, serve_api_http, verified_peer};
use auth::Authority;
use bytes::Bytes;
use http::{Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use model::{Error, Result};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use transport::{
    JSON_CONTENT_TYPE,
    http_json::encode_domain_error,
    id_vault_rpc::{self, *},
};

struct TestVault(Arc<Authority>, Arc<AtomicBool>);
impl IdVaultRpcHandler for TestVault {
    async fn assume_role_with_web_identity(
        &self,
        _: &PeerPrincipal,
        request: AssumeRoleWithWebIdentityRequest,
    ) -> Result<transport::id_vault_rpc::ServiceStsCredentials> {
        if self.1.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("vault offline".into()));
        }
        let (identity, token_exp) = self
            .0
            .verify_external_workload_token(request.token.expose_secret())
            .await?;
        let email_verified = identity
            .claims
            .get("email_verified")
            .and_then(|v| v.first())
            .and_then(|s| s.parse().ok());
        Ok(self
            .0
            .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
                identity,
                token_exp,
                email_verified,
                role_arn: &request.role_arn,
                session_name: &request.role_session_name,
                duration_seconds: request.duration_seconds,
                session_policy_json: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            })
            .await?
            .into())
    }
    async fn assume_role_as_service(
        &self,
        _: &PeerPrincipal,
        _: &'static str,
        _: AssumeRoleAsServiceRequest,
    ) -> Result<ServiceStsCredentials> {
        Err(Error::Unauthorized)
    }

    async fn revoke_sts_credential(
        &self,
        _: &PeerPrincipal,
        _: RevokeStsCredentialRequest,
    ) -> Result<()> {
        Err(Error::Unauthorized)
    }

    async fn resolve_service_secret(
        &self,
        _: &PeerPrincipal,
        _: ResolveServiceSecretRequest,
    ) -> Result<ResolvedServiceSecret> {
        Err(Error::Unauthorized)
    }

    async fn import_auto_rag_secret(
        &self,
        _: &PeerPrincipal,
        _: ImportAutoRagSecretRequest,
    ) -> Result<ImportedAutoRagSecret> {
        Err(Error::Unauthorized)
    }
}
pub struct MockIdVault {
    pub addr: SocketAddr,
    pub offline: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}

impl MockIdVault {
    pub async fn spawn(authority: Arc<Authority>, tls: ClusterTlsSlot) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let offline = Arc::new(AtomicBool::new(false));
        let handler = Arc::new(TestVault(authority, offline.clone()));
        let (stop, stopping) = watch::channel(false);
        let serve = move |request: http::Request<hyper::body::Incoming>, _| {
            let handler = Arc::clone(&handler);
            async move {
                let (parts, body) = request.into_parts();
                let peer = verified_peer(&parts.extensions);
                let (status, body) = match id_vault_rpc::authorize(parts.uri.path(), peer) {
                    Err(error) => encode_domain_error(&error),
                    Ok(authorized) => match Limited::new(body, MAX_REQUEST_BYTES).collect().await {
                        Ok(body) => {
                            id_vault_rpc::dispatch(handler.as_ref(), &authorized, &body.to_bytes())
                                .await
                        }
                        Err(_) => encode_domain_error(&Error::InvalidArgument(
                            "oversized id-vault peer RPC body".into(),
                        )),
                    },
                };
                let mut response = Response::new(Full::new(Bytes::from(body)));
                *response.status_mut() = StatusCode::from_u16(status).unwrap();
                response.headers_mut().insert(
                    header::CONTENT_TYPE,
                    header::HeaderValue::from_static(JSON_CONTENT_TYPE),
                );
                response
            }
        };
        let task = tokio::spawn(serve_api_http(
            listener,
            Some(tls),
            HttpServerConfig::api(8, Duration::from_secs(5), Duration::from_secs(5))
                .with_allowed_roles(id_vault_rpc::admitted_peer_roles()),
            stopping,
            serve,
        ));
        Self {
            addr,
            offline,
            stop,
            task,
        }
    }

    pub fn url(&self) -> String {
        format!("https://localhost:{}", self.addr.port())
    }
}

impl Drop for MockIdVault {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        self.task.abort();
    }
}
