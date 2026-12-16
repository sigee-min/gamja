//! Canonical in-process `gamja-id` peer RPC mock for isolated gateway tests.
//!
//! Uses the real `transport::id_vault_rpc` route-role table, pre-body `PEER_POLICIES`
//! authorization, and dispatcher over cluster mTLS, delegating web-identity, service
//! role minting, and credential revocation to `auth::Authority`.
use crate::http::{
    ClusterTlsSlot, HttpServerConfig, PeerPrincipal, PeerRole, serve_api_http, verified_peer,
};
use auth::Authority;
use bytes::Bytes;
use http::{Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use model::{
    Error, Result,
    time::{Clock, SystemClock},
};
use parking_lot::Mutex;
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
    id_vault_rpc::{
        self, AssumeRoleAsServiceRequest, AssumeRoleWithWebIdentityRequest, IdVaultRpcHandler,
        MAX_REQUEST_BYTES, ResolveServiceSecretRequest, ResolvedServiceSecret,
        RevokeStsCredentialRequest, ServiceStsCredentials, service_principal,
    },
};

/// Remaining lifetime reported when [`IdVaultLog::near_expiry`] is set: inside the
/// execution credential cache refresh margin, but past any invocation deadline.
pub const NEAR_EXPIRY_SECONDS: u64 = 200;

/// Recorded calls and fault toggles for [`MockIdVault`].
#[derive(Default)]
pub struct IdVaultLog {
    pub minted: Mutex<Vec<String>>,
    pub revoked: Mutex<Vec<String>>,
    pub peer_roles: Mutex<Vec<PeerRole>>,
    /// Reject web-identity and service mints with `Error::ResourceExhausted("vault offline")`.
    pub offline: AtomicBool,
    /// Report every newly minted service session as about to expire.
    pub near_expiry: AtomicBool,
    /// Accept the mTLS request, then never answer a service mint (a stalled peer).
    pub stall_mint: AtomicBool,
}

struct AuthorityIdVault {
    authority: Arc<Authority>,
    log: Arc<IdVaultLog>,
    clock: Arc<dyn Clock>,
}

impl IdVaultRpcHandler for AuthorityIdVault {
    async fn assume_role_with_web_identity(
        &self,
        _caller: &PeerPrincipal,
        request: AssumeRoleWithWebIdentityRequest,
    ) -> Result<ServiceStsCredentials> {
        if self.log.offline.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("vault offline".into()));
        }
        let (identity, token_exp) = self
            .authority
            .verify_external_workload_token(request.token.expose_secret())
            .await?;
        let email_verified = identity
            .claims
            .get("email_verified")
            .and_then(|v| v.first())
            .and_then(|s| s.parse().ok());
        let minted: ServiceStsCredentials = self
            .authority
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
            .into();
        self.log.minted.lock().push(minted.access_key_id.clone());
        Ok(minted)
    }

    async fn assume_role_as_service(
        &self,
        _caller: &PeerPrincipal,
        service_principal: &'static str,
        request: AssumeRoleAsServiceRequest,
    ) -> Result<ServiceStsCredentials> {
        if self.log.offline.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("vault offline".into()));
        }
        if self.log.stall_mint.load(Ordering::Acquire) {
            std::future::pending::<()>().await;
        }
        let mut minted: ServiceStsCredentials = self
            .authority
            .assume_role_as_service(service_principal, (&request).into())
            .await?
            .into();
        if self.log.near_expiry.load(Ordering::Acquire) {
            minted.expiration = self.clock.now_secs() + NEAR_EXPIRY_SECONDS;
        }
        self.log.minted.lock().push(minted.access_key_id.clone());
        Ok(minted)
    }

    async fn revoke_sts_credential(
        &self,
        caller: &PeerPrincipal,
        request: RevokeStsCredentialRequest,
    ) -> Result<()> {
        let principal = service_principal(caller.role).ok_or(Error::Unauthorized)?;
        self.authority
            .revoke_service_sts_credential(principal, &request.access_key_id)
            .await?;
        self.log.revoked.lock().push(request.access_key_id);
        Ok(())
    }

    async fn resolve_service_secret(
        &self,
        _caller: &PeerPrincipal,
        _request: ResolveServiceSecretRequest,
    ) -> Result<ResolvedServiceSecret> {
        Err(Error::Unauthorized)
    }
}

pub struct MockIdVault {
    pub addr: SocketAddr,
    pub log: Arc<IdVaultLog>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<Result<()>>>,
}

impl MockIdVault {
    pub async fn spawn(authority: Arc<Authority>, tls: ClusterTlsSlot) -> Self {
        Self::spawn_with_clock(authority, tls, Arc::new(SystemClock)).await
    }

    pub async fn spawn_with_clock(
        authority: Arc<Authority>,
        tls: ClusterTlsSlot,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log = Arc::new(IdVaultLog::default());
        let handler = Arc::new(AuthorityIdVault {
            authority,
            log: Arc::clone(&log),
            clock,
        });
        let (stop, stopping) = watch::channel(false);
        let serve = move |request: http::Request<hyper::body::Incoming>, _| {
            let handler = Arc::clone(&handler);
            async move {
                let (parts, body) = request.into_parts();
                let peer = verified_peer(&parts.extensions);
                if let Some(peer) = peer {
                    handler.log.peer_roles.lock().push(peer.role);
                }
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
            log,
            stop,
            task: Some(task),
        }
    }

    pub fn url(&self) -> String {
        format!("https://localhost:{}", self.addr.port())
    }

    pub fn set_offline(&self, offline: bool) {
        self.log.offline.store(offline, Ordering::Release);
    }

    /// Explicitly stop the peer RPC server and await graceful drain.
    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for MockIdVault {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}
