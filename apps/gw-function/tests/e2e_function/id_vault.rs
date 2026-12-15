//! Mock `gamja-id` peer RPC server: the real `transport::id_vault_rpc` route-role table,
//! pre-body `PEER_POLICIES` authorization and dispatcher over cluster mTLS, with an
//! `IdVaultRpcHandler` that mints and revokes through `Authority` exactly like id-vault.

use auth::Authority;
use bytes::Bytes;
use gateway_kit::http::{
    ClusterTlsSlot, HttpServerConfig, PeerPrincipal, PeerRole, serve_api_http, verified_peer,
};
use http::{Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use model::{Error, Result, time::now_secs};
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
        self, AssumeRoleAsServiceRequest, IdVaultRpcHandler, MAX_REQUEST_BYTES,
        ResolveServiceSecretRequest, ResolvedServiceSecret, RevokeStsCredentialRequest,
        ServiceStsCredentials, service_principal,
    },
};

/// Remaining lifetime the mock reports when [`IdVaultLog::near_expiry`] is set: inside the
/// execution credential cache refresh margin, but past any invocation deadline.
pub const NEAR_EXPIRY_SECONDS: u64 = 200;

/// Everything the mock id-vault served, for cache reuse / refresh / revocation asserts.
#[derive(Default)]
pub struct IdVaultLog {
    pub minted: Mutex<Vec<String>>,
    pub revoked: Mutex<Vec<String>>,
    pub peer_roles: Mutex<Vec<PeerRole>>,
    /// Report every newly minted session as about to expire.
    pub near_expiry: AtomicBool,
    /// Accept the mTLS request, then never answer a mint (a stalled peer).
    pub stall_mint: AtomicBool,
}

struct AuthorityIdVault {
    authority: Arc<Authority>,
    log: Arc<IdVaultLog>,
}

impl IdVaultRpcHandler for AuthorityIdVault {
    async fn resolve_service_secret(
        &self,
        _caller: &PeerPrincipal,
        _request: ResolveServiceSecretRequest,
    ) -> Result<ResolvedServiceSecret> {
        Err(Error::Unauthorized)
    }

    async fn assume_role_as_service(
        &self,
        _caller: &PeerPrincipal,
        service_principal: &'static str,
        request: AssumeRoleAsServiceRequest,
    ) -> Result<ServiceStsCredentials> {
        if self.log.stall_mint.load(Ordering::Acquire) {
            std::future::pending::<()>().await;
        }
        let mut minted: ServiceStsCredentials = self
            .authority
            .assume_role_as_service(service_principal, (&request).into())
            .await?
            .into();
        if self.log.near_expiry.load(Ordering::Acquire) {
            minted.expiration = now_secs() + NEAR_EXPIRY_SECONDS;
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
}

pub struct MockIdVault {
    pub addr: SocketAddr,
    pub log: Arc<IdVaultLog>,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}

impl MockIdVault {
    pub async fn spawn(authority: Arc<Authority>, tls: ClusterTlsSlot) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log = Arc::new(IdVaultLog::default());
        let handler = Arc::new(AuthorityIdVault {
            authority,
            log: Arc::clone(&log),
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
