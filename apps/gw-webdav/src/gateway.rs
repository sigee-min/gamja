//! Live stateless `gamja-gw-webdav` runtime: `:8081` WebDAV HTTP + `:9090` probes.
//!
//! `gw-webdav` serves the WebDAV protocol (`/dav` and descendants) only. The auth HTTP front door
//! (login, sessions, `/auth/dav/credentials`, static keys, OIDC/SAML) is owned by `gamja-id`;
//! `gamja-edge` routes those public paths on the WebDAV host to id-vault. The gateway
//! [`auth::Authority`] is opened read-only and is used only for credential verification.

use crate::{
    config::WebdavGatewayConfig, role_auth::WebdavRoleGateway, storage::RemoteFilesStorage,
};
use contracts::files::FilesPort;
use gateway_kit::{
    GatewayDrainSpec, bootstrap_gateway_mtls_async, drain_async_gateway,
    http::{
        ClusterTlsSlot, HttpServerConfig, PeerRole, forwarded::request_edge_transport,
        serve_api_http,
    },
    open_readonly_gateway_authority, remaining_drain,
};
use model::{DatasetId, Error, Result};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use transport::{BootstrapHandle, MetricsServerHandle};

const COMPONENT: &str = "gamja-gw-webdav";
/// Bounded concurrent `:8081` HTTP/2 + HTTP/1.1 mTLS connections.
const MAX_WEBDAV_CONNECTIONS: usize = 32;
/// TLS handshake + request-header read deadline for the `:8081` listener.
const WEBDAV_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// Running stateless `gamja-gw-webdav` server handle.
pub struct WebdavGatewayNode {
    webdav_addr: SocketAddr,
    plane: Arc<gateway_kit::PlaneIsolation>,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    sync_task: Option<JoinHandle<()>>,
    http_task: Option<JoinHandle<Result<()>>>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl WebdavGatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire `RemoteFilesStorage` (`FilesClient`
    /// and `CatalogClient`), `_gamja.webdav.locks`, a read-only `_gamja.auth.*` verifier
    /// [`auth::Authority`], and start `:8081` WebDAV HTTP + optional `:9090` probes.
    pub async fn start(config: WebdavGatewayConfig) -> Result<Self> {
        config.validate()?;
        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.agent_wait_seconds);
        let (bootstrap_handle, tls) = bootstrap_gateway_mtls_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let catalog = Arc::new(pool.pooled_catalog());
        let tables = pool.platform_tables();

        let pool_for_files = pool.clone();
        let remote_storage = Arc::new(RemoteFilesStorage::new(
            catalog.clone(),
            Arc::new(move |dataset: DatasetId| {
                Arc::new(pool_for_files.pooled_files(Some(dataset))) as Arc<dyn FilesPort>
            }),
            config.share_public_host.clone(),
            config.share_public_port,
            config.read_only,
        ));

        let dav_gateway = Arc::new(webdav::Gateway::new(
            remote_storage.clone(),
            tables,
            webdav::Config {
                max_file_bytes: config.max_file_bytes,
                memory_reserve: None,
            },
        )?);

        let mut auth_cfg = config.build_auth_config()?;
        auth_cfg.ports.webdav = Some(Arc::new(crate::plane::CredentialDav(dav_gateway.clone())));
        auth_cfg.authz.bootstrap_file = config.authz.bootstrap_file.clone();
        auth_cfg.authz.security_max_staleness_secs = config.authz.security_max_staleness_secs;
        let (probes, start_authority) = open_readonly_gateway_authority(
            &pool,
            config.metrics_bind,
            config.authz.security_max_staleness_secs,
            auth_cfg,
        )?;
        let (authority, sync_tracker) = start_authority.await?;
        let plane = crate::plane::isolation(&config)?;
        let role_gateway = Arc::new(WebdavRoleGateway::new(
            Arc::clone(&authority),
            dav_gateway,
            plane.clone(),
            &config,
            Arc::clone(&sync_tracker),
        )?);
        let drain_timeout = Duration::from_secs(config.drain_timeout_seconds);
        let (stop, stopping) = watch::channel(false);
        let (webdav_addr, http_task) = serve_webdav_http(
            config.bind,
            tls,
            &config,
            Arc::clone(&authority),
            role_gateway,
            drain_timeout,
            stopping.clone(),
        )
        .await?;

        let sync_task = gateway_kit::security::spawn_authority_security_sync(
            COMPONENT,
            stopping,
            sync_tracker,
            pool.clone(),
            Arc::clone(&authority),
            auth::Authority::replace_quarantine_list,
        );

        let metrics_plane = plane.clone();
        let (ready, metrics, metrics_addr) =
            probes.into_handles(Some(Arc::new(move || metrics_plane.render_openmetrics())));
        ready.store(true, Ordering::Release);

        Ok(Self {
            webdav_addr,
            plane,
            metrics_addr,
            drain_timeout,
            ready,
            stop,
            sync_task: Some(sync_task),
            http_task: Some(http_task),
            authority: Some(authority),
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn webdav_addr(&self) -> SocketAddr {
        self.webdav_addr
    }

    pub fn plane(&self) -> &Arc<gateway_kit::PlaneIsolation> {
        &self.plane
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.authority.as_ref()
    }

    pub fn sync_quarantine_now(&self) -> Result<()> {
        let (Some(boot), Some(auth)) = (&self.bootstrap, &self.authority) else {
            return Ok(());
        };
        gateway_kit::security::sync_security_state(
            boot.agent_pool(),
            |records| auth.replace_quarantine_list(records),
            || Ok(()),
            || Ok(()),
        )
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, drain HTTP listener & `webdav::Gateway` + `Authority`.
    pub async fn shutdown(mut self) -> Result<()> {
        let auth = self.authority.take();
        let plane = self.plane;
        drain_async_gateway(
            GatewayDrainSpec {
                drain_timeout: self.drain_timeout,
                ready: self.ready,
                metrics: self.metrics.take(),
                stop: self.stop,
                sync_task: self.sync_task.take(),
                listener_task: self.http_task.take(),
                listener_label: "WebDAV HTTP listener",
                bootstrap: self.bootstrap.take(),
            },
            |deadline| async move {
                let _ = tokio::time::timeout(remaining_drain(deadline), plane.drain()).await;
                if let Some(auth) = auth {
                    auth.quiesce(remaining_drain(deadline)).await?;
                }
                Ok(())
            },
        )
        .await
    }
}

/// Serve `:8081` WebDAV as HTTP/2 (`h2`, [`gateway_kit::http::Http2Tuning::streaming`]) +
/// HTTP/1.1 over hot-reloadable cluster mTLS restricted to `PeerRole::Edge`; HTTP/2
/// `:authority` is normalized into `Host` before `dav-server` `Destination` and origin checks.
/// Only `/dav` paths are served; every other path fails closed in [`route_webdav_request`].
async fn serve_webdav_http(
    address: SocketAddr,
    tls: Option<ClusterTlsSlot>,
    config: &WebdavGatewayConfig,
    authority: Arc<auth::Authority>,
    role_gateway: Arc<WebdavRoleGateway>,
    drain_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<Result<()>>)> {
    config.origin_view().check_edge_origin(
        address,
        "nonloopback webdav listener requires an HTTPS public_origin",
    )?;
    let listener = TcpListener::bind(address).await.map_err(Error::backend)?;
    let bound = listener.local_addr().map_err(Error::backend)?;
    let server_cfg =
        HttpServerConfig::streaming(MAX_WEBDAV_CONNECTIONS, WEBDAV_HEADER_TIMEOUT, drain_timeout)
            .with_allowed_roles([PeerRole::Edge]);
    let task = tokio::spawn(serve_api_http(
        listener,
        tls,
        server_cfg,
        stopping,
        move |request, peer| {
            let authority = Arc::clone(&authority);
            let role_gateway = Arc::clone(&role_gateway);
            async move {
                let pre = match role_gateway.plane.try_acquire_preauth() {
                    Ok(permit) => permit,
                    Err(err) => return crate::plane::throttle(err.retry_after_secs),
                };
                // Forwarded-trust SSOT: `X-Forwarded-*` only from a verified `PeerRole::Edge`.
                let transport = request_edge_transport(&request, peer.map(|p| p.ip()));
                match route_webdav_request(&request) {
                    WebdavRoute::RoleFirst => {
                        role_gateway.handle_role_dav(request, transport, pre).await
                    }
                    WebdavRoute::Credential => {
                        let mut request = request;
                        let admission = match crate::plane::CredentialAdmission::begin(
                            request.method().as_str(),
                            pre,
                            &authority,
                        )
                        .await
                        {
                            Ok(admission) => admission,
                            Err(_) => {
                                return auth::http::boxed_reply(auth::http::text_plain_response(
                                    503,
                                    "WebDAV revocation check unavailable",
                                ));
                            }
                        };
                        request.extensions_mut().insert(Arc::new(admission));
                        authority.handle_dav_request(request, transport).await
                    }
                    WebdavRoute::NotWebdav => not_webdav_reply(),
                }
            }
        },
    ));
    Ok((bound, task))
}

/// Request classes the `:8081` listener serves; there is no auth front-door class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WebdavRoute {
    /// `/dav` with a Role-First bearer JWT or Basic WebIdentity token.
    RoleFirst,
    /// `/dav` with a `dav1_` credential, a console-session cookie, or no credential (challenge).
    Credential,
    /// Any non-WebDAV path, including every `/auth/*` front-door path (owned by `gamja-id`).
    NotWebdav,
}

fn route_webdav_request<B>(request: &hyper::Request<B>) -> WebdavRoute {
    if !auth::http::is_dav_path(request.uri().path()) {
        WebdavRoute::NotWebdav
    } else if WebdavRoleGateway::is_role_first_dav_request(request) {
        WebdavRoute::RoleFirst
    } else {
        WebdavRoute::Credential
    }
}

/// Protocol-native fail-closed reply for a non-WebDAV request (`404`, plain text).
fn not_webdav_reply() -> auth::http::HttpReply {
    auth::http::boxed_reply(auth::http::text_plain_response(
        http::StatusCode::NOT_FOUND.as_u16(),
        "not found: gamja-gw-webdav serves only /dav",
    ))
}

#[cfg(test)]
#[allow(clippy::disallowed_types)]
mod tests {
    use super::*;
    use contracts::{
        security_shield::{QuarantineTarget, QuarantinedPrincipal},
        shield::{
            SHIELD_QUARANTINE_SCOPE, delete_quarantine_record_transact,
            put_quarantine_record_transact,
        },
        table::{
            AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
            BatchWriteResp, CommitTransactReq, DeleteItemReq, DeleteItemResp,
            EnsurePlatformTablesReply, EnsurePlatformTablesRequest, GetItemReq, GetItemResp,
            KeyCondition, MAX_QUERY_LIMIT, PartitionDirectoryPort, PartitionDirectorySnapshot,
            PartitionRange, PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp,
            PutItemReq, PutItemResp, QueryReq, QueryResp, ReturnValues, TableId,
            TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactWriteReq,
            TransactWriteResp, UpdateItemReq, UpdateItemResp,
            platform_specs::{auth_sessions_spec, shield_quarantine_spec},
        },
        test_support::MemTable,
    };
    use model::Error;
    use std::{
        collections::BTreeMap,
        sync::atomic::{AtomicBool, Ordering},
        time::Instant,
    };
    use transport::{
        AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
        start_multiplex_tls,
    };

    type TestMtlsPems = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

    fn test_mtls_pems() -> Result<TestMtlsPems> {
        let now = pki::now_secs();
        let (mat, ca) = pki::CaAuthority::generate("gw-webdav-sec-test", now)?;
        let dns = ["localhost".to_owned()];
        let ips = [std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
        let issue =
            |serial: u64, role: pki::PeerRole, node_id: &str| -> Result<(Vec<u8>, Vec<u8>)> {
                let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec())?;
                let signed = ca.sign_leaf(&pki::LeafCertSpec {
                    serial,
                    role,
                    node_id,
                    dns_names: &dns,
                    ip_addrs: &ips,
                    pubkey_sec1: &kp.pubkey_sec1,
                    now_unix_secs: now,
                    ttl_secs: 3600,
                })?;
                Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
            };
        let (sc, sk) = issue(10, pki::PeerRole::Agent, "agent-1")?;
        let (cc, ck) = issue(11, pki::PeerRole::GatewayWebdav, "gw-webdav-1")?;
        Ok((mat.cert_pem.into_bytes(), sc, sk, cc, ck))
    }

    #[derive(Default)]
    struct ToggleTables {
        inner: MemTable,
        fail_quarantine: AtomicBool,
    }

    impl ToggleTables {
        fn set_quarantine_list(&self, records: &[QuarantinedPrincipal]) -> Result<()> {
            let tid = self
                .inner
                .ensure_platform_tables(&EnsurePlatformTablesRequest {
                    tables: vec![shield_quarantine_spec()],
                })?
                .tables[0]
                .table_id;
            let existing = self.inner.query(&QueryReq {
                table_id: tid,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "scope = :scope".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":scope".to_owned(),
                        AttributeValue::S(SHIELD_QUARANTINE_SCOPE.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: MAX_QUERY_LIMIT,
                exclusive_start_key: None,
            })?;
            for item in existing.items {
                if let Some(AttributeValue::S(pid)) = item.get("principal_id") {
                    self.inner
                        .transact_write(&delete_quarantine_record_transact(tid, pid))?;
                }
            }
            for rec in records {
                self.inner
                    .transact_write(&put_quarantine_record_transact(tid, rec, None)?)?;
            }
            Ok(())
        }

        fn set_revocation_epoch(&self, epoch: u64) -> Result<()> {
            let tid = self
                .inner
                .ensure_platform_tables(&EnsurePlatformTablesRequest {
                    tables: vec![auth_sessions_spec()],
                })?
                .tables[0]
                .table_id;
            let bytes = epoch.to_be_bytes().to_vec();
            let rev = model::ChunkId::from_bytes(&bytes).0.to_vec();
            self.inner.put_item(&PutItemReq {
                table_id: tid,
                item: BTreeMap::from([
                    ("pk".to_owned(), AttributeValue::S("meta".to_owned())),
                    (
                        "sk".to_owned(),
                        AttributeValue::S("revocation_epoch".to_owned()),
                    ),
                    (
                        "full_key".to_owned(),
                        AttributeValue::S(auth::AUTH_REVOCATION_EPOCH_KEY.to_owned()),
                    ),
                    ("val".to_owned(), AttributeValue::B(bytes)),
                    ("rev".to_owned(), AttributeValue::B(rev)),
                ]),
                condition: None,
                return_values: ReturnValues::None,
            })?;
            Ok(())
        }
    }

    impl TablePort for ToggleTables {
        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            self.inner.put_item(req)
        }
        fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
            self.inner.get_item(req)
        }
        fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
            self.inner.delete_item(req)
        }
        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            if self.fail_quarantine.load(Ordering::Acquire)
                && self
                    .inner
                    .get_table_schema(req.table_id)
                    .is_ok_and(|s| s.name == "_gamja.shield.quarantine")
            {
                return Err(Error::backend_message("transient state failure"));
            }
            self.inner.query(req)
        }
        fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
            self.inner.batch_get(req)
        }
        fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
            self.inner.batch_write(req)
        }
        fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
            self.inner.transact_write(req)
        }
        fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            self.inner.prepare_transact_item(req)
        }
        fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
            self.inner.commit_transact(req)
        }
        fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
            self.inner.abort_transact(req)
        }
        fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
            self.inner.table_metrics(table_id)
        }
    }

    impl PartitionDirectoryPort for ToggleTables {
        fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
            self.inner.get_table_schema(table_id)
        }
        fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
            self.inner.get_table_schema_by_name(name)
        }
        fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
            self.inner.get_directory(table_id)
        }
        fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
            self.inner.route_key(table_id, pk_bytes)
        }
        fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
            self.inner.is_platform_managed_table(table_id)
        }
    }

    impl PlatformTableEnsurePort for ToggleTables {
        fn ensure_platform_tables(
            &self,
            req: &EnsurePlatformTablesRequest,
        ) -> Result<EnsurePlatformTablesReply> {
            self.inner.ensure_platform_tables(req)
        }
    }

    #[tokio::test]
    async fn sync_security_state_updates_resiliently() -> Result<()> {
        let tables = Arc::new(ToggleTables::default());
        let mut table_svc = TableServices::new(Arc::clone(&tables) as Arc<dyn TablePort>);
        table_svc.directory = Some(Arc::clone(&tables) as Arc<dyn PartitionDirectoryPort>);
        table_svc.platform_ensure = Some(Arc::clone(&tables) as Arc<dyn PlatformTableEnsurePort>);
        let (ca, sc, sk, cc, ck) = test_mtls_pems()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(table_svc),
            &sc,
            &sk,
            &ca,
        )?;

        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&ca, &cc, &ck)?,
        )?;
        let mut auth_cfg = auth::Config::new("http://127.0.0.1:8081")?;
        auth_cfg.network.allow_insecure_loopback = true;
        let authority = auth::Authority::new(pool.platform_tables(), auth_cfg).await?;

        assert!(!authority.is_quarantined("alice"));
        assert_eq!(authority.local_revocation_epoch(), 0);

        // A key revoked before the request is not a quarantine. A change
        // during authentication still invalidates admission, even after sync.
        let plane = crate::plane::isolation(&Default::default())?;
        let begin = || {
            crate::plane::CredentialAdmission::begin(
                "PROPPATCH",
                plane.try_acquire_preauth().unwrap(),
                &authority,
            )
        };
        tables.set_revocation_epoch(1)?;
        begin().await?.verify("alice").await?;
        let pending = [begin().await?, begin().await?];
        tables.set_revocation_epoch(2)?;
        // The first verification applies the new epoch. The second must
        // reject its stale credentials even though sync is now a no-op.
        for admission in pending {
            assert!(matches!(
                admission.verify("alice").await,
                Err(model::Error::Unauthorized)
            ));
        }

        // 1. Publish both quarantine list and revocation epoch -> single sync updates both.
        let records = vec![QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: "alice".into(),
                reason: "ransomware".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-dav-unit-1".into(),
            quarantined_at_ms: 10,
            quarantined_by: "controller".into(),
        }];
        tables.set_quarantine_list(&records)?;
        assert!(
            matches!(begin().await?.verify("alice").await, Err(e) if auth::http::quarantine_denial(&e).is_some())
        );
        tables.set_revocation_epoch(3)?;

        let sync_pool = pool.clone();
        let sync_auth = Arc::clone(&authority);
        tokio::task::spawn_blocking(move || {
            gateway_kit::security::sync_security_state(
                &sync_pool,
                |records| sync_auth.replace_quarantine_list(records),
                || sync_auth.sync_revocation_epoch().map(|_| ()),
                || Ok(()),
            )
        })
        .await
        .expect("join")?;
        assert!(authority.is_quarantined("alice"));
        assert_eq!(authority.local_revocation_epoch(), 3);

        // 2. When quarantine sync fails transiently, last-known quarantine is preserved AND
        //    revocation epoch sync STILL runs instead of being short-circuited.
        tables.fail_quarantine.store(true, Ordering::Release);
        tables.set_revocation_epoch(5)?;

        let sync_pool2 = pool.clone();
        let sync_auth2 = Arc::clone(&authority);
        let err = tokio::task::spawn_blocking(move || {
            gateway_kit::security::sync_security_state(
                &sync_pool2,
                |records| sync_auth2.replace_quarantine_list(records),
                || sync_auth2.sync_revocation_epoch().map(|_| ()),
                || Ok(()),
            )
        })
        .await
        .expect("join");
        assert!(err.is_err());
        assert!(authority.is_quarantined("alice"));
        assert_eq!(authority.local_revocation_epoch(), 5);

        // 3. Periodic background task recovers once shield store is healthy again.
        tables.set_quarantine_list(&[])?;
        tables.fail_quarantine.store(false, Ordering::Release);
        tables.set_revocation_epoch(7)?;

        let (stop_tx, stop_rx) = watch::channel(false);
        let bg_pool = pool.clone();
        let bg_auth = Arc::clone(&authority);
        let task = gateway_kit::runtime::spawn_periodic_blocking_task(
            COMPONENT,
            "security-sync",
            Duration::from_millis(20),
            stop_rx,
            move || {
                gateway_kit::security::sync_security_state(
                    &bg_pool,
                    |records| bg_auth.replace_quarantine_list(records),
                    || bg_auth.sync_revocation_epoch().map(|_| ()),
                    || Ok(()),
                )
            },
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline
            && (authority.is_quarantined("alice") || authority.local_revocation_epoch() < 7)
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(!authority.is_quarantined("alice"));
        assert_eq!(authority.local_revocation_epoch(), 7);

        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("periodic task stops promptly")
            .expect("join");

        authority.quiesce(Duration::from_secs(2)).await?;
        agent.shutdown()?;
        Ok(())
    }
}
