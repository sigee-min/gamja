//! Canonical `auth::Authority` security-sync loop shared by every stateless protocol gateway.
//!
//! [`sync_authority_security_state`] is the single owner of advancing
//! `Authorizer::last_security_sync_ms`, recording sync freshness only when the composite
//! quarantine + revocation-epoch + authz-epoch pass succeeds (`SecuritySyncStatus::all_ok`).

use super::{
    DEFAULT_SECURITY_SYNC_INTERVAL, SecuritySyncStatus, SecuritySyncTracker,
    open_gateway_authority, sync_security_state_tracked,
};
use crate::lifecycle::GatewayProbes;
use auth::{Authority, ReadonlyAuthorityOpen};
use contracts::{security_shield::QuarantinedPrincipal, table::PlatformTableClient};
use model::{ExponentialBackoff, JitterSchedule, Result};
use std::{future::Future, net::SocketAddr, sync::Arc};
use tokio::{sync::watch, task::JoinHandle};
use transport::AgentPool;

type OpenedAuthority = (Arc<Authority>, Arc<SecuritySyncTracker>);

/// Bind probes and return the shared startup future for a stateless gateway.
///
/// The caller must await authority startup before opening its protocol listeners and publish
/// readiness once those listeners and the remaining dependencies have started.
pub fn open_readonly_gateway_authority(
    pool: &AgentPool,
    metrics_bind: Option<SocketAddr>,
    security_max_staleness_secs: u64,
    auth_cfg: auth::Config,
) -> Result<(
    GatewayProbes,
    impl Future<Output = Result<OpenedAuthority>> + Send,
)> {
    let (probes, start) = open_readonly_gateway_authority_with_tables(
        pool,
        metrics_bind,
        security_max_staleness_secs,
        auth_cfg,
        Arc::new(model::time::SystemClock),
    )?;
    Ok((probes, async move {
        let (authority, _, tracker) = start.await?;
        Ok((authority, tracker))
    }))
}

/// Keep conditional table operations bound to the client used to open the
/// authorizer. Protocol storage may use an entirely separate backend.
#[derive(Clone)]
pub struct GatewayAuthorizer {
    authorizer: Arc<auth::authz::Authorizer>,
    tables: PlatformTableClient,
}

impl GatewayAuthorizer {
    pub fn tables(&self) -> &PlatformTableClient {
        &self.tables
    }

    #[cfg(feature = "test-support")]
    pub fn for_test(authorizer: Arc<auth::authz::Authorizer>, tables: PlatformTableClient) -> Self {
        Self { authorizer, tables }
    }
}

impl std::ops::Deref for GatewayAuthorizer {
    type Target = auth::authz::Authorizer;
    fn deref(&self) -> &Self::Target {
        &self.authorizer
    }
}

type BoundAuthority = (Arc<Authority>, GatewayAuthorizer, Arc<SecuritySyncTracker>);

/// Open the shared gateway authority and retain its exact table client.
pub fn open_readonly_gateway_authority_with_tables(
    pool: &AgentPool,
    metrics_bind: Option<SocketAddr>,
    security_max_staleness_secs: u64,
    auth_cfg: auth::Config,
    clock: Arc<dyn model::time::Clock>,
) -> Result<(
    GatewayProbes,
    impl Future<Output = Result<BoundAuthority>> + Send,
)> {
    let probes = GatewayProbes::bind(metrics_bind, pool.clone())?;
    let start = Box::pin(open_gateway_authority(
        pool,
        security_max_staleness_secs,
        |tables| async move {
            let mut config = Box::new(auth_cfg);
            let mut backoff = ExponentialBackoff::from_millis(50, 1_000);
            loop {
                match Authority::open_readonly_classified(tables.clone(), config, clock.clone())
                    .await?
                {
                    ReadonlyAuthorityOpen::Ready(authority) => return Ok((authority, tables)),
                    ReadonlyAuthorityOpen::NotInitialized(retry_config) => config = retry_config,
                }
                let delay =
                    JitterSchedule::new_default(backoff.next_delay()).next_bounded_interval();
                tokio::time::sleep(delay).await;
            }
        },
    ));
    Ok((probes, async move {
        let ((authority, tables), tracker) = start.await?;
        let bound = GatewayAuthorizer {
            authorizer: authority.authorizer().clone(),
            tables,
        };
        Ok((authority, bound, tracker))
    }))
}

/// Run one tracked quarantine + revocation-epoch + authz-epoch sync pass against `authority`.
///
/// Advances `authority`'s `last_security_sync_ms` ONLY when all three hooks succeed
/// (`status.all_ok()`), preventing partial-sync staleness masking.
pub fn sync_authority_security_state(
    tracker: &SecuritySyncTracker,
    pool: &AgentPool,
    authority: &Authority,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
) -> (SecuritySyncStatus, Result<()>) {
    let (status, res) = sync_security_state_tracked(
        tracker,
        pool,
        apply_quarantine,
        || authority.sync_revocation_epoch().map(|_| ()),
        || authority.sync_authz_epoch().map(|_| ()),
    );
    if status.all_ok() {
        authority.record_security_sync_at(tracker.last_sync_at_ms());
    }
    (status, res)
}

/// Spawn the canonical periodic `security-sync` task for a gateway `authority`.
///
/// `apply_quarantine` installs decoded quarantine records; most gateways pass
/// [`Authority::replace_quarantine_list`].
pub fn spawn_authority_security_sync<Q>(
    component: &'static str,
    stopping: watch::Receiver<bool>,
    tracker: Arc<SecuritySyncTracker>,
    pool: AgentPool,
    authority: Arc<Authority>,
    apply_quarantine: Q,
) -> JoinHandle<()>
where
    Q: Fn(&Authority, Vec<QuarantinedPrincipal>) -> Result<()> + Send + Sync + 'static,
{
    crate::runtime::spawn_periodic_blocking_task(
        component,
        "security-sync",
        DEFAULT_SECURITY_SYNC_INTERVAL,
        stopping,
        move || {
            sync_authority_security_state(&tracker, &pool, &authority, |records| {
                apply_quarantine(&authority, records)
            })
            .1
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{
        super::tests::{ToggleShieldTable, mount_shield_table, test_mtls},
        *,
    };
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use transport::{
        AgentEndpoint, AgentPoolConfig, MultiplexServices, ServerConfig, start_multiplex_tls,
    };

    struct AuthoritySyncFixture {
        _agent: transport::ServerHandle,
        shield_table: Arc<ToggleShieldTable>,
        pool: AgentPool,
        authority: Arc<Authority>,
    }

    async fn setup_fixture() -> Result<AuthoritySyncFixture> {
        let shield_table = Arc::new(ToggleShieldTable::default());
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(mount_shield_table(Arc::clone(&shield_table))),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let make_cfg = || -> Result<auth::Config> {
            let mut cfg = auth::Config::new("http://127.0.0.1:8080")?;
            cfg.network.allow_insecure_loopback = true;
            Ok(cfg)
        };

        // Seed `_gamja.auth.sessions` through the Console-owned credential-authority writer
        // (`Authority::new`), then open the read-only gateway handle (`Authority::open_readonly`)
        // under the `GatewayS3` peer cert—matching the production stateless-gateway contract (#968).
        let (console_cert, console_key) =
            mtls.issue_client(12, pki::PeerRole::Console, "console-1")?;
        let console_pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &console_cert, &console_key)?,
        )?;
        let seeder = Authority::new(console_pool.platform_tables(), make_cfg()?).await?;
        drop(seeder);
        drop(console_pool);

        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &mtls.cli_cert, &mtls.cli_key)?,
        )?;
        let authority = Authority::open_readonly(pool.platform_tables(), make_cfg()?).await?;
        Ok(AuthoritySyncFixture {
            _agent: agent,
            shield_table,
            pool,
            authority,
        })
    }

    fn quarantine_record(principal_id: &str) -> QuarantinedPrincipal {
        serde_json::from_value(serde_json::json!({
            "principal_id": principal_id,
            "reason": "ransomware",
            "worm_lock_id": null,
            "incident_id": format!("inc-{principal_id}"),
            "quarantined_at_ms": 10,
            "quarantined_by": "controller",
        }))
        .expect("valid quarantine fixture")
    }

    #[tokio::test]
    async fn sync_authority_security_state_applies_new_state_and_records_sync_once() -> Result<()> {
        let fx = setup_fixture().await?;
        fx.shield_table
            .set_quarantine_list(vec![quarantine_record("alice")])?;
        let tracker = SecuritySyncTracker::new(0, super::super::DEFAULT_SECURITY_MAX_STALENESS_MS);
        let before_auth_sync_ms = fx.authority.last_security_sync_ms();
        tokio::time::sleep(Duration::from_millis(2)).await;

        let apply_calls = AtomicUsize::new(0);
        let get_calls_before = fx.shield_table.get_item_calls.load(Ordering::Acquire);
        let (status, res) =
            sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                apply_calls.fetch_add(1, Ordering::AcqRel);
                fx.authority.replace_quarantine_list(records)
            });
        res?;
        assert!(status.all_ok());
        assert_eq!(apply_calls.load(Ordering::Acquire), 1);
        assert!(fx.authority.is_quarantined("alice"));
        assert!(tracker.last_sync_at_ms() > 0);
        assert!(fx.authority.last_security_sync_ms() > before_auth_sync_ms);

        // One pass performs: quarantine rev before + rev after (2), revocation epoch (1), and the
        // authz epoch = policy epoch + resource epoch (2) = 5 gets.
        let get_calls_delta =
            fx.shield_table.get_item_calls.load(Ordering::Acquire) - get_calls_before;
        assert_eq!(
            get_calls_delta, 5,
            "expected exactly one revocation and one authz epoch sync (no double sync)"
        );
        Ok(())
    }

    #[tokio::test]
    async fn sync_authority_security_state_preserves_state_on_error_and_retries_next_tick()
    -> Result<()> {
        let fx = setup_fixture().await?;
        fx.shield_table
            .set_quarantine_list(vec![quarantine_record("alice")])?;
        let tracker = SecuritySyncTracker::new(0, super::super::DEFAULT_SECURITY_MAX_STALENESS_MS);

        let (status, res) =
            sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                fx.authority.replace_quarantine_list(records)
            });
        res?;
        assert!(status.all_ok());
        assert!(fx.authority.is_quarantined("alice"));
        let last_good_sync_ms = tracker.last_sync_at_ms();
        let last_good_auth_sync_ms = fx.authority.last_security_sync_ms();

        // Inject a transient authority backend failure and mutate quarantine state behind it.
        fx.shield_table
            .set_quarantine_list(vec![quarantine_record("bob")])?;
        fx.shield_table
            .get_item_error_mode
            .store(1, Ordering::Release);

        let (err_status, err_res) =
            sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                fx.authority.replace_quarantine_list(records)
            });
        assert!(err_res.is_err());
        assert!(!err_status.all_ok());
        assert!(!err_status.revocation_ok);
        assert!(!err_status.authz_epoch_ok);
        assert!(
            fx.authority.is_quarantined("alice"),
            "last-known quarantine state must be preserved on error"
        );
        assert!(!fx.authority.is_quarantined("bob"));
        assert_eq!(tracker.last_sync_at_ms(), last_good_sync_ms);
        assert_eq!(fx.authority.last_security_sync_ms(), last_good_auth_sync_ms);

        // Clear the error and verify the next tick retries and applies the new state.
        fx.shield_table
            .get_item_error_mode
            .store(0, Ordering::Release);
        tokio::time::sleep(Duration::from_millis(2)).await;
        let (retry_status, retry_res) =
            sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                fx.authority.replace_quarantine_list(records)
            });
        retry_res?;
        assert!(retry_status.all_ok());
        assert!(!fx.authority.is_quarantined("alice"));
        assert!(fx.authority.is_quarantined("bob"));
        assert!(tracker.last_sync_at_ms() > last_good_sync_ms);
        assert!(fx.authority.last_security_sync_ms() > last_good_auth_sync_ms);
        Ok(())
    }

    #[tokio::test]
    async fn sync_authority_security_state_fails_closed_on_follower_conflict_and_unavailable()
    -> Result<()> {
        let fx = setup_fixture().await?;
        let tracker = SecuritySyncTracker::new(0, 1_000);
        let initial_auth_sync_ms = fx.authority.last_security_sync_ms();

        for mode in [2u8, 3u8] {
            fx.shield_table
                .get_item_error_mode
                .store(mode, Ordering::Release);
            let (status, res) =
                sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                    fx.authority.replace_quarantine_list(records)
                });
            assert!(res.is_err(), "mode {mode} must fail closed");
            assert!(!status.all_ok());
            assert_eq!(tracker.last_sync_at_ms(), 0);
            assert!(
                tracker.is_stale_configured(model::time::now_ms()),
                "stale tracker must remain stale on conflict/unavailable"
            );
            assert_eq!(
                fx.authority.last_security_sync_ms(),
                initial_auth_sync_ms,
                "authority sync timestamp must not advance on conflict/unavailable"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn spawn_authority_security_sync_runs_and_stops_cleanly_on_shutdown() -> Result<()> {
        let fx = setup_fixture().await?;
        fx.shield_table
            .set_quarantine_list(vec![quarantine_record("charlie")])?;
        let tracker = Arc::new(SecuritySyncTracker::new(
            0,
            super::super::DEFAULT_SECURITY_MAX_STALENESS_MS,
        ));
        let (stop_tx, stop_rx) = watch::channel(false);

        let applied = Arc::new(tokio::sync::Notify::new());
        let notify_applied = Arc::clone(&applied);
        let handle = spawn_authority_security_sync(
            "test-gw",
            stop_rx,
            Arc::clone(&tracker),
            fx.pool.clone(),
            Arc::clone(&fx.authority),
            move |authority, records| {
                authority.replace_quarantine_list(records)?;
                notify_applied.notify_one();
                Ok(())
            },
        );

        tokio::time::timeout(Duration::from_secs(2), applied.notified())
            .await
            .expect("spawned security-sync loop did not apply initial state in time");
        assert!(fx.authority.is_quarantined("charlie"));

        // Quarantine is applied before the epoch reads. Joining drains the in-flight
        // pass before we check that the composite sync succeeded.
        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("spawned security-sync loop did not stop cleanly on shutdown")
            .expect("spawned security-sync task panicked");
        assert!(tracker.last_sync_at_ms() > 0);
        Ok(())
    }

    #[tokio::test]
    async fn sync_authority_security_state_quarantine_only_failure_does_not_mask_staleness()
    -> Result<()> {
        let fx = setup_fixture().await?;
        let tracker = SecuritySyncTracker::new(0, 1_000);

        // Initial healthy sync establishes baseline timestamps.
        let (ok_status, ok_res) =
            sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                fx.authority.replace_quarantine_list(records)
            });
        ok_res?;
        assert!(ok_status.all_ok());
        let last_good_tracker_ms = tracker.last_sync_at_ms();
        let last_good_auth_ms = fx.authority.last_security_sync_ms();
        assert_eq!(last_good_tracker_ms, last_good_auth_ms);

        // Inject a quarantine-only failure (shield query fails while revocation/authz get_item succeeds).
        fx.shield_table
            .set_quarantine_list(vec![quarantine_record("mallory")])?;
        fx.shield_table.fail_queries.store(true, Ordering::Release);
        tokio::time::sleep(Duration::from_millis(2)).await;

        let (partial_status, partial_res) =
            sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                fx.authority.replace_quarantine_list(records)
            });
        assert!(partial_res.is_err());
        assert!(!partial_status.quarantine_ok);
        assert!(partial_status.revocation_ok);
        assert!(partial_status.authz_epoch_ok);
        assert!(!partial_status.all_ok());

        // Neither tracker nor authority sync timestamp may advance on partial failure.
        assert_eq!(
            tracker.last_sync_at_ms(),
            last_good_tracker_ms,
            "quarantine-only failure must not advance tracker timestamp"
        );
        assert_eq!(
            fx.authority.last_security_sync_ms(),
            last_good_auth_ms,
            "quarantine-only failure must not mask staleness by advancing authority sync timestamp"
        );
        assert!(
            tracker.is_stale_configured(last_good_tracker_ms.saturating_add(1_001)),
            "tracker must trip fail-closed staleness once max_staleness_ms elapses"
        );
        Ok(())
    }

    #[tokio::test]
    async fn stateless_gateway_boot_authorization_and_realtime_revocation_across_all_roles()
    -> Result<()> {
        use auth::{revocation::VerificationFreshness, static_key::CreateStaticKeyRequest};
        use contracts::table::platform_specs::{
            auth_sessions_spec, idp_directory_spec, idp_oidc_spec,
        };
        use model::Error;
        use pki::PeerRole;
        use std::net::{IpAddr, Ipv4Addr};

        let shield_table = Arc::new(ToggleShieldTable::default());
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            MultiplexServices::default().with_table(mount_shield_table(Arc::clone(&shield_table))),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let make_cfg = || -> Result<auth::Config> {
            let mut cfg = auth::Config::new("http://127.0.0.1:8080")?;
            cfg.network.allow_insecure_loopback = true;
            Ok(cfg)
        };
        let pool_for_role = |serial: u64, role: PeerRole, node: &str| -> Result<AgentPool> {
            let (cert, key) = mtls.issue_client(serial, role, node)?;
            AgentPool::direct(
                AgentEndpoint::direct(agent.address()),
                AgentPoolConfig::mtls(&mtls.ca, &cert, &key)?,
            )
        };

        // 1. Cold boot before Console initializes `_gamja.auth.sessions`:
        //    - Writable `Authority::new` under `GatewayFunction` fails closed with `Unauthorized`
        //      (must never write `_gamja.auth.sessions`).
        let fn_pool_cold = pool_for_role(20, PeerRole::GatewayFunction, "gw-function-cold")?;
        let new_cold_err = Authority::new(fn_pool_cold.platform_tables(), make_cfg()?)
            .await
            .err()
            .expect("GatewayFunction must not be able to run writable Authority::new");
        assert!(
            matches!(new_cold_err, Error::Unauthorized),
            "expected Unauthorized for GatewayFunction Authority::new on cold boot, got: {new_cold_err:?}"
        );
        let console_pool = pool_for_role(21, PeerRole::Console, "console-seed")?;
        console_pool
            .platform_tables()
            .ensure_table(&auth_sessions_spec())?;

        let cold = tokio::time::timeout(
            Duration::from_secs(5),
            Authority::open_readonly_classified(
                fn_pool_cold.platform_tables(),
                Box::new(make_cfg()?),
                Arc::new(model::time::SystemClock),
            ),
        )
        .await
        .map_err(Error::backend)??;
        assert!(matches!(cold, ReadonlyAuthorityOpen::NotInitialized(_)));
        tokio::time::timeout(
            Duration::from_secs(5),
            shield_table.missing_item_read.notified(),
        )
        .await
        .map_err(Error::backend)?;

        // Denied reads and unrelated ResourceExhausted errors must finish without retry.
        for mode in [4, 3] {
            shield_table
                .get_item_error_mode
                .store(mode, Ordering::Release);
            let (_probes, start) =
                open_readonly_gateway_authority(&fn_pool_cold, None, 120, make_cfg()?)?;
            let result = tokio::time::timeout(Duration::from_secs(5), start)
                .await
                .map_err(Error::backend)?;
            assert!(matches!(
                (mode, result),
                (4, Err(Error::Unauthorized)) | (3, Err(Error::ResourceExhausted(_)))
            ));
        }
        shield_table.get_item_error_mode.store(0, Ordering::Release);

        // 2. Credential authority (`Console`) seeds the authority and bumps the revocation epoch.
        let mut seed_cfg = make_cfg()?;
        seed_cfg.providers.bootstrap_admin_password = Some("boot-secret-123".to_owned().into());
        let seeder = Authority::new(console_pool.platform_tables(), seed_cfg).await?;
        let dir_spec = idp_directory_spec();
        let oidc_spec = idp_oidc_spec();
        console_pool.platform_tables().ensure_table(&dir_spec)?;
        console_pool.platform_tables().ensure_table(&oidc_spec)?;
        let initial_epoch = seeder.bump_revocation_epoch()?;
        assert_eq!(initial_epoch, 1);

        let created_key = seeder
            .create_static_key_as_root(CreateStaticKeyRequest {
                name: "gw-boot-revocation-test".into(),
                description: String::new(),
                namespace: Some("root".into()),
                role_arn: None,
                policy_json: None,
                expires_at: None,
            })
            .await?;

        // 3. Even after `_gamja.auth.sessions` and `_gamja.idp.directory` exist, writable
        //    `Authority::new` under `GatewayFunction` still fails closed (`Unauthorized`) because
        //    SCIM lookup-index backfill requires write permission that stateless gateways never hold.
        let new_warm_err = Authority::new(fn_pool_cold.platform_tables(), make_cfg()?)
            .await
            .err()
            .expect("GatewayFunction must not write SCIM lookup index on warm Authority::new");
        assert!(
            matches!(new_warm_err, Error::Unauthorized),
            "expected Unauthorized for GatewayFunction Authority::new on warm boot, got: {new_warm_err:?}"
        );

        // 4. Every stateless protocol gateway boots identically through
        //    `open_readonly_gateway_authority`, hydrates the cluster revocation epoch, reads both
        //    real-time revocation IdP tables, completes composite security sync, and sees live
        //    revocations at t = 0ms.
        let gateway_roles = [
            (PeerRole::GatewayS3, "gw-s3-1"),
            (PeerRole::GatewayTable, "gw-table-1"),
            (PeerRole::GatewayRegistry, "gw-registry-1"),
            (PeerRole::GatewayWebdav, "gw-webdav-1"),
            (PeerRole::GatewaySqs, "gw-sqs-1"),
            (PeerRole::GatewayRdb, "gw-rdb-1"),
            (PeerRole::GatewayFunction, "gw-function-1"),
            (PeerRole::GatewayKvstore, "gw-kvstore-1"),
        ];
        let mut booted = Vec::with_capacity(gateway_roles.len());
        for (idx, (role, node)) in gateway_roles.into_iter().enumerate() {
            let pool = pool_for_role(30 + idx as u64, role, node)?;
            let (_probes, start) = open_readonly_gateway_authority(&pool, None, 120, make_cfg()?)?;
            let (authority, tracker) = start.await?;
            assert_eq!(
                authority.local_revocation_epoch(),
                initial_epoch,
                "{role:?} must hydrate cluster revocation epoch at boot"
            );
            assert!(
                pool.platform_tables()
                    .resolve_readonly(&dir_spec.name)?
                    .is_some(),
                "{role:?} must be authorized to read `_gamja.idp.directory`"
            );
            assert!(
                pool.platform_tables()
                    .resolve_readonly(&oidc_spec.name)?
                    .is_some(),
                "{role:?} must be authorized to read `_gamja.idp.oidc`"
            );
            let (status, sync_res) =
                sync_authority_security_state(&tracker, &pool, &authority, |records| {
                    authority.replace_quarantine_list(records)
                });
            sync_res?;
            assert!(
                status.all_ok(),
                "{role:?} initial composite security sync must succeed"
            );
            assert!(
                authority
                    .signing_session_with_freshness(
                        &created_key.access_key,
                        VerificationFreshness::LiveControlPlane,
                    )
                    .await?
                    .is_some(),
                "{role:?} must verify active static key before revocation"
            );
            booted.push((role, pool, authority, tracker));
        }

        // 5. Revoke the static key through the credential authority and assert every stateless
        //    gateway rejects it immediately on live control-plane verification and picks up the
        //    bumped revocation epoch on sync.
        let session = seeder
            .local_login(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                "admin",
                "boot-secret-123".to_owned().into(),
            )
            .await?;
        seeder
            .revoke_static_key(
                &session.cookie,
                &session.csrf_token,
                &created_key.access_key,
            )
            .await?;
        let revoked_epoch = seeder.local_revocation_epoch();
        assert!(
            revoked_epoch > initial_epoch,
            "static key revocation must advance the cluster revocation epoch"
        );

        for (role, pool, authority, tracker) in &booted {
            assert!(
                authority
                    .signing_session_with_freshness(
                        &created_key.access_key,
                        VerificationFreshness::LiveControlPlane,
                    )
                    .await?
                    .is_none(),
                "{role:?} must reject revoked static key immediately under LiveControlPlane"
            );
            let (status, sync_res) =
                sync_authority_security_state(tracker, pool, authority, |records| {
                    authority.replace_quarantine_list(records)
                });
            sync_res?;
            assert!(
                status.all_ok(),
                "{role:?} post-revocation sync must succeed"
            );
            assert_eq!(
                authority.local_revocation_epoch(),
                revoked_epoch,
                "{role:?} must advance local_revocation_epoch after revocation sync"
            );
        }
        Ok(())
    }

    #[cfg(feature = "sigv4")]
    #[tokio::test]
    async fn run_authorizer_blocking_maps_eval_and_worker_failures_to_backend_without_running_work()
    -> Result<()> {
        use crate::sigv4::{
            GatewaySigV4Authorizer, GatewaySigV4Error, QuarantineMode, SigV4AuthzInput,
            VerificationFreshness,
        };
        use auth::{
            sigv4::{SigV4Credentials, SigV4Request, sha256_hex, sign_v4},
            static_key::CreateStaticKeyRequest,
        };
        use contracts::authz::ContextNeeds;
        use http::{HeaderMap, HeaderValue};

        let fx = setup_fixture().await?;
        let mut seed_cfg = auth::Config::new("http://127.0.0.1:8080")?;
        seed_cfg.network.allow_insecure_loopback = true;
        let seeder = Authority::new(
            PlatformTableClient::from_unified(Arc::clone(&fx.shield_table)),
            seed_cfg,
        )
        .await?;
        let allow_policy = r#"{
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "sqs:GetQueueUrl", "Resource": "arn:aws:sqs:us-east-1:root:orders"},
                {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": "arn:aws:dynamodb:us-east-1:root:table/orders", "Condition": {"StringEquals": {"dynamodb:LeadingKeys": ["k1"]}}}
            ]
        }"#;
        let created = seeder
            .create_static_key_as_root(CreateStaticKeyRequest {
                name: "sigv4-eval-backend-test".into(),
                description: "test".into(),
                namespace: Some("root".into()),
                role_arn: None,
                policy_json: Some(allow_policy.into()),
                expires_at: None,
            })
            .await?;
        let ak = created.access_key;
        let sk = created.secret_access_key.expose_secret().to_owned();

        let tracker = Arc::new(SecuritySyncTracker::new(
            0,
            super::super::DEFAULT_SECURITY_MAX_STALENESS_MS,
        ));
        let (status, sync_res) =
            sync_authority_security_state(&tracker, &fx.pool, &fx.authority, |records| {
                fx.authority.replace_quarantine_list(records)
            });
        sync_res?;
        assert!(status.all_ok());

        let authorizer = GatewaySigV4Authorizer::new(
            "us-east-1",
            &["sqs"],
            300,
            Some(Arc::clone(&fx.authority)),
        )
        .with_sync_tracker(tracker);

        let now_secs = 1_700_000_000u64;
        let amz_date = "20231114T221320Z";
        let body = b"{}";
        let payload_hash = sha256_hex(body);
        let auth_hdr = sign_v4(
            SigV4Credentials {
                access_key: &ak,
                secret_key: &sk,
                region: "us-east-1",
                service: "sqs",
            },
            "POST",
            "/",
            "",
            &[
                ("host", "localhost"),
                (contracts::headers::amz::CONTENT_SHA256, &payload_hash),
                (contracts::headers::amz::DATE, amz_date),
            ],
            amz_date,
            &payload_hash,
        );
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("localhost"));
        headers.insert(
            contracts::headers::amz::CONTENT_SHA256,
            HeaderValue::from_str(&payload_hash).unwrap(),
        );
        headers.insert(
            contracts::headers::amz::DATE,
            HeaderValue::from_static(amz_date),
        );
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&auth_hdr).unwrap(),
        );
        let verified = authorizer
            .verify_session_at(
                SigV4Request {
                    method: "POST",
                    path: "/",
                    query: "",
                    headers: &headers,
                    body,
                },
                QuarantineMode::AlwaysBlock,
                now_secs,
            )
            .await
            .expect("valid signed request must authenticate");

        let protected_runs = AtomicUsize::new(0);
        let run_protected = |res: std::result::Result<(), GatewaySigV4Error>| {
            if res.is_ok() {
                protected_runs.fetch_add(1, Ordering::AcqRel);
            }
            res
        };
        let input = |action: &str, resource: &str| SigV4AuthzInput {
            action: action.to_owned(),
            resource_arn: resource.to_owned(),
            deny_message: "caller policy denies operation",
            ..Default::default()
        };

        // 1. Healthy allow runs protected work; genuine policy denial returns AccessDenied without work.
        run_protected(
            authorizer
                .authorize_session(
                    &verified,
                    input("sqs:GetQueueUrl", "arn:aws:sqs:us-east-1:root:orders"),
                )
                .await,
        )
        .expect("allowed action must succeed");
        assert_eq!(protected_runs.load(Ordering::Acquire), 1);

        let denied = run_protected(
            authorizer
                .authorize_session(
                    &verified,
                    input("sqs:DeleteQueue", "arn:aws:sqs:us-east-1:root:orders"),
                )
                .await,
        )
        .expect_err("ungranted action must be denied");
        assert!(
            matches!(denied, GatewaySigV4Error::AccessDenied(ref m) if m == "caller policy denies operation"),
            "expected AccessDenied, got {denied:?}"
        );
        assert_eq!(protected_runs.load(Ordering::Acquire), 1);

        // 2. Transient evaluation errors (backend failure + saturation) on both CachedDataPlane and
        //    LiveControlPlane return Backend and never execute protected work.
        for (mode, expected_substr) in [
            (1u8, "remote internal service error"),
            (3u8, "authority backend unavailable"),
        ] {
            fx.shield_table
                .get_item_error_mode
                .store(mode, Ordering::Release);
            for freshness in [
                VerificationFreshness::CachedDataPlane,
                VerificationFreshness::LiveControlPlane,
            ] {
                fx.authority.authorizer().invalidate_cache();
                let err = run_protected(
                    authorizer
                        .authorize_session_with_freshness(
                            &verified,
                            input("sqs:GetQueueUrl", "arn:aws:sqs:us-east-1:root:orders"),
                            freshness,
                        )
                        .await,
                )
                .expect_err("transient evaluation error must fail closed");
                assert!(
                    matches!(err, GatewaySigV4Error::Backend(ref msg) if msg.contains(expected_substr)),
                    "mode={mode} freshness={freshness:?}: expected Backend containing '{expected_substr}', got {err:?}"
                );
            }
        }
        assert_eq!(
            protected_runs.load(Ordering::Acquire),
            1,
            "protected work must not run after evaluation failures"
        );

        // 3. A failed authorization worker (panic inside spawn_blocking) returns Backend without work.
        fx.shield_table
            .get_item_error_mode
            .store(0, Ordering::Release);
        let worker_err = run_protected(
            authorizer
                .authorize_session_with_loader(
                    &verified,
                    input(
                        "dynamodb:GetItem",
                        "arn:aws:dynamodb:us-east-1:root:table/orders",
                    ),
                    Some(
                        |_: &ContextNeeds| -> std::result::Result<
                            auth::authz::LazyResourceContext,
                            GatewaySigV4Error,
                        > {
                            panic!("simulated authorization worker crash");
                        },
                    ),
                )
                .await,
        )
        .expect_err("failed authorization worker must fail closed");
        assert!(
            matches!(worker_err, GatewaySigV4Error::Backend(ref msg) if msg == "authorization worker failed"),
            "expected Backend worker failure, got {worker_err:?}"
        );
        assert_eq!(protected_runs.load(Ordering::Acquire), 1);

        // 4. Clearing the fault restores normal allow behavior.
        run_protected(
            authorizer
                .authorize_session(
                    &verified,
                    input("sqs:GetQueueUrl", "arn:aws:sqs:us-east-1:root:orders"),
                )
                .await,
        )
        .expect("allowed action must succeed once backend recovers");
        assert_eq!(protected_runs.load(Ordering::Acquire), 2);
        Ok(())
    }
}
