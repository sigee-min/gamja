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

