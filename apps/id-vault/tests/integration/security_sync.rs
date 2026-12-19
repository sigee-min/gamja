//! Integration contract tests for `PeerRole::IdVault` security sync and least-privilege
//! `_gamja.shield.quarantine` read access (#2856).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use contracts::{
    security_shield::{QuarantineTarget, QuarantinedPrincipal},
    shield::{put_quarantine_record_transact, quarantine_record_item},
    table::{
        AttributeValue, GetItemReq, KeyScalar, PlatformTableClient, PutItemReq, ReturnValues,
        TableId, TableKey,
        platform_specs::{shield_events_spec, shield_quarantine_spec},
    },
};
use contracts_test_support::MemTable;
use gateway_kit::{
    http::test_support::ClusterTestPki,
    security::{
        SecuritySyncStatus, SecuritySyncTracker, sync_authority_security_state,
        sync_security_state_tracked,
    },
};
use id_vault::authz_bridge::IamBridge;
use model::{Error, Result, time::now_ms};
use pki::PeerRole;
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig, ServerHandle,
    TableServices, start_multiplex_tls,
};

const ORIGIN: &str = "https://id.gamja.test";
const QUARANTINED_PRINCIPAL: &str = "user-quarantined-2856";

struct IdVaultPeerFixture {
    agent: ServerHandle,
    pool: AgentPool,
    quarantine_tid: TableId,
    events_tid: TableId,
}

impl IdVaultPeerFixture {
    async fn start() -> Result<Self> {
        let mem_tables = Arc::new(MemTable::new());
        let seed_tables = PlatformTableClient::from_unified(Arc::clone(&mem_tables));

        // Seed `_gamja.auth.*` tables as a normal cluster does.
        let seed_auth =
            auth::Authority::new(seed_tables.clone(), auth::Config::new(ORIGIN)?).await?;
        seed_auth.quiesce(Duration::from_secs(2)).await?;

        // Ensure `_gamja.shield.quarantine` and `_gamja.shield.events` exist (as in stack/cluster deployments).
        let quarantine_tid = seed_tables.ensure_table(&shield_quarantine_spec())?;
        let events_tid = seed_tables.ensure_table(&shield_events_spec())?;

        // Insert one active quarantine record and bump the monotonic revision counter.
        let record = QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: QUARANTINED_PRINCIPAL.to_owned(),
                reason: "ransomware-burst-test".to_owned(),
                worm_lock_id: None,
            },
            incident_id: "inc-2856".to_owned(),
            quarantined_at_ms: now_ms(),
            quarantined_by: "shield".to_owned(),
        };
        let tx = put_quarantine_record_transact(quarantine_tid, &record, None)?;
        seed_tables.tables().transact_write(&tx)?;

        let svcs = MultiplexServices::default().with_table(
            TableServices::new(mem_tables.clone())
                .with_directory(mem_tables.clone())
                .with_platform_ensure(mem_tables),
        );

        let pki = ClusterTestPki::new();
        let ca = pki.ca_pem();
        let (srv_cert, srv_key) = pki.leaf(PeerRole::Agent, "agent-1");
        let (id_cert, id_key) = pki.leaf(PeerRole::IdVault, "id-vault-1");

        let agent = start_multiplex_tls(
            ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            svcs,
            srv_cert.as_bytes(),
            srv_key.as_bytes(),
            ca.as_bytes(),
        )?;

        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(ca.as_bytes(), id_cert.as_bytes(), id_key.as_bytes())?,
        )?;
        let pool_wait = pool.clone();
        tokio::task::spawn_blocking(move || pool_wait.wait_ready(Duration::from_secs(5)))
            .await
            .map_err(|_| Error::ResourceExhausted("agent wait worker failed".into()))??;

        Ok(Self {
            agent,
            pool,
            quarantine_tid,
            events_tid,
        })
    }

    fn shutdown(self) -> Result<()> {
        self.agent.shutdown()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn id_vault_security_sync_applies_quarantine_and_stays_fresh_past_stale_boundary()
-> Result<()> {
    let fixture = IdVaultPeerFixture::start().await?;

    let authority =
        auth::Authority::new(fixture.pool.platform_tables(), auth::Config::new(ORIGIN)?).await?;

    // Controlled time past the 120s staleness window.
    let max_staleness_ms = 120_000;
    let stale_ms = now_ms().saturating_sub(max_staleness_ms + 5_000);
    let tracker = Arc::new(SecuritySyncTracker::new(stale_ms, max_staleness_ms));
    let bridge =
        IamBridge::new(Arc::clone(&authority), "us-east-1").with_sync_tracker(Arc::clone(&tracker));

    // Before sync, stale state must fail closed with "security sync stale".
    let pre_err = bridge
        .check_sync_freshness()
        .expect_err("tracker past staleness window must reject before sync");
    assert!(
        matches!(&pre_err, Error::Backend(msg) if msg.to_string().contains("security sync stale")),
        "expected 'security sync stale', got {pre_err:?}"
    );

    // Run composite security sync through the real `PeerRole::IdVault` mTLS path.
    let sync_pool = fixture.pool.clone();
    let sync_auth = Arc::clone(&authority);
    let sync_tracker = Arc::clone(&tracker);
    let (status, res) = tokio::task::spawn_blocking(move || {
        sync_authority_security_state(&sync_tracker, &sync_pool, &sync_auth, |records| {
            sync_auth.replace_quarantine_list(records)
        })
    })
    .await
    .map_err(|_| Error::ResourceExhausted("sync worker failed".into()))?;

    assert_eq!(
        status,
        SecuritySyncStatus {
            quarantine_ok: true,
            revocation_ok: true,
            authz_epoch_ok: true,
        },
        "composite security sync must succeed across quarantine, revocation, and authz; res={res:?}, bridge_freshness={:?}",
        bridge.check_sync_freshness()
    );
    assert!(res.is_ok(), "security sync returned error: {res:?}");
    assert!(
        authority.is_quarantined(QUARANTINED_PRINCIPAL),
        "active quarantine record must be applied to Authority"
    );
    assert!(
        tracker.last_sync_at_ms() > stale_ms,
        "freshness timestamp must advance after composite sync succeeds"
    );
    assert_eq!(
        authority.last_security_sync_ms(),
        tracker.last_sync_at_ms(),
        "Authority freshness must match tracker after all_ok"
    );
    bridge
        .check_sync_freshness()
        .expect("IamBridge must accept requests past the prior stale boundary once sync succeeds");

    authority.quiesce(Duration::from_secs(2)).await?;
    fixture.shutdown()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn id_vault_peer_rbac_denies_quarantine_write_ensure_and_other_shield_tables() -> Result<()> {
    let fixture = IdVaultPeerFixture::start().await?;
    let pool = fixture.pool.clone();
    let quarantine_tid = fixture.quarantine_tid;
    let events_tid = fixture.events_tid;

    tokio::task::spawn_blocking(move || -> Result<()> {
        let tables = pool.platform_tables();

        // Ensure on `_gamja.shield.quarantine` is denied (use fresh client so it hits the wire RPC, not local cache).
        let ensure_err = pool
            .platform_tables()
            .ensure_table(&shield_quarantine_spec())
            .expect_err("IdVault must not be able to ensure _gamja.shield.quarantine");
        assert!(
            matches!(ensure_err, Error::Unauthorized),
            "expected Unauthorized for ensure on quarantine, got {ensure_err:?}"
        );

        // Read on `_gamja.shield.quarantine` is allowed.
        let resolved = tables.resolve_readonly(&shield_quarantine_spec().name)?;
        assert_eq!(resolved, Some(quarantine_tid));

        // Write on `_gamja.shield.quarantine` is denied.
        let record = QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: "attempted-write".to_owned(),
                reason: "should-be-denied".to_owned(),
                worm_lock_id: None,
            },
            incident_id: "inc-write".to_owned(),
            quarantined_at_ms: now_ms(),
            quarantined_by: "id-vault".to_owned(),
        };
        let put_err = tables
            .tables()
            .put_item(&PutItemReq {
                table_id: quarantine_tid,
                item: quarantine_record_item(&record, None)?,
                condition: None,
                return_values: ReturnValues::None,
            })
            .expect_err("IdVault must not be able to write _gamja.shield.quarantine");
        assert!(
            matches!(put_err, Error::Unauthorized),
            "expected Unauthorized for put_item on quarantine, got {put_err:?}"
        );

        // Read on another shield table (`_gamja.shield.events`) is denied (both schema lookup and item read).
        let events_resolve_err = tables
            .resolve_readonly(&shield_events_spec().name)
            .expect_err("IdVault must not resolve _gamja.shield.events");
        assert!(
            matches!(events_resolve_err, Error::Unauthorized),
            "expected Unauthorized for resolve_readonly on shield.events, got {events_resolve_err:?}"
        );

        let events_get_err = tables
            .tables()
            .get_item(&GetItemReq {
                table_id: events_tid,
                key: TableKey {
                    pk: KeyScalar::String("probe".to_owned()),
                    sk: Some(KeyScalar::String("probe".to_owned())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .expect_err("IdVault must not read _gamja.shield.events");
        assert!(
            matches!(events_get_err, Error::Unauthorized),
            "expected Unauthorized for get_item on shield.events, got {events_get_err:?}"
        );

        // Ensure on `_gamja.shield.events` is denied.
        let events_ensure_err = tables
            .ensure_table(&shield_events_spec())
            .expect_err("IdVault must not ensure _gamja.shield.events");
        assert!(
            matches!(events_ensure_err, Error::Unauthorized),
            "expected Unauthorized for ensure on shield.events, got {events_ensure_err:?}"
        );

        // Write on `_gamja.shield.events` is denied.
        let events_put_err = tables
            .tables()
            .put_item(&PutItemReq {
                table_id: events_tid,
                item: BTreeMap::from([
                    ("pk".to_owned(), AttributeValue::S("probe".to_owned())),
                    ("sk".to_owned(), AttributeValue::S("probe".to_owned())),
                ]),
                condition: None,
                return_values: ReturnValues::None,
            })
            .expect_err("IdVault must not write _gamja.shield.events");
        assert!(
            matches!(events_put_err, Error::Unauthorized),
            "expected Unauthorized for put_item on shield.events, got {events_put_err:?}"
        );

        Ok(())
    })
    .await
    .map_err(|_| Error::ResourceExhausted("rbac worker failed".into()))??;

    fixture.shutdown()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn id_vault_sync_failure_preserves_stale_state_and_attempts_all_components() -> Result<()> {
    let fixture = IdVaultPeerFixture::start().await?;
    let authority =
        auth::Authority::new(fixture.pool.platform_tables(), auth::Config::new(ORIGIN)?).await?;

    let max_staleness_ms = 120_000;
    let stale_ms = now_ms().saturating_sub(max_staleness_ms + 5_000);
    let tracker = Arc::new(SecuritySyncTracker::new(stale_ms, max_staleness_ms));
    let bridge =
        IamBridge::new(Arc::clone(&authority), "us-east-1").with_sync_tracker(Arc::clone(&tracker));

    // Case 1: Quarantine apply failure must NOT advance freshness and must still run revocation & authz.
    let rev_runs = Arc::new(AtomicUsize::new(0));
    let authz_runs = Arc::new(AtomicUsize::new(0));
    {
        let sync_pool = fixture.pool.clone();
        let sync_auth = Arc::clone(&authority);
        let sync_tracker = Arc::clone(&tracker);
        let rev_runs_c = Arc::clone(&rev_runs);
        let authz_runs_c = Arc::clone(&authz_runs);
        let (status, res) = tokio::task::spawn_blocking(move || {
            sync_security_state_tracked(
                &sync_tracker,
                &sync_pool,
                |_records| Err(Error::Backend("injected quarantine failure".into())),
                || {
                    rev_runs_c.fetch_add(1, Ordering::SeqCst);
                    sync_auth.sync_revocation_epoch().map(|_| ())
                },
                || {
                    authz_runs_c.fetch_add(1, Ordering::SeqCst);
                    sync_auth.sync_authz_epoch().map(|_| ())
                },
            )
        })
        .await
        .map_err(|_| Error::ResourceExhausted("sync worker failed".into()))?;

        assert_eq!(
            status,
            SecuritySyncStatus {
                quarantine_ok: false,
                revocation_ok: true,
                authz_epoch_ok: true,
            }
        );
        assert!(res.is_err());
        assert_eq!(rev_runs.load(Ordering::SeqCst), 1);
        assert_eq!(authz_runs.load(Ordering::SeqCst), 1);
        assert_eq!(tracker.last_sync_at_ms(), stale_ms);
        let err = bridge
            .check_sync_freshness()
            .expect_err("failed quarantine sync must keep tracker stale");
        assert!(
            matches!(&err, Error::Backend(msg) if msg.to_string().contains("security sync stale"))
        );
    }

    // Case 2: Revocation failure must NOT advance freshness even when quarantine & authz succeed.
    {
        let sync_pool = fixture.pool.clone();
        let sync_auth = Arc::clone(&authority);
        let sync_tracker = Arc::clone(&tracker);
        let authz_runs_c = Arc::clone(&authz_runs);
        let (status, res) = tokio::task::spawn_blocking(move || {
            sync_security_state_tracked(
                &sync_tracker,
                &sync_pool,
                |records| sync_auth.replace_quarantine_list(records),
                || Err(Error::Backend("injected revocation failure".into())),
                || {
                    authz_runs_c.fetch_add(1, Ordering::SeqCst);
                    sync_auth.sync_authz_epoch().map(|_| ())
                },
            )
        })
        .await
        .map_err(|_| Error::ResourceExhausted("sync worker failed".into()))?;

        assert_eq!(
            status,
            SecuritySyncStatus {
                quarantine_ok: true,
                revocation_ok: false,
                authz_epoch_ok: true,
            }
        );
        assert!(res.is_err());
        assert_eq!(authz_runs.load(Ordering::SeqCst), 2);
        assert_eq!(tracker.last_sync_at_ms(), stale_ms);
        let err = bridge
            .check_sync_freshness()
            .expect_err("failed revocation sync must keep tracker stale");
        assert!(
            matches!(&err, Error::Backend(msg) if msg.to_string().contains("security sync stale"))
        );
    }

    // Case 3: Authz epoch failure must NOT advance freshness even when quarantine & revocation succeed.
    {
        let sync_pool = fixture.pool.clone();
        let sync_auth = Arc::clone(&authority);
        let sync_tracker = Arc::clone(&tracker);
        let rev_runs_c = Arc::clone(&rev_runs);
        let (status, res) = tokio::task::spawn_blocking(move || {
            sync_security_state_tracked(
                &sync_tracker,
                &sync_pool,
                |records| sync_auth.replace_quarantine_list(records),
                || {
                    rev_runs_c.fetch_add(1, Ordering::SeqCst);
                    sync_auth.sync_revocation_epoch().map(|_| ())
                },
                || Err(Error::Backend("injected authz failure".into())),
            )
        })
        .await
        .map_err(|_| Error::ResourceExhausted("sync worker failed".into()))?;

        assert_eq!(
            status,
            SecuritySyncStatus {
                quarantine_ok: true,
                revocation_ok: true,
                authz_epoch_ok: false,
            }
        );
        assert!(res.is_err());
        assert_eq!(rev_runs.load(Ordering::SeqCst), 2);
        assert_eq!(tracker.last_sync_at_ms(), stale_ms);
        let err = bridge
            .check_sync_freshness()
            .expect_err("failed authz sync must keep tracker stale");
        assert!(
            matches!(&err, Error::Backend(msg) if msg.to_string().contains("security sync stale"))
        );
    }

    authority.quiesce(Duration::from_secs(2)).await?;
    fixture.shutdown()
}
