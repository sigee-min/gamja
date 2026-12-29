use super::super::{
    admin::TableTelemetryAgentAdmin,
    workers::{ControllerLoopContext, maintenance_loop, spawn_controller_loops},
};
use super::{
    services::{DataServices, ReplicationAndShield},
    storage::StoragePlane,
};
use crate::{
    config::AgentConfig,
    lifecycle::{AutoSealWorker, HealerWorker, ReclaimWorker},
};
use contracts::{
    agent::{AgentAdmin, MaintenanceKind, NodeState, OnlineGcRequest},
    events::{EVENTS_RING_DROPPED_TOTAL_METRIC, EventSeverity, LiveEventRing},
};
use gateway_kit::{SupervisedWorker, TaskSupervisor};
use model::{
    Error, Result,
    log::{self, Field, LogLevel},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use transport::{
    MetricsServerHandle, MetricsSnapshot, MetricsSource, MultiplexServices, PreboundListener,
    RpcMetrics, ServerConfig, start_metrics_server, start_multiplex_tls,
};

struct AgentMetricsSource {
    replication: Option<Arc<crate::lifecycle::ReplicationCluster>>,
    admin: Arc<super::super::AgentAdminService>,
    router: Arc<pool::MicroStoreRouter>,
    rpc: Arc<RpcMetrics>,
    table: Arc<super::super::microstore_routing::MicroStoreTableRouter>,
    live_events_ring: Arc<LiveEventRing>,
    s3_events: Arc<crate::runtime::s3_events::S3EventDispatcherMetrics>,
    sqs: Arc<sqs::SqsEngine>,
}

impl MetricsSource for AgentMetricsSource {
    fn snapshot(&self) -> MetricsSnapshot {
        let telemetry = self.admin.telemetry().ok();
        let fenced = self.router.all_shards_fenced()
            || telemetry
                .as_ref()
                .and_then(|t| t.status.replication.as_ref())
                .is_some_and(|r| r.fenced);
        let node_state = telemetry.as_ref().map_or_else(
            || {
                if fenced {
                    NodeState::Fenced
                } else if self.router.any_shard_fenced() {
                    NodeState::Degraded
                } else {
                    self.admin.current_node_state()
                }
            },
            |t| t.status.node_state,
        );
        let table = Some(self.table.telemetry_snapshot(self.rpc.table_snapshot()));
        MetricsSnapshot {
            ready: !fenced
                && node_state != NodeState::Maintenance
                && self.replication.as_ref().is_none_or(|r| r.ready()),
            fenced,
            node_state,
            telemetry,
            rpc: Some(self.rpc.snapshot()),
            table,
        }
    }

    fn extra_openmetrics(&self) -> Option<String> {
        let dropped = self.live_events_ring.dropped_total();
        let mut metrics = format!(
            "# HELP {EVENTS_RING_DROPPED_TOTAL_METRIC} Total live trace CloudEvents dropped due to ring overflow.\n\
             # TYPE {EVENTS_RING_DROPPED_TOTAL_METRIC} counter\n\
             {EVENTS_RING_DROPPED_TOTAL_METRIC} {dropped}\n"
        );
        metrics.push_str(&pool::approval::Runtime::table_kv_projection_openmetrics());
        metrics.push_str(&self.s3_events.render_openmetrics());
        metrics.push_str(&self.sqs.render_timer_openmetrics());
        render_journal_usage(&self.router, &mut metrics);
        Some(metrics)
    }
}

/// Protected and total payload bytes of each approval lane, and what holds reuse back:
/// 0 nothing, 1 old rows waiting for metadata space (writes go on), 2 no later commit
/// (metadata space), 3 an open reader, 4 old rows not proven (the journal is read-only),
/// 5 outstanding claims exceed metadata space (leadership is blocked).
fn render_journal_usage(router: &pool::MicroStoreRouter, out: &mut String) {
    use std::fmt::Write as _;
    out.push_str(
        "# TYPE gamja_approval_journal_used_bytes gauge\n\
         # TYPE gamja_approval_journal_capacity_bytes gauge\n\
         # TYPE gamja_approval_journal_reuse_hold gauge\n",
    );
    for shard in router.shards().iter() {
        let Ok(status) = shard.runtime().pending_status() else {
            continue;
        };
        let id = shard.shard_id;
        for (lane, payload) in status.payload.iter().enumerate() {
            let labels = format!("{{shard=\"{id}\",lane=\"{lane}\"}}");
            let _ = writeln!(
                out,
                "gamja_approval_journal_used_bytes{labels} {}",
                payload.used
            );
            let _ = writeln!(
                out,
                "gamja_approval_journal_capacity_bytes{labels} {}",
                payload.capacity
            );
        }
        let _ = writeln!(
            out,
            "gamja_approval_journal_reuse_hold{{shard=\"{id}\"}} {}",
            status.hold as u8
        );
    }
}

const ONLINE_GC_WORKER_STATE_BYTES: usize = 4096;

pub(super) struct RpcAndMetrics {
    pub(super) rpc_addr: SocketAddr,
    pub(super) metrics: Option<MetricsServerHandle>,
    pub(super) metrics_addr: Option<SocketAddr>,
}

pub(super) fn start_rpc_and_metrics(
    config: &AgentConfig,
    storage: &mut StoragePlane,
    data: &DataServices,
    repl_shield: &ReplicationAndShield,
    services: MultiplexServices,
    id_vault_client: Option<gateway_kit::http::IdVaultStsClient>,
    prebound_listener: Option<PreboundListener>,
) -> Result<RpcAndMetrics> {
    let credits = storage.credits.take();
    let (ca, cert, key) = storage.tls_tuple().ok_or(Error::InvalidArgument(
        "gamja-agent requires mTLS (GAMJA_CONTROLLER or GAMJA_TLS_DIR)".into(),
    ))?;
    let router_for_mem = Arc::clone(&storage.microstore_router);
    let node_budget = Arc::clone(storage.microstore_router.memory_budget());
    let mut server_cfg = ServerConfig::mtls(config.network.rpc_bind);
    server_cfg.prebound_listener = prebound_listener;
    server_cfg.allow_console_admin = config.security.allow_console_admin;
    server_cfg.max_workers = (config.network.max_blocking_workers * 2)
        .max(storage.zero_knob.background_worker_threads)
        .clamp(4, 32);
    server_cfg.max_connections = storage.zero_knob.max_connections.clamp(1, 1024);
    server_cfg.node_credits = credits;
    const DRAINING_ADMIN_FRAME_CAP_BYTES: usize = 64 * 1024;
    server_cfg.memory_reserve = Some(Arc::new(move |bytes| {
        if router_for_mem.all_shards_fenced() {
            if bytes <= DRAINING_ADMIN_FRAME_CAP_BYTES {
                // Keep bounded control-plane admin RPCs (status/telemetry) reachable so
                // operators/controllers observe `NodeState::Fenced`; all data-plane ops
                // fail closed at every fenced shard.
                return Ok(Box::new(()));
            }
            return Err(Error::OutcomeUnknown(
                "all local micro-store shards are fenced".into(),
            ));
        }
        if router_for_mem.all_shards_draining() {
            if bytes <= DRAINING_ADMIN_FRAME_CAP_BYTES {
                // Keep bounded control-plane admin RPCs (status/telemetry/node_state)
                // reachable after Store drain; data-plane ops still fail closed at Store.
                return Ok(Box::new(()));
            }
            return Err(Error::ResourceExhausted("raw store is draining".into()));
        }
        Ok(Box::new(
            node_budget.reserve(bytes, volume::budget::Class::General)?,
        ))
    }));

    if let Some(repl) = &repl_shield.replication {
        data.table_router.attach_decision_cluster(repl)?;
        repl.attach_peer_pool(Arc::clone(&storage.peer_pool))?;
        let cluster = Arc::clone(repl);
        server_cfg.ready = Some(Arc::new(move || cluster.require_ready()));
    }

    if let Some(handle) = &storage.bootstrap_handle
        && let Some(ctrl) = handle.controller().cloned()
    {
        let map = handle.cluster_map().clone();
        if let Some(repl) = &repl_shield.replication {
            repl.attach_cluster_map(map.clone());
        }
        let peers = storage.peer_pool.clone();
        let leader = move |group| -> Result<transport::AgentEndpoint> {
            let lookup = || map.read(|state| state.group_leader(group));
            Ok(match lookup() {
                Some(endpoint) => endpoint,
                None => {
                    map.sync(&ctrl, 0)?;
                    lookup()
                        .ok_or_else(|| Error::outcome_unknown("no live decision group leader"))?
                }
            })
        };
        data.table_router.attach_decision_peers(move |group| {
            peers.table_client(leader(group)?.address, Duration::from_secs(5))
        })?;
    }

    let rpc_agent_admin = Arc::new(TableTelemetryAgentAdmin::new(
        repl_shield.admin.clone(),
        data.table_router.clone(),
    ));
    let services = services.with_agent_admin(rpc_agent_admin.clone());

    let server = start_multiplex_tls(server_cfg, services, cert, key, ca)?;
    data.table_router
        .attach_auto_rag_runtime(server.runtime_handle().clone(), id_vault_client);
    repl_shield
        .s3_event_dispatcher
        .attach_tokio_handle(server.runtime_handle().clone());
    let rpc_addr = server.address();
    let rpc_metrics: Arc<RpcMetrics> = server.rpc_metrics();
    rpc_agent_admin.attach_rpc_metrics(rpc_metrics.clone());
    let advertised = config
        .network
        .advertise_addr
        .clone()
        .unwrap_or_else(|| rpc_addr.to_string());
    repl_shield.admin.set_rpc_addr(advertised);
    *storage.server_slot.lock() = Some(server);
    let metrics = if let Some(metrics_bind) = config.network.metrics_bind {
        let source = Arc::new(AgentMetricsSource {
            replication: repl_shield.replication.clone(),
            admin: repl_shield.admin.clone(),
            router: Arc::clone(&storage.microstore_router),
            rpc: rpc_metrics.clone(),
            table: data.table_router.clone(),
            live_events_ring: Arc::clone(&data.live_events_ring),
            s3_events: Arc::clone(repl_shield.s3_event_dispatcher.metrics()),
            sqs: Arc::clone(&data.sqs_engine),
        });
        let handle = start_metrics_server(metrics_bind, source)?;
        let bound = handle.address();
        repl_shield.admin.set_metrics_addr(Some(bound.to_string()));
        Some(handle)
    } else {
        None
    };
    let metrics_addr = metrics.as_ref().map(MetricsServerHandle::address);

    Ok(RpcAndMetrics {
        rpc_addr,
        metrics,
        metrics_addr,
    })
}

pub(super) fn spawn_background_workers(
    config: &AgentConfig,
    storage: &StoragePlane,
    data: &DataServices,
    repl_shield: &ReplicationAndShield,
) -> Result<TaskSupervisor> {
    let workers = TaskSupervisor::new();
    let node_budget = storage.microstore_router.memory_budget();

    if let Some(repl) = &repl_shield.replication {
        let cluster = Arc::clone(repl);
        // Startup waits for one attempt. It can submit durable writes, so the
        // election worker must run it even when the caller is a Tokio task.
        let (started, first) = std::sync::mpsc::channel();
        let mut startup = Some(started);
        workers
            .spawn_periodic(
                "gamja-replica-election",
                config
                    .replication
                    .as_ref()
                    .ok_or_else(|| Error::conflict("replication configuration missing"))?
                    .rpc_timeout()
                    .div_f32(4.0)
                    .clamp(Duration::from_millis(50), Duration::from_millis(500)),
                move || {
                    if let Err(error) = cluster.tick() {
                        log::warn(
                            "gamja-agent",
                            "replica not ready",
                            &[Field::display("reason", &error)],
                        );
                    }
                    if let Some(tx) = startup.take() {
                        let _ = tx.send(());
                    }
                    Ok(())
                },
            )?
            .wake();
        first
            .recv()
            .map_err(|_| Error::backend_message("election worker stopped during startup"))?;
        if let Some(interval) = repl.sweep_interval() {
            HealerWorker::register(&workers, repl, node_budget, interval)?;
        }
        ReclaimWorker::register(&workers, repl, node_budget, repl.reclaim_interval())?;
        if let Some(interval) = repl.auto_seal_interval() {
            AutoSealWorker::register(&workers, repl, node_budget, interval)?;
        }
    }

    // Bounded background non-blocking epoch-guarded online GC thread (`gamja-online-gc`).
    if config.gc.interval_secs > 0 {
        let gc_lease =
            node_budget.reserve(ONLINE_GC_WORKER_STATE_BYTES, volume::budget::Class::General)?;
        let gc_housekeeping = data.housekeeping.clone();
        let gc_for_stop = data.housekeeping.clone();
        let gc_maint = storage.maintenance.clone();
        let interval = Duration::from_secs(config.gc.interval_secs);
        let gc_worker = SupervisedWorker::spawn_periodic("gamja-online-gc", interval, move || {
            let _lease = &gc_lease;
            let _guard = gc_maint.enter(MaintenanceKind::OnlineGc);
            gc_housekeeping
                .try_run_gc_once(OnlineGcRequest::default())
                .map(|_| ())
        })?
        .with_on_shutdown(move || gc_for_stop.request_gc_stop());
        workers.register(gc_worker);
    }

    // Bounded `P2` idle bit-rot scrubber worker (`gamja-scrubber`).
    if config.gc.scrub_interval_secs > 0 {
        let scrub_lease =
            node_budget.reserve(ONLINE_GC_WORKER_STATE_BYTES, volume::budget::Class::General)?;
        let scrub_housekeeping = data.housekeeping.clone();
        let scrub_fabric = storage.slab_plane.fabric.clone();
        let scrub_maint = storage.maintenance.clone();
        let scrub_interval = Duration::from_secs(config.gc.scrub_interval_secs);
        workers.spawn_periodic("gamja-scrubber", scrub_interval, move || {
            let _lease = &scrub_lease;
            let report = {
                let _guard = scrub_maint.enter(MaintenanceKind::Scrub);
                scrub_housekeeping.scrub_once(Some(scrub_fabric.as_ref()))?
            };
            log_scrub_report(report, log::log);
            Ok(())
        })?;
    }

    // Background catalog retirement & share orphan maintenance thread.
    let publications = crate::StackPublicationService::new(data.table_router.clone());
    let maint_catalog = data.catalog.clone();
    workers.spawn("gamja-agent-maint", move |signal| {
        maintenance_loop(publications, maint_catalog, signal);
        Ok(())
    })?;

    // Background `P2` telemetry sampling & `_gamja_ops` rollup worker (`gamja-telemetry`).
    let telem_ref = data.telemetry_engine.clone();
    workers.spawn_periodic("gamja-telemetry", Duration::from_secs(10), move || {
        telem_ref.sample_once().map(|_| ())
    })?;

    // Supervised table background workers (`TtlReaper`, `SpfreshMaintainer`, `GsiApplier`, `AutoRagWorker`).
    data.table_router.spawn_workers(&workers)?;
    let signal = repl_shield
        .replication
        .as_ref()
        .map(|cluster| cluster.retirement_signal())
        .unwrap_or_default();
    data.table_router
        .spawn_retirement_worker(&workers, signal)?;

    // Supervised per-shard durable S3 object-event outbox dispatchers (`\x82s3evt/`).
    repl_shield.s3_event_dispatcher.spawn_workers(&workers)?;

    // Supervised RDB maintenance worker: reaps idle-in-transaction sessions (releasing row locks
    // and TOAST extents) and drains committed undelivered SQS outbox records on startup + periodically.
    let rdb_ref = Arc::clone(&data.rdb_engine);
    // The drain waits synchronously for storage approval, so this thread must hold no Tokio runtime.
    workers.spawn_periodic("gamja-rdb-maint", Duration::from_secs(2), move || {
        let _ = rdb_ref.reap_idle_transactions();
        let _ = futures_executor::block_on(rdb_ref.drain_pending_outbox());
        Ok(())
    })?;

    // Supervised stack branch saga reconciler: resumes stuck `Creating`/`Deleting` stack rows
    // whose 15s saga lease elapsed (crash recovery).
    let stack_reconcile = Arc::clone(&data.stack_branch);
    workers.spawn_periodic(
        "gamja-stack-branch-reconcile",
        Duration::from_secs(5),
        move || {
            stack_reconcile
                .reconcile_once()
                .map(|_| ())
                .map_err(model::Error::from)
        },
    )?;

    // Background 5s heartbeat thread + k=32 tree topology & quota sync when enrolled with gamja-controller.
    if let Some((ctrl, cluster_map)) = storage.bootstrap_handle.as_ref().and_then(|h| {
        h.controller()
            .cloned()
            .map(|ctrl| (ctrl, h.cluster_map().clone()))
    }) {
        let local_group_id = config
            .replication
            .as_ref()
            .map_or(contracts::replication::ReplicaGroupId([1; 16]), |r| {
                r.group_id
            });
        let gsi_router: Arc<dyn crate::table_runtime::GsiPartitionRouter> =
            Arc::new(crate::table_runtime::ClusterGsiPartitionRouter::new(
                contracts::table::PartitionId(1),
                local_group_id,
                ctrl.clone(),
                cluster_map.clone(),
                Arc::clone(&storage.peer_pool),
            ));
        data.table_router.attach_gsi_router(gsi_router);
        spawn_controller_loops(ControllerLoopContext {
            controller: ctrl,
            cluster_map: &cluster_map,
            admin: &repl_shield.admin,
            tree_state: &storage.tree_state,
            slab_plane: &storage.slab_plane,
            table_router: &data.table_router,
            replication: &repl_shield.replication,
            quota: &data.quota,
            shield: &repl_shield.shield,
            ilm: &data.ilm,
            snapshot_scheduler: &data.snapshot_scheduler,
            workers: &workers,
            heartbeat_wake: storage.heartbeat_wake.clone(),
            config,
        })?;
    }

    Ok(workers)
}

/// Publish every finding from the bounded tick via the existing structured operational log.
/// Do not accumulate reports across scheduled ticks.
fn log_scrub_report(
    report: pool::ScrubReport,
    mut emit: impl FnMut(LogLevel, &str, &str, &[Field<'_>]),
) {
    for event in report.events {
        let level = match event.severity {
            EventSeverity::Info => LogLevel::Info,
            EventSeverity::Warning => LogLevel::Warn,
            EventSeverity::Critical => LogLevel::Error,
        };
        emit(
            level,
            "gamja-scrubber",
            &event.event_type,
            &[
                Field::str("event_id", &event.id),
                Field::str("source", &event.source),
                Field::str("subject", &event.subject),
                Field::display("data", &event.data),
            ],
        );
    }
}
