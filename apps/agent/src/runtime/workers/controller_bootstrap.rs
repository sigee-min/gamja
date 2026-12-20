//! Initial controller synchronization and background worker startup helpers.

use super::{
    ControllerLoopContext, HeartbeatLoopContext, LiveHeartbeatClient,
    control_sync::{
        ControlSyncInit, ControlSyncLoopContext, ControlSyncMailbox, LiveControlSyncBackend,
        control_sync_loop, sync_placement_policy, sync_runtime_limits,
        sync_topology_from_cluster_map,
    },
    epoch_watch_loop, heartbeat_loop,
};
use crate::lifecycle::{AgentIlmRuntime, AgentSnapshotRuntime, spawn_periodic};
use contracts::{agent::AgentAdmin, controller::ControlDomainRevisions};
use gateway_kit::ShutdownSignal;
use model::Result;
use std::{sync::Arc, time::Duration};

pub(super) struct InitialControllerSync {
    mailbox: ControlSyncMailbox,
    applied: ControlDomainRevisions,
    ilm_synced: bool,
}

pub(super) fn perform_initial_controller_sync(
    ctx: &ControllerLoopContext<'_>,
) -> Result<InitialControllerSync> {
    let topology = sync_topology_from_cluster_map(
        &ctx.controller,
        ctx.cluster_map,
        ctx.tree_state,
        ctx.slab_plane,
        ctx.table_router,
    );
    let req = ctx.admin.build_heartbeat_request(ctx.admin.status()?);
    let reply = ctx.controller.heartbeat(&req)?;
    if let Some(desired) = reply.desired_state {
        ctx.admin.sync_desired_state(desired);
    }
    let revs = reply.domain_revisions;
    let quota = ctx.quota.sync_from_controller(&ctx.controller);
    let shield = ctx.shield.sync_from_controller(&ctx.controller);
    let policy = sync_placement_policy(&ctx.controller, ctx.admin);
    let limits = sync_runtime_limits(&ctx.controller, ctx.admin);
    let ilm_synced = ctx.ilm.sync_from_controller(&ctx.controller);
    if !ilm_synced {
        model::log::warn(
            "gamja-agent",
            "initial ILM and storage profile sync incomplete; bucket writes remain gated until retry succeeds",
            &[model::log::Field::u64(
                "controller_sync_errors_total",
                ctx.ilm.stats().controller_sync_errors_total,
            )],
        );
    }
    let _ = ctx.snapshot_scheduler.sync_from_controller(&ctx.controller);

    let init = ControlSyncInit {
        topology,
        limits,
        policy,
        quota,
        shield,
    };
    let (mailbox, applied) = ControlSyncMailbox::after_bootstrap(revs, init);
    Ok(InitialControllerSync {
        mailbox,
        applied,
        ilm_synced,
    })
}

pub(super) fn spawn_epoch_and_lifecycle_workers(ctx: &ControllerLoopContext<'_>) -> Result<()> {
    let shield_sink = crate::runtime::shield::ControllerShieldEventSink::new();
    ctx.shield.attach_event_sink(Arc::clone(&shield_sink) as _);
    let shield_ctrl = ctx.controller.clone();
    ctx.workers.spawn("gamja-shield-ctrl-sink", move |signal| {
        while !signal.is_stopped() {
            if let Some(event) = shield_sink.recv_timeout(Duration::from_millis(100))
                && let Err(err) = shield_ctrl.ingest_outbox_event(&event)
            {
                model::log::warn(
                    "gamja-agent",
                    "failed to forward shield alert to controller outbox",
                    &[
                        model::log::Field::display("event_id", &event.id),
                        model::log::Field::display("error", &err),
                    ],
                );
            }
        }
        while let Some(event) = shield_sink.try_pop() {
            let _ = shield_ctrl.ingest_outbox_event(&event);
        }
        Ok(())
    })?;
    let epoch_ctrl = ctx.controller.clone();
    let epoch_map = ctx.cluster_map.clone();
    let epoch_admin = ctx.admin.clone();
    let epoch_tree = ctx.tree_state.clone();
    let epoch_slab = ctx.slab_plane.clone();
    let epoch_repl = ctx.replication.clone();
    ctx.workers.spawn("gamja-agent-epoch", move |signal| {
        epoch_watch_loop(
            epoch_ctrl,
            epoch_map,
            epoch_admin,
            epoch_tree,
            epoch_slab,
            epoch_repl,
            signal,
        );
        Ok(())
    })?;
    // Storage profile, binding, and policy sync runs solely in `gamja-agent-ctrl-sync`
    // so placement stays current even when `ilm_interval_secs = 0` disables sweeps.
    spawn_periodic(
        ctx.workers,
        "gamja-ilm-worker",
        ctx.config.lifecycle.ilm_interval_secs,
        ctx.ilm.clone(),
        |_, _| true,
        AgentIlmRuntime::tick_at,
    )?;
    let controller = ctx.controller.clone();
    spawn_periodic(
        ctx.workers,
        "gamja-snapshot-worker",
        ctx.config.lifecycle.snapshot_interval_secs,
        ctx.snapshot_scheduler.clone(),
        move |rt, _| rt.sync_from_controller(&controller),
        AgentSnapshotRuntime::tick_at,
    )?;
    Ok(())
}

pub(super) fn spawn_control_sync_and_heartbeat_workers(
    ctx: ControllerLoopContext<'_>,
    initial: InitialControllerSync,
    interval: Duration,
) -> Result<()> {
    let mailbox = Arc::new(initial.mailbox);
    let sync_signal = ShutdownSignal::new();

    let fallback_interval = interval.max(Duration::from_secs(5));
    let ilm_refresh_interval = match ctx.config.lifecycle.ilm_interval_secs {
        0 => fallback_interval,
        secs => Duration::from_secs(secs),
    };
    let sync_ctx = ControlSyncLoopContext {
        backend: LiveControlSyncBackend {
            controller: ctx.controller.clone(),
            admin: ctx.admin.clone(),
            tree_state: ctx.tree_state.clone(),
            slab_plane: ctx.slab_plane.clone(),
            table_router: ctx.table_router.clone(),
            quota: ctx.quota.clone(),
            shield: ctx.shield.clone(),
            ilm: ctx.ilm.clone(),
            cluster_map: ctx.cluster_map.clone(),
        },
        mailbox: Arc::clone(&mailbox),
        initial_applied: initial.applied,
        initial_ilm_synced: initial.ilm_synced,
        retry_interval: interval,
        fallback_interval,
        ilm_refresh_interval,
    };
    ctx.workers.spawn_with_signal(
        "gamja-agent-ctrl-sync",
        sync_signal.clone(),
        move |signal| {
            control_sync_loop(sync_ctx, signal);
            Ok(())
        },
    )?;

    let hb_ctx = HeartbeatLoopContext {
        client: LiveHeartbeatClient {
            controller: ctx.controller,
            admin: ctx.admin.clone(),
            tree_state: ctx.tree_state.clone(),
        },
        mailbox,
        sync_signal,
        interval,
    };
    ctx.workers
        .spawn_with_signal("gamja-agent-hb", ctx.heartbeat_wake, move |signal| {
            heartbeat_loop(hb_ctx, signal);
            Ok(())
        })?;
    Ok(())
}
