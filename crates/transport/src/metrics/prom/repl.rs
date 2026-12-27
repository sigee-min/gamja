use crate::metrics::PrometheusEncoder;
use contracts::agent::AgentStatus;

pub(super) fn render_replication_metrics(
    enc: &mut PrometheusEncoder,
    st: &AgentStatus,
    snapshot_fenced: bool,
) {
    render_quorum_metrics(enc, st, snapshot_fenced);
    let Some(repl) = &st.replication else {
        return;
    };
    render_peer_metrics(enc, &repl.peers);
    render_ec_and_reconcile_metrics(enc, repl);
}

fn render_quorum_metrics(enc: &mut PrometheusEncoder, st: &AgentStatus, snapshot_fenced: bool) {
    // Tier 1 Replication & Tier 2 Erasure Coding metrics
    let repl_term = st
        .replication
        .as_ref()
        .map_or(st.last_term.get(), |r| r.term.get());
    let repl_committed = st
        .replication
        .as_ref()
        .map_or(st.committed_order, |r| r.committed_order);
    let repl_applied = st
        .replication
        .as_ref()
        .map_or(st.applied_order, |r| r.applied_order);
    let repl_fenced = st
        .replication
        .as_ref()
        .map_or(snapshot_fenced, |r| r.fenced);

    enc.gauge(
        "gamja_repl_term",
        "Current Tier 1 quorum replication authority term.",
    )
    .value(repl_term);

    enc.gauge(
        "gamja_repl_committed_order",
        "Highest quorum-committed log order.",
    )
    .value(repl_committed);

    enc.gauge(
        "gamja_repl_applied_order",
        "Highest locally applied log order.",
    )
    .value(repl_applied);

    enc.gauge(
        "gamja_repl_fenced",
        "Whether this replica is currently authority-fenced (1=fenced, 0=active).",
    )
    .value(u8::from(repl_fenced));
}

fn render_peer_metrics(enc: &mut PrometheusEncoder, peers: &[contracts::replication::PeerStatus]) {
    let mut reachable = enc.gauge(
        "gamja_repl_peer_reachable",
        "Whether each replication peer is reachable (1=yes, 0=no).",
    );
    for peer in peers {
        reachable
            .labeled()
            .label("peer_node", &peer.node)
            .label("peer_replica", peer.replica)
            .finish(u8::from(peer.reachable));
    }

    let mut durable = enc.gauge(
        "gamja_repl_peer_durable_order",
        "Highest durable log order acknowledged by each peer.",
    );
    for peer in peers {
        durable
            .labeled()
            .label("peer_node", &peer.node)
            .label("peer_replica", peer.replica)
            .finish(peer.durable_order);
    }
}

fn render_ec_and_reconcile_metrics(
    enc: &mut PrometheusEncoder,
    repl: &contracts::replication::ReplicationStatus,
) {
    enc.gauge(
        "gamja_ec_local_shards",
        "Number of Tier 2 erasure-coded shards stored locally.",
    )
    .value(repl.local_shards);

    enc.gauge(
        "gamja_ec_local_shard_bytes",
        "Total bytes occupied by local Tier 2 shards.",
    )
    .value(repl.local_shard_bytes);

    enc.gauge(
        "gamja_ec_stripe_manifests",
        "Number of committed Tier 2 stripe manifests.",
    )
    .value(repl.stripe_manifests);

    let report = repl.last_reconcile.clone().unwrap_or_default();
    enc.gauge(
        "gamja_ec_reconcile_stripes",
        "Stripe counts from the latest self-healing sweep.",
    )
    .sample(&[("state", "scanned")], report.stripes_scanned)
    .sample(&[("state", "healthy")], report.stripes_healthy)
    .sample(&[("state", "degraded")], report.stripes_degraded)
    .sample(&[("state", "unrecoverable")], report.stripes_unrecoverable)
    .sample(&[("state", "repaired")], report.stripes_repaired);

    enc.counter(
        "gamja_ec_reconcile_bytes_repaired_total",
        "Bytes repaired during self-healing.",
    )
    .value(report.bytes_repaired);

    enc.gauge(
        "gamja_ec_reconcile_brake_active",
        "Whether a reconciler safety brake tripped (1=active, 0=clear).",
    )
    .value(u8::from(report.brake_triggered.is_some()));

    enc.counter(
        "gamja_ec_auto_sealed_segments_total",
        "Total closed segments asynchronously auto-sealed into Tier 2 EC.",
    )
    .value(repl.auto_seal.sealed_segments_total);

    enc.counter(
        "gamja_ec_auto_sealed_bytes_total",
        "Total segment bytes asynchronously auto-sealed into Tier 2 EC.",
    )
    .value(repl.auto_seal.sealed_bytes_total);

    enc.gauge(
        "gamja_ec_orphan_pending_deletes",
        "Pending obsolete Tier 2 shards awaiting grace-window deletion.",
    )
    .value(repl.orphan_gc.pending_deletes);

    let orphan_deleted_total = repl
        .orphan_gc
        .deleted_remote_shards_total
        .saturating_add(repl.orphan_gc.deleted_local_orphans_total);
    enc.counter(
        "gamja_ec_orphan_deleted_total",
        "Total obsolete Tier 2 shards deleted via grace-window sweep.",
    )
    .value(orphan_deleted_total);

    enc.counter(
        "gamja_ec_orphan_reclaimed_bytes_total",
        "Total Tier 2 shard payload bytes reclaimed by orphan shard GC.",
    )
    .value(repl.orphan_gc.reclaimed_shard_bytes_total);
}
