//! `:9090` probes/metrics source for `gamja-controller`.

use crate::consensus::ConsensusEngine;
use contracts::agent::NodeState;
use std::sync::Arc;
use transport::{MetricsSnapshot, MetricsSource, PrometheusEncoder, RpcMetrics};

/// Readiness, RPC route metrics and controller-owned catalog series.
pub(crate) struct ControllerMetrics {
    pub(crate) consensus: Arc<ConsensusEngine>,
    pub(crate) rpc: Arc<RpcMetrics>,
}

impl MetricsSource for ControllerMetrics {
    fn snapshot(&self) -> MetricsSnapshot {
        let ready = self.consensus.has_active_quorum();
        MetricsSnapshot {
            ready,
            fenced: !ready,
            node_state: NodeState::Active,
            telemetry: None,
            rpc: Some(self.rpc.snapshot()),
            table: None,
        }
    }

    fn extra_openmetrics(&self) -> Option<String> {
        Some(render_catalog_series(
            crate::table_api::table_id_conflicts_total(),
        ))
    }
}

fn render_catalog_series(table_id_conflicts: u64) -> String {
    let mut enc = PrometheusEncoder::with_capacity(256);
    enc.counter(
        "gamja_controller_table_id_conflicts_total",
        "Platform-table adoptions refused because the TableId is held by another table.",
    )
    .value(table_id_conflicts);
    enc.into_string()
}

