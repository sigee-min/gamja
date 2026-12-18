//! Telemetry rollup, doctor, preflight, and erasure-policy summary proxies.

use super::{ErasureSummaryReply, OpsProxyService};
use contracts::{
    ops::{ClusterTelemetrySummary, DoctorReport, PreflightReport, RollupWindow},
    replication::ErasureScheme,
};
use model::Result;
use transport::control::ErasureStatusReply;

impl OpsProxyService {
    pub fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        self.controller()?.cluster_telemetry(window)
    }

    pub fn doctor(&self) -> Result<DoctorReport> {
        self.controller()?.doctor_report()
    }

    pub fn preflight(&self) -> Result<PreflightReport> {
        self.controller()?.preflight_report()
    }

    pub fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        self.controller()?.get_erasure_status().map(Into::into)
    }
}

impl From<ErasureStatusReply> for ErasureSummaryReply {
    fn from(status: ErasureStatusReply) -> Self {
        let resolution = status.resolution;
        let (parity_layout, node_tolerance) = match resolution.tier2_scheme {
            Some(scheme) => (format_scheme(scheme), scheme.guaranteed_tolerable_losses()),
            None => {
                let tol = resolution.tier1_replicas.saturating_sub(1) / 2;
                let layout = match resolution.tier1_replicas {
                    0 => "0 replicas (no parity)".to_owned(),
                    1 => "1-way single-node (no parity)".to_owned(),
                    replicas => format!("{replicas}-way synchronous mirror"),
                };
                (layout, tol)
            }
        };
        Self {
            policy: status.policy,
            healthy_nodes: status.healthy_nodes,
            resolution,
            active_policy_id: status.active_policy_id,
            parity_layout,
            node_tolerance,
        }
    }
}

fn format_scheme(scheme: ErasureScheme) -> String {
    match scheme {
        ErasureScheme::Rs {
            data_shards,
            parity_shards,
        } => format!(
            "RS({data_shards}+{parity_shards}) · {data_shards} data + {parity_shards} parity"
        ),
        ErasureScheme::Lrc {
            data_shards,
            local_parities,
            global_parities,
        } => format!(
            "LRC({data_shards}+{local_parities}+{global_parities}) · {data_shards} data + {local_parities} local + {global_parities} global"
        ),
    }
}
