//! `ErasurePolicy::Auto` summary wire projection.

use super::ErasureSummaryReply;
use contracts::replication::ErasureScheme;
use transport::control::ErasureStatusReply;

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
