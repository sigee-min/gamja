use super::validate_node_id;
use crate::agent::{MAX_AGENT_REASON_BYTES, NodeState};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Maximum drain timeout accepted for `DrainNodeRequest` (1 hour).
const MAX_DRAIN_NODE_TIMEOUT_MS: u64 = 3_600_000;

const fn default_drain_node_timeout_ms() -> u64 {
    60_000
}

/// Request to evacuate replica groups from a target storage node prior to maintenance/removal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainNodeRequest {
    pub target_node_id: String,
    #[serde(default = "default_drain_node_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub force: bool,
}

impl DrainNodeRequest {
    pub fn validate(&self) -> Result<()> {
        validate_node_id(&self.target_node_id)?;
        if self.timeout_ms == 0 || self.timeout_ms > MAX_DRAIN_NODE_TIMEOUT_MS {
            return Err(Error::InvalidArgument(
                "drain node timeout_ms outside allowed bounds".into(),
            ));
        }
        if self.reason.len() > MAX_AGENT_REASON_BYTES {
            return Err(Error::InvalidArgument(
                "drain node reason exceeds maximum length".into(),
            ));
        }
        Ok(())
    }
}

/// Controller reply summarizing node drain admission and remaining replica group evacuations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainNodeReply {
    pub target_node_id: String,
    pub accepted: bool,
    pub node_state: NodeState,
    pub evacuated_groups: u64,
    pub remaining_groups: u64,
    #[serde(default)]
    pub detail: String,
}
