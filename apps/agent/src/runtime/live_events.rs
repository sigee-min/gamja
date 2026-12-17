//! Agent-local live CloudEvents ring and `:7000` extension RPC handler.

use contracts::events::{
    LiveEventRing, LiveEventsRpcReq, LiveEventsRpcResp, MAX_LIVE_EVENTS_PUBLISH_BATCH,
};
use model::{Error, Result};
use std::sync::Arc;
use transport::LiveEventsRpcHandler;

/// Owns the per-node bounded [`LiveEventRing`] (16k, drop-oldest) exposed on `/v1/events/{publish,poll}`.
pub struct AgentLiveEventsRpc {
    ring: Arc<LiveEventRing>,
}

impl AgentLiveEventsRpc {
    pub fn new() -> Self {
        Self {
            ring: Arc::new(LiveEventRing::with_default_capacity()),
        }
    }

    pub fn with_ring(ring: Arc<LiveEventRing>) -> Self {
        Self { ring }
    }

    pub fn ring(&self) -> &Arc<LiveEventRing> {
        &self.ring
    }
}

impl Default for AgentLiveEventsRpc {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveEventsRpcHandler for AgentLiveEventsRpc {
    fn handle(&self, req: LiveEventsRpcReq) -> Result<LiveEventsRpcResp> {
        match req {
            LiveEventsRpcReq::PublishBatch { events } => {
                if events.len() > MAX_LIVE_EVENTS_PUBLISH_BATCH {
                    return Err(Error::InvalidArgument(
                        format!(
                            "live events publish batch exceeds maximum ({MAX_LIVE_EVENTS_PUBLISH_BATCH})"
                        )
                        .into(),
                    ));
                }
                for event in &events {
                    event.validate()?;
                }
                let (accepted, latest_seq) = self.ring.push_batch(events);
                Ok(LiveEventsRpcResp::Published {
                    accepted,
                    latest_seq,
                    dropped_total: self.ring.dropped_total(),
                })
            }
            LiveEventsRpcReq::Poll(poll_req) => {
                if poll_req.account.is_empty() || poll_req.namespace.is_empty() {
                    return Err(Error::InvalidArgument(
                        "live events poll requires non-empty account and namespace".into(),
                    ));
                }
                Ok(LiveEventsRpcResp::Poll(self.ring.poll(&poll_req)))
            }
        }
    }
}

