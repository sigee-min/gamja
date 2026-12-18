//! Control-plane separation for `gamja-controller`:
//!
//! - [`DurableControlPlane`]: strongly consistent Raft-replicated state, leader/quorum
//!   authority, WAL-backed proposals, and monotonic durable revision streams.
//! - [`EphemeralControlPlane`]: high-churn volatile RAM runtime state (agent heartbeats,
//!   live controller peer health, telemetry rollups, incremental topology deltas,
//!   and runtime webhook caches) with zero Raft WAL fsyncs and zero durable revision bumps.

mod durable;
mod ephemeral;

pub use durable::DurableControlPlane;
pub use ephemeral::{
    EphemeralControlPlane, EphemeralRuntime, GrayFailureBrakeNotice, PeerHealth, PeerHealthTable,
    PeerProbeEpoch, SelfReplicaView,
};
