//! Authenticated, bounded TCP / mTLS wire transport for Tier 1 Quorum replication RPCs.

mod client;
pub(crate) mod server;
pub(crate) mod wire;

#[cfg(test)]
mod tests;

pub use client::ReplicationClient;

use crate::{ServerConfig, ServerHandle};
use contracts::replication::QuorumReplica;
use model::Result;
use std::sync::Arc;

/// Start a loopback-only plaintext replication RPC server serving Tier 1 Quorum.
///
/// Fails closed if `config.bind` is not a loopback address.
pub fn start_replication(
    config: ServerConfig,
    quorum: Option<Arc<dyn QuorumReplica>>,
) -> Result<ServerHandle> {
    crate::server::start_replication_server(config, quorum, None)
}

/// Start an mTLS-authenticated replication RPC server serving Tier 1 Quorum.
pub fn start_replication_tls(
    config: ServerConfig,
    quorum: Option<Arc<dyn QuorumReplica>>,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<ServerHandle> {
    let tls = pki::tls::server(certificate_pem, key_pem, client_ca_pem)?;
    crate::server::start_replication_server(config, quorum, Some(tls))
}
