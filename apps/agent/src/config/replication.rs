use super::helpers::{
    DEFAULT_PEER_CAPACITY_BYTES, DEFAULT_RPC_TIMEOUT_MS, MAX_CATCHUP_BYTES, MAX_RPC_TIMEOUT_MS,
    MIN_CATCHUP_BYTES, MIN_RPC_TIMEOUT_MS, normalize_path, paths_overlap, resolve,
    synthetic_peer_pool_id, valid_domain_id, valid_path, validate_backing_devices,
};
use contracts::replication::{
    AuthorityTerm, MAX_REPLICAS_PER_GROUP, MAX_SEGMENT_BYTES, ReconcilePolicy, ReplicaGroupId,
    ReplicaId, ReplicaRole,
};
use gateway_kit::default_true;
use model::{Error, Result};
use placement::replication::MAX_REPLICATION_TARGETS;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use transport::{ClientConfig, ReplicationClient};

const fn default_term() -> u64 {
    1
}
const fn default_max_catchup_bytes() -> u64 {
    replication::DEFAULT_MAX_CATCHUP_BYTES
}
const fn default_rpc_timeout_ms() -> u64 {
    DEFAULT_RPC_TIMEOUT_MS
}
const fn default_peer_capacity_bytes() -> u64 {
    DEFAULT_PEER_CAPACITY_BYTES
}
const fn default_peer_weight() -> u8 {
    1
}

/// Replication role for a node participating in 2-Tier Asymmetric Replication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicationRole {
    Primary,
    Follower,
}

impl ReplicationRole {
    pub const fn to_contract(self) -> ReplicaRole {
        match self {
            Self::Primary => ReplicaRole::Primary,
            Self::Follower => ReplicaRole::Follower,
        }
    }
}

/// Peer replica descriptor for Tier 1 quorum + Tier 2 EC shard placement.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationPeer {
    pub replica_id: ReplicaId,
    pub node: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rack: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    pub address: SocketAddr,
    #[serde(default = "default_true")]
    pub quorum: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backing_devices: Vec<String>,
    #[serde(default = "default_peer_capacity_bytes")]
    pub capacity_bytes: u64,
    #[serde(default)]
    pub unavailable_bytes: u64,
    #[serde(default = "default_peer_weight")]
    pub weight: u8,
    #[serde(default)]
    pub draining: bool,
    #[serde(default)]
    pub unhealthy: bool,
}

impl ReplicationPeer {
    pub fn pool_id_hex(&self) -> String {
        self.pool
            .clone()
            .unwrap_or_else(|| synthetic_peer_pool_id(self.replica_id))
    }

    pub fn connect(
        &self,
        timeout: Duration,
        tls: Option<(&[u8], &[u8], &[u8])>,
        bearer: Option<&str>,
    ) -> Result<ReplicationClient> {
        let mut config = if let Some(tok) = bearer {
            ClientConfig::new(self.address, tok)
        } else {
            ClientConfig::mtls(self.address)
        };
        config.timeout = timeout;
        config.max_stream_bytes = MAX_SEGMENT_BYTES;
        if let Some((ca, cert, key)) = tls {
            ReplicationClient::with_tls(self.replica_id, config, ca, cert, key)
        } else {
            ReplicationClient::with_config(self.replica_id, config)
        }
    }
}

/// Optional 2-Tier Asymmetric Replication configuration (`[replication]`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationConfig {
    pub replica_id: ReplicaId,
    pub group_id: ReplicaGroupId,
    pub role: ReplicationRole,
    #[serde(default = "default_term")]
    pub term: u64,
    pub catchup_directory: PathBuf,
    #[serde(default = "default_max_catchup_bytes")]
    pub max_catchup_bytes: u64,
    #[serde(default = "default_rpc_timeout_ms")]
    pub rpc_timeout_ms: u64,
    #[serde(default)]
    pub backing_devices: Vec<String>,
    #[serde(default)]
    pub peers: Vec<ReplicationPeer>,
    #[serde(default)]
    pub reconcile: ReconcilePolicy,
}

impl ReplicationConfig {
    pub(crate) fn single_member(replica_id: ReplicaId, catchup_directory: PathBuf) -> Self {
        Self {
            replica_id,
            group_id: ReplicaGroupId(replica_id.0),
            role: ReplicationRole::Primary,
            term: default_term(),
            catchup_directory,
            max_catchup_bytes: default_max_catchup_bytes(),
            rpc_timeout_ms: default_rpc_timeout_ms(),
            backing_devices: Vec::new(),
            peers: Vec::new(),
            reconcile: ReconcilePolicy::default(),
        }
    }

    pub fn rpc_timeout(&self) -> Duration {
        Duration::from_millis(self.rpc_timeout_ms)
    }

    pub(super) fn resolve_paths(&mut self, base: &Path) {
        self.catchup_directory = resolve(base, &self.catchup_directory);
    }

    pub(super) fn validate(
        &self,
        node_id: &str,
        rack: &str,
        has_tls: bool,
        devices: &[PathBuf],
    ) -> Result<()> {
        self.replica_id.validate()?;
        self.group_id.validate()?;
        if !valid_domain_id(node_id) || (!rack.is_empty() && !valid_domain_id(rack)) {
            return Err(Error::InvalidArgument(
                "invalid replication node_id or rack identifier".into(),
            ));
        }
        validate_backing_devices(&self.backing_devices)?;
        if self.role == ReplicationRole::Primary {
            AuthorityTerm(self.term).validate()?;
        }
        if !valid_path(&self.catchup_directory) {
            return Err(Error::InvalidArgument(
                "invalid replication catchup directory path".into(),
            ));
        }
        if !(MIN_CATCHUP_BYTES..=MAX_CATCHUP_BYTES).contains(&self.max_catchup_bytes)
            || !(MIN_RPC_TIMEOUT_MS..=MAX_RPC_TIMEOUT_MS).contains(&self.rpc_timeout_ms)
        {
            return Err(Error::InvalidArgument(
                "replication catchup budget or RPC timeout out of bounds".into(),
            ));
        }
        self.reconcile.validate()?;

        let catchup_dir = normalize_path(&self.catchup_directory);
        for dev in devices {
            let other = normalize_path(dev);
            if paths_overlap(&catchup_dir, &other) {
                return Err(Error::InvalidArgument(
                    "replication catchup_directory must not overlap storage device paths".into(),
                ));
            }
        }
        if self.peers.len() >= MAX_REPLICATION_TARGETS {
            return Err(Error::InvalidArgument(
                "replication peer count exceeds MAX_REPLICATION_TARGETS".into(),
            ));
        }
        let quorum_peers = self.peers.iter().filter(|p| p.quorum).count();
        if 1 + quorum_peers > MAX_REPLICAS_PER_GROUP {
            return Err(Error::InvalidArgument(
                "Tier 1 quorum group exceeds MAX_REPLICAS_PER_GROUP".into(),
            ));
        }
        let mut seen_replicas = BTreeSet::from([self.replica_id]);
        let mut seen_quorum_nodes = BTreeSet::from([node_id]);
        for peer in &self.peers {
            peer.replica_id.validate()?;
            if !seen_replicas.insert(peer.replica_id) {
                return Err(Error::InvalidArgument(
                    "duplicate replica_id in peers".into(),
                ));
            }
            if !valid_domain_id(&peer.node)
                || peer.rack.as_deref().is_some_and(|r| !valid_domain_id(r))
            {
                return Err(Error::InvalidArgument("invalid peer node or rack".into()));
            }
            if peer.quorum && !seen_quorum_nodes.insert(peer.node.as_str()) {
                return Err(Error::InvalidArgument(
                    "Tier 1 quorum peers must occupy distinct failure-domain nodes".into(),
                ));
            }
            validate_backing_devices(&peer.backing_devices)?;
            if peer.address.port() == 0
                || peer.address.ip().is_unspecified()
                || peer.address.ip().is_multicast()
                || (!peer.address.ip().is_loopback() && !has_tls)
            {
                return Err(Error::InvalidArgument(
                    "invalid peer address or missing mTLS for non-loopback peer".into(),
                ));
            }
            if peer.capacity_bytes == 0
                || peer.unavailable_bytes > peer.capacity_bytes
                || !(1..=100).contains(&peer.weight)
            {
                return Err(Error::InvalidArgument(
                    "invalid peer capacity or weight bounds".into(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::settings::EcSettings;

    #[test]
    fn rejects_purged_421_replication_and_ec_config_fields() {
        let base_repl = r#"
            replica_id = "01010101010101010101010101010101"
            group_id = "02020202020202020202020202020202"
            role = "primary"
            catchup_directory = "/tmp/gamja-catchup"
        "#;
        assert!(toml::from_str::<ReplicationConfig>(base_repl).is_ok());

        let with_shard_dir = format!("{base_repl}\nshard_directory = \"/tmp/gamja-shards\"\n");
        assert!(
            toml::from_str::<ReplicationConfig>(&with_shard_dir).is_err(),
            "legacy shard_directory must be rejected fail-closed with zero serde aliases"
        );

        let with_erasure = format!("{base_repl}\n[erasure]\ndata_shards = 2\nparity_shards = 1\n");
        assert!(
            toml::from_str::<ReplicationConfig>(&with_erasure).is_err(),
            "legacy replication.erasure must be rejected fail-closed with zero serde aliases"
        );

        assert!(toml::from_str::<EcSettings>("auto_seal_interval_secs = 60\n").is_ok());
        assert!(
            toml::from_str::<EcSettings>("auto_seal_bandwidth_mib_s = 64\n").is_err(),
            "legacy ec.auto_seal_bandwidth_mib_s must be rejected fail-closed"
        );
    }
}
