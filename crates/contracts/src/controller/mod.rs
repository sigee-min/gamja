//! Shared control-plane contracts for `gamja-controller:7443`, mTLS PKI enrollment,
//! dynamic agent discovery, join tokens, quorum consensus, guarded admin execution,
//! and the tamper-evident BLAKE3 hash-chained immutable audit log.
//!
//! Pure POD types and validation only: no sockets, filesystem paths, or storage handles.

mod admin;
pub mod binary_codec;
mod consensus;
mod delta_wire;
mod drain;
mod pki;
mod placement;
pub use placement::{FailureDomain, MediaClass, PlacementConstraints};
pub(crate) use placement::{placement_enum, unknown_err};
mod routes;
pub use routes::{
    CTRL_CONSENSUS_PREFIX, CTRL_PATH_PREFIX, ControllerFramingClass, ControllerReplay,
    ControllerRoute, ControllerWireMode, RevocationGate,
};
mod topology;
mod tree;

pub(crate) use admin::join_token_target_label;
pub use admin::{
    AdminOpKind, AdminOpReply, AdminOpRequest, AuditEntry, AuditListReply, AuditListRequest,
    ForceRecoverReply, ForceRecoverRequest, MAX_REBALANCE_MBPS, MAX_SCRUB_IOPS, MIN_REBALANCE_MBPS,
    MIN_SCRUB_IOPS, verify_audit_chain,
};
pub use consensus::{
    ConsensusHeartbeat, ConsensusHeartbeatReply, LeaderRedirect, ReadIndexReply, ReadIndexRequest,
    VoteReply, VoteRequest,
};
/// Watch clients advertise reply codec revision 2 without changing the sealed request.
pub const WATCH_BINARY_CONTENT_TYPE: &str = "application/vnd.gamja.ctrl+bin; watch-revision=2";

pub use delta_wire::{
    CTRL_BINARY_CONTENT_TYPE, DesiredNodeState, HeartbeatBatchReply, HeartbeatBatchRequest,
    HeartbeatItem, HeartbeatQuorum, LivenessDeltaReply, MAINTENANCE_MASK_VALID,
    MAX_CTRL_AGENTS_PER_FRAME, MAX_CTRL_FRAME_BYTES, MAX_CTRL_GROUPS_PER_FRAME,
    MAX_CTRL_UNAVAILABLE_PER_FRAME, MAX_FULL_RESYNC_RECORDS, MAX_HEARTBEAT_BATCH, NodeDescriptor,
    SnapshotResyncCursor, maintenance_kinds_to_mask, maintenance_mask_to_kinds,
};
pub use drain::{DrainNodeReply, DrainNodeRequest};
pub use pki::{
    EnrollK8sRequest, EnrollReply, EnrollRequest, IssuedCertListReply, IssuedCertListRequest,
    IssuedCertSummary, IssuedJoinToken, JoinTokenSpec, JoinTokenSummary,
    MAX_ISSUED_CERT_LIST_LIMIT, MAX_REVOKE_REASON_BYTES, RenewReply, RenewRequest, RevokeCertReply,
    RevokeCertRequest, RevokeCertStatus, RevokeJoinTokenRequest,
};
pub use topology::{
    AgentRecord, AggregatedLivenessReport, ClusterMapEpoch, ClusterSnapshot,
    ControlDomainRevisions, ControllerPeerStatus, DISK_CLASS_LABEL_KEY, DiskInventoryRecord,
    ErasurePolicyUpdate, HeartbeatReply, HeartbeatRequest, MAX_LIVENESS_NODES, MAX_NODE_DISKS,
    PlacementPolicyRecord, ReplicaGroupRecord, TopologyDelta, WatchTopologyDeltaReply,
    WatchTopologyDeltaRequest,
};
pub use tree::{TREE_FANOUT, TreePosition, compute_tree_position};

use crate::replication::valid_domain_id;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// Canonical trust-domain prefix for Gamja SPIFFE workload identities.
pub const SPIFFE_TRUST_DOMAIN: &str = "spiffe://gamja.local";

/// Canonical URI prefix preceding `<role>/id/<node_id>`.
pub const SPIFFE_ROLE_PREFIX: &str = "spiffe://gamja.local/role/";

/// Maximum byte length accepted for a SPIFFE `node_id` segment.
pub const MAX_NODE_ID_BYTES: usize = 128;

/// Maximum DNS SAN entries accepted on an enrollment or renewal request.
pub const MAX_CERT_DNS_SANS: usize = 16;

/// Maximum IP SAN entries accepted on an enrollment or renewal request.
pub const MAX_CERT_IP_SANS: usize = 16;

/// Maximum `wait_timeout_ms` accepted for `/v1/ctrl/watch-delta` long-polling (15 seconds).
pub const MAX_DISCOVER_WAIT_MS: u64 = 15_000;

/// Maximum join-token TTL (7 days).
pub const MAX_JOIN_TOKEN_TTL_SECS: u64 = 7 * 24 * 3600;

/// Maximum uses allowed per join token.
pub const MAX_JOIN_TOKEN_USES: u32 = 64;

/// Maximum audit entries returned in one `/v1/ctrl/audit` page.
pub const MAX_AUDIT_PAGE_LIMIT: usize = 256;

/// Bounded ring capacity of the immutable audit log table.
pub const MAX_AUDIT_LOG_RING: usize = 32_768;

/// Maximum length for audit actor/action/target/outcome text fields.
pub const MAX_AUDIT_FIELD_BYTES: usize = 256;

/// Maximum length for audit detail text.
pub const MAX_AUDIT_DETAIL_BYTES: usize = 1024;

/// Maximum length for an uncompressed SEC1 P-256 public key (`0x04 || X || Y`).
pub const P256_UNCOMPRESSED_PUBKEY_LEN: usize = 65;

/// Maximum DER-encoded ECDSA P-256 signature length.
pub const MAX_ECDSA_P256_SIG_LEN: usize = 80;

/// Maximum byte length accepted for a client idempotency `request_id`.
pub const MAX_REQUEST_ID_BYTES: usize = 128;

/// Optional JSON field carrying a client idempotency `request_id` on mutating controller RPCs.
pub const REQUEST_ID_JSON_FIELD: &str = "request_id";

/// Validate a client idempotency `request_id` (`1..=128` printable ASCII `[a-zA-Z0-9._:-]`).
pub fn validate_request_id(request_id: &str) -> Result<()> {
    if request_id.is_empty()
        || request_id.len() > MAX_REQUEST_ID_BYTES
        || !request_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(Error::InvalidArgument(
            "request_id must be 1..=128 ASCII [a-zA-Z0-9._:-] bytes".into(),
        ));
    }
    Ok(())
}

/// Deterministically derive a nonzero 16-byte join-token ID from a validated `request_id`
/// so retried `IssueJoinToken` calls map to a single join-token identity.
pub fn derive_join_token_id(request_id: &str) -> Result<[u8; 16]> {
    validate_request_id(request_id)?;
    let mut buf = Vec::with_capacity(24 + request_id.len());
    buf.extend_from_slice(b"gamja-join-token-id-v1:");
    buf.extend_from_slice(request_id.as_bytes());
    let digest = model::ChunkId::from_bytes(&buf).0;
    let mut token_id = [0u8; 16];
    token_id.copy_from_slice(&digest[..16]);
    if token_id == [0u8; 16] {
        token_id[0] = 1;
    }
    Ok(token_id)
}

macro_rules! define_peer_roles {
    ($(
        $variant:ident => ($token:literal, $server_auth:literal)
    ),+ $(,)?) => {
        /// Authenticated cluster workload role encoded in a peer's SPIFFE URI SAN.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum PeerRole {
            $($variant,)+
        }

        impl PeerRole {
            /// All cluster workload roles in canonical declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// Canonical lowercase SPIFFE path token for this role.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $token,)+
                }
            }

            /// Parse a SPIFFE role token (strict lowercase canonical kebab-case).
            pub fn parse(input: &str) -> Option<Self> {
                match input {
                    $($token => Some(Self::$variant),)+
                    _ => None,
                }
            }

            /// Whether certificates issued for this role include `serverAuth` EKU in addition to `clientAuth`.
            pub const fn needs_server_auth(self) -> bool {
                match self {
                    $(Self::$variant => $server_auth,)+
                }
            }
        }
    };
}

define_peer_roles! {
    Agent => ("agent", true),
    Controller => ("controller", true),
    Console => ("console", true),
    GatewayS3 => ("gateway-s3", true),
    GatewayNfs => ("gateway-nfs", false),
    GatewayTable => ("gateway-table", true),
    GatewayRegistry => ("gateway-registry", true),
    GatewayWebdav => ("gateway-webdav", true),
    GatewaySqs => ("gateway-sqs", true),
    GatewayRdb => ("gateway-rdb", true),
    GatewayFunction => ("gateway-function", true),
    GatewayKvstore => ("gateway-kvstore", true),
    IdVault => ("id-vault", true),
    Autopilot => ("autopilot", true),
    CsiNode => ("csi-node", false),
    CsiController => ("csi-controller", false),
    CliAdmin => ("cli-admin", false),
    Edge => ("edge", false),
}

impl PeerRole {
    /// Format the canonical SPIFFE URI SAN for this role and node identifier.
    pub fn spiffe_uri(self, node_id: &str) -> Result<String> {
        validate_node_id(node_id)?;
        Ok(format!(
            "{SPIFFE_ROLE_PREFIX}{}/id/{node_id}",
            self.as_str()
        ))
    }
}

impl fmt::Display for PeerRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PeerRole {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s).ok_or(Error::InvalidArgument("unknown SPIFFE peer role".into()))
    }
}

/// Validate a SPIFFE workload node identifier (`1..=128` ASCII `[a-zA-Z0-9._-]`).
pub fn validate_node_id(node_id: &str) -> Result<()> {
    if node_id.is_empty()
        || node_id.len() > MAX_NODE_ID_BYTES
        || !node_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument(
            "SPIFFE node_id must be 1..=128 ASCII [a-zA-Z0-9._-] bytes".into(),
        ));
    }
    Ok(())
}

/// Validate a cluster identifier (`1..=128` domain characters).
pub fn validate_cluster_id(cluster_id: &str) -> Result<()> {
    if !valid_domain_id(cluster_id) {
        return Err(Error::InvalidArgument(
            "cluster_id must be 1..=128 ASCII [a-zA-Z0-9._-] bytes".into(),
        ));
    }
    Ok(())
}

pub(crate) mod hex16_serde {
    use model::hex::{decode_array_lower, encode};
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(
        value: &[u8; 16],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; 16], D::Error> {
        let text = String::deserialize(deserializer)?;
        decode_array_lower::<16>(&text, "expected 32 lowercase hex digits")
            .map_err(de::Error::custom)
    }
}

pub(crate) mod hex32_serde {
    use model::hex::{decode_array_lower, encode};
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(
        value: &[u8; 32],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; 32], D::Error> {
        let text = String::deserialize(deserializer)?;
        decode_array_lower::<32>(&text, "expected 64 lowercase hex digits")
            .map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASELINE: &[(PeerRole, &str, &str, bool)] = &[
        (PeerRole::Agent, "agent", "agent", true),
        (PeerRole::Controller, "controller", "controller", true),
        (PeerRole::Console, "console", "console", true),
        (PeerRole::GatewayS3, "gateway-s3", "gateway_s3", true),
        (PeerRole::GatewayNfs, "gateway-nfs", "gateway_nfs", false),
        (
            PeerRole::GatewayTable,
            "gateway-table",
            "gateway_table",
            true,
        ),
        (
            PeerRole::GatewayRegistry,
            "gateway-registry",
            "gateway_registry",
            true,
        ),
        (
            PeerRole::GatewayWebdav,
            "gateway-webdav",
            "gateway_webdav",
            true,
        ),
        (PeerRole::GatewaySqs, "gateway-sqs", "gateway_sqs", true),
        (PeerRole::GatewayRdb, "gateway-rdb", "gateway_rdb", true),
        (
            PeerRole::GatewayFunction,
            "gateway-function",
            "gateway_function",
            true,
        ),
        (
            PeerRole::GatewayKvstore,
            "gateway-kvstore",
            "gateway_kvstore",
            true,
        ),
        (PeerRole::IdVault, "id-vault", "id_vault", true),
        (PeerRole::Autopilot, "autopilot", "autopilot", true),
        (PeerRole::CsiNode, "csi-node", "csi_node", false),
        (
            PeerRole::CsiController,
            "csi-controller",
            "csi_controller",
            false,
        ),
        (PeerRole::CliAdmin, "cli-admin", "cli_admin", false),
        (PeerRole::Edge, "edge", "edge", false),
    ];

    #[test]
    fn peer_role_contract_matches_baseline() {
        assert_eq!(PeerRole::ALL.len(), BASELINE.len());
        for (idx, &(role, token, serde_name, server_auth)) in BASELINE.iter().enumerate() {
            assert_eq!(PeerRole::ALL[idx], role);
            assert_eq!(role as usize, idx);
            assert_eq!(role.as_str(), token);
            assert_eq!(role.to_string(), token);
            assert_eq!(PeerRole::parse(token), Some(role));
            assert_eq!(PeerRole::from_str(token).unwrap(), role);
            assert_eq!(role.needs_server_auth(), server_auth);
            assert_eq!(
                role.spiffe_uri("node-1").unwrap(),
                format!("{SPIFFE_ROLE_PREFIX}{token}/id/node-1")
            );
            let quoted = format!("\"{serde_name}\"");
            assert_eq!(serde_json::to_string(&role).unwrap(), quoted);
            assert_eq!(serde_json::from_str::<PeerRole>(&quoted).unwrap(), role);
            if token != serde_name {
                assert_eq!(PeerRole::parse(serde_name), None);
                assert!(serde_json::from_str::<PeerRole>(&format!("\"{token}\"")).is_err());
            }
        }
    }

    #[test]
    fn peer_role_rejects_aliases_case_variants_and_unknowns() {
        for bad in [
            "",
            "agent ",
            " agent",
            "Agent",
            "AGENT",
            "GATEWAY-S3",
            "gw-s3",
            "s3",
            "vault",
            "cli",
            "admin",
            "gateway_s3",
            "unknown",
        ] {
            assert_eq!(PeerRole::parse(bad), None, "parse should reject {bad:?}");
            let err = PeerRole::from_str(bad).unwrap_err();
            assert!(
                matches!(err, Error::InvalidArgument(ref msg) if msg == "unknown SPIFFE peer role"),
                "unexpected error for {bad:?}: {err:?}"
            );
            assert!(
                serde_json::from_str::<PeerRole>(&format!("\"{bad}\"")).is_err()
                    || bad == "gateway_s3",
                "serde should reject {bad:?}"
            );
        }
    }
}
