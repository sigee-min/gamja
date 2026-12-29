//! Shared contracts for Gamja's 2-Tier Asymmetric Replication protocol.
//!
//! - **Tier 1 (Hot Approval Journal + B+Tree Metadata)**: Quorum replication (`r >= 1`,
//!   `q = r / 2 + 1`, default `r = 3 / q = 2`) with strict authority term fencing,
//!   deterministic logical-ID apply, and bounded log catch-up.
//! - **Tier 2 (Sealed Immutable 64 MiB Segments)**: Erasure coding (`RS(k, m)` including
//!   pure-XOR `RS(2, 1)`, and `LRC(k, l, r)` such as `LRC(12, 2, 2)`) with BLAKE3-verified
//!   content-addressed shard storage, atomic Tier 1 metadata commits, and
//!   bounded self-healing reconciliation with safety brakes.
//!
//! Pure contracts only: no TCP addresses, filesystem paths, or DB transactions cross
//! this boundary.

pub mod codec;
mod erasure;
mod membership;
pub use membership::{Ballot, BallotReply, Configuration, Disks, ElectionReport, Member};
mod quorum;
mod reconcile;

pub use erasure::{AutoSchemeResolution, ErasurePolicy, ErasureScheme, resolve_scheme};
pub use quorum::{
    CheckpointPage, CheckpointRequest, Fetch, FetchLogReply, FetchLogRequest, LogCursor,
    QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicateReply, ReplicatedBatch,
    ReplicatedEntry, SHARD_ROUTE_HEADER_BYTES, decode_shard_route, encode_shard_route,
    is_shard_route,
};
pub use reconcile::{
    AutoSealStats, BrakeReason, PeerStatus, ReconcilePolicy, ReconcileReport, ReplicaRole,
    ReplicationStatus, StripeHealth,
};

pub use crate::shared_ids::ReplicaGroupId;
use crate::shared_ids::define_hex_id;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Maximum replicas in one Tier 1 quorum group (`r = 1, 3, 5, 7`).
pub const MAX_REPLICAS_PER_GROUP: usize = 7;

/// Maximum approval records carried in one Tier 1 replicated batch (matches `approval::MAX_BATCH`).
pub const MAX_BATCH_ENTRIES: usize = 8;

/// Maximum logical mutation descriptor bytes per replicated entry (matches one 4 KiB page).
pub const MAX_ENTRY_BYTES: usize = 4096;

/// Maximum aggregate payload bytes across all entries in one replicated batch (8 * 1 MiB).
pub const MAX_BATCH_BYTES: usize = 8 * 1024 * 1024;

/// Maximum batches returned in one `FetchLog` response.
pub const MAX_FETCH_LOG_ENTRIES: usize = 64;

/// Maximum aggregate payload bytes returned in one `FetchLog` response.
pub const MAX_FETCH_LOG_BYTES: usize = 4 * 1024 * 1024;

pub use crate::slab::MAX_SHARDS_PER_STRIPE;

/// Maximum logical byte length of one sealed immutable Tier 2 segment (64 MiB).
pub const MAX_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;

/// Strict majority quorum size (`floor(r / 2) + 1`) for a group of `replicas` voters.
pub const fn quorum_size(replicas: usize) -> usize {
    replicas / 2 + 1
}

define_hex_id!(
    /// Persistent identity of one storage replica (never an IP address or file path).
    ReplicaId,
    "replica ID must be 32 lowercase hex digits and nonzero"
);

define_hex_id!(
    /// Immutable content-addressed identity of one sealed Tier 2 segment.
    SegmentId,
    "segment ID must be 32 lowercase hex digits and nonzero"
);

/// Strictly monotonic authority fencing term for Tier 1 leadership.
/// `AuthorityTerm(0)` denotes an uninitialized term; active leaders hold `>= 1`.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct AuthorityTerm(pub u64);

impl AuthorityTerm {
    pub const ZERO: Self = Self(0);

    pub const fn get(self) -> u64 {
        self.0
    }

    pub fn validate(self) -> Result<()> {
        if self.0 == 0 {
            return Err(Error::InvalidArgument(
                "authority term must be nonzero".into(),
            ));
        }
        Ok(())
    }

    pub fn next(self) -> Result<Self> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(Error::InvalidArgument("authority term exhausted".into()))
    }
}

impl fmt::Display for AuthorityTerm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub fn valid_domain_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(crate) mod chunk_id_hex {
    use model::{
        ChunkId,
        hex::{decode_array_lower, encode},
    };
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(
        value: &ChunkId,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode(&value.0))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<ChunkId, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes =
            decode_array_lower::<32>(&text, "BLAKE3 digest must be 64 lowercase hex digits")
                .map_err(de::Error::custom)?;
        Ok(ChunkId(bytes))
    }
}

pub(crate) mod bytes_serde {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &Bytes,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value.as_ref())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Bytes, D::Error> {
        let vec = Vec::<u8>::deserialize(deserializer)?;
        Ok(Bytes::from(vec))
    }
}
