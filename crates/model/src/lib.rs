#![forbid(unsafe_code)]
//! Transport-independent identifiers, operation decisions, and errors.
pub mod atomic;
pub mod backoff;
pub mod bandwidth;
pub mod binary;
pub mod cache;
pub mod cache_padded;
pub mod cdc;
pub mod crypto;
pub mod encoding;
pub mod env;
pub mod error;
pub mod exec;
pub mod fs;
pub mod hash;
pub mod hex;
pub mod histogram;
pub mod io;
pub mod jitter;
pub mod lock_order;
pub mod log;
pub mod object;
pub mod pattern;
pub mod publication;
pub mod ring;
pub mod sys_mem;
pub mod text;
pub mod time;
pub mod token_bucket;
pub use atomic::{AtomicPeak, ShardedCounter};
pub use backoff::ExponentialBackoff;
pub use bandwidth::BandwidthBucket;
pub use cache::{
    ClockCache, ShardedCache, ShardedTtlClockCache, ShardedWeightedClockCache, TtlCache,
    WeightedCache,
};
pub use cache_padded::{CACHE_LINE_ALIGN, CachePadded};
pub use hash::{
    FxIntHasher, IntHashMap, IntHashSet, int_hash_map_with_capacity, int_hash_set_with_capacity,
    splitmix64,
};
pub use jitter::{DEFAULT_JITTER_BPS, JitterSchedule};
pub use lock_order::{
    LockDomain, OrderedMutex, OrderedMutexGuard, OrderedRwLock, OrderedRwLockReadGuard,
    OrderedRwLockWriteGuard,
};
pub use object::*;
pub use publication::*;
pub use ring::BoundedRing;
pub use token_bucket::{AtomicTokenBucket, RateLimitDecision};

pub use error::{Error, ErrorKind, Message, Result};
pub use exec::{FanoutPool, global_fanout_pool};

/// Maximum encoded key length in the durable B+Tree, shared by key codecs and the tree.
pub const MAX_TREE_KEY_BYTES: usize = 8192;

/// Cache-friendly stripe chunk size (`64 KiB`) shared by erasure coding and replication streaming.
pub const STRIPE_CHUNK_BYTES: usize = 64 * 1024;

/// Default fail-closed authorization security-sync staleness threshold in seconds (`120s`).
pub const DEFAULT_SECURITY_MAX_STALENESS_SECS: u64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DatasetId(pub u64);

impl DatasetId {
    /// Reserved dataset identifier for cluster-internal protocol/system metadata.
    pub const SYSTEM: Self = Self(u64::MAX);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationId(pub u128);

/// Stable retry identity and exclusive wall-clock bound for a conditional KV write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvCommitDeadline {
    pub operation: OperationId,
    pub before_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkId(pub [u8; 32]);

impl ChunkId {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }

    /// Incrementally hash a sequence of byte slices into a [`ChunkId`] without
    /// allocating an intermediate joined buffer.
    pub fn from_parts<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut hasher = blake3::Hasher::new();
        for part in parts {
            hasher.update(part);
        }
        Self(*hasher.finalize().as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadRequest {
    pub dataset_id: DatasetId,
    pub operation_id: OperationId,
    pub key: String,
    /// Zero requires a missing key; otherwise the current generation must match.
    pub expected_generation: u64,
}

impl UploadRequest {
    pub fn validate(&self) -> Result<()> {
        validate_object_key_len(&self.key)
    }
}

/// Identifies a durable, immutable prepared stream, readable before finalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedReceipt {
    pub dataset_id: DatasetId,
    pub operation_id: OperationId,
    pub content_hash: ChunkId,
    pub logical_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedObject {
    pub dataset_id: DatasetId,
    pub key: String,
    pub generation: u64,
    pub receipt: PreparedReceipt,
}

/// Result of one namespace commit call: the committed object and what this call did to it.
///
/// Only the transactional commit owner can tell a fresh commit from an idempotent replay of an
/// operation that some earlier (or concurrent) call already committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectCommit {
    pub object: CommittedObject,
    pub mutation: ObjectMutation,
}

impl ObjectCommit {
    /// This call committed `object`. Namespace generations start at 1 for a key with no live
    /// object and advance by one on every replacement, so generation 1 is exactly a creation.
    pub fn applied(object: CommittedObject) -> Self {
        let mutation = if object.generation == 1 {
            ObjectMutation::Created
        } else {
            ObjectMutation::Replaced
        };
        Self { object, mutation }
    }

    /// An earlier call already committed `object`; this call mutated nothing.
    pub fn replayed(object: CommittedObject) -> Self {
        Self {
            object,
            mutation: ObjectMutation::Replayed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationDecision {
    Pending(UploadRequest),
    Committed(CommittedObject),
    Aborted(UploadRequest),
}

pub type OperationCursor = (DatasetId, OperationId);

#[cfg(test)]
mod tests {
    use super::*;
    use std::io as std_io;

    #[test]
    fn object_key_limit_is_in_bytes() {
        let mut request = UploadRequest {
            dataset_id: DatasetId(1),
            operation_id: OperationId(1),
            key: "감".repeat(1365),
            expected_generation: 0,
        };
        assert!(request.validate().is_ok());
        request.key.push('자');
        assert!(request.validate().is_err());
        request.key.clear();
        assert!(request.validate().is_err());
    }

    #[test]
    fn error_http_status_maps_all_variants() {
        assert_eq!(Error::Unauthorized.http_status(), 401);
        assert_eq!(Error::InvalidArgument("bad".into()).http_status(), 400);
        assert_eq!(Error::NotFound.http_status(), 404);
        assert_eq!(Error::Conflict("dup".into()).http_status(), 409);
        assert_eq!(Error::ResourceExhausted("busy".into()).http_status(), 429);
        assert_eq!(Error::Corruption("bad crc".into()).http_status(), 503);
        assert_eq!(Error::OutcomeUnknown("uncertain".into()).http_status(), 503);
        assert_eq!(Error::Io(std_io::Error::other("io")).http_status(), 503);
        assert_eq!(Error::backend_message("backend").http_status(), 503);
    }

    #[test]
    fn dataset_id_system_is_max_u64() {
        assert_eq!(DatasetId::SYSTEM, DatasetId(u64::MAX));
    }

    #[test]
    fn chunk_id_from_parts_matches_from_bytes_across_boundaries() {
        assert_eq!(ChunkId::from_parts([]), ChunkId::from_bytes(b""));
        assert_eq!(
            ChunkId::from_parts([b"".as_slice(), b"".as_slice()]),
            ChunkId::from_bytes(b"")
        );

        let role = b"arn:gamja:iam::root:role/admin";
        let jwt = b"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig";
        let mut joined = Vec::with_capacity(role.len() + 1 + jwt.len());
        joined.extend_from_slice(role);
        joined.push(0);
        joined.extend_from_slice(jwt);
        assert_eq!(
            ChunkId::from_parts([role.as_slice(), &[0], jwt.as_slice()]),
            ChunkId::from_bytes(&joined)
        );

        // Cross BLAKE3's 1024-byte chunk boundary across split parts.
        let part_a = vec![b'a'; 700];
        let part_b = vec![b'b'; 4096];
        let mut large_joined = Vec::with_capacity(part_a.len() + 1 + part_b.len());
        large_joined.extend_from_slice(&part_a);
        large_joined.push(0);
        large_joined.extend_from_slice(&part_b);
        assert_eq!(
            ChunkId::from_parts([part_a.as_slice(), &[0], part_b.as_slice()]),
            ChunkId::from_bytes(&large_joined)
        );

        assert_eq!(
            ChunkId::from_parts([b"ab".as_slice(), b"c".as_slice()]),
            ChunkId::from_parts([b"a".as_slice(), b"bc".as_slice()])
        );
        assert_ne!(
            ChunkId::from_parts([b"ab".as_slice(), &[0], b"c".as_slice()]),
            ChunkId::from_parts([b"a".as_slice(), &[0], b"bc".as_slice()])
        );
    }
}
