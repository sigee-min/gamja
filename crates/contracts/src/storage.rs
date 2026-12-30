//! Canonical pure-KV durability port ([`KvDurabilityPort`]) and `TKV1` binary batch codec SSOT
//! shared across all 7 pure-KV engines (`Table`, `Branch`, `Auto-RAG`, `RDB`, `SQS`, `Projection`, `Catalog`).
#![forbid(unsafe_code)]

pub use model::KvCommitDeadline;
use model::{
    Error, Result,
    binary::{BinaryReader, Magic, checked_u32_len},
};

/// 4-byte binary framing magic for Tier 1 Approval Journal `TKV1` pure-KV batches.
pub const TKV1_MAGIC: &[u8; 4] = &Magic::TableKvMutation.as_4();
/// Wire operation tag for `TKV1` KV put.
pub const TKV1_OP_PUT: u8 = 1;
/// Wire operation tag for `TKV1` KV delete.
pub const TKV1_OP_DELETE: u8 = 2;
/// Wire operation tag for `TKV1` precondition asserting a key does not exist.
pub const TKV1_OP_ASSERT_ABSENT: u8 = 3;
/// Wire operation tag for `TKV1` precondition asserting a key equals expected bytes.
pub const TKV1_OP_ASSERT_EQ: u8 = 4;
const TKV1_HEADER_BYTES: usize = TKV1_MAGIC.len() + size_of::<u32>();
const TKV1_OP_PREFIX_BYTES: usize = size_of::<u8>() + size_of::<u32>();
const TKV1_PUT_PREFIX_BYTES: usize = TKV1_OP_PREFIX_BYTES + size_of::<u32>();
const TKV1_MAX_OPS: usize = 65_536;

/// Reserved `volume::Store` keyspace prefix for all table engine records.
pub const TABLE_KEY_PREFIX: &[u8] = b"\x82tbl/";
/// Reserved `volume::Store` keyspace prefix for per-branch overlays.
pub const BRANCH_OVERLAY_PREFIX: &[u8] = b"\x82br/";
/// Reserved `volume::Store` keyspace prefix for branch catalog/pin/history metadata.
pub const BRANCH_META_PREFIX: &[u8] = b"\x82branch";
/// Reserved `volume::Store` keyspace prefix for Auto-RAG metadata/index/DLQ records.
pub const AUTO_RAG_KEY_PREFIX: &[u8] = b"\x82rag";
/// Reserved `volume::Store` keyspace prefixes for RDB SQL rows, indexes, sequences, outbox, and vector indexes.
pub const RDB_KEY_PREFIX: &[u8] = b"\x82rdb/";
pub const RDB_DATA_PREFIX: &[u8] = b"\x83rdb/";
pub const RDB_INTERNAL_PREFIX: &[u8] = b"\x83rdb_";
/// Reserved `volume::Store` keyspace prefixes for SQS queue cells and deduplication records.
pub const SQS_KEY_PREFIX: &[u8] = b"\x82sqs/";
pub const SQS_CELL_PREFIX: &[u8] = b"SQS1\0";
/// Reserved `volume::Store` keyspace prefix for projection catalog records.
pub const PROJ_PREFIX: &[u8] = b"\x82proj/";
/// Reserved `volume::Store` keyspace prefix for projection virtual inode metadata.
pub const PROJ_INODE_PREFIX: &[u8] = b"\x82proj_inode/";
/// Reserved `volume::Store` keyspace prefixes for container catalog KV records.
pub const CAT_KEY_PREFIX: &[u8] = b"\x82cat/";
pub const CATALOG_PROTOCOL_KV_PREFIX: &[u8] = b"\x81pool/protocol/v1/\x0acontainers\0";

/// Replicated snapshot schedule state: schedule key -> last run and window ID.
pub const SNAP_SCHED_STATE_PREFIX: &[u8] = b"\x82ops/snap_sched/";
/// Replicated ILM cold marker: dataset/key -> object version and transition timestamp.
pub const ILM_COLD_MARKER_PREFIX: &[u8] = b"\x82ops/ilm/cold/";
/// Logical byte contribution of a dataset at the persisted checkpoint.
pub const QUOTA_DATASET_BYTES_PREFIX: &[u8] = b"\x82ops/quota/ds_bytes/";
/// Reserved `volume::Store` keyspace prefix for replicated immutable WORM lock metadata.
pub const WORM_KEY_PREFIX: &[u8] = b"\x82worm_";
/// Reserved `volume::Store` keyspace prefix for durable commit-time S3 object-event outbox entries.
pub const S3_EVENT_KEY_PREFIX: &[u8] = b"\x82s3evt/";
/// Reserved `volume::Store` keyspace prefix for per-subscriber S3 object-event outbox cursors.
pub const S3_EVENT_CURSOR_PREFIX: &[u8] = b"\x82s3evt_cursor/";
/// Reserved `volume::Store` keyspace prefix for block volume metadata and sectors.
pub const BLOCK_KEY_PREFIX: &[u8] = b"\x82pool/block/v1/";
/// Exact byte length of a replicated block sector key (`PREFIX + shard(4) + volume(16) + sector(8)`).
/// Restricting `TKV1` block writes to exact sector keys prevents forging 35-byte volume control/attachment state.
pub const BLOCK_SECTOR_KEY_BYTES: usize = BLOCK_KEY_PREFIX.len() + 4 + 16 + 8;
/// Returns `true` when `key` belongs to one of the authoritative pure-KV engine namespaces
/// replicated through `TKV1` Tier-1 `ApprovalJournal` batches.
pub fn is_authoritative_kv_key(key: &[u8]) -> bool {
    key.starts_with(TABLE_KEY_PREFIX)
        || key.starts_with(BRANCH_OVERLAY_PREFIX)
        || key.starts_with(BRANCH_META_PREFIX)
        || key.starts_with(AUTO_RAG_KEY_PREFIX)
        || key.starts_with(RDB_KEY_PREFIX)
        || key.starts_with(RDB_DATA_PREFIX)
        || key.starts_with(RDB_INTERNAL_PREFIX)
        || key.starts_with(SQS_KEY_PREFIX)
        || key.starts_with(SQS_CELL_PREFIX)
        || key.starts_with(PROJ_PREFIX)
        || key.starts_with(PROJ_INODE_PREFIX)
        || key.starts_with(CAT_KEY_PREFIX)
        || key.starts_with(CATALOG_PROTOCOL_KV_PREFIX)
        || key.starts_with(SNAP_SCHED_STATE_PREFIX)
        || key.starts_with(ILM_COLD_MARKER_PREFIX)
        || key.starts_with(WORM_KEY_PREFIX)
        || key.starts_with(S3_EVENT_KEY_PREFIX)
        || key.starts_with(S3_EVENT_CURSOR_PREFIX)
        || (key.starts_with(BLOCK_KEY_PREFIX) && key.len() == BLOCK_SECTOR_KEY_BYTES)
        || (key.starts_with(crate::slab::release_intent::RELEASE_INTENT_PREFIX)
            && key.len() == crate::slab::release_intent::RELEASE_INTENT_KEY_LEN)
}

/// Outcome of committing a conditional `TKV1` batch through [`KvDurabilityPort`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvCommitStatus {
    /// Standalone/no-op durability port declined replication; caller commits directly to `Store`.
    Unbridged,
    /// Batch was durably ordered/replicated and all preconditions held; mutations were applied.
    Committed,
    /// Batch was ordered and projected, but a `TKV1` precondition failed; zero mutations applied.
    ConditionFailed,
}

/// Canonical pure-KV durability, fencing, and Tier-1 quorum replication port across
/// `Table`, `Branch`, `Auto-RAG`, `RDB`, `SQS`, `Projection`, and `Catalog`.
pub trait KvDurabilityPort: Send + Sync {
    /// Replicated table owners provide a fenced acquisition group. Local stores
    /// without a replication journal use their ordinary scoped slab guard.
    #[cfg(feature = "control")]
    fn table_acquisitions(
        self: std::sync::Arc<Self>,
    ) -> Result<Option<Box<dyn crate::slab::acquisition::TableAcquisitions>>> {
        Ok(None)
    }

    /// Only a shard with the approved acquisition ledger may publish bound references.
    fn acquisitions(&self) -> Option<&dyn crate::slab::acquisition::AcquisitionPort> {
        None
    }

    /// Capture the writer epoch once, before any staged data. Bridges without
    /// acquisition support must never fall back to a local pin.
    fn acquisition_epoch(&self) -> Result<crate::slab::publication::Epoch> {
        Err(Error::FeatureNotActive)
    }

    fn approve_acquisition(
        &self,
        _decision: &crate::slab::publication::Decision<'_>,
    ) -> Result<u64> {
        Err(Error::FeatureNotActive)
    }

    /// Whether `approve_acquisition` can take this decision whole.
    fn holds_decision(&self, _decision: &crate::slab::publication::Decision<'_>) -> Result<bool> {
        Ok(true)
    }

    /// Maximum encoded batch size when the port enforces a TKV1 transfer cap.
    fn tkv1_transfer_limit(&self) -> Option<usize> {
        None
    }

    /// Enforce linearizability (e.g., quorum `ReadFence`) before serving a consistent read.
    fn read_fence(&self, scope_id: u64, key_hint: Option<&[u8]>) -> Result<()> {
        let _ = (scope_id, key_hint);
        Ok(())
    }

    /// Gate a mutation before acquiring local write locks or staging a KV batch.
    fn before_write(&self, scope_id: u64) -> Result<()> {
        let _ = scope_id;
        Ok(())
    }

    /// Commit a `TKV1` binary KV batch through writer fencing and Tier-1 quorum replication.
    ///
    /// Returns `Ok(true)` when the port replicated and projected the batch onto the shard `Store`,
    /// or `Ok(false)` when running unbridged/standalone so the caller commits directly to `Store`.
    fn commit_kv_ops(&self, scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
        let _ = (scope_id, encoded_ops);
        Ok(false)
    }

    /// Project a nonempty unconditional batch and return its exact Store generation.
    /// Only an explicitly unbridged port may return None for local application.
    /// Fail before submission if the adapter cannot supply a receipt.
    fn commit_kv_ops_with_generation(
        &self,
        _scope_id: u64,
        _encoded_ops: &[u8],
    ) -> Result<Option<u64>> {
        Err(Error::Conflict(
            "KV bridge cannot report projection generations".into(),
        ))
    }

    /// Commit a conditional `TKV1` batch (containing `AssertAbsent` / `AssertEq` preconditions)
    /// through writer fencing and Tier-1 quorum replication, evaluating preconditions at commit
    /// order so predicate mismatches are distinct from leadership/fencing errors.
    fn commit_conditional_kv_ops(
        &self,
        scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<KvCommitStatus> {
        let _ = (scope_id, encoded_ops);
        Ok(KvCommitStatus::Unbridged)
    }

    /// A guarded request must never fall through an adapter that cannot enforce its bound.
    /// Only the explicit no-op port may delegate to the local serialized writer.
    fn commit_conditional_before(
        &self,
        _scope_id: u64,
        _encoded_ops: &[u8],
        _deadline: KvCommitDeadline,
    ) -> Result<KvCommitStatus> {
        Err(Error::Conflict(
            "KV bridge cannot enforce commit deadlines".into(),
        ))
    }

    /// Invoked after a KV batch commits at storage `generation`.
    fn after_commit(&self, scope_id: u64, generation: u64) -> Result<()> {
        let _ = (scope_id, generation);
        Ok(())
    }

    /// Encode and commit a pure-KV batch through writer fencing (`before_write`) and Tier-1
    /// quorum replication, failing closed if the backing durability port declines the commit.
    fn commit_replicated_batch(
        &self,
        scope_id: u64,
        ops: &[KvBatchOp<'_>],
        capacity_hint: usize,
    ) -> Result<()> {
        self.before_write(scope_id)?;
        let encoded = encode_tkv1_ops(ops.iter().copied(), capacity_hint)?;
        if !self.commit_kv_ops(scope_id, &encoded)? {
            return Err(Error::Conflict(
                "replicated KV durability port declined batch commit".into(),
            ));
        }
        Ok(())
    }
}

/// Standalone local [`KvDurabilityPort`] for unit tests without a Tier-1 approval runtime.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopKvDurabilityPort;

impl KvDurabilityPort for NoopKvDurabilityPort {
    fn acquisition_epoch(&self) -> Result<crate::slab::publication::Epoch> {
        Ok(crate::slab::publication::Epoch::default())
    }
    fn approve_acquisition(
        &self,
        decision: &crate::slab::publication::Decision<'_>,
    ) -> Result<u64> {
        decision.apply_local()
    }

    fn commit_conditional_before(
        &self,
        _scope_id: u64,
        _encoded_ops: &[u8],
        _deadline: KvCommitDeadline,
    ) -> Result<KvCommitStatus> {
        Ok(KvCommitStatus::Unbridged)
    }
}

/// Borrowed `TKV1` mutation or precondition operation decoded from or encoded into a `TKV1` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvBatchOp<'a> {
    Put(&'a [u8], &'a [u8]),
    Delete(&'a [u8]),
    AssertAbsent(&'a [u8]),
    AssertEq(&'a [u8], &'a [u8]),
}

/// Owned `TKV1` mutation or precondition operation for standalone codec round-trip proofs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnedKvBatchOp {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
    AssertAbsent(Vec<u8>),
    AssertEq(Vec<u8>, Vec<u8>),
}

impl OwnedKvBatchOp {
    pub fn as_borrowed(&self) -> KvBatchOp<'_> {
        match self {
            Self::Put(k, v) => KvBatchOp::Put(k, v),
            Self::Delete(k) => KvBatchOp::Delete(k),
            Self::AssertAbsent(k) => KvBatchOp::AssertAbsent(k),
            Self::AssertEq(k, v) => KvBatchOp::AssertEq(k, v),
        }
    }
}

/// Storage-agnostic bounds enforced when decoding and validating a `TKV1` batch frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tkv1Limits {
    pub max_transfer_bytes: usize,
    pub max_ops: usize,
    pub max_write_bytes: usize,
    pub max_key_bytes: usize,
    pub max_value_bytes: usize,
}

impl Default for Tkv1Limits {
    fn default() -> Self {
        Self {
            max_transfer_bytes: 16 * 1024 * 1024,
            max_ops: TKV1_MAX_OPS,
            max_write_bytes: 16 * 1024 * 1024,
            max_key_bytes: 8192,
            max_value_bytes: 65_536,
        }
    }
}

/// Encoded size of an all-put batch given its operation count and total key and value bytes.
pub fn tkv1_put_batch_bytes(operations: usize, logical_bytes: usize) -> usize {
    TKV1_HEADER_BYTES
        .saturating_add(operations.saturating_mul(TKV1_PUT_PREFIX_BYTES))
        .saturating_add(logical_bytes)
}

/// Apply the TKV1 frame transfer limit to actual or preflighted encoded bytes.
pub fn check_tkv1_transfer(bytes: usize, limit: usize) -> Result<()> {
    if bytes > limit {
        return Err(Error::InvalidArgument(
            "TKV1 batch exceeds store transfer limit".into(),
        ));
    }
    Ok(())
}

/// Encode `ops` into the canonical `TKV1` binary batch format.
pub fn encode_tkv1_ops<'a, I>(ops: I, capacity_hint: usize) -> Result<Vec<u8>>
where
    I: IntoIterator<Item = KvBatchOp<'a>>,
    I::IntoIter: ExactSizeIterator,
{
    let iter = ops.into_iter();
    let count = u32::try_from(iter.len())
        .map_err(|_| Error::InvalidArgument("TKV1 batch operation count exceeds u32".into()))?;
    let mut out = Vec::with_capacity(capacity_hint.max(TKV1_HEADER_BYTES));
    out.extend_from_slice(TKV1_MAGIC);
    out.extend_from_slice(&count.to_be_bytes());
    for op in iter {
        match op {
            KvBatchOp::Put(key, value) => {
                let klen = checked_u32_len(key.len(), "TKV1 key")?;
                let vlen = checked_u32_len(value.len(), "TKV1 value")?;
                out.push(TKV1_OP_PUT);
                out.extend_from_slice(&klen.to_be_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(&vlen.to_be_bytes());
                out.extend_from_slice(value);
            }
            KvBatchOp::Delete(key) => {
                let klen = checked_u32_len(key.len(), "TKV1 key")?;
                out.push(TKV1_OP_DELETE);
                out.extend_from_slice(&klen.to_be_bytes());
                out.extend_from_slice(key);
            }
            KvBatchOp::AssertAbsent(key) => {
                let klen = checked_u32_len(key.len(), "TKV1 key")?;
                out.push(TKV1_OP_ASSERT_ABSENT);
                out.extend_from_slice(&klen.to_be_bytes());
                out.extend_from_slice(key);
            }
            KvBatchOp::AssertEq(key, value) => {
                let klen = checked_u32_len(key.len(), "TKV1 key")?;
                let vlen = checked_u32_len(value.len(), "TKV1 value")?;
                out.push(TKV1_OP_ASSERT_EQ);
                out.extend_from_slice(&klen.to_be_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(&vlen.to_be_bytes());
                out.extend_from_slice(value);
            }
        }
    }
    Ok(out)
}

/// Encode owned operations via [`encode_tkv1_ops`].
pub fn encode_tkv1_owned(ops: &[OwnedKvBatchOp]) -> Result<Vec<u8>> {
    encode_tkv1_ops(ops.iter().map(OwnedKvBatchOp::as_borrowed), 64)
}

/// A `TKV1` decoder with a bounded operation count available before visiting the body.
pub struct Tkv1Decoder<'a> {
    reader: BinaryReader<'a>,
    count: usize,
    limits: Tkv1Limits,
}

impl<'a> Tkv1Decoder<'a> {
    pub fn new(bytes: &'a [u8], limits: Tkv1Limits) -> Result<Self> {
        check_tkv1_transfer(bytes.len(), limits.max_transfer_bytes)?;
        let mut reader = BinaryReader::new(bytes, "TKV1 batch");
        reader.expect_magic(TKV1_MAGIC)?;
        let count = reader.read_u32_be()? as usize;
        if count > limits.max_ops.min(TKV1_MAX_OPS) {
            return Err(Error::InvalidArgument(
                "TKV1 batch operation count exceeds store write limit".into(),
            ));
        }
        if count > reader.len() / TKV1_OP_PREFIX_BYTES {
            return Err(Error::Corruption(
                "TKV1 operation count exceeds available frame bytes".into(),
            ));
        }
        Ok(Self {
            reader,
            count,
            limits,
        })
    }

    /// The bounded declared count. Use it to size scratch space before visiting operations.
    pub fn operation_count(&self) -> usize {
        self.count
    }

    /// Validate the entire batch while visiting each operation without allocating.
    /// Visitors may stage descriptors, but must wait for success before applying mutations.
    pub fn visit(
        self,
        is_allowed_kv_key: impl Fn(&[u8]) -> bool,
        mut on_op: impl FnMut(KvBatchOp<'a>),
    ) -> Result<()> {
        let Self {
            mut reader,
            count,
            limits,
        } = self;
        let mut write_bytes = 0usize;
        for _ in 0..count {
            let tag = reader.read_u8()?;
            let klen = reader.read_u32_be()? as usize;
            if klen > limits.max_key_bytes {
                return Err(Error::InvalidArgument(
                    "TKV1 key exceeds max key bytes".into(),
                ));
            }
            let key = reader.read_slice(klen)?;
            if !is_allowed_kv_key(key) {
                return Err(Error::InvalidArgument(
                    "TKV1 key outside authoritative pure-KV engine namespaces".into(),
                ));
            }
            write_bytes = write_bytes.saturating_add(key.len());

            let op = match tag {
                TKV1_OP_PUT | TKV1_OP_ASSERT_EQ => {
                    let vlen = reader.read_u32_be()? as usize;
                    if vlen > limits.max_value_bytes {
                        return Err(Error::InvalidArgument(
                            "TKV1 value exceeds max value bytes".into(),
                        ));
                    }
                    let val = reader.read_slice(vlen)?;
                    write_bytes = write_bytes.saturating_add(vlen);
                    if tag == TKV1_OP_PUT {
                        KvBatchOp::Put(key, val)
                    } else {
                        KvBatchOp::AssertEq(key, val)
                    }
                }
                TKV1_OP_DELETE => KvBatchOp::Delete(key),
                TKV1_OP_ASSERT_ABSENT => KvBatchOp::AssertAbsent(key),
                _ => return Err(Error::Corruption("unknown TKV1 operation tag".into())),
            };
            on_op(op);
        }

        reader.finish()?;
        if write_bytes > limits.max_write_bytes {
            return Err(Error::InvalidArgument(
                "TKV1 batch write cost exceeds store write limit".into(),
            ));
        }
        Ok(())
    }
}

/// Decode a `TKV1` batch into caller-owned operation values.
pub fn decode_tkv1_with<'a, T>(
    bytes: &'a [u8],
    limits: &Tkv1Limits,
    is_allowed_kv_key: impl Fn(&[u8]) -> bool,
    mut on_op: impl FnMut(KvBatchOp<'a>) -> T,
) -> Result<Vec<T>> {
    let decoder = Tkv1Decoder::new(bytes, *limits)?;
    let mut ops = Vec::with_capacity(decoder.operation_count());
    decoder.visit(is_allowed_kv_key, |op| ops.push(on_op(op)))?;
    Ok(ops)
}

/// Decode and validate a `TKV1` binary batch frame against `limits` and key-namespace rules.
pub fn decode_tkv1_ops<'a>(
    bytes: &'a [u8],
    limits: &Tkv1Limits,
    is_allowed_kv_key: impl Fn(&[u8]) -> bool,
) -> Result<Vec<KvBatchOp<'a>>> {
    decode_tkv1_with(bytes, limits, is_allowed_kv_key, |op| op)
}

/// Decode owned operations via [`decode_tkv1_ops`].
pub fn decode_tkv1_owned(
    bytes: &[u8],
    limits: &Tkv1Limits,
    is_allowed_kv_key: impl Fn(&[u8]) -> bool,
) -> Result<Vec<OwnedKvBatchOp>> {
    decode_tkv1_with(bytes, limits, is_allowed_kv_key, |op| match op {
        KvBatchOp::Put(key, val) => OwnedKvBatchOp::Put(key.to_vec(), val.to_vec()),
        KvBatchOp::Delete(key) => OwnedKvBatchOp::Delete(key.to_vec()),
        KvBatchOp::AssertAbsent(key) => OwnedKvBatchOp::AssertAbsent(key.to_vec()),
        KvBatchOp::AssertEq(key, val) => OwnedKvBatchOp::AssertEq(key.to_vec(), val.to_vec()),
    })
}

/// Byte length of the `GJS1` multi-shard routing header (`magic(4) || shard_id_be(4)`).
pub const SHARD_ROUTE_HEADER_BYTES: usize = 8;

/// Wrap a raw approval mutation in a `GJS1` shard-routing envelope for `shard_id > 0`.
pub fn encode_shard_route(shard_id: u32, mutation: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SHARD_ROUTE_HEADER_BYTES + mutation.len());
    out.extend_from_slice(&model::binary::Magic::PoolShardRoute.as_4());
    out.extend_from_slice(&shard_id.to_be_bytes());
    out.extend_from_slice(mutation);
    out
}

/// Returns `true` when `mutation` carries a `GJS1` multi-shard routing envelope.
pub fn is_shard_route(mutation: &[u8]) -> bool {
    mutation.len() >= SHARD_ROUTE_HEADER_BYTES
        && &mutation[..4] == model::binary::Magic::PoolShardRoute.as_bytes()
}

/// Decode a `GJS1` multi-shard routing envelope into `(shard_id, inner_mutation)`.
pub fn decode_shard_route(mutation: &[u8]) -> Option<(u32, &[u8])> {
    if !is_shard_route(mutation) {
        return None;
    }
    let shard_id = u32::from_be_bytes([mutation[4], mutation[5], mutation[6], mutation[7]]);
    Some((shard_id, &mutation[SHARD_ROUTE_HEADER_BYTES..]))
}

/// Fixed encoded byte length of a per-dataset logical byte counter key.
pub const QUOTA_DATASET_BYTES_KEY_LEN: usize = QUOTA_DATASET_BYTES_PREFIX.len() + 8;

/// Encode the canonical durable per-dataset logical byte counter key.
pub fn quota_dataset_bytes_key(dataset: model::DatasetId) -> [u8; QUOTA_DATASET_BYTES_KEY_LEN] {
    let mut key = [0u8; QUOTA_DATASET_BYTES_KEY_LEN];
    key[..QUOTA_DATASET_BYTES_PREFIX.len()].copy_from_slice(QUOTA_DATASET_BYTES_PREFIX);
    key[QUOTA_DATASET_BYTES_PREFIX.len()..].copy_from_slice(&dataset.0.to_be_bytes());
    key
}

/// Decode a durable per-dataset logical byte counter key back into its [`model::DatasetId`].
pub fn decode_quota_dataset_bytes_key(key: &[u8]) -> Option<model::DatasetId> {
    let tail = key.strip_prefix(QUOTA_DATASET_BYTES_PREFIX)?;
    let bytes: [u8; 8] = tail.try_into().ok()?;
    Some(model::DatasetId(u64::from_be_bytes(bytes)))
}

/// Logical change derived from the guarded preimage and the published record.
/// Physical allocation, compression and replica counts never enter this value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsageChange(i64);

impl UsageChange {
    pub fn replacement(previous: u64, next: u64) -> Result<Self> {
        i64::try_from(i128::from(next) - i128::from(previous))
            .map(Self)
            .map_err(|_| {
                Error::ResourceExhausted("logical byte change exceeds transaction range".into())
            })
    }

    pub fn delta(self) -> i64 {
        self.0
    }
}

/// A borrowed kernel write. Each read registers its exact preimage (including
/// absence). Only the owning kernel may decide or abandon the enclosing batch.
pub trait Transaction {
    fn participant(&self) -> Result<[u8; 16]>;
    fn read_guarded(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;
    fn replace_guarded(
        &self,
        key: &[u8],
        before: Option<&[u8]>,
        after: Option<&[u8]>,
    ) -> Result<()>;
    fn replace_usage(&self, dataset: model::DatasetId, previous: u64, next: u64) -> Result<()>;
}

#[cfg(feature = "object")]
pub trait ImmutableReferences {
    /// Fence a rejected attempt even if its first block has not arrived yet.
    fn cancel(
        &self,
        tx: &dyn Transaction,
        dataset: model::DatasetId,
        operation: model::OperationId,
    ) -> Result<()>;
    /// Transfer this attempt's prepared root inside the namespace transaction.
    fn publish(&self, tx: &dyn Transaction, receipt: &model::PreparedReceipt) -> Result<()>;
}

/// Stable request index attached to the original operation receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestBinding {
    pub id: model::ChunkId,
    pub fingerprint: model::ChunkId,
}

/// A single guarded replacement of a live name or inode. The adapter supplies
/// the preimage from its fenced read and the final length after all range edits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Replacement {
    pub dataset: model::DatasetId,
    pub version: u64,
    pub previous: u64,
    pub next: u64,
    change: UsageChange,
}

impl Replacement {
    pub fn new(dataset: model::DatasetId, version: u64, previous: u64, next: u64) -> Result<Self> {
        Ok(Self {
            dataset,
            version,
            previous,
            next,
            change: UsageChange::replacement(previous, next)?,
        })
    }

    pub fn delta(self) -> i64 {
        self.change.delta()
    }

    pub fn append(self, descriptor: &mut Vec<u8>) {
        for field in [self.dataset.0, self.version, self.previous, self.next] {
            descriptor.extend_from_slice(&field.to_be_bytes());
        }
    }

    pub fn split(bytes: &[u8]) -> Result<(&[u8], Self)> {
        let (record, image) = bytes
            .split_last_chunk::<32>()
            .ok_or_else(|| Error::corruption("missing replacement image"))?;
        let mut input = BinaryReader::new(image, "replacement");
        let image = Self::new(
            model::DatasetId(input.read_u64_be()?),
            input.read_u64_be()?,
            input.read_u64_be()?,
            input.read_u64_be()?,
        )?;
        Ok((record, image))
    }
}

/// The original issuing lane and serial survive projection on a replacement replica.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub struct LogicalDecisionId {
    lane: [u8; 16],
    serial: std::num::NonZeroU64,
}

impl LogicalDecisionId {
    pub fn new(lane: [u8; 16], serial: u64) -> Result<Self> {
        if lane == [0; 16] {
            return Err(Error::corruption("missing decision lane"));
        }
        let serial = std::num::NonZeroU64::new(serial)
            .ok_or_else(|| Error::corruption("missing decision serial"))?;
        Ok(Self { lane, serial })
    }

    pub fn operation(self, ordinal: u8) -> u128 {
        let hash = model::ChunkId::from_parts([
            b"gamja/journal/operation/v1".as_slice(),
            &self.lane,
            &self.serial.get().to_be_bytes(),
            if ordinal == 0 {
                &[]
            } else {
                std::slice::from_ref(&ordinal)
            },
        ]);
        let mut id = [0; 16];
        id.copy_from_slice(&hash.0[..16]);
        u128::from_be_bytes(id) >> 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replicated_ops_prefixes_include_only_exact_namespaces() {
        for key in [b"\x82ops/snap_sched/a".as_slice(), b"\x82ops/ilm/cold/a"] {
            assert!(is_authoritative_kv_key(key), "expected included: {key:?}");
        }
        for key in [
            b"\x82ops/".as_slice(),
            b"\x82ops/1m/a",
            b"\x82ops/5m/a",
            b"\x82ops/1h/a",
            b"\x82ops/unknown/a",
            b"\x82ops/snap_sched",
            b"\x82ops/ilm/cold",
            b"\x82ops/quota/ds_bytes/\0\0\0\0\0\0\0\x01",
            b"\x82ops/quota/ds_bytes",
        ] {
            assert!(!is_authoritative_kv_key(key), "expected excluded: {key:?}");
        }
    }
}
