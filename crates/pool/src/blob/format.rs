use contracts::slab::ExtentPtr;
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};

pub const SCHEMA: &[u8] = b"native-blob-v2;cdc=16384/65536/262144;codec=zstd;shared-manifest=2\n";
pub const MAX_BLOCK_CHUNKS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageKind {
    Pending,
    Prepared,
    Committed,
    Aborted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ManifestId(pub u128);
impl From<OperationId> for ManifestId {
    fn from(operation: OperationId) -> Self {
        Self(operation.0)
    }
}

pub(crate) const STAGE_FLAG_MERKLE_DIGEST: u8 = 0x80;
/// Every stored batch of the stage was committed with its extents handed over. A retry
/// answers from stored batches only when this is set.
pub(crate) const STAGE_FLAG_HELD_BATCHES: u8 = 0x40;

#[derive(Clone, Debug)]
pub(crate) struct Stage {
    pub kind: StageKind,
    pub merkle_digest: bool,
    pub held_batches: bool,
    pub epoch: u64,
    pub logical: u64,
    pub chunks: u64,
    pub hash: ChunkId,
    pub shared: Option<ManifestId>,
}

/// Deterministic domain-separated BLAKE3 Merkle digest over verified `(content_id, raw_len)`
/// chunks for zero-read multi-part composed manifests (`SF-51` / `SF-64`).
pub(crate) fn merkle_digest_for_chunks(ptrs: impl IntoIterator<Item = (ChunkId, u32)>) -> ChunkId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja/blob/merkle-manifest/v1\0");
    for (id, raw_len) in ptrs {
        hasher.update(&id.0);
        hasher.update(&raw_len.to_be_bytes());
    }
    ChunkId(*hasher.finalize().as_bytes())
}

impl Stage {
    pub(crate) const ENCODED_BYTES: usize = 77;

    pub fn pending(epoch: u64) -> Self {
        Self {
            kind: StageKind::Pending,
            merkle_digest: false,
            held_batches: false,
            epoch,
            logical: 0,
            chunks: 0,
            hash: ChunkId([0; 32]),
            shared: None,
        }
    }

    // Ordinary committed journal checkpoints have no prepare mark. Only unfinished
    // unmarked stages lack authority to debit a share during cleanup.
    pub(super) fn releases_extents(&self) -> bool {
        self.kind == StageKind::Committed || self.held_batches
    }

    pub fn manifest_id(&self, operation: OperationId) -> ManifestId {
        self.shared.unwrap_or(operation.into())
    }

    pub fn encode(&self) -> [u8; Self::ENCODED_BYTES] {
        let mut b = [0u8; Self::ENCODED_BYTES];
        b[..4].copy_from_slice(model::binary::Magic::PoolBlobStageV2.as_bytes());
        let kind = match self.kind {
            StageKind::Pending => 0,
            StageKind::Prepared => 1,
            StageKind::Committed => 2,
            StageKind::Aborted => 3,
        };
        let flag = |set: bool, bit: u8| if set { bit } else { 0 };
        b[4] = kind
            | flag(self.merkle_digest, STAGE_FLAG_MERKLE_DIGEST)
            | flag(self.held_batches, STAGE_FLAG_HELD_BATCHES);
        b[5..13].copy_from_slice(&self.epoch.to_be_bytes());
        b[13..21].copy_from_slice(&self.logical.to_be_bytes());
        b[21..29].copy_from_slice(&self.chunks.to_be_bytes());
        b[29..61].copy_from_slice(&self.hash.0);
        if let Some(id) = self.shared {
            b[61..].copy_from_slice(&id.0.to_be_bytes());
        }
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != Self::ENCODED_BYTES
            || &b[..4] != model::binary::Magic::PoolBlobStageV2.as_bytes()
        {
            return Err(Error::corruption("invalid native stage format"));
        }
        let merkle_digest = (b[4] & STAGE_FLAG_MERKLE_DIGEST) != 0;
        let held_batches = (b[4] & STAGE_FLAG_HELD_BATCHES) != 0;
        let kind = match b[4] & !(STAGE_FLAG_MERKLE_DIGEST | STAGE_FLAG_HELD_BATCHES) {
            0 => StageKind::Pending,
            1 => StageKind::Prepared,
            2 => StageKind::Committed,
            3 => StageKind::Aborted,
            _ => return Err(Error::corruption("invalid native stage kind")),
        };
        let shared_raw = model::binary::read_u128_be(&b[61..])?;
        let stage = Self {
            kind,
            merkle_digest,
            held_batches,
            epoch: model::binary::read_u64_be(&b[5..13])?,
            logical: model::binary::read_u64_be(&b[13..21])?,
            chunks: model::binary::read_u64_be(&b[21..29])?,
            hash: ChunkId(model::binary::read_bytes::<32>(&b[29..61])?),
            shared: (shared_raw != 0).then_some(ManifestId(shared_raw)),
        };
        if (stage.shared.is_some() || stage.merkle_digest) && kind == StageKind::Pending {
            return Err(Error::corruption(
                "shared or merkle native stage cannot be pending",
            ));
        }
        if stage.epoch == 0
            || (stage.logical == 0) != (stage.chunks == 0)
            || stage.chunks > stage.logical
        {
            return Err(Error::corruption("invalid native stage counters"));
        }
        if matches!(kind, StageKind::Prepared | StageKind::Committed)
            && stage.logical == 0
            && stage.hash != ChunkId::from_bytes(&[])
        {
            return Err(Error::corruption("invalid empty stream digest"));
        }
        Ok(stage)
    }

    pub fn receipt(
        &self,
        dataset_id: DatasetId,
        operation_id: OperationId,
    ) -> Result<PreparedReceipt> {
        if !matches!(self.kind, StageKind::Prepared | StageKind::Committed) {
            return Err(Error::NotFound);
        }
        Ok(PreparedReceipt {
            dataset_id,
            operation_id,
            content_hash: self.hash,
            logical_bytes: self.logical,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedManifest {
    pub logical: u64,
    pub chunks: u64,
    pub hash: ChunkId,
}

impl SharedManifest {
    pub(crate) fn from_stage(stage: &Stage) -> Self {
        Self {
            logical: stage.logical,
            chunks: stage.chunks,
            hash: stage.hash,
        }
    }

    pub(crate) fn check_stage(&self, stage: &Stage) -> Result<()> {
        if *self != Self::from_stage(stage) {
            return Err(Error::corruption(
                "shared Manifest and stage dimensions differ",
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> [u8; 49] {
        let mut bytes = [0; 49];
        bytes[0] = 1;
        bytes[1..9].copy_from_slice(&self.logical.to_be_bytes());
        bytes[9..17].copy_from_slice(&self.chunks.to_be_bytes());
        bytes[17..].copy_from_slice(&self.hash.0);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 49 || b_version(bytes[0]) {
            return Err(Error::corruption("invalid shared Manifest header"));
        }
        let value = Self {
            logical: model::binary::read_u64_be(&bytes[1..9])?,
            chunks: model::binary::read_u64_be(&bytes[9..17])?,
            hash: ChunkId(model::binary::read_bytes::<32>(&bytes[17..])?),
        };
        if (value.logical == 0) != (value.chunks == 0)
            || value.chunks > value.logical
            || (value.logical == 0 && value.hash != ChunkId::from_bytes(&[]))
        {
            return Err(Error::corruption("invalid shared Manifest dimensions"));
        }
        Ok(value)
    }
}

#[inline]
fn b_version(v: u8) -> bool {
    v != 1
}

#[derive(Clone, Debug)]
pub(crate) struct Block {
    pub store_generation: u64,
    pub ptrs: Vec<ExtentPtr>,
}

impl Block {
    pub fn encode_extents(store_generation: u64, ptrs: &[ExtentPtr]) -> Result<Vec<u8>> {
        if ptrs.is_empty() || ptrs.len() > MAX_BLOCK_CHUNKS {
            return Err(Error::corruption("invalid Manifest block count"));
        }
        let item_count = model::binary::checked_u8_len(ptrs.len(), "manifest_block_items")?;
        let mut out = Vec::with_capacity(10 + ptrs.len() * 66);
        out.push(2);
        out.push(item_count);
        out.extend_from_slice(&store_generation.to_be_bytes());
        for ptr in ptrs {
            ptr.validate()?;
            let len_pos = out.len();
            out.extend_from_slice(&[0u8; 2]);
            let written = ptr.encode_into(&mut out)?;
            let len = model::binary::checked_u16_len(written, "manifest_extent_ptr")?;
            out[len_pos..len_pos + 2].copy_from_slice(&len.to_be_bytes());
        }
        Ok(out)
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 10 || b[0] != 2 || b[1] == 0 || b[1] as usize > MAX_BLOCK_CHUNKS {
            return Err(Error::corruption("invalid native Manifest block"));
        }
        let count = usize::from(b[1]);
        let store_generation = model::binary::read_u64_be(&b[2..10])?;
        let mut offset = 10usize;
        let mut ptrs = Vec::with_capacity(count);
        for _ in 0..count {
            if offset + 2 > b.len() {
                return Err(Error::corruption("truncated Manifest ExtentPtr length"));
            }
            let ptr_len = usize::from(model::binary::read_u16_be(&b[offset..offset + 2])?);
            offset += 2;
            if offset + ptr_len > b.len() {
                return Err(Error::corruption("truncated Manifest ExtentPtr payload"));
            }
            let ptr = ExtentPtr::decode(&b[offset..offset + ptr_len])?;
            offset += ptr_len;
            ptrs.push(ptr);
        }
        if offset != b.len() {
            return Err(Error::corruption("trailing bytes in Manifest block"));
        }
        Ok(Self {
            store_generation,
            ptrs,
        })
    }

    pub fn bytes(&self) -> u64 {
        self.ptrs.iter().map(|p| u64::from(p.raw_len)).sum()
    }
}
