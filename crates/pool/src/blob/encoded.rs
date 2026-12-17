use contracts::slab::{ContentId, ExtentPtr};
use model::{ChunkId, Error, Result, cdc::Sketch};
use replication::slab::SlabFabric;
use std::ops::Range;

pub(crate) enum Payload {
    Owned(Vec<u8>),
    // The chunk digest binds this exact immutable slice of its original body.
    SharedRaw(bytes::Bytes),
}

pub(super) enum RawInput<'a> {
    Borrowed(&'a [u8]),
    Frozen(&'a bytes::Bytes, Range<usize>),
}

impl RawInput<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Frozen(body, range) => &body[range.clone()],
        }
    }

    fn into_payload(self) -> Payload {
        match self {
            Self::Borrowed(bytes) => Payload::Owned(bytes.to_vec()),
            Self::Frozen(body, range) => Payload::SharedRaw(body.slice(range)),
        }
    }
}

impl Payload {
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes,
            Self::SharedRaw(bytes) => bytes,
        }
    }

    pub(super) fn owned_capacity(&self) -> usize {
        match self {
            Self::Owned(bytes) => bytes.capacity(),
            Self::SharedRaw(_) => 0,
        }
    }

}

pub(crate) struct Chunk {
    pub hash: ChunkId,
    pub sketch: Sketch,
    pub logical: u32,
    pub payload: Option<Payload>,
    pub verified: Option<ExtentPtr>,
    pub staged: Option<ExtentPtr>,
}

impl Chunk {
    pub(super) fn encode_input(
        fabric: Option<&SlabFabric>,
        raw: RawInput<'_>,
        sketch: Sketch,
    ) -> Result<Self> {
        let bytes = raw.as_slice();
        let logical = model::binary::checked_u32_len(bytes.len(), "blob_chunk_logical_bytes")?;
        let hash = ChunkId::from_bytes(bytes);
        if let Some(ptr) = fabric.and_then(|f| f.cas_index().lookup_live_ptr(ContentId(hash.0))) {
            if ptr.raw_len != logical {
                return Err(Error::corruption(
                    "hash collision or incorrect native deduplication candidate",
                ));
            }
            return Ok(Self {
                hash,
                sketch,
                logical,
                payload: None,
                verified: Some(ptr),
                staged: None,
            });
        }
        Ok(Self {
            hash,
            sketch,
            logical,
            payload: Some(raw.into_payload()),
            verified: None,
            staged: None,
        })
    }

    pub(super) fn mark_verified(&mut self, ptr: ExtentPtr) {
        self.verified = Some(ptr);
        self.payload = None;
    }
}
