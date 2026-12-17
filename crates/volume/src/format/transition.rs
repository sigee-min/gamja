//! Replacement records occupy reserved control pages; pending/retired headers reject old readers.
use super::*;
pub const INTENT_OFFSET: u64 = 6 * PAGE_BYTES as u64;
pub const TARGET_OFFSET: u64 = 7 * PAGE_BYTES as u64;
const MAGIC: &[u8; 8] = &Magic::VolumeTransition.as_8();
const SOURCE_AT: usize = 138;
const MAX_SOURCE_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Phase {
    PendingTarget = 1,
    RetiredSource = 2,
    ActivatedTarget = 3,
}

impl Phase {
    fn decode(value: u32) -> Result<Self> {
        match value {
            1 => Ok(Self::PendingTarget),
            2 => Ok(Self::RetiredSource),
            3 => Ok(Self::ActivatedTarget),
            _ => Err(Error::corruption("invalid replacement record")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub source: String,
    pub original_path_hash: Option<[u8; 32]>,
    pub phase: Phase,
    pub header: DeviceHeader,
    pub nonce: [u8; 16],
    pub generation: u64,
    pub capacity: u64,
    pub tail: u64,
    pub root_digest: [u8; 32],
}
impl Record {
    pub fn encode(&self) -> Result<[u8; PAGE_BYTES]> {
        let name = self.source.as_bytes();
        if name.is_empty() || name.len() > MAX_SOURCE_BYTES {
            return Err(Error::InvalidArgument(
                "replacement source path exceeds transition record bound".into(),
            ));
        }
        let name_len = model::binary::checked_u16_len(name.len(), "transition_source")?;
        let mut p = base(MAGIC);
        put32(&mut p, 12, self.phase as u32);
        put32(&mut p, 16, self.header.id);
        p[20] = u8::from(self.header.control);
        p[21] = u8::from(self.header.replacement);
        p[24..40].copy_from_slice(&self.header.group);
        p[40..56].copy_from_slice(&self.header.uuid);
        p[56..72].copy_from_slice(&self.nonce);
        put64(&mut p, 72, self.generation);
        put64(&mut p, 80, self.capacity);
        put64(&mut p, 88, self.tail);
        put64(&mut p, 96, self.header.initial_capacity);
        p[104..136].copy_from_slice(&self.root_digest);
        p[136..138].copy_from_slice(&name_len.to_be_bytes());
        let extension = SOURCE_AT + name.len();
        p[SOURCE_AT..extension].copy_from_slice(name);
        if let Some(anchor) = self.original_path_hash {
            p[extension..extension + anchor.len()].copy_from_slice(&anchor);
        }
        Ok(checksum(p))
    }
    pub fn decode(p: &[u8; PAGE_BYTES]) -> Result<Self> {
        verify(p, MAGIC)?;
        let length = model::binary::read_u16_be(&p[136..138])? as usize;
        if length == 0 || length > MAX_SOURCE_BYTES {
            return Err(Error::corruption("invalid replacement source path"));
        }
        let extension = SOURCE_AT + length;
        let anchor: [u8; 32] = model::binary::read_bytes(&p[extension..extension + 32])?;
        zero(&p[22..24])?;
        zero(&p[extension + anchor.len()..CHECKSUM_OFFSET])?;
        let r = Self {
            source: std::str::from_utf8(&p[SOURCE_AT..extension])
                .map_err(|_| Error::corruption("non UTF8 replacement path"))?
                .into(),
            original_path_hash: (anchor != [0; 32]).then_some(anchor),
            phase: Phase::decode(get32(p, 12)?)?,
            header: DeviceHeader {
                group: model::binary::read_bytes(&p[24..40])?,
                uuid: model::binary::read_bytes(&p[40..56])?,
                id: get32(p, 16)?,
                control: p[20] == 1,
                replacement: p[21] == 1,
                initial_capacity: get64(p, 96)?,
            },
            nonce: model::binary::read_bytes(&p[56..72])?,
            generation: get64(p, 72)?,
            capacity: get64(p, 80)?,
            tail: get64(p, 88)?,
            root_digest: model::binary::read_bytes(&p[104..136])?,
        };
        if p[20] > 1
            || p[21] > 1
            || r.generation == 0
            || r.nonce == [0; 16]
            || r.root_digest == [0; 32]
            || !capacity_valid(r.capacity)
            || r.tail < DATA_START
            || r.tail > r.capacity
            || !r.tail.is_multiple_of(PAGE_BYTES as u64)
        {
            return Err(Error::corruption("invalid replacement record"));
        }
        DeviceHeader::decode(&r.header.encode())?;
        Ok(r)
    }
    pub fn same_transfer(&self, other: &Self) -> bool {
        let Self {
            source,
            original_path_hash,
            phase: _,
            header,
            nonce,
            generation,
            capacity,
            tail,
            root_digest,
        } = self;
        source == &other.source
            && original_path_hash == &other.original_path_hash
            && header == &other.header
            && nonce == &other.nonce
            && generation == &other.generation
            && capacity == &other.capacity
            && tail == &other.tail
            && root_digest == &other.root_digest
    }

    /// Match a pending target to the durable retirement proof for the same transfer.
    pub fn matches_retired_source(&self, retired: &Self) -> bool {
        self.phase == Phase::PendingTarget
            && retired.phase == Phase::RetiredSource
            && self.same_transfer(retired)
    }

    pub fn target_header(&self) -> DeviceHeader {
        let mut h = self.header.clone();
        h.replacement = true;
        h
    }

    pub(crate) fn matches_target(&self, header: &DeviceHeader, generation: u64) -> bool {
        self.generation <= generation && self.target_header() == *header
    }

    pub(crate) fn original_path_hash(&self) -> [u8; 32] {
        self.original_path_hash
            .unwrap_or_else(|| path_hash(&self.source))
    }
}

fn path_hash(path: &str) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"gamja/replacement/original-path/v1\0");
    hash.update(path.as_bytes());
    *hash.finalize().as_bytes()
}

