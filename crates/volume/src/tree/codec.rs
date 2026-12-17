use crate::{Address, Error, PAGE_BYTES, Result, SEGMENT_BYTES};
use model::binary::Magic;

pub(super) const HEADER_BYTES: usize = 64;
pub(super) const BODY_BYTES: usize = PAGE_BYTES - HEADER_BYTES;
pub(super) const MAGIC: &[u8; 8] = &Magic::VolumeTreePage.as_8();
pub(super) const VERSION: u16 = 2;
pub(crate) const LEAF: u8 = 1;
pub(crate) const BRANCH: u8 = 2;
pub(super) const KEY_BLOB: u8 = 3;
pub(super) const VALUE_BLOB: u8 = 4;
pub(super) const LEAF_MAX_ENTRIES: usize = 364;
pub(crate) const BRANCH_MAX_CHILDREN: usize = BODY_BYTES / (3 + Address::ENCODED_BYTES);

pub(super) const fn leaf_tags_len(count: usize) -> usize {
    count.next_multiple_of(32)
}

pub(super) const fn leaf_encoded_bytes(count: usize, kv_bytes: usize) -> usize {
    if count == 0 {
        0
    } else {
        leaf_tags_len(count) + 2 * count + kv_bytes
    }
}

const _: () = assert!(leaf_encoded_bytes(LEAF_MAX_ENTRIES, 8 * LEAF_MAX_ENTRIES) <= BODY_BYTES);
const _: () =
    assert!(leaf_encoded_bytes(LEAF_MAX_ENTRIES + 1, 8 * (LEAF_MAX_ENTRIES + 1)) > BODY_BYTES);

pub(super) fn address(address: Address) -> Result<()> {
    Address::decode(&address.encode())?;
    if !address.offset.is_multiple_of(PAGE_BYTES as u32)
        || u64::from(address.offset) + PAGE_BYTES as u64 > SEGMENT_BYTES
    {
        return Err(Error::corruption(
            "unaligned/out-of-segment tree page address",
        ));
    }
    Ok(())
}
#[derive(Clone, Copy)]
pub(crate) struct Header {
    pub kind: u8,
    pub level: u8,
    pub count: usize,
    pub used: usize,
}
pub(super) fn encode(header: Header, payload: &[u8]) -> Result<[u8; PAGE_BYTES]> {
    if payload.len() > BODY_BYTES {
        return Err(Error::corruption("tree page encoding exceeds bounds"));
    }
    let count = u16::try_from(header.count)
        .map_err(|_| Error::corruption("tree page encoding exceeds bounds"))?;
    let used = u16::try_from(payload.len())
        .map_err(|_| Error::corruption("tree page encoding exceeds bounds"))?;
    let mut page = [0; PAGE_BYTES];
    page[..8].copy_from_slice(MAGIC);
    page[8..10].copy_from_slice(&VERSION.to_le_bytes());
    page[10] = header.kind;
    page[11] = header.level;
    page[12..14].copy_from_slice(&count.to_le_bytes());
    page[14..16].copy_from_slice(&used.to_le_bytes());
    page[HEADER_BYTES..HEADER_BYTES + payload.len()].copy_from_slice(payload);
    let mut hash = blake3::Hasher::new();
    hash.update(&page[..16]);
    hash.update(&page[48..]);
    page[16..48].copy_from_slice(hash.finalize().as_bytes());
    Ok(page)
}
pub(crate) fn decode(page: &[u8; PAGE_BYTES]) -> Result<Header> {
    if &page[..8] != MAGIC || page[8..10] != VERSION.to_le_bytes() {
        return Err(Error::corruption("unsupported tree page format"));
    }
    let mut hash = blake3::Hasher::new();
    hash.update(&page[..16]);
    hash.update(&page[48..]);
    if hash.finalize().as_bytes() != &page[16..48] {
        return Err(Error::corruption("tree page checksum mismatch"));
    }
    let header = Header {
        kind: page[10],
        level: page[11],
        count: model::binary::read_u16_le(&page[12..14])? as usize,
        used: model::binary::read_u16_le(&page[14..16])? as usize,
    };
    if header.used > BODY_BYTES
        || page[48..HEADER_BYTES].iter().any(|b| *b != 0)
        || page[HEADER_BYTES + header.used..].iter().any(|b| *b != 0)
    {
        return Err(Error::corruption("invalid tree page bounds/padding"));
    }
    let valid_shape = match header.kind {
        LEAF => {
            header.level == 0
                && header.count > 0
                && header.count <= LEAF_MAX_ENTRIES
                && header.used >= leaf_encoded_bytes(header.count, 8 * header.count)
        }
        BRANCH => {
            header.level > 0
                && usize::from(header.level) < super::MAX_DEPTH
                && header.count > 0
                && header.count <= BRANCH_MAX_CHILDREN
        }
        KEY_BLOB | VALUE_BLOB => header.level == 0 && header.count == 0,
        _ => false,
    };
    if !valid_shape {
        return Err(Error::corruption("invalid tree page kind/level/count"));
    }
    Ok(header)
}

pub(super) struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Decoder<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    pub fn position(&self) -> usize {
        self.position
    }
    pub fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(count)
            .ok_or_else(|| Error::corruption("tree field overflow"))?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| Error::corruption("truncated tree field"))?;
        self.position = end;
        Ok(bytes)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        model::binary::read_u16_le(self.take(2)?)
    }
    pub fn u32(&mut self) -> Result<u32> {
        model::binary::read_u32_le(self.take(4)?)
    }
    pub fn address(&mut self) -> Result<Address> {
        let value = Address::decode(self.take(Address::ENCODED_BYTES)?)?;
        address(value)?;
        Ok(value)
    }
    pub fn finish(self) -> Result<()> {
        if self.position != self.bytes.len() {
            Err(Error::corruption("trailing tree page fields"))
        } else {
            Ok(())
        }
    }
}

