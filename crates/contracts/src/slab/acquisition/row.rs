//! One row spill is a contiguous run of acquisitions from one group.
//! The first ordinal is explicit because aborted savepoints leave gaps.
use super::{Acquisition, ExtentPtr};
use model::{
    Error, Result,
    binary::{BinaryReader, seal_blake3_frame_with, verify_blake3_frame},
};

pub const TAG: u8 = 5;
pub const EXPIRED: u8 = 0x80;
pub const RELEASE: &[u8] = b"\x80repl/slab/table-release/v1/";
pub const RELEASE_KEY_BYTES: usize = RELEASE.len() + 36;

pub fn owned(raw: &[u8]) -> bool {
    raw.first().is_some_and(|tag| tag & !EXPIRED == TAG)
}

pub fn release_key(id: Acquisition) -> Vec<u8> {
    [RELEASE, &id.operation, &id.ordinal.to_be_bytes()].concat()
}

/// The durable row intent names one retirement per acquisition ordinal.
/// Its key stays stable through retries, relocation and history moves.
pub fn release(id: Acquisition, ptr: ExtentPtr) -> super::AcquisitionRelease {
    super::AcquisitionRelease::new(super::AcquiredExtent { id, ptr }, [0; 16])
}

pub fn encode(items: &[(Acquisition, ExtentPtr)]) -> Result<Vec<u8>> {
    let &(first, _) = items
        .first()
        .ok_or_else(|| Error::corruption("empty acquired row"))?;
    let count =
        u16::try_from(items.len()).map_err(|_| Error::corruption("too many row extents"))?;
    seal_blake3_frame_with(&[TAG], 38 + items.len() * 64, |out| {
        out.extend_from_slice(&first.operation);
        out.extend_from_slice(&first.ordinal.to_be_bytes());
        out.extend_from_slice(&count.to_be_bytes());
        for (offset, &(id, ptr)) in items.iter().enumerate() {
            if first.operation != id.operation
                || first.ordinal.checked_add(offset as u32) != Some(id.ordinal)
                || Acquisition::table(id.operation, id.ordinal, ptr) != id
            {
                return Err(Error::corruption("invalid row acquisition run"));
            }
            out.push(ptr.encoded_len() as u8);
            ptr.encode_into(out)?;
        }
        Ok(())
    })
}

pub fn decode(raw: &[u8]) -> Result<Vec<(Acquisition, ExtentPtr)>> {
    let body = verify_blake3_frame(raw, &[TAG], 38)?;
    let mut reader = BinaryReader::new(body, "acquired table row");
    let operation = reader.read_bytes()?;
    let start = reader.read_u32_be()?;
    let count = reader.read_u16_be()?;
    if count == 0 || usize::from(count) > reader.len() / (1 + super::super::PTR_INLINE_BYTES) {
        return Err(Error::corruption("invalid row acquisition count"));
    }
    let mut items = Vec::with_capacity(usize::from(count));
    for offset in 0..count {
        let ordinal = start
            .checked_add(u32::from(offset))
            .ok_or_else(|| Error::corruption("row ordinal overflow"))?;
        let len = usize::from(reader.read_u8()?);
        let ptr = ExtentPtr::decode(reader.read_slice(len)?)?;
        items.push((Acquisition::table(operation, ordinal, ptr), ptr));
    }
    reader.finish()?;
    Ok(items)
}

/// Expiration changes visibility only. Normalize the outer visibility bit
/// before authenticating the immutable acquisition frame.
pub fn references(raw: &[u8]) -> Result<Vec<(Acquisition, ExtentPtr)>> {
    if raw.first() == Some(&(TAG | EXPIRED)) {
        let mut live = raw.to_vec();
        live[0] = TAG;
        decode(&live)
    } else {
        decode(raw)
    }
}

/// Both physical rows and stream images carry the same acquired descriptor.
#[cfg(feature = "table")]
pub fn descriptor_key(key: &[u8]) -> bool {
    crate::table::is_stored_row(key)
        || key
            .strip_prefix(crate::storage::TABLE_KEY_PREFIX)
            .and_then(|s| s.get(8..))
            .and_then(|s| s.strip_prefix(b"/cdc/"))
            .is_some_and(|seq| seq.len() == 8)
}
