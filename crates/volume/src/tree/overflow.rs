use super::{
    MAX_VALUE_BYTES,
    codec::{self, Decoder, Header},
};
use crate::Error;
use crate::{
    Address, Result,
    page::{PageRead, PageWrite},
};

const PREFIX: usize = 4 + 2 + 1 + Address::ENCODED_BYTES;
pub(super) const DATA: usize = codec::BODY_BYTES - PREFIX;
pub(super) const MAX_PAGES: usize = MAX_VALUE_BYTES.div_ceil(DATA);

pub(super) fn write<W: PageWrite + ?Sized>(
    writer: &mut W,
    kind: u8,
    bytes: &[u8],
) -> Result<Address> {
    if bytes.is_empty() || bytes.len() > MAX_VALUE_BYTES {
        return Err(Error::corruption("empty overflow payload"));
    }
    let mut next = None;
    let mut remaining = 0usize;
    for chunk in bytes.rchunks(DATA) {
        remaining += chunk.len();
        let remaining_u32 = model::binary::checked_u32_len(remaining, "overflow_remaining")?;
        let chunk_len_u16 = model::binary::checked_u16_len(chunk.len(), "overflow_chunk")?;
        let mut payload = Vec::with_capacity(PREFIX + chunk.len());
        payload.extend_from_slice(&remaining_u32.to_le_bytes());
        payload.extend_from_slice(&chunk_len_u16.to_le_bytes());
        payload.push(u8::from(next.is_some()));
        payload.extend_from_slice(
            &next
                .map(Address::encode)
                .unwrap_or([0; Address::ENCODED_BYTES]),
        );
        payload.extend_from_slice(chunk);
        let page = codec::encode(
            Header {
                kind,
                level: 0,
                count: 0,
                used: payload.len(),
            },
            &payload,
        )?;
        let address = writer.append_page(&page)?;
        codec::address(address)?;
        next = Some(address);
    }
    next.ok_or_else(|| Error::corruption("missing overflow root"))
}
pub(super) fn read<R: PageRead + ?Sized>(
    reader: &R,
    first: Address,
    length: usize,
    kind: u8,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    read_into(reader, first, length, kind, &mut bytes)?;
    Ok(bytes)
}

pub(super) fn read_into<R: PageRead + ?Sized>(
    reader: &R,
    first: Address,
    length: usize,
    kind: u8,
    bytes: &mut Vec<u8>,
) -> Result<()> {
    if length == 0 || length > MAX_VALUE_BYTES {
        return Err(Error::corruption("invalid overflow allocation length"));
    }
    bytes.clear();
    bytes.reserve_exact(length);
    walk(reader, first, length, kind, |_, data| {
        bytes.extend_from_slice(data);
        Ok(())
    })
}

/// Read a bounded prefix into caller-provided storage using the normal page validation.
pub(super) fn read_prefix_into<'out, R: PageRead + ?Sized>(
    reader: &R,
    first: Address,
    length: usize,
    kind: u8,
    output: &'out mut [u8],
) -> Result<&'out [u8]> {
    if length == 0 || length > MAX_VALUE_BYTES {
        return Err(Error::corruption("invalid overflow allocation length"));
    }
    let want = length.min(output.len());
    let mut copied = 0;
    walk_until(reader, first, length, kind, |_, data| {
        let take = (want - copied).min(data.len());
        output[copied..copied + take].copy_from_slice(&data[..take]);
        copied += take;
        Ok(copied < want)
    })?;
    Ok(&output[..copied])
}
pub(super) fn visit<R: PageRead + ?Sized>(
    reader: &R,
    first: Address,
    length: usize,
    kind: u8,
    digest: Option<&[u8; 32]>,
    visitor: &mut impl FnMut(Address) -> Result<()>,
) -> Result<()> {
    let Some(digest) = digest else {
        return walk(reader, first, length, kind, |address, _| visitor(address));
    };
    let mut hash = blake3::Hasher::new();
    let mut addresses = [first; MAX_PAGES];
    let mut count = 0;
    walk(reader, first, length, kind, |address, bytes| {
        hash.update(bytes);
        addresses[count] = address;
        count += 1;
        Ok(())
    })?;
    if hash.finalize().as_bytes() != digest {
        return Err(Error::corruption("external key digest mismatch"));
    }
    // Preserve validation-before-callback semantics without reading the payload again.
    for address in &addresses[..count] {
        visitor(*address)?;
    }
    Ok(())
}

fn walk<R: PageRead + ?Sized>(
    reader: &R,
    first: Address,
    length: usize,
    kind: u8,
    mut consume: impl FnMut(Address, &[u8]) -> Result<()>,
) -> Result<()> {
    walk_until(reader, first, length, kind, |address, bytes| {
        consume(address, bytes)?;
        Ok(true)
    })
}

fn walk_until<R: PageRead + ?Sized>(
    reader: &R,
    first: Address,
    length: usize,
    kind: u8,
    mut consume: impl FnMut(Address, &[u8]) -> Result<bool>,
) -> Result<()> {
    if length == 0 || length > MAX_VALUE_BYTES {
        return Err(Error::corruption("invalid overflow length"));
    }
    let mut current = first;
    let mut remaining = length;
    let mut visited = [first; MAX_PAGES];
    let mut seen = 0;
    while remaining != 0 {
        codec::address(current)?;
        if seen == MAX_PAGES || visited[..seen].contains(&current) {
            return Err(Error::corruption("overflow depth limit or cycle"));
        }
        visited[seen] = current;
        seen += 1;
        let page = reader.read_verified_page(current)?;
        let header = page.header();
        if header.kind != kind || header.level != 0 || header.count != 0 {
            return Err(Error::corruption("unexpected overflow page type"));
        }
        let mut d =
            Decoder::new(&page.bytes()[codec::HEADER_BYTES..codec::HEADER_BYTES + header.used]);
        let stored = d.u32()? as usize;
        let length = d.u16()? as usize;
        let has_next = d.u8()?;
        let pointer = d.take(Address::ENCODED_BYTES)?;
        let expected = if remaining.is_multiple_of(DATA) {
            DATA
        } else {
            remaining % DATA
        };
        if stored != remaining || length != expected || length == 0 {
            return Err(Error::corruption(
                "overflow remaining length or chunk size mismatch",
            ));
        }
        let next = match has_next {
            0 => {
                if pointer.iter().any(|b| *b != 0) {
                    return Err(Error::corruption("nonzero absent overflow pointer"));
                }
                None
            }
            1 => {
                let address = Address::decode(pointer)?;
                codec::address(address)?;
                Some(address)
            }
            _ => return Err(Error::corruption("invalid overflow next tag")),
        };
        let bytes = d.take(length)?;
        d.finish()?;
        let keep_going = consume(current, bytes)?;
        remaining -= length;
        match (next, remaining) {
            (None, 0) => break,
            (Some(address), n) if n > 0 => {
                if !keep_going {
                    break;
                }
                current = address;
            }
            _ => return Err(Error::corruption("overflow chain termination mismatch")),
        }
    }
    Ok(())
}

