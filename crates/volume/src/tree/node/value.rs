use super::{INLINE, InlineBytes};
use crate::Error;
use crate::{
    Address, PAGE_BYTES, Result,
    page::{PageRead, PageWrite},
    tree::{
        MAX_VALUE_BYTES,
        codec::{self, Decoder},
        overflow,
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValueData<T> {
    Inline(T),
    External { length: usize, first: Address },
    Packed { page: Address, digest: [u8; 32] },
}
pub(crate) type Value = ValueData<InlineBytes<54>>;
pub(crate) type ValueRef<'a> = ValueData<&'a [u8]>;
const _: () = assert!(std::mem::size_of::<Value>() <= 64);
impl<T: AsRef<[u8]>> ValueData<T> {
    pub fn len(&self) -> usize {
        match self {
            Self::Inline(bytes) => bytes.as_ref().len(),
            Self::External { length, .. } => *length,
            Self::Packed { .. } => PAGE_BYTES,
        }
    }
}

impl Value {
    /// Store values `<= WISK_KEY_INLINE_MAX_BYTES` (`INLINE = 256`) inline inside leaf pages,
    /// while spilling larger payloads (including 4 KiB packed pages and 8 KiB+ overflow chains)
    /// to physical `Address` descriptors so large values never bloat B+Tree leaf pages.
    pub fn create<W: PageWrite + ?Sized>(writer: &mut W, bytes: &[u8]) -> Result<Self> {
        if bytes.len() <= INLINE {
            Ok(Self::Inline(InlineBytes::from_slice(bytes)))
        } else if bytes.len() == PAGE_BYTES {
            Ok(Self::Packed {
                page: writer.append_page(&model::binary::read_bytes(bytes)?)?,
                digest: *blake3::hash(bytes).as_bytes(),
            })
        } else {
            Ok(Self::External {
                length: bytes.len(),
                first: overflow::write(writer, codec::VALUE_BLOB, bytes)?,
            })
        }
    }
    pub fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        Ok(ValueRef::decode(d)?.owned())
    }
    pub fn into_vec<R: PageRead + ?Sized>(self, reader: &R) -> Result<Vec<u8>> {
        match self {
            Self::Inline(bytes) => {
                #[cfg(any(test, feature = "test-fast-sync"))]
                VALUE_MATERIALIZATIONS.with(|count| count.set(count.get() + 1));
                Ok(bytes.into_vec())
            }
            external => external.read(reader),
        }
    }
    pub fn copy_overflow<R: PageRead + ?Sized, W: PageWrite + ?Sized>(
        self,
        reader: &R,
        writer: &mut W,
    ) -> Result<Self> {
        match self {
            Self::Packed { page, digest } => Ok(Self::Packed {
                page: writer.append_page(&read_packed(reader, page, &digest)?)?,
                digest,
            }),
            Self::External { length, first } => {
                let bytes = overflow::read(reader, first, length, codec::VALUE_BLOB)?;
                let first = overflow::write(writer, codec::VALUE_BLOB, &bytes)?;
                Ok(Self::External { length, first })
            }
            inline => Ok(inline),
        }
    }
}
impl<'a> ValueRef<'a> {
    pub fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        let tag = d.u8()?;
        let length = d.u32()? as usize;
        if length > MAX_VALUE_BYTES {
            return Err(Error::corruption("tree value exceeds limit"));
        }
        match tag {
            0 if length <= INLINE => Ok(Self::Inline(d.take(length)?)),
            1 if length > INLINE && length != PAGE_BYTES => Ok(Self::External {
                length,
                first: d.address()?,
            }),
            2 if length == PAGE_BYTES => Ok(Self::Packed {
                page: d.address()?,
                digest: model::binary::read_bytes(d.take(32)?)?,
            }),
            _ => Err(Error::corruption("invalid value storage tag or length")),
        }
    }
    pub fn owned(self) -> Value {
        match self {
            Self::Inline(bytes) => Value::Inline(InlineBytes::from_slice(bytes)),
            Self::External { length, first } => Value::External { length, first },
            Self::Packed { page, digest } => Value::Packed { page, digest },
        }
    }
}
impl<T: AsRef<[u8]>> ValueData<T> {
    pub fn size(&self) -> usize {
        5 + match self {
            Self::Inline(bytes) => bytes.as_ref().len(),
            Self::External { .. } => Address::ENCODED_BYTES,
            Self::Packed { .. } => Address::ENCODED_BYTES + 32,
        }
    }
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Inline(bytes) => {
                let len =
                    model::binary::checked_u32_len(bytes.as_ref().len(), "tree_inline_value")?;
                out.push(0);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(bytes.as_ref());
            }
            Self::External { length, first } => {
                let len = model::binary::checked_u32_len(*length, "tree_external_value")?;
                out.push(1);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&first.encode());
            }
            Self::Packed { page, digest } => {
                let len = model::binary::checked_u32_len(PAGE_BYTES, "tree_packed_value")?;
                out.push(2);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&page.encode());
                out.extend_from_slice(digest);
            }
        }
        Ok(())
    }
    pub fn read<R: PageRead + ?Sized>(&self, reader: &R) -> Result<Vec<u8>> {
        #[cfg(any(test, feature = "test-fast-sync"))]
        VALUE_MATERIALIZATIONS.with(|count| count.set(count.get() + 1));
        match self {
            Self::Inline(bytes) => {
                #[cfg(test)]
                if !bytes.as_ref().is_empty() {
                    INLINE_READ_COPIES.with(|copies| copies.set(copies.get() + 1));
                }
                Ok(bytes.as_ref().to_vec())
            }
            Self::External { length, first } => {
                #[cfg(any(test, feature = "test-fast-sync"))]
                OVERFLOW_VALUE_READS.with(|count| count.set(count.get() + 1));
                overflow::read(reader, *first, *length, codec::VALUE_BLOB)
            }
            Self::Packed { page, digest } => {
                #[cfg(any(test, feature = "test-fast-sync"))]
                OVERFLOW_VALUE_READS.with(|count| count.set(count.get() + 1));
                read_packed(reader, *page, digest).map(|data| data.to_vec())
            }
        }
    }
    pub fn equals<R: PageRead + ?Sized>(&self, reader: &R, bytes: &[u8]) -> Result<bool> {
        match self {
            Self::Inline(stored) => Ok(stored.as_ref() == bytes),
            Self::Packed { page, digest } => {
                Ok(read_packed(reader, *page, digest)?.as_slice() == bytes)
            }
            // Preserve validation of the existing overflow chain even for different lengths.
            _ => Ok(self.read(reader)?.as_slice() == bytes),
        }
    }
    #[cfg(test)]
    pub(crate) fn inline_read_copies() -> usize {
        INLINE_READ_COPIES.with(std::cell::Cell::get)
    }
    pub fn visit<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        visitor: &mut impl FnMut(Address) -> Result<()>,
    ) -> Result<()> {
        match self {
            Self::External { length, first } => {
                overflow::visit(reader, *first, *length, codec::VALUE_BLOB, None, visitor)?;
            }
            Self::Packed { page, digest } => {
                read_packed(reader, *page, digest)?;
                visitor(*page)?;
            }
            Self::Inline(_) => {}
        }
        Ok(())
    }
}

pub(in crate::tree) fn read_packed<R: PageRead + ?Sized>(
    reader: &R,
    page: Address,
    digest: &[u8; 32],
) -> Result<[u8; PAGE_BYTES]> {
    codec::address(page)?;
    let bytes = reader.read_page(page)?;
    if blake3::hash(&bytes).as_bytes() != digest {
        return Err(Error::corruption("packed tree value checksum mismatch"));
    }
    Ok(bytes)
}
#[cfg(test)]
std::thread_local! {static INLINE_READ_COPIES: std::cell::Cell<usize> = const {std::cell::Cell::new(0)};}
#[cfg(any(test, feature = "test-fast-sync"))]
std::thread_local! {
    static VALUE_MATERIALIZATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static OVERFLOW_VALUE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-fast-sync"))]
pub fn value_materializations() -> usize {
    VALUE_MATERIALIZATIONS.with(std::cell::Cell::get)
}

#[cfg(any(test, feature = "test-fast-sync"))]
pub fn overflow_value_reads() -> usize {
    OVERFLOW_VALUE_READS.with(std::cell::Cell::get)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn value_encode_fails_closed_on_u32_length_overflow() {
        let ext = Value::External {
            length: (u32::MAX as usize) + 1,
            first: Address {
                device: 0,
                segment: 0,
                offset: 4096,
                generation: 1,
            },
        };
        let mut out = Vec::new();
        assert!(matches!(
            ext.encode(&mut out),
            Err(crate::Error::InvalidArgument(_))
        ));
    }
}
