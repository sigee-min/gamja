//! B+Tree leaf/branch node representation, encoding, decoding, and child selection.

mod inline_bytes;
mod key;
mod value;
mod verify;

use super::{
    MAX_DEPTH,
    codec::{self, Decoder, Header},
};
use crate::{
    Address, Error, Result,
    page::{PageRead, PageWrite},
};

pub(super) use codec::{BRANCH_MAX_CHILDREN, LEAF_MAX_ENTRIES, leaf_encoded_bytes, leaf_tags_len};
pub(crate) use inline_bytes::InlineBytes;
pub(super) use key::verify_key_order;
pub(super) use key::{Key, KeyData, KeyRef};
pub(super) use value::{Value, ValueRef, read_packed};
#[cfg(any(test, feature = "test-fast-sync"))]
pub use value::{overflow_value_reads, value_materializations};
#[cfg(test)]
pub(crate) use verify::branch_structure_checks;
pub(super) use verify::header;
pub(crate) use verify::{BranchDirectory, verify_branch_structure, verify_leaf_structure};

pub(super) const INLINE: usize = 256;

#[derive(Clone, Debug)]
pub(super) struct Entry {
    pub key: Key,
    pub value: Value,
}

impl Entry {
    pub fn size(&self) -> usize {
        self.key.size() + self.value.size()
    }
}

#[derive(Clone, Debug)]
pub(super) struct Child {
    pub min: Key,
    pub address: Address,
    pub level: u8,
}

impl Child {
    pub fn size(&self) -> usize {
        self.min.size() + Address::ENCODED_BYTES
    }
}

#[derive(Debug)]
pub(super) enum Node {
    Leaf(Vec<Entry>),
    Branch { level: u8, children: Vec<Child> },
}

#[cfg(test)]
std::thread_local! {
    static DECODE_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Node {
    #[cfg(test)]
    pub(super) fn decode_count() -> usize {
        DECODE_COUNT.with(std::cell::Cell::get)
    }

    pub fn level(&self) -> u8 {
        match self {
            Self::Leaf(_) => 0,
            Self::Branch { level, .. } => *level,
        }
    }

    pub fn min(&self) -> &Key {
        match self {
            Self::Leaf(entries) => &entries[0].key,
            Self::Branch { children, .. } => &children[0].min,
        }
    }

    pub fn min_max(&self) -> Option<(&Key, &Key)> {
        match self {
            Self::Leaf(entries) => Some((&entries.first()?.key, &entries.last()?.key)),
            Self::Branch { children, .. } => Some((&children.first()?.min, &children.last()?.min)),
        }
    }

    pub fn size(&self) -> usize {
        match self {
            Self::Leaf(entries) => {
                let kv_bytes: usize = entries.iter().map(Entry::size).sum();
                leaf_encoded_bytes(entries.len(), kv_bytes)
            }
            Self::Branch { children, .. } => children.iter().map(Child::size).sum(),
        }
    }

    pub fn write<W: PageWrite + ?Sized>(&self, writer: &mut W) -> Result<Child> {
        let encoded_size = self.size();
        if encoded_size > codec::BODY_BYTES {
            return Err(Error::corruption("node does not fit page"));
        }
        let mut payload = Vec::with_capacity(encoded_size);
        let (kind, count) = match self {
            Self::Leaf(entries) => encode_leaf(entries, &mut payload)?,
            Self::Branch { level, children } => encode_branch(*level, children, &mut payload)?,
        };
        let page = codec::encode(
            Header {
                kind,
                level: self.level(),
                count,
                used: payload.len(),
            },
            &payload,
        )?;
        let address = writer.append_page(&page)?;
        codec::address(address)?;
        Ok(Child {
            min: self.min().clone(),
            address,
            level: self.level(),
        })
    }

    pub fn decode<R: PageRead + ?Sized>(
        reader: &R,
        page: &crate::page::VerifiedPage,
    ) -> Result<Self> {
        #[cfg(test)]
        DECODE_COUNT.with(|count| count.set(count.get() + 1));
        let header = header(page)?;
        let body = &page.bytes()[codec::HEADER_BYTES..codec::HEADER_BYTES + header.used];
        let node = match header.kind {
            codec::LEAF => Self::Leaf(decode_leaf(body, header.count)?),
            codec::BRANCH => Self::Branch {
                level: header.level,
                children: decode_branch(body, header)?,
            },
            _ => return Err(Error::corruption("invalid tree node kind/level/count")),
        };
        node.verify_key_order(reader, page)?;
        Ok(node)
    }

    fn verify_key_order<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        page: &crate::page::VerifiedPage,
    ) -> Result<()> {
        match self {
            Self::Leaf(entries) if !page.inline_leaf_verified() => verify_key_order(
                reader,
                entries.iter().map(|entry| Ok(entry.key.borrowed())),
                "leaf keys are not strictly ordered",
            ),
            Self::Branch { children, .. }
                if !page
                    .branch_directory()
                    .is_some_and(|dir| dir.inline_verified) =>
            {
                verify_key_order(
                    reader,
                    children.iter().map(|child| Ok(child.min.borrowed())),
                    "branch minimum keys are not strictly ordered",
                )
            }
            _ => Ok(()),
        }
    }

    pub fn select<R: PageRead + ?Sized>(&self, reader: &R, key: &[u8]) -> Result<usize> {
        let Self::Branch { children, .. } = self else {
            return Err(Error::Corruption(
                "expected branch while selecting child".into(),
            ));
        };
        let (mut low, mut high) = (0, children.len());
        while low < high {
            let middle = low + (high - low) / 2;
            if children[middle].min.compare(reader, key)? != std::cmp::Ordering::Greater {
                low = middle + 1
            } else {
                high = middle
            }
        }
        Ok(low.saturating_sub(1))
    }
}

fn encode_leaf(entries: &[Entry], payload: &mut Vec<u8>) -> Result<(u8, usize)> {
    if entries.is_empty() {
        return Err(Error::corruption(
            "empty leaf must be represented by an empty root",
        ));
    }
    let count = entries.len();
    let tags_len = leaf_tags_len(count);
    for entry in entries {
        payload.push(entry.key.tag());
    }
    payload.resize(tags_len, 0);
    let mut kv_offset = 0usize;
    for entry in entries {
        let offset = u16::try_from(kv_offset)
            .map_err(|_| Error::corruption("leaf entry offset exceeds u16"))?;
        payload.extend_from_slice(&offset.to_le_bytes());
        kv_offset += entry.size();
    }
    for entry in entries {
        entry.key.encode(payload)?;
        entry.value.encode(payload)?;
    }
    Ok((codec::LEAF, count))
}

fn encode_branch(level: u8, children: &[Child], payload: &mut Vec<u8>) -> Result<(u8, usize)> {
    if level == 0 || level as usize >= MAX_DEPTH || children.is_empty() {
        return Err(Error::corruption("invalid branch level or child count"));
    }
    for child in children {
        if child.level + 1 != level {
            return Err(Error::corruption("mixed child levels"));
        }
        codec::address(child.address)?;
        child.min.encode(payload)?;
        payload.extend_from_slice(&child.address.encode());
    }
    Ok((codec::BRANCH, children.len()))
}

fn decode_leaf(body: &[u8], count: usize) -> Result<Vec<Entry>> {
    let (tags, offsets_bytes, kv_body) = verify::split_leaf_directory(body, count)?;
    let mut d = Decoder::new(kv_body);
    let mut entries = Vec::with_capacity(count);
    for (index, &tag) in tags.iter().enumerate().take(count) {
        if d.position() != verify::leaf_entry_offset(offsets_bytes, index) {
            return Err(Error::corruption("leaf offset directory mismatch"));
        }
        let key = KeyRef::decode(&mut d)?;
        if tag != key.tag() {
            return Err(Error::corruption("leaf key tag mismatch"));
        }
        let key = key.owned();
        let value = Value::decode(&mut d)?;
        entries.push(Entry { key, value });
    }
    d.finish()?;
    Ok(entries)
}

fn decode_branch(body: &[u8], header: Header) -> Result<Vec<Child>> {
    let mut d = Decoder::new(body);
    let mut children = Vec::with_capacity(header.count);
    for _ in 0..header.count {
        children.push(Child {
            min: Key::decode(&mut d)?,
            address: d.address()?,
            level: header.level - 1,
        });
    }
    d.finish()?;
    Ok(children)
}
