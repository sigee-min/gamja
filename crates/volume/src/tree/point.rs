//! Borrow inline fields from one validated page. Point reads never retain ancestor pages.
use super::{
    MAX_DEPTH, SortedValue,
    codec::{self, Decoder, Header},
    node::{self, KeyRef, ValueRef},
    path::Bounds,
    simd,
};
use crate::Error;
use crate::{
    Address, Result,
    page::{PageRead, VerifiedPage},
};
use std::{cmp::Ordering, ops::ControlFlow};

// Two external-key scratch buffers and overflow walks, old/new inline bounds and margin.
const _: () = assert!(
    2 * super::MAX_KEY_BYTES
        + 2 * super::overflow::MAX_PAGES * std::mem::size_of::<Address>()
        + 4 * node::INLINE
        + 4096
        <= super::POINT_WORKING_BYTES
);

struct BranchPage<'a> {
    body: &'a [u8],
    header: Header,
    offsets: &'a [u16; node::BRANCH_MAX_CHILDREN],
}
const _: () = assert!(std::mem::size_of::<BranchPage<'static>>() <= 256);

impl<'a> BranchPage<'a> {
    fn checked<R: PageRead + ?Sized>(
        reader: &R,
        bytes: &'a VerifiedPage,
        bounds: &Bounds,
    ) -> Result<Self> {
        let header = node::header(bytes)?;
        if header.kind != codec::BRANCH {
            return Err(Error::corruption("expected branch page"));
        }
        let dir = bytes
            .branch_directory()
            .ok_or_else(|| Error::corruption("missing branch directory proof"))?;
        let body = &bytes.bytes()[codec::HEADER_BYTES..codec::HEADER_BYTES + header.used];
        let page = Self {
            body,
            header,
            offsets: &dir.offsets,
        };
        if !dir.inline_verified {
            node::verify_key_order(
                reader,
                (0..header.count).map(|index| page.key(index)),
                "node keys are not strictly ordered",
            )?;
        }
        // Inline ordering is already verified by the page proof. Parent bounds are separate.
        if bounds.minimum.is_some() || bounds.upper.is_some() {
            bounds.validate_keys(reader, &page.key(0)?, &page.key(header.count - 1)?)?;
        }
        Ok(page)
    }

    fn at(&self, index: usize) -> Decoder<'a> {
        Decoder::new(&self.body[self.offsets[index] as usize..])
    }

    fn key(&self, index: usize) -> Result<KeyRef<'a>> {
        KeyRef::decode(&mut self.at(index))
    }

    // First separator key > target for branch child selection.
    fn position<R: PageRead + ?Sized>(&self, reader: &R, target: &[u8]) -> Result<usize> {
        let (mut low, mut high) = (0, self.header.count);
        while low < high {
            let middle = low + (high - low) / 2;
            let order = self.key(middle)?.compare(reader, target)?;
            if order != Ordering::Greater {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        Ok(low)
    }
}

struct LeafView<'a> {
    count: usize,
    tags_padded: &'a [u8],
    offsets_bytes: &'a [u8],
    kv_data: &'a [u8],
}
const _: () = assert!(std::mem::size_of::<LeafView<'static>>() <= 256);

impl<'a> LeafView<'a> {
    fn checked<R: PageRead + ?Sized>(
        reader: &R,
        bytes: &'a VerifiedPage,
        bounds: &Bounds,
    ) -> Result<Self> {
        let header = node::header(bytes)?;
        if header.kind != codec::LEAF {
            return Err(Error::corruption("expected leaf page"));
        }
        let count = header.count;
        let tags_len = codec::leaf_tags_len(count);
        let kv_start = tags_len + 2 * count;
        let body = &bytes.bytes()[codec::HEADER_BYTES..codec::HEADER_BYTES + header.used];
        if body.len() < kv_start {
            return Err(Error::corruption(
                "leaf body shorter than tag/offset directory",
            ));
        }
        let view = Self {
            count,
            tags_padded: &body[..tags_len],
            offsets_bytes: &body[tags_len..kv_start],
            kv_data: &body[kv_start..],
        };
        if !bytes.inline_leaf_verified() {
            node::verify_key_order(
                reader,
                (0..count).map(|index| view.key(index)),
                "node keys are not strictly ordered",
            )?;
        }
        if bounds.minimum.is_some() || bounds.upper.is_some() {
            bounds.validate_keys(reader, &view.key(0)?, &view.key(count - 1)?)?;
        }
        Ok(view)
    }

    #[inline]
    fn offset(&self, index: usize) -> usize {
        let start = 2 * index;
        u16::from_le_bytes([self.offsets_bytes[start], self.offsets_bytes[start + 1]]) as usize
    }

    #[inline]
    fn decoder_at(&self, index: usize) -> Decoder<'a> {
        Decoder::new(&self.kv_data[self.offset(index)..])
    }

    #[inline]
    fn key(&self, index: usize) -> Result<KeyRef<'a>> {
        KeyRef::decode(&mut self.decoder_at(index))
    }

    fn value<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        target: &[u8],
    ) -> Result<Option<ValueRef<'a>>> {
        let target_tag = simd::target_key_tag(target);
        let flow = simd::scan_tags(
            self.tags_padded,
            self.count,
            target_tag,
            |index| -> Result<ControlFlow<ValueRef<'a>>> {
                let mut decoder = self.decoder_at(index);
                let key = KeyRef::decode(&mut decoder)?;
                let matched = match key {
                    KeyRef::Inline(bytes) => bytes == target,
                    KeyRef::External { length, .. } => {
                        length == target.len() && key.compare(reader, target)? == Ordering::Equal
                    }
                };
                if matched {
                    return Ok(ControlFlow::Break(ValueRef::decode(&mut decoder)?));
                }
                Ok(ControlFlow::Continue(()))
            },
        )?;
        Ok(match flow {
            ControlFlow::Break(value) => Some(value),
            ControlFlow::Continue(()) => None,
        })
    }
}

fn descend_to_leaf<R: PageRead + ?Sized>(
    reader: &R,
    root: Address,
    target: &[u8],
) -> Result<(VerifiedPage, Bounds)> {
    let mut address = root;
    let mut bounds = Bounds::default();
    let mut expected = None;
    let mut ancestors = [None; MAX_DEPTH];
    for depth in 0..MAX_DEPTH {
        codec::address(address)?;
        if ancestors[..depth].contains(&Some(address)) {
            return Err(Error::corruption("tree depth limit or child-pointer cycle"));
        }
        ancestors[depth] = Some(address);
        let bytes = reader.read_verified_page(address)?;
        let header = node::header(&bytes)?;
        if expected.is_some_and(|level| level != header.level) {
            return Err(Error::corruption("child level does not follow parent"));
        }
        if header.kind == codec::LEAF {
            return Ok((bytes, bounds));
        }
        let branch = BranchPage::checked(reader, &bytes, &bounds)?;
        let index = branch.position(reader, target)?.saturating_sub(1);
        let mut decoder = branch.at(index);
        let minimum = KeyRef::decode(&mut decoder)?.owned();
        address = decoder.address()?;
        let upper = if index + 1 < branch.header.count {
            Some(branch.key(index + 1)?.owned())
        } else {
            bounds.upper.take()
        };
        bounds = Bounds {
            minimum: Some(minimum),
            upper,
        };
        expected = Some(branch.header.level - 1);
    }
    Err(Error::corruption("tree depth limit or child-pointer cycle"))
}

pub(super) fn with_value<R: PageRead + ?Sized, T>(
    reader: &R,
    root: Address,
    target: &[u8],
    visit: impl FnOnce(ValueRef<'_>) -> Result<T>,
) -> Result<Option<T>> {
    let (bytes, bounds) = descend_to_leaf(reader, root, target)?;
    let leaf = LeafView::checked(reader, &bytes, &bounds)?;
    leaf.value(reader, target)?.map(visit).transpose()
}

pub(super) fn get<R: PageRead + ?Sized>(
    reader: &R,
    root: Address,
    target: &[u8],
    reserve_value: impl FnOnce(usize) -> Result<()>,
) -> Result<Option<Vec<u8>>> {
    with_value(reader, root, target, |value| {
        reserve_value(value.len())?;
        value.read(reader)
    })
}

pub(super) fn get_with<R: PageRead + ?Sized, T>(
    reader: &R,
    root: Address,
    target: &[u8],
    reserve_overflow: impl FnOnce(usize) -> Result<()>,
    visit: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<Option<T>> {
    with_value(reader, root, target, |value| match value {
        ValueRef::Inline(inline) => visit(inline),
        ValueRef::External { length, first } => {
            reserve_overflow(length)?;
            let payload = super::overflow::read(reader, first, length, codec::VALUE_BLOB)?;
            visit(&payload)
        }
        ValueRef::Packed { page, digest } => {
            reserve_overflow(crate::PAGE_BYTES)?;
            let payload = node::read_packed(reader, page, &digest)?;
            visit(&payload)
        }
    })
}

struct Lookup {
    address: Address,
    bounds: Bounds,
    level: Option<u8>,
    keys: std::ops::Range<usize>,
}

pub(super) fn batch_working_bytes(queries: usize) -> usize {
    // The disjoint frontier has at most one job per query. Each job owns up to two inline keys.
    super::POINT_WORKING_BYTES + queries * (std::mem::size_of::<Lookup>() + 2 * node::INLINE + 128)
}

pub(super) fn visit_sorted<R: PageRead + ?Sized>(
    reader: &R,
    root: Address,
    keys: &[&[u8]],
    mut visit: impl FnMut(usize, SortedValue<'_>) -> Result<()>,
) -> Result<()> {
    let mut pending = Vec::with_capacity(keys.len());
    pending.push(Lookup {
        address: root,
        bounds: Bounds::default(),
        level: None,
        keys: 0..keys.len(),
    });
    while let Some(job) = pending.pop() {
        codec::address(job.address)?;
        let bytes = reader.read_verified_page(job.address)?;
        let header = node::header(&bytes)?;
        // Valid children decrease a bounded level, which also rules out cycles.
        if job.level.is_some_and(|level| level != header.level) {
            return Err(Error::corruption("child level does not follow parent"));
        }
        if header.kind == codec::LEAF {
            let leaf = LeafView::checked(reader, &bytes, &job.bounds)?;
            for (i, key) in keys
                .iter()
                .enumerate()
                .take(job.keys.end)
                .skip(job.keys.start)
            {
                let value = match leaf.value(reader, key)? {
                    Some(ValueRef::Inline(bytes)) => SortedValue::Inline(bytes),
                    None => SortedValue::Missing,
                    Some(ValueRef::External { .. } | ValueRef::Packed { .. }) => {
                        SortedValue::Overflow
                    }
                };
                visit(i, value)?;
            }
            continue;
        }

        let branch = BranchPage::checked(reader, &bytes, &job.bounds)?;
        let frontier = pending.len();
        let limit = job.keys.end;
        let mut start = job.keys.start;
        while start < limit {
            let child = branch.position(reader, keys[start])?.saturating_sub(1);
            let mut decoder = branch.at(child);
            let minimum = KeyRef::decode(&mut decoder)?.owned();
            let address = decoder.address()?;
            let (end, upper) = if child + 1 < branch.header.count {
                let boundary = branch.key(child + 1)?;
                let mut low = start + 1;
                let mut high = limit;
                while low < high {
                    let middle = low + (high - low) / 2;
                    if boundary.compare(reader, keys[middle])? == Ordering::Greater {
                        low = middle + 1;
                    } else {
                        high = middle;
                    }
                }
                (low, Some(boundary.owned()))
            } else {
                (limit, job.bounds.upper.clone())
            };
            pending.push(Lookup {
                address,
                bounds: Bounds {
                    minimum: Some(minimum),
                    upper,
                },
                level: Some(branch.header.level - 1),
                keys: start..end,
            });
            start = end;
        }
        pending[frontier..].reverse();
    }
    Ok(())
}

