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

#[cfg(test)]
std::thread_local! {
    static BRANCH_LINEAR_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn branch_linear_decodes() -> usize {
    BRANCH_LINEAR_DECODES.with(std::cell::Cell::get)
}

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
            #[cfg(test)]
            BRANCH_LINEAR_DECODES.with(|c| c.set(c.get() + 1));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Limits, PAGE_BYTES, Store,
        device::Group,
        tree::{
            MAX_KEY_BYTES, Tree,
            node::{Entry, Key, Node, Value},
            overflow,
        },
    };
    use std::cell::Cell;

    struct CountingPages<'a> {
        group: &'a Group,
        reads: Cell<usize>,
        wrong_kind_at_read: Option<usize>,
    }

    impl PageRead for CountingPages<'_> {
        fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
            let reads = self.reads.get() + 1;
            self.reads.set(reads);
            let page = self.group.read_page(address)?;
            if self.wrong_kind_at_read == Some(reads) {
                let mut header = codec::decode(&page)?;
                header.kind = codec::VALUE_BLOB;
                return codec::encode(
                    header,
                    &page[codec::HEADER_BYTES..codec::HEADER_BYTES + header.used],
                );
            }
            Ok(page)
        }
    }

    fn write_order_test_page(group: &mut Group, kind: u8, keys: &[Key]) -> Result<VerifiedPage> {
        let entry = |key: &Key| Entry {
            key: key.clone(),
            value: Value::Inline(node::InlineBytes::from_slice(b"")),
        };
        let node = if kind == codec::LEAF {
            Node::Leaf(keys.iter().map(entry).collect())
        } else {
            let children = keys
                .iter()
                .map(|key| Node::Leaf(vec![entry(key)]).write(group))
                .collect::<Result<Vec<_>>>()?;
            Node::Branch { level: 1, children }
        };
        let page = node.write(group)?;
        group.read_verified_page(page.address)
    }

    fn check_point_page(reader: &impl PageRead, page: &VerifiedPage) -> Result<()> {
        let bounds = Bounds::default();
        if page.header().kind == codec::LEAF {
            LeafView::checked(reader, page, &bounds)?;
        } else {
            BranchPage::checked(reader, page, &bounds)?;
        }
        Ok(())
    }

    #[test]
    fn dense_external_key_order_reads_each_chain_once_without_owned_key_reads() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut group = Group::create_image(dir.path().join("dense-external"), 32 << 20)?;
        let mut bytes = [b'k'; MAX_KEY_BYTES];
        let keys = (0..70)
            .map(|i| {
                bytes[MAX_KEY_BYTES - 1] = i;
                Key::create(&mut group, &bytes)
            })
            .collect::<Result<Vec<_>>>()?;
        let key_size = keys[0].size();
        let entry_size = key_size + ValueRef::Inline(b"".as_slice()).size();
        let leaf_count = (1..=keys.len())
            .take_while(|&n| codec::leaf_encoded_bytes(n, n * entry_size) <= codec::BODY_BYTES)
            .count();
        let branch_count = codec::BODY_BYTES / (key_size + Address::ENCODED_BYTES);
        let pages_per_key = MAX_KEY_BYTES.div_ceil(overflow::DATA);

        for (kind, count) in [(codec::LEAF, leaf_count), (codec::BRANCH, branch_count)] {
            let page = write_order_test_page(&mut group, kind, &keys[..count])?;
            let reader = CountingPages {
                group: &group,
                reads: Cell::new(0),
                wrong_kind_at_read: None,
            };
            let owned_reads = Key::external_read_copies();

            Node::decode(&reader, &page)?;
            assert_eq!(reader.reads.replace(0), count * pages_per_key);
            assert_eq!(Key::external_read_copies(), owned_reads);

            check_point_page(&reader, &page)?;
            assert_eq!(reader.reads.get(), count * pages_per_key);
            assert_eq!(Key::external_read_copies(), owned_reads);
        }
        Ok(())
    }

    #[test]
    fn external_key_order_rejects_invalid_order_digests_and_late_chain_errors() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut group = Group::create_image(dir.path().join("corrupt-external"), 32 << 20)?;
        let low = Key::create(&mut group, &[b'm'; MAX_KEY_BYTES])?;
        let duplicate = Key::create(&mut group, &[b'm'; MAX_KEY_BYTES])?;
        assert_ne!(low, duplicate);
        let high = Key::create(&mut group, &[b'n'; MAX_KEY_BYTES])?;
        let mut bad_digest = high.clone();
        if let Key::External { digest, .. } = &mut bad_digest {
            digest[0] ^= 1;
        }
        let before = Key::create(&mut group, b"m")?;
        let after = Key::create(&mut group, b"z")?;
        let last_chain_read = 2 * MAX_KEY_BYTES.div_ceil(overflow::DATA);
        for kind in [codec::LEAF, codec::BRANCH] {
            let mixed = write_order_test_page(
                &mut group,
                kind,
                &[before.clone(), low.clone(), high.clone(), after.clone()],
            )?;
            Node::decode(&group, &mixed)?;
            check_point_page(&group, &mixed)?;

            for (keys, bad_read, expected) in [
                (
                    [low.clone(), duplicate.clone()],
                    None,
                    "not strictly ordered",
                ),
                ([high.clone(), low.clone()], None, "not strictly ordered"),
                (
                    [low.clone(), bad_digest.clone()],
                    None,
                    "external key digest mismatch",
                ),
                (
                    [low.clone(), high.clone()],
                    Some(last_chain_read),
                    "unexpected overflow page type",
                ),
            ] {
                let page = write_order_test_page(&mut group, kind, &keys)?;
                let reader = CountingPages {
                    group: &group,
                    reads: Cell::new(0),
                    wrong_kind_at_read: bad_read,
                };
                let decoded = Node::decode(&reader, &page);
                assert!(
                    matches!(decoded, Err(Error::Corruption(message)) if message.ends_with(expected))
                );
                reader.reads.set(0);
                let point = check_point_page(&reader, &page);
                assert!(
                    matches!(point, Err(Error::Corruption(message)) if message.ends_with(expected))
                );
            }
        }
        Ok(())
    }

    #[test]
    fn branch_page_memoized_directory_skips_linear_redecode_and_validates_external() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::new(
            Group::create_image(dir.path().join("branch-memo.img"), 32 << 20)?,
            Limits::default(),
        )?;

        // Insert enough keys to guarantee multi-level BranchPages.
        store.transaction(|tx| {
            for i in 0..450u32 {
                let key = format!("k/{i:05}");
                let val = vec![(i % 251) as u8; 160];
                tx.put(key.as_bytes(), &val)?;
            }
            Ok(())
        })?;
        // Include an external (> 256B) separator key in a fresh branch test too.
        let snap = store.snapshot()?;
        assert!(snap.get(b"k/00000")?.is_some());

        // Warm all branch & leaf pages via a first pass.
        for i in (0..450u32).step_by(25) {
            let key = format!("k/{i:05}");
            assert!(snap.get(key.as_bytes())?.is_some());
        }

        let before_branch_checks = node::branch_structure_checks();
        let before_linear = branch_linear_decodes();
        let before_checksums = codec::checksum_checks();
        let before_reads = crate::device::read_syscalls();

        for i in (0..450u32).step_by(25) {
            let key = format!("k/{i:05}");
            let val = snap.get(key.as_bytes())?.expect("existing key");
            assert_eq!(val.len(), 160);
        }
        assert_eq!(node::branch_structure_checks(), before_branch_checks);
        assert_eq!(branch_linear_decodes(), before_linear);
        assert_eq!(codec::checksum_checks(), before_checksums);
        assert_eq!(crate::device::read_syscalls(), before_reads);

        // External (> 256B) keys in a BranchPage still validate cleanly and preserve strict ordering.
        let mut ext_group = Group::create_image(dir.path().join("branch-ext.img"), 32 << 20)?;
        let mut ext_tree = Tree::empty();
        for i in 0..30u32 {
            let mut key = vec![b'e'; 300];
            key[..4].copy_from_slice(&i.to_be_bytes());
            ext_tree = ext_tree.insert(&mut ext_group, &key, &[i as u8; 200])?;
        }
        let root_addr = ext_tree.root().expect("branch root");
        let root_page = ext_group.read_verified_page(root_addr)?;
        assert_eq!(root_page.header().kind, codec::BRANCH);
        assert!(
            !root_page
                .branch_directory()
                .expect("branch dir")
                .inline_verified
        );
        let before_ext_linear = branch_linear_decodes();
        let mut probe = vec![b'e'; 300];
        probe[..4].copy_from_slice(&17u32.to_be_bytes());
        assert_eq!(ext_tree.get(&ext_group, &probe)?, Some(vec![17u8; 200]));
        assert!(branch_linear_decodes() > before_ext_linear);

        // Tampering with a BranchPage payload fails VerifiedPage validation closed.
        let mut bad_bytes = *root_page.bytes();
        bad_bytes[PAGE_BYTES - 1] ^= 0xFF;
        assert!(VerifiedPage::new(bad_bytes).is_err());
        Ok(())
    }
}
