mod pages;

pub use pages::{PageCursor, PageVisit};

use super::{
    MAX_SCAN, RowCandidate, ScanPage, Tree,
    node::{self, Child, Entry, Key, Node, Value},
    path::{self, Bounds, Frame, Seek},
    validate_key,
};
use crate::Error;
use crate::{Address, Result, page::PageRead};

// At most MAX_DEPTH retained frames, each with a verified page and two inline
// boundary keys. Advance can hold two decoded nodes. Their inline data fits
// in the encoded page, and the smallest entry bounds the Vec capacity.
const LEAF_SLOTS_BYTES: usize = node::LEAF_MAX_ENTRIES * size_of::<Entry>();
const BRANCH_SLOTS_BYTES: usize = node::BRANCH_MAX_CHILDREN * size_of::<Child>();
const DECODED_NODE_BYTES: usize = super::codec::BODY_BYTES
    + if LEAF_SLOTS_BYTES > BRANCH_SLOTS_BYTES {
        LEAF_SLOTS_BYTES
    } else {
        BRANCH_SLOTS_BYTES
    };
pub(crate) const CURSOR_WORKING_BYTES: usize = super::MAX_DEPTH * (size_of::<Frame>() + size_of::<crate::page::VerifiedPage>() + 2 * node::INLINE)
        + 2 * DECODED_NODE_BYTES
        // The seek key and two temporary external keys during comparison.
        + 3 * super::MAX_KEY_BYTES;

pub struct Cursor {
    root: Option<Address>,
    after: Option<Vec<u8>>,
    inclusive: bool,
    reverse: bool,
    frames: Vec<Frame>,
    leaf: std::vec::IntoIter<Entry>,
    leaf_prefix_proven: usize,
    leaf_past_prefix: Option<usize>,
    last_entry_prefix: Option<bool>,
    initialized: bool,
    finished: bool,
}
impl Cursor {
    pub(super) fn new(root: Option<Address>, after: Option<&[u8]>, reverse: bool) -> Result<Self> {
        if let Some(key) = after {
            validate_key(key)?;
        }
        Ok(Self {
            root,
            after: after.map(<[u8]>::to_vec),
            inclusive: false,
            reverse,
            frames: Vec::new(),
            leaf: Vec::new().into_iter(),
            leaf_prefix_proven: 0,
            leaf_past_prefix: None,
            last_entry_prefix: None,
            initialized: false,
            finished: false,
        })
    }
    pub fn next<R: PageRead + ?Sized>(&mut self, reader: &R) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        self.next_where(reader, |_| true)
    }
    pub(crate) fn next_where(
        &mut self,
        reader: &(impl PageRead + ?Sized),
        include: impl FnMut(&[u8]) -> bool,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        self.next_candidate_where(reader, include)?
            .map(|row| row.materialize(reader))
            .transpose()
            .inspect_err(|_| self.finished = true)
    }
    pub(crate) fn next_candidate_where(
        &mut self,
        reader: &(impl PageRead + ?Sized),
        mut include: impl FnMut(&[u8]) -> bool,
    ) -> Result<Option<RowCandidate>> {
        let result = (|| {
            while let Some(Entry { key, value }) = self.next_entry(reader)? {
                let key = match key {
                    Key::Inline(bytes) if include(bytes.as_slice()) => bytes.into_vec(),
                    Key::Inline(_) => continue,
                    external => {
                        let key = external.read(reader)?;
                        if !include(&key) {
                            continue;
                        }
                        key
                    }
                };
                return Ok(Some(RowCandidate { key, value }));
            }
            Ok(None)
        })();
        result.inspect_err(|_| self.finished = true)
    }
    pub(crate) fn next_bounded_candidate_where<R: PageRead + ?Sized>(
        &mut self,
        reader: &R,
        prefix: &[u8],
        opposite: std::ops::Bound<&[u8]>,
        mut include: impl FnMut(&[u8]) -> bool,
    ) -> Result<Option<RowCandidate>> {
        let result = (|| {
            while let Some(Entry { key, value }) = self.next_entry(reader)? {
                let key = match key {
                    Key::Inline(bytes) => {
                        let slice = bytes.as_slice();
                        if !key_within_bounds(slice, prefix, opposite, self.reverse) {
                            self.finished = true;
                            return Ok(None);
                        }
                        if !include(slice) {
                            continue;
                        }
                        bytes.into_vec()
                    }
                    external => {
                        let key = external.read(reader)?;
                        if !key_within_bounds(&key, prefix, opposite, self.reverse) {
                            self.finished = true;
                            return Ok(None);
                        }
                        if !include(&key) {
                            continue;
                        }
                        key
                    }
                };
                return Ok(Some(RowCandidate { key, value }));
            }
            Ok(None)
        })();
        result.inspect_err(|_| self.finished = true)
    }
    /// Visit matching leaf entries without loading their overflow values.
    pub(crate) fn visit_prefix_value_headers<R: PageRead + ?Sized>(
        &mut self,
        reader: &R,
        prefix: &[u8],
        mut visit: impl FnMut(&[u8], usize, Option<&[u8]>) -> Result<bool>,
    ) -> Result<bool> {
        for _ in 0..MAX_SCAN {
            let Some(entry) = self.next_entry(reader)? else {
                return Ok(true);
            };
            let owned_key;
            let key = match &entry.key {
                Key::Inline(bytes) => bytes.as_slice(),
                external => {
                    owned_key = external.read(reader)?;
                    owned_key.as_slice()
                }
            };
            if !key.starts_with(prefix) {
                return Ok(true);
            }
            let inline = match &entry.value {
                Value::Inline(bytes) => Some(bytes.as_slice()),
                _ => None,
            };
            if !visit(key, entry.value.len(), inline)? {
                return Ok(false);
            }
        }
        Ok(false)
    }
    fn initialize<R: PageRead + ?Sized>(&mut self, reader: &R) -> Result<()> {
        self.initialized = true;
        let Some(root) = self.root else {
            self.finished = true;
            return Ok(());
        };
        let target = match self.after.as_deref() {
            Some(key) => Seek::Key(key),
            None if self.reverse => Seek::Last,
            None => Seek::First,
        };
        let (mut frames, leaf, entries) = path::seek(reader, root, target)?;
        let position = match self.after.as_deref() {
            Some(key) if !self.reverse => {
                let pos = path::position_with_prefix(reader, &entries, key, !self.inclusive)?;
                self.leaf_prefix_proven = pos.proven_in_prefix_end.saturating_sub(pos.index);
                self.leaf_past_prefix = pos
                    .known_past_prefix
                    .map(|cut| cut.saturating_sub(pos.index));
                pos.index
            }
            Some(key) => path::position(reader, &entries, key, false)?,
            None if self.reverse => entries.len(),
            None => 0,
        };
        frames.push(leaf);
        self.frames = frames;
        self.leaf = entries.into_iter();
        if self.reverse {
            if let Some(skip) = (self.leaf.len() - position).checked_sub(1) {
                self.leaf.nth_back(skip);
            }
        } else if let Some(skip) = position.checked_sub(1) {
            self.leaf.nth(skip);
        }
        Ok(())
    }
    pub(super) fn next_entry<R: PageRead + ?Sized>(&mut self, reader: &R) -> Result<Option<Entry>> {
        if self.finished {
            return Ok(None);
        }
        if !self.initialized {
            self.initialize(reader)?;
        }
        loop {
            let entry = if self.reverse {
                self.leaf.next_back()
            } else {
                self.leaf.next()
            };
            if entry.is_some() {
                if !self.reverse {
                    if self.leaf_prefix_proven > 0 {
                        self.leaf_prefix_proven -= 1;
                        self.last_entry_prefix = Some(true);
                    } else if self.leaf_past_prefix == Some(0) {
                        self.last_entry_prefix = Some(false);
                    } else {
                        self.last_entry_prefix = None;
                    }
                    if let Some(remaining) = self.leaf_past_prefix.as_mut() {
                        *remaining = remaining.saturating_sub(1);
                    }
                }
                return Ok(entry);
            }
            self.clear_leaf();
            if !self.advance(reader)? {
                self.finished = true;
                return Ok(None);
            }
        }
    }
    pub(super) fn leaf_is_empty(&self) -> bool {
        self.leaf.as_slice().is_empty()
    }
    pub(super) fn at_end(&self) -> bool {
        self.finished
            || (self.initialized
                && self.leaf.as_slice().is_empty()
                && self.frames.last().is_none_or(|f| f.bounds.upper.is_none()))
    }
    /// Zero-I/O prefix membership proof for the entry most recently returned by `next_entry`.
    pub(super) fn last_entry_prefix_state(&self, prefix: &[u8]) -> Option<bool> {
        if prefix.is_empty() {
            return Some(true);
        }
        if self.reverse || self.after.as_deref() != Some(prefix) {
            return None;
        }
        if prefix.iter().all(|&b| b == u8::MAX) {
            return Some(true);
        }
        if let Some(known) = self.last_entry_prefix {
            return Some(known);
        }
        if self.leaf.as_slice().iter().any(|entry| {
            matches!(&entry.key, Key::Inline(bytes) if le_prefix_end(bytes.as_slice(), prefix))
        }) {
            return Some(true);
        }
        if self.frames.iter().any(|frame| {
            matches!(
                &frame.bounds.upper,
                Some(Key::Inline(bytes)) if le_prefix_end(bytes.as_slice(), prefix)
            )
        }) {
            return Some(true);
        }
        None
    }
    fn clear_leaf(&mut self) {
        self.leaf = Vec::new().into_iter();
        self.leaf_prefix_proven = 0;
        self.leaf_past_prefix = None;
        self.last_entry_prefix = None;
    }
    /// Both forward cursors just yielded the same key in pinned views of one Store.
    pub(super) fn skip_shared<R: PageRead + ?Sized, S: PageRead + ?Sized>(
        &mut self,
        reader: &R,
        other: &mut Self,
        other_reader: &S,
    ) -> Result<()> {
        let shared = self
            .frames
            .iter()
            .rev()
            .zip(other.frames.iter().rev())
            .take_while(|(left, right)| {
                left.address == right.address && left.bounds == right.bounds
            })
            .count();
        if shared != 0 {
            // Dropping the shared frame positions advance() at its next sibling.
            self.frames.truncate(self.frames.len() - shared);
            other.frames.truncate(other.frames.len() - shared);
            self.clear_leaf();
            other.clear_leaf();
        }
        if !self.leaf.as_slice().is_empty() || !other.leaf.as_slice().is_empty() {
            return Ok(());
        }
        self.pop_leaf_frame();
        other.pop_leaf_frame();
        let (Some(left), Some(right)) = (self.frames.last_mut(), other.frames.last_mut()) else {
            return Ok(());
        };
        if left.level != right.level {
            return Ok(());
        }
        let (Node::Branch { children: old, .. }, Node::Branch { children: new, .. }) =
            (left.decode(reader)?, right.decode(other_reader)?)
        else {
            return Err(Error::corruption("cursor ancestor is not a branch"));
        };
        // Both cursors finished the same key. The next matching child ranges
        // can be passed using their parent descriptors without loading a page.
        let shared = (left.index + 1..old.len())
            .zip(right.index + 1..new.len())
            .take_while(|&(a, b)| {
                old[a].address == new[b].address
                    && old[a].min == new[b].min
                    && left.bounds.child_upper(&old, a) == right.bounds.child_upper(&new, b)
            })
            .count();
        left.index += shared;
        right.index += shared;
        Ok(())
    }
    fn pop_leaf_frame(&mut self) {
        if self.frames.last().is_some_and(|f| f.level == 0) {
            self.frames.pop();
        }
    }
    fn advance<R: PageRead + ?Sized>(&mut self, reader: &R) -> Result<bool> {
        self.pop_leaf_frame();
        while let Some(frame) = self.frames.last() {
            let node = frame.decode(reader)?;
            let Node::Branch { level, children } = node else {
                return Err(Error::corruption("cursor ancestor is not a branch"));
            };
            let next = if self.reverse {
                frame.index.checked_sub(1)
            } else {
                frame
                    .index
                    .checked_add(1)
                    .filter(|index| *index < children.len())
            };
            let Some(index) = next else {
                self.frames.pop();
                continue;
            };
            let address = children[index].address;
            let bounds = frame.bounds.child(&children, index);
            if let Some(last) = self.frames.last_mut() {
                last.index = index;
            }
            self.descend(reader, address, bounds, level - 1)?;
            return Ok(true);
        }
        Ok(false)
    }
    fn descend<R: PageRead + ?Sized>(
        &mut self,
        reader: &R,
        mut address: Address,
        mut bounds: Bounds,
        mut level: u8,
    ) -> Result<()> {
        loop {
            let (mut frame, node) = path::load(
                reader,
                address,
                bounds,
                Some(level),
                self.frames.iter().map(|f| f.address),
                self.frames.len(),
            )?;
            match node {
                Node::Leaf(entries) => {
                    self.leaf = entries.into_iter();
                    self.leaf_prefix_proven = 0;
                    self.leaf_past_prefix = None;
                    self.last_entry_prefix = None;
                    self.frames.push(frame);
                    return Ok(());
                }
                Node::Branch {
                    level: current,
                    children,
                } => {
                    let index = if self.reverse { children.len() - 1 } else { 0 };
                    address = children[index].address;
                    bounds = frame.bounds.child(&children, index);
                    level = current - 1;
                    frame.index = index;
                    self.frames.push(frame);
                }
            }
        }
    }
}

fn key_within_bounds(
    key: &[u8],
    prefix: &[u8],
    opposite: std::ops::Bound<&[u8]>,
    reverse: bool,
) -> bool {
    if !key.starts_with(prefix) {
        return false;
    }
    match (reverse, opposite) {
        (_, std::ops::Bound::Unbounded) => true,
        (false, std::ops::Bound::Included(hi)) => key <= hi,
        (false, std::ops::Bound::Excluded(hi)) => key < hi,
        (true, std::ops::Bound::Included(lo)) => key >= lo,
        (true, std::ops::Bound::Excluded(lo)) => key > lo,
    }
}

pub(crate) fn prefix_successor(prefix: &[u8]) -> Option<Vec<u8>> {
    let last = prefix.iter().rposition(|&b| b != u8::MAX)?;
    let mut next = prefix[..=last].to_vec();
    next[last] += 1;
    Some(next)
}

/// Returns `true` iff `bytes <= prefix_end(prefix)` without allocating.
/// When `prefix` is all `0xFF` bytes (no finite exclusive end), returns `true`.
fn le_prefix_end(bytes: &[u8], prefix: &[u8]) -> bool {
    let Some(last) = prefix.iter().rposition(|&b| b != u8::MAX) else {
        return true;
    };
    let head = last.min(bytes.len());
    match bytes[..head].cmp(&prefix[..head]) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => {
            if bytes.len() <= last {
                true
            } else {
                match bytes[last].cmp(&(prefix[last] + 1)) {
                    std::cmp::Ordering::Less => true,
                    std::cmp::Ordering::Greater => false,
                    std::cmp::Ordering::Equal => bytes.len() == last + 1,
                }
            }
        }
    }
}

impl Tree {
    pub fn get<R: PageRead + ?Sized>(&self, reader: &R, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.get_reserved(reader, key, |_| Ok(()))
    }
    pub(crate) fn value_len<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        key: &[u8],
    ) -> Result<Option<usize>> {
        validate_key(key)?;
        let Some(root) = self.root else {
            return Ok(None);
        };
        super::point::with_value(reader, root, key, |value| Ok(value.len()))
    }

    pub(crate) fn get_reserved<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        key: &[u8],
        reserve_value: impl FnOnce(usize) -> Result<()>,
    ) -> Result<Option<Vec<u8>>> {
        validate_key(key)?;
        let Some(root) = self.root else {
            return Ok(None);
        };
        super::point::get(reader, root, key, reserve_value)
    }
    pub(crate) fn get_with_reserved<R: PageRead + ?Sized, T>(
        &self,
        reader: &R,
        key: &[u8],
        reserve_overflow: impl FnOnce(usize) -> Result<()>,
        visit: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<Option<T>> {
        validate_key(key)?;
        let Some(root) = self.root else {
            return Ok(None);
        };
        super::point::get_with(reader, root, key, reserve_overflow, visit)
    }
    pub fn cursor(&self, after: Option<&[u8]>) -> Result<Cursor> {
        Cursor::new(self.root, after, false)
    }
    pub(crate) fn cursor_prefix(&self, prefix: &[u8], after: Option<&[u8]>) -> Result<Cursor> {
        let mut cursor = match after {
            Some(a) if a >= prefix => Cursor::new(self.root, Some(a), false)?,
            _ => {
                let mut c = Cursor::new(self.root, Some(prefix), false)?;
                c.inclusive = true;
                c
            }
        };
        if after.is_none_or(|a| a < prefix) {
            cursor.inclusive = true;
        }
        Ok(cursor)
    }
    pub(crate) fn visit_keys_sorted<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        mut visit: impl FnMut(&Key) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = self.cursor(None)?;
        while let Some(entry) = cursor.next_entry(reader)? {
            visit(&entry.key)?;
        }
        Ok(())
    }
    pub(crate) fn cursor_prefix_reverse(
        &self,
        prefix: &[u8],
        before: Option<&[u8]>,
    ) -> Result<Cursor> {
        let succ = prefix_successor(prefix);
        let effective_before = match (before, succ.as_deref()) {
            (Some(b), Some(s)) => Some(if b <= s { b } else { s }),
            (Some(b), None) => Some(b),
            (None, s) => s,
        };
        Cursor::new(self.root, effective_before, true)
    }
    pub fn cursor_reverse(&self, before: Option<&[u8]>) -> Result<Cursor> {
        Cursor::new(self.root, before, true)
    }
    /// Include an exact prefix key and visit only that key range. External value
    /// bytes are not fetched. Their length is provided for validation instead.
    pub fn visit_prefix_value_headers<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        prefix: &[u8],
        mut visit: impl FnMut(&[u8], usize, Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = self.cursor(Some(prefix))?;
        cursor.inclusive = true;
        while !cursor.visit_prefix_value_headers(reader, prefix, |key, length, inline| {
            visit(key, length, inline)?;
            Ok(true)
        })? {}
        Ok(())
    }
    pub fn scan<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<ScanPage> {
        self.scan_direction(reader, after, limit, false)
    }
    /// Descending order, with an exclusive `before` key; None starts at the maximum key.
    pub fn scan_reverse<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        before: Option<&[u8]>,
        limit: usize,
    ) -> Result<ScanPage> {
        self.scan_direction(reader, before, limit, true)
    }
    fn scan_direction<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        after: Option<&[u8]>,
        limit: usize,
        reverse: bool,
    ) -> Result<ScanPage> {
        if limit == 0 || limit > MAX_SCAN {
            return Err(crate::Error::InvalidArgument(
                "tree scan limit must contain 1..=128 entries".into(),
            ));
        }
        let mut cursor = Cursor::new(self.root, after, reverse)?;
        let mut entries = Vec::with_capacity(limit);
        while entries.len() < limit {
            match cursor.next(reader)? {
                Some(entry) => entries.push(entry),
                None => break,
            }
        }
        let next_cursor = if entries.len() == limit && cursor.next_entry(reader)?.is_some() {
            entries.last().map(|e| e.0.clone())
        } else {
            None
        };
        Ok(ScanPage {
            entries,
            next_cursor,
        })
    }
}

#[cfg(test)]
mod page_visit_tests {
    use super::*;
    use crate::device::Group;

    #[test]
    fn full_visit_decodes_each_node_once_in_preorder() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut disk = Group::create_image(dir.path().join("tree"), 32 << 20)?;
        let (mut branches, mut expected) = (Vec::new(), Vec::new());
        let leaves_per_branch = 8;
        let branch_count = 2;
        for branch in 0..branch_count {
            let (mut leaves, mut leaf_pages) = (Vec::new(), Vec::new());
            for slot in 0..leaves_per_branch {
                let number = branch * leaves_per_branch + slot;
                let key = Key::create(&mut disk, &[number])?;
                let value = Value::create(&mut disk, &[number; node::INLINE + 1])?;
                let Value::External { first, .. } = value else {
                    panic!("fixture value should occupy one overflow page");
                };
                let leaf = Node::Leaf(vec![Entry { key, value }]).write(&mut disk)?;
                leaf_pages.extend([leaf.address, first]);
                leaves.push(leaf);
            }
            let branch = Node::Branch {
                level: 1,
                children: leaves,
            }
            .write(&mut disk)?;
            expected.push(branch.address);
            expected.extend(leaf_pages);
            branches.push(branch);
        }
        let root = Node::Branch {
            level: 2,
            children: branches,
        }
        .write(&mut disk)?;
        expected.insert(0, root.address);

        let mut visited = Vec::new();
        let before = Node::decode_count();
        Tree::new(Some(root.address)).visit_pages(&disk, |address| {
            visited.push(address);
            Ok(())
        })?;
        assert_eq!(visited, expected);
        assert_eq!(
            Node::decode_count() - before,
            1 + usize::from(branch_count) * (1 + usize::from(leaves_per_branch))
        );
        Ok(())
    }
}

#[cfg(test)]
mod projection_tests {
    use super::*;
    use crate::{PAGE_BYTES, device::Group};
    use std::cell::Cell;

    #[test]
    fn prefix_projection_resumes_without_reading_overflow_bodies() -> Result<()> {
        struct ReadCounter<'a>(&'a Group, Cell<usize>);
        impl PageRead for ReadCounter<'_> {
            fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
                let page = self.0.read_page(address)?;
                let is_value_page = match super::super::codec::decode(&page) {
                    Ok(header) => header.kind == super::super::codec::VALUE_BLOB,
                    Err(_) => true,
                };
                if is_value_page {
                    self.1.set(self.1.get() + 1);
                }
                Ok(page)
            }
        }
        let dir = tempfile::tempdir()?;
        let mut disk = Group::create_image(dir.path().join("tree"), 32 << 20)?;
        let mut tree = Tree::empty();
        for number in 0..=MAX_SCAN {
            let key = [b'p', number as u8];
            let value = &[number as u8; PAGE_BYTES];
            tree = tree.insert(&mut disk, &key, value)?;
        }
        tree = tree.insert(&mut disk, b"p\xff", b"extent")?;
        tree = tree.insert(&mut disk, b"p", b"exact")?;
        tree = tree.insert(&mut disk, b"q", &[0; PAGE_BYTES + 1])?;
        let reader = ReadCounter(&disk, Cell::new(0));
        let mut full = tree.cursor(None)?;
        while full.next(&reader)?.is_some() {}
        // MAX_SCAN + 1 packed 4 KiB pages for "p*" + 2 overflow pages for "q".
        assert_eq!(reader.1.replace(0), (MAX_SCAN + 1) + 2);

        let mut matching = 0;
        tree.visit_prefix_value_headers(&reader, b"p", |key, _, inline| {
            if matching == 0 {
                assert_eq!((key, inline), (&b"p"[..], Some(&b"exact"[..])));
            }
            assert!(key.starts_with(b"p"));
            matching += 1;
            Ok(())
        })?;
        assert_eq!(matching, MAX_SCAN + 3);
        assert_eq!(reader.1.get(), 0);

        let mut overflow_seen = 0;
        tree.visit_prefix_value_headers(&reader, b"q", |key, length, inline| {
            assert_eq!((key, length, inline), (&b"q"[..], PAGE_BYTES + 1, None));
            overflow_seen += 1;
            Ok(())
        })?;
        assert_eq!(overflow_seen, 1);
        assert_eq!(reader.1.get(), 0);

        let mut after = [b'p', 0];
        assert!(!tree.cursor(Some(b"p"))?.visit_prefix_value_headers(
            &reader,
            b"p",
            |key, length, inline| {
                assert_eq!((length, inline), (PAGE_BYTES, None));
                after.copy_from_slice(key);
                Ok(true)
            }
        )?);
        assert_eq!(after[1] as usize, MAX_SCAN - 1);
        let mut seen = 0;
        assert!(tree.cursor(Some(&after))?.visit_prefix_value_headers(
            &reader,
            b"p",
            |key, length, inline| {
                if seen == 0 {
                    assert_eq!(
                        (key, length, inline),
                        (&[b'p', MAX_SCAN as u8][..], PAGE_BYTES, None)
                    );
                } else {
                    assert_eq!(
                        (key, length, inline),
                        (&b"p\xff"[..], 6, Some(&b"extent"[..]))
                    );
                }
                seen += 1;
                Ok(true)
            }
        )?);
        assert_eq!(seen, 2);
        assert_eq!(reader.1.get(), 0);
        assert_eq!(tree.get(&reader, b"p\0")?.unwrap().len(), PAGE_BYTES);
        assert_eq!(reader.1.replace(0), 1);
        assert_eq!(tree.get(&reader, b"q")?.unwrap().len(), PAGE_BYTES + 1);
        assert_eq!(reader.1.get(), 2);
        Ok(())
    }
}
