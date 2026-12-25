//! Constant-memory upper bound for a sorted bulk rewrite, including checked overflow pages.
use super::{MAX_DEPTH, MAX_KEY_BYTES, MAX_VALUE_BYTES, codec, node::INLINE, overflow};
use crate::{Address, Error, PAGE_BYTES, Result};
/// Upper bound on the CoW pages appended by a batch, independent of the root,
/// physical layout, and overlay flush state. Keys and values must satisfy tree
/// limits. Pass `None` for a delete and omit read-only conditions.
///
/// At every occupied level, a node touched by `n` edits emits at most `n + 1`
/// pages. A leaf starts with one page of entries and adds or replaces at most
/// `n` entries. At a branch, the children together supply at most `n` extra
/// descriptors and change at most `n` existing descriptors (including changed
/// minima after deletes). Each descriptor is less than a quarter of a page.
/// With at most `2n` additions or replacements, greedy packing cannot fill
/// `n + 1` nonfinal pages: that would take more than the original page plus
/// those additions. For leaves, count entries and slot bytes plus one tag byte
/// per entry, then account for up to one partial tag block per output page.
/// Tail redistribution or merging changes boundaries without emitting
/// more pages. Untouched nodes are reused. A new upper level has at most `n + 1`
/// children to pack, and root collapse only reads pages.
///
/// This accounts for at most two node pages per edit per level, plus each put's
/// own key and value overflow pages. Lowering the bound changes the approval
/// contract and requires a feature gate.
pub fn max_appended_pages(edits: impl IntoIterator<Item = (usize, Option<usize>)>) -> usize {
    const QUARTER_BODY: usize = codec::BODY_BYTES / 4;
    // Inline representations are larger than external descriptors. Charge an
    // entry its entire worst-case leaf directory growth (one tag block + offset).
    const _: () = assert!(
        codec::leaf_encoded_bytes(1, 3 + INLINE + 5 + INLINE) + codec::leaf_tags_len(1) - 1
            <= QUARTER_BODY
    );
    const _: () = assert!(3 + INLINE + Address::ENCODED_BYTES <= QUARTER_BODY);

    edits.into_iter().fold(0usize, |pages, (key, value)| {
        let overflow = value.map_or(0, |value| {
            let cap = overflow::MAX_PAGES as u64;
            (super::demand::overflow_pages(key).min(cap)
                + super::demand::value_pages(value).min(cap)) as usize
        });
        pages.saturating_add(2 * MAX_DEPTH + overflow)
    })
}

#[derive(Debug, Default, Clone, Copy)]
pub struct BulkEstimate {
    entries: u64,
    leaf_bytes: u64,
    overflow_pages: u64,
}
impl BulkEstimate {
    pub fn add(&mut self, key_len: usize, value_len: usize) -> Result<()> {
        if key_len > MAX_KEY_BYTES || value_len > MAX_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "bulk estimate input exceeds tree limits".into(),
            ));
        }
        let key = if key_len <= INLINE {
            key_len
        } else {
            self.add_overflow(key_len)?;
            32 + Address::ENCODED_BYTES
        };
        let value = if value_len <= INLINE {
            value_len
        } else if value_len == PAGE_BYTES {
            self.overflow_pages = self.overflow_pages.checked_add(1).ok_or_else(exhausted)?;
            Address::ENCODED_BYTES + 32
        } else {
            self.add_overflow(value_len)?;
            Address::ENCODED_BYTES
        };
        self.add_encoded(3 + key + 5 + value, 0)
    }
    pub(super) fn add_encoded(&mut self, length: usize, copied_pages: usize) -> Result<()> {
        self.entries = self.entries.checked_add(1).ok_or_else(exhausted)?;
        let leaf_entry = (length as u64).checked_add(3).ok_or_else(exhausted)?;
        self.leaf_bytes = self
            .leaf_bytes
            .checked_add(leaf_entry)
            .ok_or_else(exhausted)?;
        self.overflow_pages = self
            .overflow_pages
            .checked_add(copied_pages as u64)
            .ok_or_else(exhausted)?;
        Ok(())
    }
    fn add_overflow(&mut self, len: usize) -> Result<()> {
        self.overflow_pages = self
            .overflow_pages
            .checked_add(super::demand::overflow_pages(len))
            .ok_or_else(exhausted)?;
        Ok(())
    }
    pub fn entries(&self) -> u64 {
        self.entries
    }
    pub fn pages_upper_bound(&self) -> Result<u64> {
        if self.entries == 0 {
            return Ok(0);
        }
        // Every flushed nonfinal leaf fails leaf_encoded_bytes(c + 1, kv + s) > BODY_BYTES,
        // so kv + 3*c > BODY_BYTES - 31 - (max_entry + 3). Branch fanout is at least 14.
        let min_leaf = codec::BODY_BYTES - 31 - (3 + INLINE + 5 + INLINE + 3);
        let mut nodes = self
            .leaf_bytes
            .div_ceil(min_leaf as u64)
            .min(self.entries)
            .max(1);
        let mut pages = self
            .overflow_pages
            .checked_add(nodes)
            .ok_or_else(exhausted)?;
        let min_fanout = codec::BODY_BYTES / (3 + INLINE + Address::ENCODED_BYTES);
        while nodes > 1 {
            nodes = nodes.div_ceil(min_fanout as u64);
            pages = pages.checked_add(nodes).ok_or_else(exhausted)?;
        }
        Ok(pages)
    }
}
fn exhausted() -> Error {
    Error::ResourceExhausted("bulk rewrite estimate overflow".into())
}
