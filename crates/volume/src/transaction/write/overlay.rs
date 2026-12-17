use super::super::{Inner, Scan, read};
use super::read::ScanRange;
use crate::{
    Error, Result,
    budget::{Class, Lease},
    page::PageRead,
    tree::{self, Mutation},
};
use std::{collections::BTreeMap, ops::Bound};

// Includes spare map-node capacity/allocation bookkeeping, not only bytes currently in entries.
const BASE_BYTES: usize = 4096;
const ENTRY_BYTES: usize = 256;

pub(super) struct Overlay {
    entries: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    lease: Lease,
    charged: usize,
}

impl Overlay {
    pub fn new(inner: &Inner) -> Result<Self> {
        Ok(Self {
            entries: BTreeMap::new(),
            lease: inner.reserve(BASE_BYTES, Class::General)?,
            charged: BASE_BYTES,
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn get(&self, key: &[u8]) -> Option<&Option<Vec<u8>>> {
        self.entries.get(key)
    }

    pub(super) fn has_prefix(&self, prefix: &[u8]) -> bool {
        use std::ops::Bound::{Included, Unbounded};

        self.entries
            .range::<[u8], _>((Included(prefix), Unbounded))
            .next()
            .is_some_and(|(key, _)| key.starts_with(prefix))
    }

    pub fn mutations(&self) -> Vec<Mutation<'_>> {
        self.entries
            .iter()
            .map(|(key, value)| Mutation {
                key,
                value: value.as_deref(),
            })
            .collect()
    }

    fn resize(&mut self, inner: &Inner, bytes: usize) -> Result<()> {
        if bytes > self.lease.bytes() {
            self.lease
                .merge(inner.reserve(bytes - self.lease.bytes(), Class::General)?);
        } else {
            self.lease.resize(bytes)?;
        }
        Ok(())
    }

    pub fn set(&mut self, inner: &Inner, key: &[u8], value: Option<&[u8]>) -> Result<()> {
        if key.len() > tree::MAX_KEY_BYTES
            || value.is_some_and(|value| value.len() > tree::MAX_VALUE_BYTES)
        {
            return Err(Error::InvalidArgument(
                "raw overlay key/value exceeds tree limits".into(),
            ));
        }
        let old = self.entries.get(key);
        if old.is_some_and(|old| old.as_deref() == value) {
            return Ok(());
        }
        let exists = old.is_some();
        let old_value = old
            .and_then(|value| value.as_ref())
            .map_or(0, Vec::capacity);
        let added_key = if exists { 0 } else { key.len() + ENTRY_BYTES };
        let added_value = value.map_or(0, <[u8]>::len);
        let peak = self
            .charged
            .checked_add(added_key)
            .and_then(|n| n.checked_add(added_value))
            .and_then(|n| n.checked_add(128))
            .ok_or_else(crate::budget::exhausted)?;
        self.resize(inner, peak)?;
        let new_value = value.map(<[u8]>::to_vec);
        let capacity = new_value.as_ref().map_or(0, Vec::capacity);
        if let Some(slot) = self.entries.get_mut(key) {
            let previous = std::mem::replace(slot, new_value);
            drop(previous);
            self.charged = self.charged - old_value + capacity;
        } else {
            let key = key.to_vec();
            self.charged = self
                .charged
                .checked_add(key.capacity() + ENTRY_BYTES + capacity)
                .ok_or_else(crate::budget::exhausted)?;
            self.entries.insert(key, new_value);
        }
        self.resize(inner, self.charged)
    }

    pub fn scan(
        &self,
        base: &tree::Tree,
        reader: &impl PageRead,
        inner: &Inner,
        after: Option<&[u8]>,
        limit: usize,
        reverse: bool,
    ) -> Result<Scan> {
        self.scan_bounded(
            base,
            reader,
            inner,
            ScanRange {
                prefix: &[],
                cursor_key: after,
                opposite: Bound::Unbounded,
                limit,
                reverse,
            },
        )
    }

    pub fn scan_bounded(
        &self,
        base: &tree::Tree,
        reader: &impl PageRead,
        inner: &Inner,
        range: ScanRange<'_>,
    ) -> Result<Scan> {
        let ScanRange {
            prefix,
            cursor_key,
            opposite,
            limit,
            reverse,
        } = range;
        read::validate_scan_bounds(
            prefix,
            cursor_key,
            opposite,
            limit,
            "invalid overlay scan bound/limit",
        )?;
        let is_raw = prefix.is_empty() && matches!(opposite, Bound::Unbounded);
        if !is_raw && read::is_bounded_range_empty(prefix, cursor_key, opposite, reverse) {
            let lease = inner.reserve(read::ALLOCATION_OVERHEAD, Class::General)?;
            return Ok(Scan {
                page: tree::ScanPage {
                    entries: Vec::new(),
                    next_cursor: None,
                },
                _lease: lease,
            });
        }
        let max_result_bytes = inner.budget.limits().max_result_bytes;
        let mut lease = read::reserve_scan_lease(inner, limit)?;
        let mut entries = Vec::with_capacity(limit);
        let mut cursor = if reverse {
            base.cursor_prefix_reverse(prefix, cursor_key)?
        } else {
            base.cursor_prefix(prefix, cursor_key)?
        };
        let succ = tree::prefix_successor(prefix);
        let bounds =
            read::bounded_overlay_bounds(prefix, cursor_key, opposite, reverse, succ.as_deref());
        let mut overlay_range = self.entries.range::<[u8], _>(bounds);
        let overlay_iter = std::iter::from_fn(|| {
            loop {
                let row = if reverse {
                    overlay_range.next_back()
                } else {
                    overlay_range.next()
                };
                match row {
                    Some((key, Some(value))) => return Some((key.as_slice(), value.as_slice())),
                    Some((_, None)) => continue,
                    None => return None,
                }
            }
        });
        let next_stored = |cursor: &mut tree::Cursor| {
            // Keep the established raw scan admission contract: an unrestricted scan
            // reserves a worst-case row before probing, even at EOF. Bounded scans
            // admit only selected rows; neither probe materializes an unused value.
            let _raw_probe = if is_raw {
                Some(read::reserve_raw_scan_row(inner)?)
            } else {
                None
            };
            cursor.next_bounded_candidate_where(reader, prefix, opposite, |key| {
                !self.entries.contains_key(key)
            })
        };
        let already_more = read::merge_scan_rows(
            inner,
            overlay_iter,
            || next_stored(&mut cursor),
            |c| c.key.as_slice(),
            |c| read::materialize_candidate(reader, inner, c),
            reverse,
            limit,
            max_result_bytes,
            &mut lease,
            &mut entries,
        )?;
        let more = already_more || (entries.len() == limit && next_stored(&mut cursor)?.is_some());
        read::finalize_scan(lease, entries, more, max_result_bytes)
    }
}
