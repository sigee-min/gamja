//! Budget-leased row cursor stepping, scan lease accounting, and overlay range iterator helpers.

use std::{collections::BTreeMap, mem::size_of, ops::Bound};

use super::{ALLOCATION_OVERHEAD, Scan};
use crate::{
    Error, Result,
    budget::{Class, Lease},
    page::PageRead,
    transaction::{Inner, Row, Snapshot, delta_overlay::OverlaySnapshot},
    tree,
};

pub(super) struct PrefixScanState<'a> {
    pub(super) prefix: &'a [u8],
    pub(super) cursor: Option<&'a [u8]>,
    pub(super) opposite: Bound<&'a [u8]>,
    pub(super) reverse: bool,
    pub(super) limit: usize,
    pub(super) max_result_bytes: usize,
    pub(super) lease: &'a mut Lease,
    pub(super) entries: &'a mut Vec<(Vec<u8>, Vec<u8>)>,
}

pub(in crate::transaction) fn is_bounded_range_empty(
    prefix: &[u8],
    cursor: Option<&[u8]>,
    opposite: Bound<&[u8]>,
    reverse: bool,
) -> bool {
    if reverse {
        cursor.is_some_and(|b| b <= prefix)
            || match opposite {
                Bound::Unbounded => false,
                Bound::Included(l) | Bound::Excluded(l) => {
                    (l >= prefix && !l.starts_with(prefix)) || cursor.is_some_and(|b| b <= l)
                }
            }
    } else {
        cursor.is_some_and(|a| a >= prefix && !a.starts_with(prefix))
            || match opposite {
                Bound::Unbounded => false,
                Bound::Excluded(u) => u <= prefix || cursor.is_some_and(|a| a >= u),
                Bound::Included(u) => u < prefix || cursor.is_some_and(|a| a >= u),
            }
    }
}

pub(in crate::transaction) fn bounded_overlay_bounds<'a>(
    prefix: &'a [u8],
    cursor: Option<&'a [u8]>,
    opposite: Bound<&'a [u8]>,
    reverse: bool,
    prefix_succ: Option<&'a [u8]>,
) -> (Bound<&'a [u8]>, Bound<&'a [u8]>) {
    if reverse {
        let lower = match opposite {
            Bound::Included(l) if l >= prefix => Bound::Included(l),
            Bound::Excluded(l) if l >= prefix => Bound::Excluded(l),
            _ => Bound::Included(prefix),
        };
        let upper = match (cursor, prefix_succ) {
            (Some(b), Some(s)) => Bound::Excluded(if b <= s { b } else { s }),
            (Some(b), None) => Bound::Excluded(b),
            (None, Some(s)) => Bound::Excluded(s),
            (None, None) => Bound::Unbounded,
        };
        (lower, upper)
    } else {
        let lower = match cursor {
            Some(a) if a >= prefix => Bound::Excluded(a),
            _ => Bound::Included(prefix),
        };
        let upper = match (opposite, prefix_succ) {
            (Bound::Unbounded, Some(s)) => Bound::Excluded(s),
            (Bound::Included(u), Some(s)) if u >= s => Bound::Excluded(s),
            (Bound::Excluded(u), Some(s)) if u > s => Bound::Excluded(s),
            (other, _) => other,
        };
        (lower, upper)
    }
}

pub(in crate::transaction) fn materialize_candidate(
    reader: &impl PageRead,
    inner: &Inner,
    candidate: tree::RowCandidate,
) -> Result<Row> {
    let charged = Row::charge(inner, candidate.key.len(), candidate.value_len())?;
    let mut lease = inner.reserve(charged, Class::General)?;
    let (key, value) = candidate.materialize(reader)?;
    inner.count_key_reads(1);
    let actual = Row::charge(inner, key.capacity(), value.capacity())?;
    if actual > lease.bytes() {
        lease.merge(inner.reserve(actual - lease.bytes(), Class::General)?);
    } else {
        lease.resize(actual)?;
    }
    Ok(Row { key, value, lease })
}

pub(in crate::transaction) fn next_row(
    reader: &impl PageRead,
    inner: &Inner,
    cursor: &mut tree::Cursor,
) -> Result<Option<Row>> {
    next_row_where(reader, inner, cursor, |_| true)
}

/// Raw scans admit the maximum possible row before advancing a tree cursor.
pub(in crate::transaction) fn reserve_raw_scan_row(inner: &Inner) -> Result<Lease> {
    inner.reserve(
        tree::MAX_KEY_BYTES + tree::MAX_VALUE_BYTES + ALLOCATION_OVERHEAD,
        Class::General,
    )
}

pub(in crate::transaction) fn next_row_where(
    reader: &impl PageRead,
    inner: &Inner,
    cursor: &mut tree::Cursor,
    include: impl FnMut(&[u8]) -> bool,
) -> Result<Option<Row>> {
    let mut lease = reserve_raw_scan_row(inner)?;
    match cursor.next_where(reader, include)? {
        None => Ok(None),
        Some((key, value)) => {
            inner.count_key_reads(1);
            lease.resize(Row::charge(inner, key.capacity(), value.capacity())?)?;
            Ok(Some(Row { key, value, lease }))
        }
    }
}

#[cfg(any(test, feature = "test-fast-sync"))]
std::thread_local! {
    static OVERLAY_ROW_MATERIALIZATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-fast-sync"))]
pub fn overlay_row_materializations() -> usize {
    OVERLAY_ROW_MATERIALIZATIONS.with(std::cell::Cell::get)
}

pub(in crate::transaction) fn retain_row(inner: &Inner, key: &[u8], value: &[u8]) -> Result<Row> {
    let charged = Row::charge(inner, key.len(), value.len())?;
    let mut lease = inner.reserve(charged, Class::General)?;
    #[cfg(any(test, feature = "test-fast-sync"))]
    OVERLAY_ROW_MATERIALIZATIONS.with(|count| count.set(count.get() + 1));
    inner.count_key_reads(1);
    let key = key.to_vec();
    let value = value.to_vec();
    lease.resize(Row::charge(inner, key.capacity(), value.capacity())?)?;
    Ok(Row { key, value, lease })
}

pub(in crate::transaction) fn validate_scan_bounds(
    prefix: &[u8],
    cursor: Option<&[u8]>,
    opposite: Bound<&[u8]>,
    limit: usize,
    err_msg: &'static str,
) -> Result<()> {
    let opposite_key = match opposite {
        Bound::Included(key) | Bound::Excluded(key) => Some(key),
        Bound::Unbounded => None,
    };
    if limit == 0
        || limit > tree::MAX_SCAN
        || prefix.len() > tree::MAX_KEY_BYTES
        || cursor.is_some_and(|key| key.len() > tree::MAX_KEY_BYTES)
        || opposite_key.is_some_and(|key| key.len() > tree::MAX_KEY_BYTES)
    {
        return Err(Error::InvalidArgument(err_msg.into()));
    }
    Ok(())
}

/// Merge an overlay iterator with a stored-row source into `entries`.
/// Returns `Ok(true)` if `entries.len() == limit` and a buffered overlay or stored item remains.
#[allow(clippy::too_many_arguments)]
pub(in crate::transaction) fn merge_scan_rows<'a, S>(
    inner: &Inner,
    mut overlay_iter: impl Iterator<Item = (&'a [u8], &'a [u8])>,
    mut next_stored: impl FnMut() -> Result<Option<S>>,
    stored_key: impl Fn(&S) -> &[u8],
    mut materialize_stored: impl FnMut(S) -> Result<Row>,
    reverse: bool,
    limit: usize,
    max_result_bytes: usize,
    lease: &mut Lease,
    entries: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<bool> {
    let mut overlay_next = overlay_iter.next();
    let mut stored: Option<S> = None;
    while entries.len() < limit {
        if stored.is_none() {
            stored = next_stored()?;
        }
        let row = match (overlay_next, stored.take()) {
            (Some((key, value)), Some(base)) => {
                let take_overlay = if reverse {
                    key > stored_key(&base)
                } else {
                    key < stored_key(&base)
                };
                if take_overlay {
                    stored = Some(base);
                    let row = retain_row(inner, key, value)?;
                    overlay_next = overlay_iter.next();
                    row
                } else {
                    materialize_stored(base)?
                }
            }
            (Some((key, value)), None) => {
                let row = retain_row(inner, key, value)?;
                overlay_next = overlay_iter.next();
                row
            }
            (None, Some(base)) => materialize_stored(base)?,
            (None, None) => break,
        };
        push_scan_row(lease, entries, row, max_result_bytes)?;
    }
    Ok(entries.len() == limit && (overlay_next.is_some() || stored.is_some()))
}

pub(in crate::transaction) fn reserve_scan_lease(inner: &Inner, limit: usize) -> Result<Lease> {
    let base = size_of::<tree::ScanPage>()
        + limit * size_of::<(Vec<u8>, Vec<u8>)>()
        + tree::MAX_KEY_BYTES
        + ALLOCATION_OVERHEAD;
    inner.reserve(base, Class::General)
}

pub(super) fn push_scan_row(
    lease: &mut Lease,
    entries: &mut Vec<(Vec<u8>, Vec<u8>)>,
    row: Row,
    max_result_bytes: usize,
) -> Result<()> {
    if lease
        .bytes()
        .checked_sub(tree::MAX_KEY_BYTES)
        .and_then(|bytes| bytes.checked_add(row.lease.bytes()))
        .is_none_or(|bytes| bytes > max_result_bytes)
    {
        return Err(crate::budget::exhausted());
    }
    entries.push((row.key, row.value));
    lease.merge(row.lease);
    Ok(())
}

pub(in crate::transaction) fn finalize_scan(
    mut lease: Lease,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    more: bool,
    max_result_bytes: usize,
) -> Result<Scan> {
    let next_cursor = if more {
        entries.last().map(|(key, _)| key.clone())
    } else {
        None
    };
    let actual =
        lease.bytes() - tree::MAX_KEY_BYTES + next_cursor.as_ref().map_or(0, Vec::capacity);
    if actual > max_result_bytes {
        return Err(crate::budget::exhausted());
    }
    lease.resize(actual)?;
    Ok(Scan {
        page: tree::ScanPage {
            entries,
            next_cursor,
        },
        _lease: lease,
    })
}

pub(super) fn prefix_overlay_iter<'a>(
    overlay: &'a OverlaySnapshot,
    prefix: &[u8],
    cursor: Option<&[u8]>,
    opposite: Bound<&[u8]>,
    reverse: bool,
) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
    let succ = tree::prefix_successor(prefix);
    let bounds = bounded_overlay_bounds(prefix, cursor, opposite, reverse, succ.as_deref());
    overlay.range_scan_bounded(bounds, reverse)
}

impl Snapshot {
    /// Read an immutable snapshot with the caller's validated transaction-local
    /// staged keys shadowing it. Payload ownership moves from source pages into the result
    /// without cloning or returning an unleased row.
    pub fn scan_with_staged(
        &self,
        staged: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
        prefix: &[u8],
        cursor: Option<&[u8]>,
        opposite: Bound<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<Scan> {
        let fetch = |cursor: Option<&[u8]>| {
            if prefix.is_empty() && matches!(opposite, Bound::Unbounded) {
                if reverse {
                    self.scan_reverse(cursor, limit)
                } else {
                    self.scan(cursor, limit)
                }
            } else {
                self.scan_prefix_bounded(prefix, cursor, opposite, reverse, limit)
            }
        };
        if staged.is_empty() {
            return fetch(cursor);
        }
        validate_scan_bounds(
            prefix,
            cursor,
            opposite,
            limit,
            "invalid overlay scan bound/limit",
        )?;
        self.check_pin()?;
        if is_bounded_range_empty(prefix, cursor, opposite, reverse) {
            return fetch(cursor);
        }

        let max_result_bytes = self.inner.budget.limits().max_result_bytes;
        let mut lease = reserve_scan_lease(&self.inner, limit)?;
        let mut entries = Vec::with_capacity(limit);
        let bounds_memory = self.reserve_memory(prefix.len() + ALLOCATION_OVERHEAD)?;
        let successor = tree::prefix_successor(prefix);
        let bounds =
            bounded_overlay_bounds(prefix, cursor, opposite, reverse, successor.as_deref());
        let mut staged_range = staged.range::<[u8], _>(bounds);
        drop(successor);
        drop(bounds_memory);
        let staged_live = std::iter::from_fn(|| {
            loop {
                let row = if reverse {
                    staged_range.next_back()
                } else {
                    staged_range.next()
                };
                match row {
                    Some((key, Some(value))) => return Some((key.as_slice(), value.as_slice())),
                    Some((_, None)) => continue,
                    None => return None,
                }
            }
        });
        let mut source = StagedScanSource {
            inner: &self.inner,
            staged,
            page: None,
            index: 0,
            initial_cursor: cursor,
            fetch,
        };
        let already_more = merge_scan_rows(
            &self.inner,
            staged_live,
            || source.next_row(),
            Row::key,
            Ok,
            reverse,
            limit,
            max_result_bytes,
            &mut lease,
            &mut entries,
        )?;
        let more = already_more || (entries.len() == limit && source.has_more());
        drop(source);
        finalize_scan(lease, entries, more, max_result_bytes)
    }
}

/// A private consuming cursor: each moved (or shadowed) row takes its precise
/// charge out of the source page. The source retains only the remaining row
/// charges, the entry array and its continuation key.
struct StagedScanSource<'a, F> {
    inner: &'a Inner,
    staged: &'a BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    page: Option<Scan>,
    index: usize,
    initial_cursor: Option<&'a [u8]>,
    fetch: F,
}

impl<F> StagedScanSource<'_, F>
where
    F: FnMut(Option<&[u8]>) -> Result<Scan>,
{
    fn next_row(&mut self) -> Result<Option<Row>> {
        loop {
            if let Some(page) = &mut self.page {
                while self.index < page.entries.len() {
                    let row = take_scan_row(self.inner, page, self.index)?;
                    self.index += 1;
                    if !self.staged.contains_key(row.key()) {
                        return Ok(Some(row));
                    }
                }
                let Some(cursor) = page.next_cursor.as_deref() else {
                    return Ok(None);
                };
                self.page = Some((self.fetch)(Some(cursor))?);
            } else {
                self.page = Some((self.fetch)(self.initial_cursor)?);
            }
            self.index = 0;
        }
    }

    fn has_more(&self) -> bool {
        self.page.as_ref().is_some_and(|page| {
            page.next_cursor.is_some()
                || page.entries[self.index..]
                    .iter()
                    .any(|(key, _)| !self.staged.contains_key(key.as_slice()))
        })
    }
}

fn take_scan_row(inner: &Inner, scan: &mut Scan, index: usize) -> Result<Row> {
    let (key, value) = &scan.entries[index];
    let charged = Row::charge(inner, key.capacity(), value.capacity())?;
    let (key, value) = std::mem::take(&mut scan.page.entries[index]);
    Ok(Row {
        key,
        value,
        lease: scan._lease.split(charged),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Limits, Store, device::Group};

    #[test]
    fn moved_scan_row_keeps_payload_addresses_and_transfers_exact_lease() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::new(
            Group::create_image(dir.path().join("move-scan.img"), 32 << 20)?,
            Limits {
                cache_bytes: 0,
                ..Limits::default()
            },
        )?;
        let payload = vec![7; 8 << 10];
        store.transaction(|tx| {
            tx.put(b"a", &payload)?;
            tx.put(b"b", &payload)?;
            Ok(())
        })?;
        let snapshot = store.snapshot()?;
        let baseline = store.budget_stats().used_bytes;
        let mut page = snapshot.scan_prefix_bounded(b"", None, Bound::Unbounded, false, 1)?;
        let key_address = page.entries[0].0.as_ptr();
        let value_address = page.entries[0].1.as_ptr();
        let mut merged_lease = reserve_scan_lease(&snapshot.inner, 1)?;
        let mut merged = Vec::with_capacity(1);
        let before_move = store.budget_stats().used_bytes;
        let row = take_scan_row(&snapshot.inner, &mut page, 0)?;
        assert_eq!(row.key().as_ptr(), key_address);
        assert_eq!(row.value().as_ptr(), value_address);
        assert_eq!(store.budget_stats().used_bytes, before_move);
        push_scan_row(
            &mut merged_lease,
            &mut merged,
            row,
            store.limits().max_result_bytes,
        )?;
        assert_eq!(store.budget_stats().used_bytes, before_move);
        drop(page);
        let result = finalize_scan(merged_lease, merged, true, store.limits().max_result_bytes)?;
        assert_eq!(result.entries[0].0.as_ptr(), key_address);
        assert_eq!(result.entries[0].1.as_ptr(), value_address);
        assert_eq!(result.next_cursor.as_deref(), Some(b"a".as_slice()));
        assert!(store.budget_stats().used_bytes >= baseline + payload.len());
        drop(result);
        assert_eq!(store.budget_stats().used_bytes, baseline);
        Ok(())
    }

    #[test]
    fn staged_scan_reserves_rows_before_copying_and_releases_on_denial() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let limits = Limits {
            cache_bytes: 0,
            ..Limits::for_memory_budget(4 << 20)?
        };
        let store = Store::new(
            Group::create_image(dir.path().join("denied-scan.img"), 32 << 20)?,
            limits,
        )?;
        let snapshot = store.snapshot()?;
        let baseline = store.budget_stats().used_bytes;
        let limit = 16;
        let staged: BTreeMap<_, _> = (0..limit as u8)
            .map(|n| (vec![b'p', n], Some(vec![n; tree::MAX_VALUE_BYTES])))
            .collect();

        let base = reserve_scan_lease(&snapshot.inner, limit)?.bytes();
        let available =
            tree::CURSOR_WORKING_BYTES + crate::budget::BACKEND_WORKING_BYTES + base + 4096;
        let _pressure = store.reserve_memory(store.limits().memory_bytes - baseline - available)?;
        let pressured = store.budget_stats().used_bytes;
        let expected_copies = (available - base - ALLOCATION_OVERHEAD)
            / (tree::MAX_VALUE_BYTES + 2 + ALLOCATION_OVERHEAD);
        assert!(expected_copies > 0 && expected_copies < limit);
        let before = overlay_row_materializations();
        assert!(matches!(
            snapshot.scan_with_staged(&staged, b"p", None, Bound::Unbounded, false, limit),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(overlay_row_materializations() - before, expected_copies);
        assert_eq!(store.budget_stats().used_bytes, pressured);
        Ok(())
    }
}
