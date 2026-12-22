mod cursor;
mod merge;

#[cfg(any(test, feature = "test-fast-sync"))]
pub use cursor::overlay_row_materializations;
pub(in crate::transaction) use cursor::{
    bounded_overlay_bounds, finalize_scan, is_bounded_range_empty, materialize_candidate,
    merge_scan_rows, reserve_raw_scan_row, reserve_scan_lease, retain_row, validate_scan_bounds,
};
pub use merge::PrefixPageCursor;
pub(in crate::transaction) use merge::{collect_scan, collect_scan_prefix};

use std::{fmt, ops::Deref};

use super::super::Inner;
use crate::{
    Address, Error, PAGE_BYTES, Result,
    budget::{Class, Lease},
    device::SnapshotReader,
    page::PageRead,
    tree::{self, Tree},
};

pub(in crate::transaction) const ALLOCATION_OVERHEAD: usize = 128;

pub(in crate::transaction) fn read_payload(
    inner: &Inner,
    reader: &SnapshotReader,
    address: Address,
    output: &mut [u8],
) -> Result<()> {
    let started = std::time::Instant::now();
    let result = (|| {
        if output.len() > inner.budget.limits().max_transfer_bytes {
            return Err(Error::InvalidArgument(
                "raw read transfer exceeds configured bound".into(),
            ));
        }
        let _working = inner.reserve(PAGE_BYTES + ALLOCATION_OVERHEAD, Class::General)?;
        if crate::journal::is_segment_address(address) {
            return inner.read_journal_segment(address, output);
        }
        reader.read_at(address, output)
    })();
    inner.metrics.observe(
        false,
        if result.is_ok() {
            output.len() as u64
        } else {
            0
        },
        started.elapsed(),
        result.is_err(),
    );
    result
}

pub struct Value {
    bytes: Vec<u8>,
    _lease: Lease,
}
// Locked bytes1.12.1 from_owner uses repr(C) { AtomicUsize, T }. The existing
// result margin covers that requested box layout; it does not bound allocator RSS.
#[repr(C)]
struct SharedValueOwnerLayout {
    _refs: std::sync::atomic::AtomicUsize,
    _value: Value,
}
const _: () = assert!(std::mem::size_of::<SharedValueOwnerLayout>() <= ALLOCATION_OVERHEAD);
const _: () = assert!(std::mem::align_of::<Value>() <= std::mem::align_of::<usize>());
impl Value {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}
impl Deref for Value {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}
impl AsRef<[u8]> for Value {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Value")
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

/// Borrow fields through Deref, or consume entries by ownership via `into_entries`;
/// the returned iterator holds the budget lease until dropped and frees unread buffers first.
pub struct Scan {
    pub(in crate::transaction) page: tree::ScanPage,
    pub(in crate::transaction) _lease: Lease,
}
struct ScanEntries {
    // Field order is load-bearing: Rust drops fields in declaration order, so unread
    // entry buffers are freed before `_lease` releases the memory budget reservation.
    entries: std::vec::IntoIter<(Vec<u8>, Vec<u8>)>,
    _lease: Lease,
}
impl Iterator for ScanEntries {
    type Item = (Vec<u8>, Vec<u8>);
    fn next(&mut self) -> Option<Self::Item> {
        self.entries.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.entries.size_hint()
    }
}
impl Deref for Scan {
    type Target = tree::ScanPage;
    fn deref(&self) -> &Self::Target {
        &self.page
    }
}
impl Scan {
    /// Consume scanned entries by ownership while retaining the budget lease until
    /// the returned iterator is dropped.
    pub fn into_entries(self) -> impl Iterator<Item = (Vec<u8>, Vec<u8>)> {
        ScanEntries {
            entries: self.page.entries.into_iter(),
            _lease: self._lease,
        }
    }
    pub(crate) fn truncate_to_prefix_boundary(&mut self, len: usize) {
        self.page.entries.truncate(len);
        self.page.next_cursor = None;
    }
}
impl fmt::Debug for Scan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scan")
            .field("entries", &self.page.entries.len())
            .finish()
    }
}

pub(in crate::transaction) fn get_value(
    tree: &Tree,
    reader: &impl PageRead,
    inner: &Inner,
    key: &[u8],
) -> Result<Option<Value>> {
    if key.len() > tree::MAX_KEY_BYTES {
        return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
    }
    let budget = &inner.budget;
    let mut reserved = None;
    let bytes = tree.get_reserved(reader, key, |length| {
        let charged = value_charge(length, budget.limits().max_result_bytes)?;
        reserved = Some(inner.reserve(charged, Class::General)?);
        Ok(())
    })?;
    match bytes {
        None => Ok(None),
        Some(bytes) => {
            let mut lease = reserved
                .ok_or_else(|| Error::Corruption("missing tree value reservation".into()))?;
            let charged = value_charge(bytes.capacity(), budget.limits().max_result_bytes)?;
            lease.resize(charged)?;
            Ok(Some(Value {
                bytes,
                _lease: lease,
            }))
        }
    }
}

pub(in crate::transaction) fn get_value_with<R>(
    tree: &Tree,
    reader: &impl PageRead,
    inner: &Inner,
    key: &[u8],
    visit: impl FnOnce(&[u8]) -> Result<R>,
) -> Result<Option<R>> {
    if key.len() > tree::MAX_KEY_BYTES {
        return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
    }
    let budget = &inner.budget;
    let mut _reserved = None;
    tree.get_with_reserved(
        reader,
        key,
        |length| {
            let charged = value_charge(length, budget.limits().max_result_bytes)?;
            _reserved = Some(inner.reserve(charged, Class::General)?);
            Ok(())
        },
        visit,
    )
}

fn value_charge(length: usize, limit: usize) -> Result<usize> {
    length
        .checked_add(ALLOCATION_OVERHEAD)
        .filter(|&charged| charged <= limit)
        .ok_or_else(crate::budget::exhausted)
}

pub(in crate::transaction) fn retain_value(inner: &Inner, bytes: &[u8]) -> Result<Value> {
    if bytes.len() > tree::MAX_VALUE_BYTES {
        return Err(Error::InvalidArgument(
            "retained bytes exceed value limit".into(),
        ));
    }
    let reserved = bytes
        .len()
        .checked_add(ALLOCATION_OVERHEAD)
        .ok_or_else(crate::budget::exhausted)?;
    if reserved > inner.budget.limits().max_result_bytes {
        return Err(crate::budget::exhausted());
    }
    let mut lease = inner.reserve(reserved, Class::General)?;
    let bytes = bytes.to_vec();
    lease.resize(bytes.capacity() + ALLOCATION_OVERHEAD)?;
    Ok(Value {
        bytes,
        _lease: lease,
    })
}
