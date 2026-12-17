use super::{Inner, Snapshot, delta_overlay::OverlayExportCursor, read};
use crate::{
    Error, Result,
    budget::{Class, Lease},
    tree,
};
use std::borrow::Borrow;

/// A sorted bounded-memory export. Keeps its source root protected until dropped.
/// Values may contain Addresses: copying these bytes is not a self-contained volume rebuild.
pub struct Export<S = Snapshot> {
    cursor: tree::Cursor,
    overlay: OverlayExportCursor,
    stored: Option<tree::RowCandidate>,
    failed: bool,
    snapshot: S,
    _working: Lease,
}
pub struct Row {
    pub(super) key: Vec<u8>,
    pub(super) value: Vec<u8>,
    pub(super) lease: Lease,
}
impl Row {
    pub(super) fn charge(inner: &Inner, key_bytes: usize, value_bytes: usize) -> Result<usize> {
        key_bytes
            .checked_add(value_bytes)
            .and_then(|bytes| bytes.checked_add(read::ALLOCATION_OVERHEAD))
            .filter(|&bytes| bytes <= inner.budget.limits().max_result_bytes)
            .ok_or_else(crate::budget::exhausted)
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

impl Snapshot {
    pub fn export(self, after: Option<&[u8]>) -> Result<Export> {
        Export::from_snapshot(self, after)
    }
}

impl<S: Borrow<Snapshot>> Export<S> {
    /// Walk an owned or borrowed admitted view without taking another read permit.
    pub fn from_snapshot(snapshot: S, after: Option<&[u8]>) -> Result<Self> {
        let view = snapshot.borrow();
        view.check_pin()?;
        let mut working = read::reserve_cursor(&view.inner)?;
        // Reserve room for the pending base key and the batch of shared overlay row handles.
        let overlay_bytes = if view.overlay.is_empty() {
            0
        } else {
            OverlayExportCursor::WORKING_BYTES
        };
        working.resize(working.bytes() + tree::MAX_KEY_BYTES + overlay_bytes)?;
        let cursor = view.tree.cursor(after)?;
        let overlay = OverlayExportCursor::new(&view.overlay, after);
        Ok(Self {
            cursor,
            overlay,
            stored: None,
            failed: false,
            snapshot,
            _working: working,
        })
    }
    pub fn generation(&self) -> u64 {
        self.snapshot().generation()
    }
    /// Read the next row in key order. A failed result reservation leaves that row pending.
    /// Failure while stepping the tree or materializing a reserved row invalidates the export.
    pub fn next_row(&mut self) -> Result<Option<Row>> {
        if self.failed {
            return Err(Error::conflict(
                "export cursor invalidated by an earlier error",
            ));
        }
        let view = self.snapshot.borrow();
        view.check_pin()?;
        let overlay_next = self.overlay.peek(&view.overlay);
        if self.stored.is_none() {
            self.stored = self
                .cursor
                .next_candidate_where(view, |key| !view.overlay.contains_key(key))
                .inspect_err(|_| self.failed = true)?;
        }
        match (overlay_next, self.stored.take()) {
            (Some((key, value)), stored)
                if stored.as_ref().is_none_or(|row| key < row.key.as_slice()) =>
            {
                self.stored = stored;
                let row = read::retain_row(&view.inner, key, value)?;
                self.overlay.advance();
                Ok(Some(row))
            }
            (_, Some(stored)) => {
                let reservation =
                    Row::charge(&view.inner, stored.key.capacity(), stored.value_len())
                        .and_then(|bytes| view.inner.reserve(bytes, Class::General));
                let mut lease = match reservation {
                    Ok(lease) => lease,
                    Err(error) => {
                        self.stored = Some(stored);
                        return Err(error);
                    }
                };
                let result = (|| {
                    let (key, value) = stored.materialize(view)?;
                    lease.resize(Row::charge(&view.inner, key.capacity(), value.capacity())?)?;
                    Ok(Some(Row { key, value, lease }))
                })();
                result.inspect_err(|_| self.failed = true)
            }
            (_, None) => Ok(None),
        }
    }
    pub fn snapshot(&self) -> &Snapshot {
        self.snapshot.borrow()
    }
}
