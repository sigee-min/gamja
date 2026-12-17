use super::super::{
    Scan, Value,
    read::{self, CommittedPageReader},
};
use super::Transaction;
use crate::{Error, Result, tree};
use std::ops::Bound;

/// Native writer scan bounds, independent of the committed tree and its overlay.
pub(super) struct ScanRange<'a> {
    pub(super) prefix: &'a [u8],
    pub(super) cursor_key: Option<&'a [u8]>,
    pub(super) opposite: Bound<&'a [u8]>,
    pub(super) limit: usize,
    pub(super) reverse: bool,
}

impl Transaction<'_> {
    fn committed_reader(&self) -> Result<CommittedPageReader<'_>> {
        // Use our existing Group guard, never re-enter Store admission or its group mutex.
        Ok(CommittedPageReader {
            reader: self.group.snapshot_reader()?,
            inner: self.inner,
        })
    }
    /// Read a guard from the committed root under this writer's existing lease.
    pub fn get_committed(&self, key: &[u8]) -> Result<Option<Value>> {
        self.inner.count_key_reads(1);
        if key.len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
        }
        read::get_value(&self.tree, &self.committed_reader()?, self.inner, key)
    }

    /// Scan committed and pending keys under this writer's existing lease without charging
    /// transaction operation or byte write budget.
    pub(crate) fn scan_unbudgeted(&self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.overlay.scan(
            &self.tree,
            &self.committed_reader()?,
            self.inner,
            after,
            limit,
            false,
        )
    }

    pub fn get(&mut self, key: &[u8]) -> Result<Option<Value>> {
        self.inner.count_key_reads(1);
        self.run(key.len(), |transaction| {
            if key.len() > tree::MAX_KEY_BYTES {
                return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
            }
            match transaction.overlay.get(key) {
                Some(Some(value)) => Ok(Some(read::retain_value(transaction.inner, value)?)),
                Some(None) => Ok(None),
                None => read::get_value(
                    &transaction.tree,
                    &transaction.committed_reader()?,
                    transaction.inner,
                    key,
                ),
            }
        })
    }
    pub fn scan(&mut self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.run(after.map_or(0, <[u8]>::len), |transaction| {
            transaction.overlay.scan(
                &transaction.tree,
                &transaction.committed_reader()?,
                transaction.inner,
                after,
                limit,
                false,
            )
        })
    }
    pub fn scan_reverse(&mut self, before: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.run(before.map_or(0, <[u8]>::len), |transaction| {
            transaction.overlay.scan(
                &transaction.tree,
                &transaction.committed_reader()?,
                transaction.inner,
                before,
                limit,
                true,
            )
        })
    }
    pub fn scan_prefix_bounded(
        &mut self,
        prefix: &[u8],
        cursor: Option<&[u8]>,
        opposite: Bound<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<Scan> {
        self.run(cursor.map_or(0, <[u8]>::len), |transaction| {
            transaction.overlay.scan_bounded(
                &transaction.tree,
                &transaction.committed_reader()?,
                transaction.inner,
                ScanRange {
                    prefix,
                    cursor_key: cursor,
                    opposite,
                    limit,
                    reverse,
                },
            )
        })
    }
}

