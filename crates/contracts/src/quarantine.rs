#![forbid(unsafe_code)]
//! Wait-free `ArcSwap` principal quarantine set for zero-ms ransomware containment.

use crate::security_shield::{QUARANTINED_MSG, QuarantinedPrincipal};
use arc_swap::ArcSwap;
use model::{Error, Result};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

/// Wait-free principal quarantine set backed by `arc_swap::ArcSwap`.
pub struct QuarantineSet {
    inner: ArcSwap<HashMap<Arc<str>, QuarantinedPrincipal>>,
    block_reads: AtomicBool,
}

impl Default for QuarantineSet {
    fn default() -> Self {
        Self::new()
    }
}

impl QuarantineSet {
    /// Create an empty quarantine set (reads remain inspectable by default).
    pub fn new() -> Self {
        Self {
            inner: ArcSwap::from_pointee(HashMap::new()),
            block_reads: AtomicBool::new(false),
        }
    }

    /// Wait-free check whether `principal_id` is currently quarantined.
    pub fn is_quarantined(&self, principal_id: &str) -> bool {
        self.inner.load().contains_key(principal_id)
    }

    /// Wait-free lookup returning the [`QuarantinedPrincipal`] record if present.
    pub fn get(&self, principal_id: &str) -> Option<QuarantinedPrincipal> {
        self.inner.load().get(principal_id).cloned()
    }

    /// Atomically insert or update a quarantined principal record.
    pub fn quarantine(&self, record: QuarantinedPrincipal) -> Result<()> {
        record.validate()?;
        let key: Arc<str> = Arc::from(record.target.principal_id.as_str());
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.insert(Arc::clone(&key), record.clone());
            next
        });
        Ok(())
    }

    /// Atomically remove `principal_id` from quarantine, returning the prior record if present.
    pub fn unquarantine(&self, principal_id: &str) -> Option<QuarantinedPrincipal> {
        let prev = self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.remove(principal_id);
            next
        });
        prev.get(principal_id).cloned()
    }

    /// Atomically replace the entire quarantine list (e.g., from controller sync).
    pub fn replace_list(&self, records: Vec<QuarantinedPrincipal>) -> Result<()> {
        let mut next = HashMap::with_capacity(records.len());
        for record in records {
            record.validate()?;
            let key: Arc<str> = Arc::from(record.target.principal_id.as_str());
            next.insert(key, record);
        }
        self.inner.store(Arc::new(next));
        Ok(())
    }

    /// Snapshot all currently quarantined principals sorted by `principal_id`.
    pub fn list(&self) -> Vec<QuarantinedPrincipal> {
        let mut items: Vec<QuarantinedPrincipal> = self.inner.load().values().cloned().collect();
        items.sort_unstable_by(|a, b| a.target.principal_id.cmp(&b.target.principal_id));
        items
    }

    /// Control whether quarantined principals are also blocked from read inspection.
    pub fn set_block_reads(&self, block: bool) {
        self.block_reads.store(block, Ordering::Release);
    }

    /// Returns `true` if quarantined principals are also blocked from reads.
    pub fn block_reads(&self) -> bool {
        self.block_reads.load(Ordering::Acquire)
    }

    /// Construct the canonical quarantine denial [`Error`].
    pub fn denied_error() -> Error {
        Error::Conflict(QUARANTINED_MSG.into())
    }

    /// Returns `true` when `error` represents a ransomware-shield principal quarantine denial.
    pub fn is_quarantine_error(error: &Error) -> bool {
        matches!(error, Error::Conflict(msg) if msg == QUARANTINED_MSG)
    }
}

