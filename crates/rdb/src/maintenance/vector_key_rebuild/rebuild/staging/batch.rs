//! Bounded staging batch writer, atomic `BOUND` TOAST acquisition lifecycle, and I/O error classification.

use super::super::super::{ExitCode, MaintenanceError, inspect::ScratchTracker};
use crate::storage::tuple::toast;
use contracts::{
    slab::acquisition::AcquiredExtent,
    storage::{KvBatchOp, KvDurabilityPort},
};
use model::ChunkId;
use std::{collections::HashSet, sync::Arc};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Store};

pub(super) const KV_BATCH_SIZE: usize = 256;
const MAX_BOUND_PUBLISH_PER_BATCH: usize = 32;

pub(super) struct PendingBatch<'a> {
    ops: Vec<(Vec<u8>, Vec<u8>)>,
    publish: Vec<AcquiredExtent>,
    pending_guards: Vec<toast::Pending>,
    epoch: Option<u64>,
    scratch: &'a mut ScratchTracker,
    tracked_bytes: u64,
    store: &'a Store,
    durability: &'a Arc<dyn KvDurabilityPort>,
}

impl<'a> PendingBatch<'a> {
    pub(super) fn new(
        scratch: &'a mut ScratchTracker,
        store: &'a Store,
        durability: &'a Arc<dyn KvDurabilityPort>,
    ) -> Self {
        Self {
            ops: Vec::new(),
            publish: Vec::new(),
            pending_guards: Vec::new(),
            epoch: None,
            scratch,
            tracked_bytes: 0,
            store,
            durability,
        }
    }

    pub(super) fn push_kv(&mut self, k: Vec<u8>, v: Vec<u8>) {
        let sz = (k.len() + v.len()) as u64;
        self.scratch.add(sz);
        self.tracked_bytes = self.tracked_bytes.saturating_add(sz);
        self.ops.push((k, v));
    }

    pub(super) fn enqueue_kv(&mut self, k: Vec<u8>, v: Vec<u8>) -> Result<(), MaintenanceError> {
        self.push_kv(k, v);
        if self.ops.len() >= KV_BATCH_SIZE {
            self.flush()?;
        }
        Ok(())
    }

    pub(super) fn stage_bound_copy(
        &mut self,
        owner_key: &[u8],
        raw_tuple: &[u8],
    ) -> Result<Vec<u8>, MaintenanceError> {
        if self.publish.len() >= MAX_BOUND_PUBLISH_PER_BATCH {
            return Err(toast_err(
                "single BOUND TOAST owner group exceeds acquisition publish bound",
            ));
        }
        let (copied, pending) = toast::copy_row(raw_tuple, Arc::clone(self.durability), owner_key)
            .map_err(|e| toast_err(format!("rebind TOAST: {e}")))?;
        let refs =
            toast::references(&copied.bytes).map_err(|e| toast_err(format!("TOAST refs: {e}")))?;
        let Some(inc) = refs.incarnation else {
            return Err(toast_err(
                "copied BOUND TOAST row missing incarnation header",
            ));
        };
        if inc.owner != ChunkId::from_bytes(owner_key) {
            return Err(toast_err("copied BOUND TOAST owner mismatch"));
        }
        if self
            .epoch
            .replace(inc.epoch)
            .is_some_and(|e| e != inc.epoch)
        {
            return Err(toast_err(
                "TOAST acquisition authority epoch changed within batch",
            ));
        }
        self.publish.extend(refs.bound());
        if let Some(guard) = pending {
            self.pending_guards.push(guard);
        }
        Ok(copied.bytes)
    }

    pub(super) fn flush(&mut self) -> Result<(), MaintenanceError> {
        if self.ops.is_empty() {
            return Ok(());
        }
        let auth_epoch = if self.publish.is_empty() {
            None
        } else {
            let port = self.durability.acquisitions().ok_or_else(|| {
                toast_err("row has BOUND TOAST requiring shard acquisition ledger")
            })?;
            let (_, live_epoch) = port
                .authority()
                .map_err(|e| toast_err(format!("TOAST authority: {e}")))?;
            if self.epoch != Some(live_epoch) {
                return Err(toast_err(
                    "stale or mixed TOAST acquisition epoch before commit",
                ));
            }
            Some((port, live_epoch))
        };
        self.durability
            .before_write(0)
            .map_err(|e| io_err("before_write", &e))?;
        if let Some((port, live_epoch)) = auth_epoch {
            let batch_ops: Vec<KvBatchOp<'_>> = self
                .ops
                .iter()
                .map(|(k, v)| KvBatchOp::Put(k.as_slice(), v.as_slice()))
                .collect();
            // Keep `self.pending_guards` alive across commit_references; on error they drop
            // without calling `published(...)` so unpublished acquisitions are cancelled.
            port.commit_references(live_epoch, &self.publish, &[], &batch_ops)
                .map_err(|e| io_err("commit BOUND TOAST references", &e))?;
        } else {
            let kv_ops: Vec<KvOp<'_>> = self
                .ops
                .iter()
                .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
                .collect();
            self.store
                .commit_kv_ops(&kv_ops, DEFAULT_KV_COMMIT_TIMEOUT)
                .map_err(|e| io_err("commit staging batch", &e))?;
        }
        let generation = self
            .store
            .generation()
            .map_err(|e| io_err("staging generation", &e))?;
        self.durability
            .after_commit(0, generation)
            .map_err(|e| io_err("after_commit", &e))?;
        if auth_epoch.is_some() {
            let published: HashSet<[u8; 32]> = self.publish.iter().map(|e| e.id.token()).collect();
            for guard in &mut self.pending_guards {
                guard.published(&published);
            }
            self.pending_guards.clear();
            self.publish.clear();
            self.epoch = None;
        }
        self.scratch.sub(self.tracked_bytes);
        self.tracked_bytes = 0;
        self.ops.clear();
        Ok(())
    }
}

fn toast_err(msg: impl Into<String>) -> MaintenanceError {
    MaintenanceError::new(ExitCode::ToastError, msg)
}

pub(in super::super) fn io_err(ctx: &str, err: &model::Error) -> MaintenanceError {
    let code = if matches!(err, model::Error::ResourceExhausted(_)) {
        ExitCode::DiskExhausted
    } else {
        classify_str_error(&err.to_string())
    };
    MaintenanceError::new(code, format!("{ctx}: {err}"))
}

pub(super) fn classify_str_error(msg: &str) -> ExitCode {
    let lower = msg.to_ascii_lowercase();
    const EXHAUSTED: &[&str] = &[
        "no space",
        "enospc",
        "exhausted",
        "capacity",
        "out of space",
    ];
    if EXHAUSTED.iter().any(|needle| lower.contains(needle)) {
        ExitCode::DiskExhausted
    } else {
        ExitCode::IoError
    }
}
