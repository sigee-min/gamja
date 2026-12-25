//! Streaming & demand-paged KV scan and purge operations for [`CellDurableStore`].

use super::{
    codec::{CellKvRecord, StoredDedupRecord, StoredMessageRecord, decode_cell_record},
    store::{CellDurableStore, MessageDelete, cell_prefix, dedup_prefix, msg_key, msg_prefix},
};
use contracts::sqs::{SqsError, SqsResult};

/// One page of scanned durable messages in ascending `(cell, seq)` order plus a `has_more` flag.
pub type MessageScanPage = (Vec<((u16, u64), StoredMessageRecord)>, bool);

impl CellDurableStore {
    fn visit_records(
        &self,
        prefix: &[u8],
        mut visit: impl FnMut(&[u8], CellKvRecord) -> SqsResult<()>,
    ) -> SqsResult<()> {
        use std::ops::ControlFlow;
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        let error = snap
            .scan_prefix_iter(prefix, volume::tree::MAX_SCAN)
            .visit_until(|key, value| {
                Ok(match visit(key, decode_cell_record(value)?) {
                    Ok(()) => ControlFlow::Continue(()),
                    Err(e) => ControlFlow::Break(e),
                })
            })
            .map_err(SqsError::from_model_error)?;
        error.map_or(Ok(()), Err)
    }

    /// Stream durable messages without materializing the queue.
    pub fn visit_queue_messages<F>(&self, qhash: &[u8; 8], mut f: F) -> SqsResult<()>
    where
        F: FnMut(StoredMessageRecord) -> SqsResult<()>,
    {
        self.visit_records(&msg_prefix(qhash), |_, record| match record {
            CellKvRecord::Message(m) => f(*m),
            _ => Ok(()),
        })
    }

    /// Stream durable dedup records without materializing the queue.
    pub fn visit_queue_dedups<F>(&self, qhash: &[u8; 8], mut f: F) -> SqsResult<()>
    where
        F: FnMut(&[u8], StoredDedupRecord) -> SqsResult<()>,
    {
        self.visit_records(&dedup_prefix(qhash), |key, record| match record {
            CellKvRecord::Dedup(d) => f(key, d),
            _ => Ok(()),
        })
    }

    /// Sweep expired dedup records for `qhash` in bounded scan windows.
    pub fn sweep_expired_dedups(&self, qhash: &[u8; 8], now_ms: u64) -> SqsResult<usize> {
        let mut batch: Vec<Vec<u8>> = Vec::with_capacity(super::DELETE_SCAN_WINDOW);
        let mut deleted = 0usize;
        self.visit_queue_dedups(qhash, |key, d| {
            if d.expires_at_ms <= now_ms {
                batch.push(key.to_vec());
                if batch.len() >= super::DELETE_SCAN_WINDOW {
                    self.delete_keys_batch(&batch)?;
                    deleted += batch.len();
                    batch.clear();
                }
            }
            Ok(())
        })?;
        self.delete_keys_batch(&batch)?;
        Ok(deleted + batch.len())
    }

    /// Demand-paged bounded scan of messages in a single `cell` starting at `start_seq`.
    pub fn scan_cell_messages_from(
        &self,
        qhash: &[u8; 8],
        cell: u16,
        start_seq: u64,
        limit: usize,
    ) -> SqsResult<(Vec<StoredMessageRecord>, bool)> {
        if limit == 0 {
            return Ok((Vec::new(), true));
        }
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        let cpref = cell_prefix(qhash, cell);
        let after = start_seq.checked_sub(1).map(|s| msg_key(qhash, cell, s));
        let page = snap
            .scan_prefix(&cpref, after.as_deref(), limit)
            .map_err(SqsError::from_model_error)?;
        let mut out = Vec::with_capacity(page.entries.len());
        for (_, value) in &page.entries {
            if let CellKvRecord::Message(m) =
                decode_cell_record(value).map_err(SqsError::from_model_error)?
            {
                out.push(*m);
            }
        }
        Ok((out, page.next_cursor.is_some()))
    }

    /// Non-destructive cursor-paginated scan of durable messages across all cells of `qhash`
    /// in strict ascending `(cell, seq)` order.
    pub fn scan_queue_messages_page(
        &self,
        qhash: &[u8; 8],
        after: Option<(u16, u64)>,
        limit: usize,
    ) -> SqsResult<MessageScanPage> {
        if limit == 0 {
            return Ok((Vec::new(), true));
        }
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        let mpref = msg_prefix(qhash);
        let after_key = after.map(|(cell, seq)| msg_key(qhash, cell, seq));
        let page = snap
            .scan_prefix(&mpref, after_key.as_deref(), limit)
            .map_err(SqsError::from_model_error)?;
        let mut out = Vec::with_capacity(page.entries.len());
        for (_, value) in &page.entries {
            if let CellKvRecord::Message(m) =
                decode_cell_record(value).map_err(SqsError::from_model_error)?
            {
                out.push(((m.cell, m.seq), *m));
            }
        }
        Ok((out, page.next_cursor.is_some()))
    }

    pub fn purge_queue_records(&self, qhash: &[u8; 8]) -> SqsResult<()> {
        self.purge_records(qhash, 0, |_| {})
    }

    pub(super) fn purge_records(
        &self,
        qhash: &[u8; 8],
        recovered_at_ms: u64,
        mut confirmed: impl FnMut(&MessageDelete),
    ) -> SqsResult<()> {
        let mut pending = Vec::with_capacity(super::DELETE_SCAN_WINDOW);
        self.visit_queue_messages(qhash, |m| {
            pending.push(MessageDelete::new(qhash, m, recovered_at_ms));
            if pending.len() == super::DELETE_SCAN_WINDOW {
                self.delete_messages(qhash, &mut pending, &mut confirmed)?;
            }
            Ok(())
        })?;
        self.delete_messages(qhash, &mut pending, confirmed)?;
        self.sweep_expired_dedups(qhash, u64::MAX)?;
        self.purge_group_heads(qhash)
    }
}
