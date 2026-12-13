//! Streaming & demand-paged KV scan and purge operations for [`CellDurableStore`].

use super::{
    codec::{
        CellKvRecord, PayloadStorage, StoredDedupRecord, StoredMessageRecord, decode_cell_record,
    },
    store::{CellDurableStore, cell_prefix, dedup_prefix, msg_key, msg_prefix},
};
use contracts::sqs::{SqsError, SqsResult};

/// One page of scanned durable messages in ascending `(cell, seq)` order plus a `has_more` flag.
pub type MessageScanPage = (Vec<((u16, u64), StoredMessageRecord)>, bool);

impl CellDurableStore {
    /// Stream all durable messages for `qhash` without materializing the full queue in RAM.
    pub fn visit_queue_messages<F>(&self, qhash: &[u8; 8], mut f: F) -> SqsResult<()>
    where
        F: FnMut(StoredMessageRecord) -> SqsResult<()>,
    {
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        let mpref = msg_prefix(qhash);
        let mut callback_err: Option<SqsError> = None;
        snap.scan_prefix_iter(&mpref, 128)
            .visit(|_, value| {
                if callback_err.is_some() {
                    return Ok(());
                }
                if let CellKvRecord::Message(m) = decode_cell_record(value)?
                    && let Err(e) = f(*m)
                {
                    callback_err = Some(e);
                }
                Ok(())
            })
            .map_err(SqsError::from_model_error)?;
        if let Some(err) = callback_err {
            return Err(err);
        }
        Ok(())
    }

    /// Stream all durable dedup records for `qhash` without materializing them in RAM.
    pub fn visit_queue_dedups<F>(&self, qhash: &[u8; 8], mut f: F) -> SqsResult<()>
    where
        F: FnMut(&[u8], StoredDedupRecord) -> SqsResult<()>,
    {
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        let dpref = dedup_prefix(qhash);
        let mut callback_err: Option<SqsError> = None;
        snap.scan_prefix_iter(&dpref, 128)
            .visit(|key, value| {
                if callback_err.is_some() {
                    return Ok(());
                }
                if let CellKvRecord::Dedup(d) = decode_cell_record(value)?
                    && let Err(e) = f(key, d)
                {
                    callback_err = Some(e);
                }
                Ok(())
            })
            .map_err(SqsError::from_model_error)?;
        if let Some(err) = callback_err {
            return Err(err);
        }
        Ok(())
    }

    /// Sweep expired dedup records for `qhash` in bounded 256-key batches.
    pub fn sweep_expired_dedups(&self, qhash: &[u8; 8], now_ms: u64) -> SqsResult<usize> {
        let mut batch: Vec<Vec<u8>> = Vec::with_capacity(256);
        let mut deleted = 0usize;
        self.visit_queue_dedups(qhash, |key, d| {
            if d.expires_at_ms <= now_ms {
                batch.push(key.to_vec());
                if batch.len() >= 256 {
                    self.delete_keys_batch(&batch)?;
                    deleted += batch.len();
                    batch.clear();
                }
            }
            Ok(())
        })?;
        if !batch.is_empty() {
            self.delete_keys_batch(&batch)?;
            deleted += batch.len();
        }
        Ok(deleted)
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

    /// Purge all durable messages, dedup records, and FIFO group heads for `qhash` in bounded 256-key batches.
    pub fn purge_queue_records(&self, qhash: &[u8; 8]) -> SqsResult<()> {
        let mut keys: Vec<Vec<u8>> = Vec::with_capacity(256);

        self.visit_queue_messages(qhash, |m| {
            // Only the winner of the durable delete owns the slab release.
            // Concurrent cleanup can observe the same tombstone and snapshot.
            if matches!(m.payload, PayloadStorage::Slab(_)) {
                if let Some((current, raw)) = self.get_message_raw(qhash, m.cell, m.seq)? {
                    if !self.delete_message_if_eq(qhash, m.cell, m.seq, &raw)? {
                        return Err(SqsError::internal("message changed during purge"));
                    }
                    self.release_payload(&current.payload);
                }
            } else {
                keys.push(msg_key(qhash, m.cell, m.seq));
                if keys.len() >= 256 {
                    self.delete_keys_batch(&keys)?;
                    keys.clear();
                }
            }
            Ok(())
        })?;
        if !keys.is_empty() {
            self.delete_keys_batch(&keys)?;
            keys.clear();
        }

        self.visit_queue_dedups(qhash, |key, _| {
            keys.push(key.to_vec());
            if keys.len() >= 256 {
                self.delete_keys_batch(&keys)?;
                keys.clear();
            }
            Ok(())
        })?;
        if !keys.is_empty() {
            self.delete_keys_batch(&keys)?;
        }
        self.purge_group_heads(qhash)
    }
}
