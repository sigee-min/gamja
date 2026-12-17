//! A bounded durable delivery queue. Operation history is not a startup recovery work list.
use super::{MetadataStore, format::*};
use ::model::*;
use contracts::{DecisionOutbox, MAX_DECISION_BATCH, MAX_DECISION_OUTBOX};
use std::ops::Bound;
use volume::kv::{ReadTransaction, TableDefinition, WriteTransaction};
pub(crate) const OUTBOX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("decision_outbox");

pub(crate) fn verify_schema(tx: &ReadTransaction) -> Result<u64> {
    let system = tx.open_table(SYSTEM)?;
    match system.get("decision_outbox_version")?.map(|v| v.value()) {
        None => Err(Error::corruption("missing metadata decision outbox")),
        Some(1) => {
            let table = tx.open_table(OUTBOX)?;
            let len = table.len()?;
            if len > MAX_DECISION_OUTBOX as u64 {
                return Err(Error::corruption("decision outbox exceeds capacity"));
            }
            Ok(len)
        }
        Some(_) => Err(Error::corruption("unsupported decision outbox feature")),
    }
}
/// Stop new preparations before consuming a client stream while notification capacity is exhausted.
pub(crate) fn admit_upload(
    outbox_len: &std::sync::atomic::AtomicU64,
    tx: &WriteTransaction<'_>,
    request: &UploadRequest,
) -> Result<()> {
    let table = tx.open_table(OUTBOX)?;
    let key = operation_key(request.dataset_id, request.operation_id);
    if let Some(value) = table.get(key.as_slice())? {
        if value.value() != [1] {
            return Err(Error::corruption("invalid decision outbox marker"));
        }
        return Ok(());
    }
    let observed = table.len()?;
    outbox_len.store(observed, std::sync::atomic::Ordering::Release);
    if observed >= MAX_DECISION_OUTBOX as u64 {
        return Err(Error::ResourceExhausted(
            "terminal decision outbox is full".into(),
        ));
    }
    Ok(())
}
pub(crate) fn enqueue(
    outbox_len: &std::sync::atomic::AtomicU64,
    tx: &WriteTransaction<'_>,
    record: &OperationRecord,
) -> Result<()> {
    if matches!(record.outcome, Outcome::Pending) {
        return Err(Error::corruption("cannot enqueue pending decision"));
    }
    let mut table = tx.open_table(OUTBOX)?;
    let key = operation_key(record.request.dataset_id, record.request.operation_id);
    if let Some(value) = table.get(key.as_slice())? {
        if value.value() != [1] {
            return Err(Error::corruption("invalid decision outbox marker"));
        }
        return Ok(());
    }
    let observed = table.len()?;
    if observed >= MAX_DECISION_OUTBOX as u64 {
        outbox_len.store(observed, std::sync::atomic::Ordering::Release);
        return Err(Error::ResourceExhausted(
            "terminal decision outbox is full".into(),
        ));
    }
    table.insert(key.as_slice(), &[1][..])?;
    outbox_len.store(
        observed.saturating_add(1),
        std::sync::atomic::Ordering::Release,
    );
    Ok(())
}
impl DecisionOutbox for MetadataStore {
    fn scan_outbox(
        &self,
        after: Option<OperationCursor>,
        limit: usize,
    ) -> Result<Vec<OperationDecision>> {
        if limit == 0 || limit > MAX_DECISION_BATCH {
            return Err(Error::InvalidArgument(
                "outbox batch must contain 1..=128 entries".into(),
            ));
        }
        let tx = self.database.begin_read()?;
        let queue = tx.open_table(OUTBOX)?;
        if queue.len()? > MAX_DECISION_OUTBOX as u64 {
            return Err(Error::corruption("decision outbox exceeds capacity"));
        }
        let operations = tx.open_table(OPERATIONS)?;
        let after = after.map(|(d, o)| operation_key(d, o));
        let lower = after
            .as_ref()
            .map_or(Bound::Unbounded, |key| Bound::Excluded(key.as_slice()));
        let mut result = Vec::with_capacity(limit);
        for row in queue.range::<&[u8]>((lower, Bound::Unbounded))?.take(limit) {
            let (key, value) = row?;
            if value.value() != [1] {
                return Err(Error::corruption("invalid decision outbox marker"));
            }
            let (dataset, operation) = decode_operation_key(key.value())?;
            let value = operations
                .get(key.value())?
                .ok_or_else(|| Error::corruption("outbox decision missing operation"))?;
            let record = decode_operation(value.value(), dataset, operation)?;
            if matches!(record.outcome, Outcome::Pending) {
                return Err(Error::corruption("outbox points to pending operation"));
            }
            result.push(record.decision()?);
        }
        Ok(result)
    }
    fn acknowledge(&self, decision: &OperationDecision) -> Result<()> {
        let (dataset, operation) = match decision {
            OperationDecision::Pending(_) => {
                return Err(Error::InvalidArgument(
                    "pending decision cannot be acknowledged".into(),
                ));
            }
            OperationDecision::Aborted(request) => (request.dataset_id, request.operation_id),
            OperationDecision::Committed(object) => {
                (object.dataset_id, object.receipt.operation_id)
            }
        };
        let key = operation_key(dataset, operation);
        let tx = self.database.begin_write()?;
        {
            let operations = tx.open_table(OPERATIONS)?;
            let value = operations.get(key.as_slice())?.ok_or(Error::NotFound)?;
            let record = decode_operation(value.value(), dataset, operation)?;
            if record.decision()? != *decision {
                return Err(Error::conflict("outbox acknowledgement decision mismatch"));
            }
        }
        {
            let mut queue = tx.open_table(OUTBOX)?;
            let Some(value) = queue.get(key.as_slice())? else {
                return Ok(());
            };
            if value.value() != [1] {
                return Err(Error::corruption("invalid decision outbox marker"));
            }
            drop(value);
            queue.remove(key.as_slice())?;
            let next_len = queue.len()?;
            self.outbox_len
                .store(next_len, std::sync::atomic::Ordering::Release);
        }
        tx.commit()
    }
}

/// Receipt pointers in queued committed notifications are replay-only roots. Aborted requests
/// contain no receipt; their not-yet-finalized native manifests are handled by the Blob collector.
pub fn visit_snapshot_outbox_receipts(
    tx: &volume::kv::ReadTransaction,
    emit: &mut dyn FnMut(PreparedReceipt) -> Result<()>,
) -> Result<()> {
    let version = tx
        .open_table(SYSTEM)?
        .get("decision_outbox_version")?
        .map(|v| v.value());
    if version != Some(1) {
        return Err(Error::corruption(
            "unsupported or missing decision outbox feature",
        ));
    }
    let queue = tx.open_table(OUTBOX)?;
    if queue.len()? > MAX_DECISION_OUTBOX as u64 {
        return Err(Error::corruption("decision outbox exceeds capacity"));
    }
    let operations = tx.open_table(OPERATIONS)?;
    let mut count = 0u64;
    for row in queue.iter()? {
        let (key, value) = row?;
        if value.value() != [1] {
            return Err(Error::corruption("invalid decision outbox marker"));
        }
        let (dataset, operation) = decode_operation_key(key.value())?;
        let value = operations
            .get(key.value())?
            .ok_or_else(|| Error::corruption("outbox points to missing operation"))?;
        let record = decode_operation(value.value(), dataset, operation)?;
        match record.outcome {
            Outcome::Pending => {
                return Err(Error::corruption("outbox points to pending operation"));
            }
            Outcome::Aborted => {}
            Outcome::Committed { receipt, .. } => emit(receipt)?,
        }
        count = count
            .checked_add(1)
            .ok_or_else(|| Error::corruption("outbox count overflow"))?;
    }
    if count != queue.len()? {
        return Err(Error::corruption("decision outbox count mismatch"));
    }
    Ok(())
}
