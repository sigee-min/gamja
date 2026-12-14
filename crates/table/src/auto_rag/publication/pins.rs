//! Each ordinal has a durable reservation before pinning. The transaction
//! installing the pointer also marks its reservation as published. Only a
//! fenced operation may drain unmarked reservations.
use super::*;
use contracts::{
    auto_rag::{publication_pin_prefix, publication_release_suffix},
    slab::{
        ContentId, ExtentPtr,
        release_intent::{build_release_intent_entry, decode_release_intent_items},
    },
    storage::{KvBatchOp, KvCommitStatus, encode_tkv1_ops},
};

fn prefix(table: TableId, operation: TargetRevision) -> Vec<u8> {
    publication_pin_prefix(table.0, &operation.0)
}

pub(crate) struct Journal {
    engine: TableEngine,
    table: TableId,
    operation: TargetRevision,
    guard: Vec<u8>,
    ordinal: u32,
}

fn local_token(table: TableId, operation: TargetRevision, ordinal: u32) -> [u8; 32] {
    digest(&[prefix(table, operation).as_slice(), &ordinal.to_be_bytes()].concat())
}

#[cfg(test)]
type PinPause = Box<dyn FnOnce([u8; 32], &[u8])>;

#[cfg(test)]
thread_local! {
    pub(crate) static BEFORE_LOCAL_PIN: std::cell::Cell<Option<PinPause>> = const { std::cell::Cell::new(None) };
}

impl Journal {
    pub(super) fn new(
        engine: &TableEngine,
        table: TableId,
        operation: TargetRevision,
        guard: &[u8],
    ) -> Self {
        Self {
            engine: engine.clone(),
            table,
            operation,
            guard: guard.to_vec(),
            ordinal: 0,
        }
    }

    pub(crate) fn acquire(&mut self, tx: &mut TableWriteTx, raw: &[u8]) -> Result<ExtentPtr> {
        let ordinal = self.ordinal;
        self.ordinal = ordinal
            .checked_add(1)
            .ok_or_else(|| Error::conflict("publication pin overflow"))?;
        let key = [
            prefix(self.table, self.operation).as_slice(),
            &ordinal.to_be_bytes(),
        ]
        .concat();
        let content = ContentId::from_bytes(raw);
        let mut pending = content.0.to_vec();
        pending.push(0);
        let expected = tx.get(&self.guard)?;
        let guard = match &expected {
            Some(value) => KvBatchOp::AssertEq(&self.guard, value),
            None => KvBatchOp::AssertAbsent(&self.guard),
        };
        let encoded = encode_tkv1_ops(
            [
                guard,
                KvBatchOp::AssertAbsent(&key),
                KvBatchOp::Put(&key, &pending),
            ],
            256,
        )?;
        let applied = match self
            .engine
            .bridge
            .commit_conditional(self.table, &encoded, None)?
        {
            KvCommitStatus::Committed => true,
            KvCommitStatus::ConditionFailed => false,
            KvCommitStatus::Unbridged => {
                let guard = match &expected {
                    Some(value) => volume::KvGuard::Equal(&self.guard, value),
                    None => volume::KvGuard::Absent(&self.guard),
                };
                self.engine.store().commit_kv_ops_checked(
                    &[guard, volume::KvGuard::Absent(&key)],
                    &[volume::KvOp::Put(&key, &pending)],
                    self.engine.write_timeout,
                )?
            }
        };
        if !applied {
            return Err(Error::conflict("stale Auto-RAG acquisition"));
        }
        let token = local_token(self.table, self.operation, ordinal);
        #[cfg(test)]
        if let Some(pause) = BEFORE_LOCAL_PIN.take() {
            pause(token, raw);
        }
        let ptr = self.engine.slab_port().acquire_local(token, raw)?;
        if ptr.content_id != content {
            return Err(Error::corruption("Auto-RAG acquisition mismatch"));
        }
        tx.put_auto_rag_kv(&key, content.0.to_vec())?;
        Ok(ptr)
    }
}

pub(super) fn retire(
    tx: &mut TableWriteTx,
    table: TableId,
    operation: TargetRevision,
) -> Result<()> {
    let releases = tx.take_local_releases()?;
    for chunk in releases.chunks(128) {
        let scope = prefix(table, operation);
        if let Some((suffix, value)) = build_release_intent_entry(b"auto-rag", &scope, chunk)? {
            tx.put_auto_rag_kv(&[scope.as_slice(), &suffix].concat(), value)?;
        }
    }
    Ok(())
}

impl TableEngine {
    pub(crate) fn settle_object_pins(
        &self,
        table: TableId,
        operation: TargetRevision,
    ) -> Result<()> {
        let scope = prefix(table, operation);
        self.bridge.read_fence(table, None)?;
        loop {
            let page = self.store().snapshot()?.scan_prefix(&scope, None, 32)?;
            if page.entries.is_empty() {
                return Ok(());
            }
            // Only immutable operation-specific releases can be acknowledged
            // unconditionally. Keep their deletes separate from receipt CASes
            // so replay can release before applying the acknowledgement.
            let retiring = publication_release_suffix(&page.entries[0].0).is_some();
            self.commit_auto_rag_tx(|tx| {
                for (key, value) in &page.entries {
                    let intent = publication_release_suffix(key);
                    if intent.is_some() != retiring || !tx.value_equals(key, value)? {
                        continue;
                    }
                    if let Some(intent) = intent {
                        self.slab_port()
                            .release_idempotent_batch(&decode_release_intent_items(
                                intent, value,
                            )?)?;
                    } else {
                        tx.guard_key(key, None)?;
                        let suffix = &key[scope.len()..];
                        let ordinal = model::binary::read_u32_be(suffix)?;
                        let (content, flags) = value
                            .split_first_chunk::<32>()
                            .ok_or_else(|| Error::corruption("short publication pin"))?;
                        let published = match flags {
                            [] => true,
                            [0] => false,
                            _ => return Err(Error::corruption("invalid publication pin")),
                        };
                        let token = local_token(table, operation, ordinal);
                        if !published
                            && let Some(ptr) = self.slab_port().fence_local_acquisition(&token)?
                        {
                            if ptr.content_id != ContentId(*content) {
                                return Err(Error::corruption(
                                    "Auto-RAG local acquisition mismatch",
                                ));
                            }
                            self.slab_port().release_idempotent_batch(&[(token, ptr)])?;
                        }
                    }
                    tx.delete_auto_rag_kv(key)?;
                }
                Ok(())
            })?;
        }
    }
}
