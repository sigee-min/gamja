//! Table publications can own several references to identical content.
//! Each group has one issued operation id and a monotonically increasing
//! ordinal, even across savepoint rollback. Only the final guarded batch
//! can transfer its pins to the descriptors.
use super::*;
use contracts::{
    slab::acquisition::{TableAcquisitions, TableBatch},
    storage::decode_tkv1_ops,
};
use parking_lot::{Mutex, RwLock};
use std::sync::Arc;
#[derive(Default)]
pub(in crate::approval) struct TableRecovery {
    clean: RwLock<Option<AuthorityTerm>>,
    pub(super) issuer: Mutex<issuance::Issuer>,
}

struct Group {
    runtime: Arc<Runtime>,
    term: AuthorityTerm,
    operation: Option<contracts::slab::acquisition::Operation>,
    next: u32,
    refs: Vec<(Acquisition, ExtentPtr)>,
    retired: Vec<(Vec<u8>, Vec<u8>)>,
    submitted: bool,
}

impl Runtime {
    pub(in crate::approval) fn begin_table_acquisitions(
        self: Arc<Self>,
        term: AuthorityTerm,
    ) -> Result<Box<dyn TableAcquisitions>> {
        self.reconcile_table_acquisitions()?;
        Ok(Box::new(Group {
            runtime: self,
            term,
            operation: None,
            next: 0,
            refs: Vec::new(),
            retired: Vec::new(),
            submitted: false,
        }))
    }

    /// Release retries do not invalidate the current term’s issuance.
    pub fn reconcile_table_acquisitions(&self) -> Result<()> {
        let term = self.quorum().map_or(AuthorityTerm(0), |coord| coord.term());
        let recovery = &self.table_acquisitions;
        if *recovery.clean.read() == Some(term) {
            return Ok(());
        }
        let mut clean = recovery.clean.write();
        if *clean == Some(term) {
            return Ok(());
        }
        self.read_fence()?;
        self.recover_window(term)?;
        self.recover_table_releases(term)?;
        *clean = Some(term);
        Ok(())
    }
}

impl Group {
    fn reserve(&mut self, content: ContentId) -> Result<Acquisition> {
        if self.submitted {
            return Err(conflict());
        }
        let operation = match &self.operation {
            Some(id) => **id,
            None => **self.operation.insert(self.runtime.issue(self.term.0)?),
        };
        let ordinal = self.next;
        self.next = ordinal
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("table reference ordinal exhausted".into()))?;
        Ok(Acquisition {
            operation,
            ordinal,
            owner: Acquisition::table_owner(&operation),
            content,
        })
    }

    fn submit(
        &mut self,
        scope: u64,
        batch: TableBatch<'_>,
        deadline: Option<model::KvCommitDeadline>,
        imports: &[Box<dyn TableAcquisitions>],
    ) -> Result<Option<u64>> {
        let runtime = &self.runtime;
        let store = &runtime.pool().store;
        let sealed;
        let (encoded, allowed) = match batch {
            TableBatch::Owner(encoded) => (
                encoded,
                (|k| table_kv::is_allowed_tkv1_kv_key(k) || retirement::row_key(k))
                    as fn(&[u8]) -> bool,
            ),
            TableBatch::Manifest(decision) => {
                if !decision.publishing()
                    || decision.scope() != scope
                    || deadline.is_some()
                    || decision.epoch().term.unwrap_or(0) != self.term.0
                    || decision.epoch().shard != runtime.shard_id()
                {
                    return Err(conflict());
                }
                sealed = decision.encoded()?;
                (sealed.as_slice(), projection_key as fn(&[u8]) -> bool)
            }
        };
        let mut ops = decode_tkv1_ops(encoded, &table_kv::tkv1_limits_for_store(store), allowed)?;
        if ((!self.refs.is_empty() || imports.iter().any(|g| !g.references().is_empty()))
            && !ops.iter().any(|op| matches!(op, Op::Put(..))))
            || imports.iter().any(|g| g.term() != self.term)
        {
            return Err(conflict());
        }
        let digest = ChunkId::from_bytes(encoded);
        let mut updates = Vec::new();
        let mut window = None;
        for &(id, ptr) in self
            .refs
            .iter()
            .chain(imports.iter().flat_map(|g| g.references()))
        {
            if id.owner_shard() != runtime.shard_id()
                || id.owner != Acquisition::table_owner(&id.operation)
                || ptr.content_id != id.content
            {
                return Err(conflict());
            }
            runtime.check_stage(self.term, id, ptr, &mut window)?;
            updates.push((
                key(id),
                ptr,
                Receipt(id, State::Committed(ptr, digest)).encode()?,
            ));
        }
        let row_keys = retirement::row_intents(&ops, &updates, runtime)?;
        if let Some(ref guard) = window {
            ops.push(Op::AssertEq(FLOOR, guard));
        }
        for (k, _, new) in &updates {
            ops.extend([Op::AssertAbsent(k), Op::Put(k, new)]);
        }
        let intents = std::mem::take(&mut self.retired);
        for (k, v) in &intents {
            ops.push(Op::Put(k, v));
        }
        let payload = encode_tkv1_ops(ops, encoded.len())?.into();
        let result = if let Some(deadline) = deadline {
            let applied = table_kv::commit_before(
                runtime,
                scope,
                payload,
                deadline,
                self.term.0 == 0,
                Some(self.term),
            )?;
            if applied {
                store.generation().map(Some)
            } else {
                Ok(None)
            }
        } else {
            let batch = table_kv::ValidatedTableKvBatch::acquisition(store, payload, self.term)?;
            runtime.submit_kv_batch(scope, batch)
        }?;
        if result.is_some() {
            let mut keys = row_keys;
            keys.extend(intents.iter().map(|(key, _)| key.as_slice()));
            runtime.ack_table_releases(self.term, &keys).map_err(|e| {
                Error::outcome_unknown(format!("table release acknowledgement: {e}"))
            })?;
        }
        Ok(result)
    }
}

impl TableAcquisitions for Group {
    fn put(&mut self, raw: &[u8]) -> Result<ExtentPtr> {
        let id = self.reserve(ContentId::from_bytes(raw))?;
        let ptr = self.runtime.acquire(self.term.0, id, raw)?;
        self.refs.push((id, ptr));
        Ok(ptr)
    }
    fn pin(&mut self, ptr: ExtentPtr) -> Result<()> {
        ptr.validate()?;
        let id = self.reserve(ptr.content_id)?;
        self.runtime.pin(self.term.0, id, ptr)?;
        self.refs.push((id, ptr));
        Ok(())
    }
    fn references(&self) -> &[(Acquisition, ExtentPtr)] {
        &self.refs
    }
    fn term(&self) -> AuthorityTerm {
        self.term
    }
    fn truncate(&mut self, keep: usize) {
        self.refs.truncate(keep);
    }
    fn retire(&mut self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        for (token, ptr) in items {
            let ledger = [PREFIX, token].concat();
            let held = self
                .runtime
                .pool()
                .store
                .snapshot()?
                .get_with(&ledger, |v| Receipt::decode(&ledger, v))?;
            match held {
                Some(Receipt(id, State::Committed(p, _)))
                    if p == *ptr && id.owner_shard() == self.runtime.shard_id() =>
                {
                    self.retired.push(retirement::existing(token, *ptr)?)
                }
                None if self
                    .refs
                    .iter()
                    .any(|(id, p)| id.token() == *token && p == ptr) =>
                {
                    self.retired.push(retirement::existing(token, *ptr)?)
                }
                Some(Receipt(_, State::Retired(p, ..))) if p == *ptr => (),
                _ => return Err(conflict()),
            }
        }
        Ok(())
    }
    fn finish(&mut self) {
        self.submitted = true;
        self.operation.take();
        self.refs.clear();
    }
    fn publish(
        &mut self,
        scope: u64,
        batch: TableBatch<'_>,
        deadline: Option<model::KvCommitDeadline>,
        imports: &mut [Box<dyn TableAcquisitions>],
    ) -> Result<Option<u64>> {
        if std::mem::replace(&mut self.submitted, true) {
            return Err(conflict());
        }
        let generation = self.submit(scope, batch, deadline, imports);
        self.finish();
        for group in imports {
            group.finish();
        }
        if generation.is_err() {
            *self.runtime.table_acquisitions.clean.write() = None;
        }
        generation
    }
}
