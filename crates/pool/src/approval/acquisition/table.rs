//! Table publications can own several references to identical content.
//! Each group has a random operation id and a monotonically increasing
//! ordinal, even across savepoint rollback. Only the final guarded batch
//! can transfer its pins to the descriptors.
use super::*;
use contracts::{
    slab::acquisition::{TableAcquisitions, TableBatch},
    storage::decode_tkv1_ops,
};
use parking_lot::{Mutex, RwLock};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Default)]
pub(in crate::approval) struct TableRecovery {
    clean: RwLock<Option<AuthorityTerm>>,
    active: Mutex<BTreeMap<[u8; 32], AuthorityTerm>>,
}

struct Group {
    runtime: Arc<Runtime>,
    term: AuthorityTerm,
    operation: [u8; 32],
    next: u32,
    refs: Vec<(Acquisition, ExtentPtr)>,
    unresolved: bool,
    retired: Vec<(Vec<u8>, Vec<u8>)>,
    submitted: bool,
}

impl Runtime {
    pub(in crate::approval) fn begin_table_acquisitions(
        self: Arc<Self>,
        term: AuthorityTerm,
    ) -> Result<Box<dyn TableAcquisitions>> {
        self.reconcile_table_acquisitions()?;
        let mut nonce = [0; 28];
        getrandom::fill(&mut nonce).map_err(Error::backend)?;
        let operation = Acquisition::operation_id(self.shard_id(), nonce);
        self.table_acquisitions
            .active
            .lock()
            .insert(operation, term);
        Ok(Box::new(Group {
            runtime: self,
            term,
            operation,
            next: 0,
            refs: Vec::new(),
            unresolved: false,
            retired: Vec::new(),
            submitted: false,
        }))
    }

    /// On first write after reopen or promotion, and after interrupted
    /// staging, resolve orphaned groups. Cancellation uses the same receipt
    /// CAS as publication, so a delayed approval cannot resurrect a loser.
    pub(in crate::approval) fn reconcile_table_acquisitions(&self) -> Result<()> {
        let Some(coord) = self.quorum().filter(|q| q.quorum_size() >= 2) else {
            return Ok(());
        };
        let term = coord.term();
        let recovery = &self.table_acquisitions;
        if *recovery.clean.read() == Some(term) {
            return Ok(());
        }
        let mut clean = recovery.clean.write();
        if *clean == Some(term) {
            return Ok(());
        }
        self.read_fence()?;
        let store = &self.pool().store;
        let mut pages =
            crate::PageCursorIter::from_fetcher(PREFIX, 128, |after: Option<&[u8]>, limit| {
                store.scan_prefix(PREFIX, after, limit)
            });
        while let Some(page) = pages.next_page()? {
            for (k, v) in &page.entries {
                let Receipt(id, state) = Receipt::decode(k, v)?;
                if !matches!(state, State::Prepared | State::Acquired(_))
                    || id.owner != Acquisition::table_owner(&id.operation)
                    || recovery.active.lock().get(&id.operation) == Some(&term)
                {
                    continue;
                }
                if let Err(err) = self.abandon_acquisition(term, id)
                    && !matches!(
                        self.acquisition_state(term, id)?,
                        Some(State::Committed(..) | State::Abandoned(_))
                    )
                {
                    return Err(err);
                }
            }
        }
        self.recover_table_releases(term)?;
        *clean = Some(term);
        Ok(())
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        let recovery = &self.runtime.table_acquisitions;
        recovery.active.lock().remove(&self.operation);
        // Only invalidate the in-memory scan shortcut. No release, RPC or
        // decision on Drop. A fresh runtime always starts with a cold cache.
        if self.unresolved || !self.refs.is_empty() {
            *recovery.clean.write() = None;
        }
    }
}

impl Group {
    fn reserve(&mut self, content: ContentId) -> Result<Acquisition> {
        if self.submitted {
            return Err(conflict());
        }
        let ordinal = self.next;
        self.next = ordinal
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("table reference ordinal exhausted".into()))?;
        Ok(Acquisition {
            operation: self.operation,
            ordinal,
            owner: Acquisition::table_owner(&self.operation),
            content,
        })
    }

    fn submit(
        &mut self,
        scope: u64,
        batch: TableBatch<'_>,
        deadline: Option<model::KvCommitDeadline>,
        releases: &[ExtentPtr],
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
                    || decision.epoch().term != Some(self.term.0)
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
            updates.push((
                key(id),
                Receipt(id, State::Acquired(ptr)).encode()?,
                Receipt(id, State::Committed(ptr, digest)).encode()?,
            ));
        }
        let row_keys = retirement::row_intents(&ops, &updates, runtime)?;
        for (k, old, new) in &updates {
            ops.extend([Op::AssertEq(k, old), Op::Put(k, new)]);
        }
        let mut intents = std::mem::take(&mut self.retired);
        intents.extend(retirement::intent(&self.operation, releases)?);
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
                false,
                Some(self.term),
                &mut volume::CommitGuards::new(),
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
        let ptr = self
            .runtime
            .acquire_slab(self.term, id, raw)
            .inspect_err(|_| self.unresolved = true)?;
        self.refs.push((id, ptr));
        Ok(ptr)
    }
    fn pin(&mut self, ptr: ExtentPtr) -> Result<()> {
        ptr.validate()?;
        let id = self.reserve(ptr.content_id)?;
        let runtime = &self.runtime;
        let result = (|| {
            if runtime.prepare_acquisition(self.term, id)? != State::Prepared {
                return Err(conflict());
            }
            // Discover the remote stripe and validate its bytes before the
            // approval projector installs the imported pointer in MetaWal.
            runtime.fence_acquisition(self.term, id)?.get(&ptr)?;
            if runtime.transition(
                self.term,
                id,
                Some(State::Prepared),
                State::Acquired(ptr),
                &[],
            )? != State::Acquired(ptr)
            {
                return Err(conflict());
            }
            Ok(())
        })();
        result.inspect_err(|_| self.unresolved = true)?;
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
        self.unresolved |= keep < self.refs.len();
        self.refs.truncate(keep);
    }
    fn retire(&mut self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        for (token, ptr) in items {
            self.retired.push(retirement::existing(token, *ptr)?);
        }
        Ok(())
    }
    fn retire_intent(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.retired.push(retirement::persisted(key, value)?);
        Ok(())
    }
    fn mark_published(&mut self) {
        self.submitted = true;
        self.refs.clear();
    }
    fn publish(
        &mut self,
        scope: u64,
        batch: TableBatch<'_>,
        deadline: Option<model::KvCommitDeadline>,
        releases: &[ExtentPtr],
        imports: &mut [Box<dyn TableAcquisitions>],
    ) -> Result<Option<u64>> {
        if std::mem::replace(&mut self.submitted, true) {
            return Err(conflict());
        }
        let generation = self
            .submit(scope, batch, deadline, releases, imports)
            .inspect_err(|_| self.unresolved = true)?;
        // A retained deadline may describe an earlier winning group.
        // Its retry pins must still be settled by guarded cancellation.
        if generation.is_some() && deadline.is_none() {
            self.mark_published();
            for group in imports {
                group.mark_published();
            }
        }
        Ok(generation)
    }
}
