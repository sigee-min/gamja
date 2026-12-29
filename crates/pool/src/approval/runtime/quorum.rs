use super::{Action, QuorumMode, Runtime};
use crate::{
    approval::{Footprint, Resource, table_kv},
    backup::worm::retention_change,
};
use bytes::Bytes;
use model::{Error, Result};
use std::sync::{Arc, atomic::Ordering};

impl Runtime {
    pub fn operator_fenced(&self) -> bool {
        self.operator.get().is_some()
    }

    pub(crate) fn fence_reason(&self) -> Option<String> {
        self.operator.get().cloned()
    }

    pub(crate) fn fence_lane(&self, reason: &str) -> bool {
        let _exclusive = self.decisions.write();
        if self.operator.set(reason.to_owned()).is_err() {
            return false;
        }
        if let Some(coord) = self.quorum() {
            coord.step_down(coord.term());
        }
        true
    }

    // Hold through local publication or proposal. Follower replay does not propose.
    pub(crate) fn decision_permit(&self) -> Result<impl Drop + '_> {
        let permit = self.decisions.read();
        self.require_open()?;
        Ok(permit)
    }

    pub(super) fn require_open(&self) -> Result<()> {
        if let Some(reason) = self.operator.get() {
            return Err(Error::Conflict(reason.clone().into()));
        }
        Ok(())
    }

    pub(super) fn quorum_mode(&self) -> Result<QuorumMode> {
        if self.fenced.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown(
                "approval runtime is fenced; reopen".into(),
            ));
        }
        self.quorum
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| self.fence_poisoned("approval runtime quorum lock poisoned"))
    }

    /// Place this runtime in Tier 1 Follower mode so local client mutations fail closed
    /// while replicated batches from the Primary are still appended and committed.
    ///
    /// Every role change is a WORM retention change (see `backup::worm::fence`): retention
    /// records replicated while this runtime follows must invalidate lock views read before it.
    pub fn set_follower_mode(&self) {
        let _retention = retention_change();
        let Ok(mut guard) = self.quorum.write() else {
            self.fenced.store(true, Ordering::Release);
            return;
        };
        *guard = QuorumMode::Follower;
    }

    /// Atomically demote an active Primary runtime to Follower mode, returning the detached
    /// [`replication::QuorumCoordinator`] if one was attached.
    pub fn demote_to_follower(&self) -> Option<Arc<replication::QuorumCoordinator>> {
        let _retention = retention_change();
        let Ok(mut guard) = self.quorum.write() else {
            self.fenced.store(true, Ordering::Release);
            return None;
        };
        match std::mem::replace(&mut *guard, QuorumMode::Follower) {
            QuorumMode::Primary(old) => Some(old),
            QuorumMode::Standalone | QuorumMode::Follower => None,
        }
    }

    fn install_quorum(
        &self,
        coordinator: Arc<replication::QuorumCoordinator>,
        allow_replace: bool,
    ) -> Result<Option<Arc<replication::QuorumCoordinator>>> {
        self.require_healthy()?;
        self.bound.shared.executor.require_leadable()?;
        // The campaign has confirmed every lane. Reconcile the shared CAS once,
        // before taking the frontier or the quorum lock used by live traffic.
        if self.shard_id() == 0
            && let Some(fabric) = self.pool().blob.fabric()
        {
            fabric.restore_body_counts()?;
        }
        let _retention = retention_change();
        // A writer admitted before demotion must finish or fail as a
        // follower before it could submit under a new primary term.
        let pins = branch::pin_cache_for_store(self.bound.pool.store.id());
        let _frontier = pins.exclusive_frontier();
        let _permit = self.decision_permit()?;
        let mut guard = self
            .quorum
            .write()
            .map_err(|_| self.fence_poisoned("approval runtime quorum lock poisoned"))?;
        if !allow_replace && matches!(*guard, QuorumMode::Primary(_)) {
            return Err(Error::Conflict(
                "Tier 1 quorum coordinator is already attached".into(),
            ));
        }
        self.bound.pool.metadata.reconcile_s3_event_sequence()?;
        Ok(
            match std::mem::replace(&mut *guard, QuorumMode::Primary(coordinator)) {
                QuorumMode::Primary(old) => Some(old),
                QuorumMode::Standalone | QuorumMode::Follower => None,
            },
        )
    }

    /// Attach a Tier 1 Primary [`replication::QuorumCoordinator`] to this live runtime.
    pub fn attach_quorum(&self, coordinator: Arc<replication::QuorumCoordinator>) -> Result<()> {
        self.install_quorum(coordinator, false).map(|_| ())
    }

    /// Atomically install or hot-swap the active Tier 1 Primary [`replication::QuorumCoordinator`]
    /// during live promotion/failover, returning any previously attached coordinator for cleanup.
    pub fn replace_quorum(
        &self,
        coordinator: Arc<replication::QuorumCoordinator>,
    ) -> Result<Option<Arc<replication::QuorumCoordinator>>> {
        self.install_quorum(coordinator, true)
    }

    /// Builder-style variant of [`Self::attach_quorum`].
    pub fn with_quorum(
        self: Arc<Self>,
        coordinator: Arc<replication::QuorumCoordinator>,
    ) -> Result<Arc<Self>> {
        self.attach_quorum(coordinator)?;
        Ok(self)
    }

    /// Return the attached Tier 1 Primary coordinator, or `None` in standalone / follower mode.
    pub fn quorum(&self) -> Option<Arc<replication::QuorumCoordinator>> {
        match self.quorum_mode() {
            Ok(QuorumMode::Primary(coord)) => Some(coord),
            Ok(QuorumMode::Standalone | QuorumMode::Follower) | Err(_) => None,
        }
    }

    /// Whether this runtime is currently fenced as a Tier 1 Follower.
    pub fn is_follower(&self) -> bool {
        matches!(self.quorum_mode(), Ok(QuorumMode::Follower))
    }

    /// Verify this runtime is healthy and holds write authority (Standalone or active Primary).
    pub fn require_writable(&self) -> Result<()> {
        self.require_open()?;
        self.require_healthy()?;
        match self.quorum_mode()? {
            QuorumMode::Standalone => Ok(()),
            QuorumMode::Follower => Err(Error::Conflict(
                "Tier 1 replica is a Follower; writes must route to the active Primary".into(),
            )),
            QuorumMode::Primary(coord) => {
                let _ = coord.begin_batch()?;
                Ok(())
            }
        }
    }

    /// Confirm linearizable Primary authority with Tier 1 quorum at the current committed order.
    /// Zero overhead (`Ok(())`) when quorum replication is not attached.
    pub fn read_fence(&self) -> Result<()> {
        self.require_healthy()?;
        if let QuorumMode::Primary(coord) = self.quorum_mode()? {
            let dedicated_shard_quorum =
                coord.repl_state().store().id() == self.bound.pool.store.id();
            let order = if self.shard_id() == 0 || dedicated_shard_quorum {
                self.last_order()
            } else {
                coord.committed_order()
            };
            coord.read_fence(order)?;
        }
        Ok(())
    }

    /// Atomically commit a `TKV1` raw-KV mutation batch.
    pub fn commit_table_kv_batch(&self, table_id: u64, encoded_ops: Bytes) -> Result<()> {
        let _ = self.commit_table_kv_batch_conditional(table_id, encoded_ops)?;
        Ok(())
    }

    /// Atomically commit a conditional `TKV1` raw-KV batch, evaluating any `AssertAbsent` /
    /// `AssertEq` preconditions at exact quorum commit order (or `Store` epoch order in
    /// `QuorumMode::Standalone`).
    ///
    /// Returns `Ok(true)` when all preconditions held and mutations were applied, or `Ok(false)`
    /// when a precondition failed at commit order (zero mutations applied on Primary and Followers).
    pub fn commit_table_kv_batch_conditional(
        &self,
        table_id: u64,
        encoded_ops: Bytes,
    ) -> Result<bool> {
        self.project_guarded_batch(table_id, encoded_ops, None)
            .map(|generation| generation.is_some())
    }

    pub(crate) fn project_guarded_batch(
        &self,
        table_id: u64,
        encoded_ops: Bytes,
        cut_guard: Option<contracts::branch_stack::StackCutProof>,
    ) -> Result<Option<u64>> {
        self.require_writable()?;
        let store = &self.bound.pool.store;
        if matches!(self.quorum_mode()?, QuorumMode::Standalone) {
            if cut_guard.is_some() {
                return Err(Error::Conflict("stack cut lost quorum authority".into()));
            }
            let _permit = self.decision_permit()?;
            return table_kv::apply_tkv1_with_generation(store, &encoded_ops);
        }
        let mut batch = table_kv::ValidatedTableKvBatch::new(store, encoded_ops)?;
        batch.cut_guard = cut_guard;
        self.submit_kv_batch(table_id, batch)
    }

    pub(in crate::approval) fn submit_kv_batch(
        &self,
        table_id: u64,
        batch: table_kv::ValidatedTableKvBatch,
    ) -> Result<Option<u64>> {
        if batch.is_empty() {
            return self.bound.pool.store.generation().map(Some);
        }
        let applied = Arc::new(std::sync::OnceLock::new());
        let footprint = Footprint::Single([volume::journal::approval::Access {
            resource: Resource::TableKv(table_id),
            start: 0,
            end: 1,
            write: true,
        }]);
        self.admit(footprint, None, batch.payload_len())?
            .submit(
                Action::TableKvBatch(table_id, batch, Arc::clone(&applied)),
                0,
            )?
            .blocking_wait()?;
        applied
            .get()
            .copied()
            .ok_or_else(|| Error::OutcomeUnknown("missing KV projection receipt".into()))
    }
}

impl contracts::storage::KvDurabilityPort for Runtime {
    fn table_acquisitions(
        self: Arc<Self>,
    ) -> Result<Option<Box<dyn contracts::slab::acquisition::TableAcquisitions>>> {
        self.require_writable()?;
        match self.quorum_mode()? {
            QuorumMode::Primary(coord) => self.begin_table_acquisitions(coord.term()).map(Some),
            QuorumMode::Follower => {
                Err(Error::Conflict("follower cannot stage table writes".into()))
            }
            QuorumMode::Standalone if self.pool().blob.fabric().is_some() => self
                .begin_table_acquisitions(contracts::replication::AuthorityTerm(0))
                .map(Some),
            _ => Ok(None),
        }
    }

    fn acquisitions(&self) -> Option<&dyn contracts::slab::acquisition::AcquisitionPort> {
        Some(self)
    }

    fn acquisition_epoch(&self) -> Result<contracts::slab::publication::Epoch> {
        self.require_writable()?;
        self.read_fence()?;
        let term = match self.quorum_mode()? {
            QuorumMode::Standalone => None,
            QuorumMode::Primary(coord)
                if !coord.is_stepped_down() && coord.term() == coord.current_term() =>
            {
                Some(coord.term().0)
            }
            _ => return Err(Error::Conflict("missing slab writer authority".into())),
        };
        Ok(contracts::slab::publication::Epoch {
            shard: self.shard_id(),
            term,
        })
    }

    fn approve_acquisition(
        &self,
        decision: &contracts::slab::publication::Decision<'_>,
    ) -> Result<u64> {
        let epoch = self.acquisition_epoch()?;
        if epoch != decision.epoch() {
            return Err(Error::Conflict("stale acquisition epoch".into()));
        }
        let term = epoch.term.unwrap_or(0);
        let batch = table_kv::ValidatedTableKvBatch::acquisition(
            &self.pool().store,
            decision.encoded()?.into(),
            contracts::replication::AuthorityTerm(term),
        )?;
        self.submit_kv_batch(decision.scope(), batch)?
            .ok_or_else(|| Error::Conflict("slab receipt condition failed".into()))
    }

    fn tkv1_transfer_limit(&self) -> Option<usize> {
        Some(
            crate::approval::table_kv::tkv1_limits_for_store(&self.bound.pool.store)
                .max_transfer_bytes,
        )
    }

    fn read_fence(&self, _scope_id: u64, _key_hint: Option<&[u8]>) -> Result<()> {
        if self.is_follower() {
            return Err(Error::Conflict(
                "Tier 1 replica is a Follower; reads must route to the active Primary".into(),
            ));
        }
        Runtime::read_fence(self)
    }

    fn before_write(&self, _scope_id: u64) -> Result<()> {
        self.require_writable()?;
        self.reconcile_table_acquisitions()
    }

    fn commit_kv_ops(&self, scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
        self.commit_table_kv_batch(scope_id, Bytes::copy_from_slice(encoded_ops))?;
        Ok(true)
    }

    fn commit_kv_ops_with_generation(
        &self,
        scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<Option<u64>> {
        let generation = self
            .project_guarded_batch(scope_id, Bytes::copy_from_slice(encoded_ops), None)?
            .ok_or_else(|| Error::Conflict("KV projection precondition failed".into()))?;
        Ok(Some(generation))
    }

    fn commit_conditional_before(
        &self,
        scope_id: u64,
        encoded_ops: &[u8],
        deadline: model::KvCommitDeadline,
    ) -> Result<contracts::storage::KvCommitStatus> {
        self.require_writable()?;
        let standalone = matches!(self.quorum_mode()?, QuorumMode::Standalone);
        kv_commit_status(table_kv::commit_before(
            self,
            scope_id,
            Bytes::copy_from_slice(encoded_ops),
            deadline,
            standalone,
            None,
        )?)
    }

    fn commit_conditional_kv_ops(
        &self,
        scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<contracts::storage::KvCommitStatus> {
        kv_commit_status(
            self.commit_table_kv_batch_conditional(scope_id, Bytes::copy_from_slice(encoded_ops))?,
        )
    }
}

fn kv_commit_status(applied: bool) -> Result<contracts::storage::KvCommitStatus> {
    Ok(if applied {
        contracts::storage::KvCommitStatus::Committed
    } else {
        contracts::storage::KvCommitStatus::ConditionFailed
    })
}

impl Runtime {
    /// Restore acquired and committed pins from the checkpoint. Closed
    /// receipts settle retries without recreating a pin on the newcomer.
    fn restore_receipts(&self) -> Result<()> {
        let pool = &self.bound.pool;
        let fabric = pool
            .blob
            .fabric()
            .ok_or_else(|| Error::corruption("missing approval slab fabric"))?;
        // The checkpoint also carries the move rows, and the first lane
        // installs them before any lane pins or proves a body.
        fabric.load_forwards()?;
        fabric.reset_receipt_index(self.shard_id());
        self.index_receipts(true)?;
        crate::approval::acquisition::reconcile(&pool.store, fabric)
    }

    /// Build the same queues on every member before applying new decisions.
    /// A takeover then already has the predecessor's unfinished sweep.
    pub(super) fn index_receipts(&self, restore: bool) -> Result<()> {
        use contracts::slab::acquisition::{AcquisitionState as State, PREFIX, Receipt};
        let pool = self.pool();
        let Some(fabric) = pool.blob.fabric() else {
            return Ok(());
        };
        crate::scan_prefix_paged(&pool.store.snapshot()?, PREFIX).visit(|k, v| {
            let Receipt(id, state) = Receipt::decode(k, v)?;
            fabric.observe_receipt(
                id.token(),
                matches!(state, State::Retired(..) | State::Abandoned(_)),
            );
            if restore && let State::Acquired(ptr) | State::Committed(ptr, _) = state {
                fabric.apply_acquisition(id.token(), ptr)?;
            }
            Ok(())
        })
    }

    /// A proof by this device as the member `under` names for its store. A
    /// replaced or reformatted disk is another store and names no member.
    fn member_proof(
        &self,
        under: &contracts::replication::Configuration,
    ) -> Result<replication::MemberProof<'_>> {
        let pool = &self.bound.pool;
        let store = pool.store.block_container().store_id();
        let own = [&under.voters, &under.joint, &under.learners]
            .into_iter()
            .flatten()
            .find_map(|(replica, held)| (*held == store).then_some(*replica))
            .ok_or_else(|| Error::conflict("this store is not a configured member"))?;
        // A successor takes over the disks that resolve to it; the others are
        // proven by the member they resolve to.
        let local = under
            .disks
            .get(&own)
            .ok_or_else(|| Error::corruption("member without disks"))?;
        let (replaced, moved): (
            std::collections::BTreeMap<_, _>,
            std::collections::BTreeMap<_, _>,
        ) = under
            .successors()?
            .into_iter()
            .partition(|(_, holder)| local.contains_key(holder));
        let others = under
            .disks
            .iter()
            .filter(|(id, _)| **id != own)
            .flat_map(|(_, disks)| disks.keys().copied())
            .chain(moved.into_keys())
            .collect();
        pool.blob
            .fabric()
            .ok_or_else(|| Error::corruption("missing approval slab fabric"))?
            .name_disks(&under.disks)
            .member_proof(replaced, others)
    }
}

impl replication::ApprovalApplyPort for Runtime {
    fn checkpoint_view(
        &self,
        cursor: contracts::replication::LogCursor,
    ) -> Result<volume::Snapshot> {
        self.settle_all_pending_objects()?;
        self.bound
            .shared
            .executor
            .checkpoint_view(cursor.order, cursor.term.get())
    }
    fn install_checkpoint(
        &self,
        cursor: contracts::replication::LogCursor,
        rows: &mut replication::CheckpointRows,
    ) -> Result<()> {
        self.bound.shared.executor.install_checkpoint(
            cursor.order,
            cursor.term.get(),
            replication::CheckpointRows::local,
            || rows.next_row(),
        )?;
        self.membership_changed()
    }

    fn restore_checkpoint(&self) -> Result<()> {
        self.restore_receipts()
            .inspect_err(|_| self.fenced.store(true, Ordering::Release))
    }

    fn verify_bodies(
        &self,
        under: &contracts::replication::Configuration,
        entries: &[contracts::replication::ReplicatedEntry],
    ) -> Result<replication::BodyProof<'_>> {
        let store = &self.bound.pool.store;
        let mut proof = self.member_proof(under)?;
        for entry in entries {
            let mutation = volume::journal::approval::Decision::descriptor_bytes(&entry.mutation)?;
            let payload = &entry.payload;
            let bodies = if mutation.starts_with(contracts::table::TKV1_MAGIC) {
                table_kv::record_bodies(store, mutation, payload)?
            } else {
                crate::object_approval::record_pointers(mutation, payload)?
            };
            for ptr in bodies {
                proof.prove(ptr)?;
            }
        }
        proof.validate()?;
        Ok(replication::BodyProof::new(move || proof.validate()))
    }

    fn verify_stored(
        &self,
        under: &contracts::replication::Configuration,
    ) -> Result<replication::BodyProof<'_>> {
        let mut proof = self.member_proof(under)?;
        self.settle_all_pending_objects()?;
        let snapshot = self.bound.pool.store.snapshot()?;
        // An interrupted checkpoint proof resumes only against the same ordered
        // stream of identities and the same destination mapping.
        let store = &self.bound.pool.store;
        let key = replication::PROOF_KEY;
        let resume = snapshot.get(key)?;
        let mut digest = blake3::Hasher::new();
        digest.update(&under.encode()?);
        let mut count = 0u64;
        let mut prove = |ptr: contracts::slab::ExtentPtr| -> Result<()> {
            count += 1;
            digest.update(&ptr.encode()?);
            if let Some(progress) = resume.as_deref().filter(|v| v.len() == 40) {
                let done = model::binary::read_u64_be(&progress[..8])?;
                if count < done {
                    return Ok(());
                }
                if count == done {
                    if &progress[8..] != digest.finalize().as_bytes() {
                        return Err(Error::corruption("learner proof prefix changed"));
                    }
                    return Ok(());
                }
            }
            proof.prove(ptr)?;
            proof.validate()?;
            let mut value = count.to_be_bytes().to_vec();
            value.extend_from_slice(digest.finalize().as_bytes());
            store.transaction_wait(std::time::Duration::from_secs(2), |tx| tx.put(key, &value))
        };
        crate::gc::trace_snapshot_extent_roots(
            &snapshot,
            &[],
            &|| Ok(()),
            &mut |root: contracts::slab::TracedExtentRoot| prove(root.ptr),
        )?;
        // Acquisition receipts name the slab-backed table, SQL and queue payloads.
        let prefix = contracts::slab::acquisition::PREFIX;
        let mut rows = snapshot.export(Some(prefix))?;
        while let Some(row) = rows.next_row()? {
            if !row.key().starts_with(prefix) {
                break;
            }
            if let Some(ptr) = table_kv::receipt_body(row.key(), row.value())? {
                prove(ptr)?;
            }
        }
        if let Some(progress) = resume.as_deref().filter(|v| v.len() == 40)
            && count < model::binary::read_u64_be(&progress[..8])?
        {
            return Err(Error::corruption("short learner proof prefix"));
        }
        proof.validate()?;
        Ok(replication::BodyProof::new(move || proof.validate()))
    }

    fn require_leadable(&self) -> Result<()> {
        self.require_open()?;
        self.require_healthy()?;
        self.bound.shared.executor.require_leadable()
    }

    fn last_order(&self) -> u64 {
        Runtime::last_order(self)
    }

    fn last_term(&self) -> u64 {
        Runtime::last_term(self)
    }

    fn projected_order(&self) -> u64 {
        Runtime::projected_order(self)
    }

    fn append_replicated_batch(
        &self,
        records: &[volume::journal::approval::ReplicatedRecord<'_>],
    ) -> Result<usize> {
        self.bound.shared.executor.append_replicated(records)
    }

    fn wait_for_append(&self, attempt: &mut dyn FnMut() -> Result<bool>) -> Result<()> {
        self.wait_payload_room(attempt)
    }

    fn append_control(
        &self,
        term: u64,
        config: Option<&contracts::replication::Configuration>,
    ) -> Result<u64> {
        let _permit = self.decision_permit()?;
        self.bound.shared.executor.append_control(term, config)
    }

    fn project_through(&self, order: u64) -> Result<u64> {
        Runtime::project_through(self, order)
    }

    fn truncate_after(&self, order: u64) -> Result<()> {
        Runtime::truncate_replicated_after(self, order)
    }

    fn read_log(
        &self,
        after_order: u64,
        through: u64,
        max_entries: usize,
        max_payload_bytes: usize,
        with_payload: bool,
    ) -> Result<volume::journal::approval::LogRead> {
        Runtime::read_replicated_log(
            self,
            after_order,
            None,
            volume::journal::approval::LogReadLimit {
                entries: max_entries,
                through,
            },
            max_payload_bytes,
            with_payload,
        )
    }

    fn term_at(&self, order: u64) -> Result<Option<u64>> {
        Runtime::replicated_term_at(self, order)
    }

    fn checkpoint_batch_limit(&self) -> usize {
        Runtime::checkpoint_batch_limit(self)
    }

    fn checkpoint(&self, maximum: usize) -> Result<usize> {
        Runtime::checkpoint(self, maximum)
    }

    fn notify_checkpoint_if_needed(&self) {
        Runtime::notify_checkpoint_if_needed(self);
    }
}
