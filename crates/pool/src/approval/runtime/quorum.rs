use super::{Action, Runtime};
use crate::{approval::table_kv, backup::worm::retention_change};
use bytes::Bytes;
use model::{DatasetId, Error, Result};
use replication::lane::{Event, Role, Ticket};
use std::sync::Arc;
use volume::journal::approval::{Charge, Service};

impl Runtime {
    pub fn operator_fenced(&self) -> bool {
        self.fence_reason().is_some()
    }
    pub(crate) fn fence_reason(&self) -> Option<String> {
        self.lane.snapshot().disk
    }
    pub(crate) fn fence_lane(&self, reason: &str) -> bool {
        self.lane.send(Event::Fence(reason.to_owned())).is_ok()
    }
    pub(in crate::approval) fn fail(&self) {
        let _ = self.lane.send(Event::Fail);
    }
    pub(super) fn require_open(&self) -> Result<()> {
        self.lane.snapshot().open()
    }
    pub(crate) fn decision_permit(&self) -> Result<impl Drop + '_> {
        self.publish(self.ticket()?)
    }
    pub(in crate::approval) fn publish(&self, t: Ticket) -> Result<impl Drop + '_> {
        self.require_healthy()?;
        self.lane.reserve(Event::Publish(t))
    }
    pub fn set_follower_mode(&self) {
        let _retention = retention_change();
        let _ = self.lane.send(Event::Follow);
        // Another member writes now: what the lists showed proves nothing.
        if let Some(fabric) = self.pool().blob.fabric() {
            fabric.forget_listing();
        }
    }
    pub fn attach_quorum(&self, coordinator: Arc<replication::QuorumCoordinator>) -> Result<()> {
        self.require_healthy()?;
        self.bound.shared.executor.require_leadable()?;
        if self.shard_id() == 0
            && let Some(fabric) = self.pool().blob.fabric()
        {
            fabric.restore_body_counts()?;
        }
        let _retention = retention_change();
        let pins = branch::pin_cache_for_store(self.bound.pool.store.id());
        let _frontier = pins.exclusive_frontier();
        self.bound.pool.metadata.reconcile_s3_event_sequence()?;
        self.lane.install(coordinator, self.shard_id())
    }
    pub fn quorum(&self) -> Option<Arc<replication::QuorumCoordinator>> {
        self.lane.coordinator()
    }
    pub fn is_follower(&self) -> bool {
        !matches!(
            self.lane.snapshot().role,
            Role::Standalone | Role::Leading | Role::Withdrawn
        )
    }
    pub(super) fn ticket(&self) -> Result<Ticket> {
        self.require_healthy()?;
        let ticket = self.lane.snapshot().writable()?;
        if let Some(c) = self.quorum() {
            c.begin_batch()?;
        }
        Ok(ticket)
    }
    pub fn require_writable(&self) -> Result<()> {
        self.ticket().map(drop)
    }

    /// Confirm linearizable Primary authority with Tier 1 quorum at the current committed order.
    /// Zero overhead (`Ok(())`) when quorum replication is not attached.
    pub fn read_fence(&self) -> Result<()> {
        self.require_healthy()?;
        if let Some(coord) = self.quorum() {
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

    /// Confirm that this node still leads every one of its groups at one
    /// point. A file and the decisions that can retire it live in different
    /// groups, so one group proves nothing about the others: each ticket read
    /// before the first fence must still hold after the last, and any group
    /// that cannot answer refuses. A node without quorum needs no such proof.
    pub(crate) fn confirm_node_authority(&self) -> Result<()> {
        if self.quorum().is_none() {
            return self.require_writable();
        }
        let peers = self
            .node
            .get()
            .ok_or_else(|| Error::conflict("shard groups of this node are unknown"))?;
        let mut held = Vec::with_capacity(peers.len());
        for peer in peers {
            let peer = peer
                .upgrade()
                .ok_or_else(|| Error::conflict("a shard group of this node is closed"))?;
            let ticket = peer.ticket()?;
            held.push((peer, ticket));
        }
        for (peer, _) in &held {
            peer.read_fence()?;
        }
        for (peer, ticket) in &held {
            if peer.ticket()? != *ticket {
                return Err(Error::conflict("shard group authority changed"));
            }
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
    /// standalone mode).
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
        let ticket = self.ticket()?;
        let store = &self.bound.pool.store;
        if self.lane.snapshot().role == Role::Standalone {
            if cut_guard.is_some() {
                return Err(Error::Conflict("stack cut lost quorum authority".into()));
            }
            let _permit = self.publish(ticket)?;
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
        let footprint = batch.footprint();
        let bytes = batch.payload_len();
        let charge = if batch.is_control() {
            Charge::CONTROL
        } else if batch.class == model::io::Class::Nfs {
            self.dataset_charge(Service::Files, DatasetId(table_id), bytes)
        } else {
            Charge {
                service: Some(Service::Keyed),
                owner: table_id,
                bytes,
            }
        };
        self.admit(footprint, charge, None, bytes)?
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
        let t = self.ticket()?;
        if t.term.0 != 0 || self.pool().blob.fabric().is_some() {
            self.begin_table_acquisitions(t.term).map(Some)
        } else {
            Ok(None)
        }
    }

    fn acquisitions(&self) -> Option<&dyn contracts::slab::acquisition::AcquisitionPort> {
        Some(self)
    }

    fn acquisition_epoch(&self) -> Result<contracts::slab::publication::Epoch> {
        self.require_writable()?;
        self.read_fence()?;
        let ticket = self.ticket()?;
        let term = (ticket.term.0 != 0).then_some(ticket.term.0);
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

    fn holds_decision(
        &self,
        decision: &contracts::slab::publication::Decision<'_>,
    ) -> Result<bool> {
        let payload = decision.encoded()?.into();
        let store = &self.pool().store;
        Ok(table_kv::ValidatedTableKvBatch::acquisition_fits(
            store, payload,
        ))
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
        let standalone = self.lane.snapshot().role == Role::Standalone;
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
    fn lane(&self) -> &Arc<replication::lane::Lane> {
        &self.lane
    }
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
        self.restore_receipts().inspect_err(|_| self.fail())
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
        let _permit = self
            .lane
            .reserve(Event::Control(contracts::replication::AuthorityTerm(term)))?;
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
        self.try_checkpoint(maximum)
    }

    fn notify_checkpoint_if_needed(&self) {
        Runtime::notify_checkpoint_if_needed(self);
    }
}
