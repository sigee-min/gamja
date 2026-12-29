use super::{Inner, LOCK_LEVEL_GROUP, PageReserve, Permit, Value};
use crate::{
    Address, Error, Result,
    budget::{Lease, WriteCost},
    device::{FaultInjection, Group},
    tree::Tree,
};
use model::OrderedMutexGuard;
mod admission;
mod commit;
mod overlay;
mod read;

pub(super) use admission::KvPageBudget;
pub use commit::AppendedPageBudgetExceeded;

/// RAII resource guard bound to an uncommitted KV transaction's commit boundary.
///
/// The guard stays armed until [`CommitGuard::disarm`] is invoked after the authoritative
/// KV commit succeeds (or returns `Error::OutcomeUnknown`). If the transaction is aborted,
/// fails to commit, or is dropped before committing, the guard is dropped while still armed
/// so it releases staged external resources (such as `SlabPort` extents).
pub trait CommitGuard: Send {
    fn disarm(&mut self);

    /// A lost acknowledgement transfers physical credits to recovery. Logical
    /// reservations must remain held until the decision can be read.
    fn indeterminate(&mut self) {
        self.disarm();
    }
}

/// Ordered collection of [`CommitGuard`]s owned by a KV write transaction.
///
/// Must be declared as the **last** field of the owning transaction struct so that on
/// rollback/drop, transaction locks and writer permits are released before any guard's
/// `Drop` performs external rollback I/O.
#[derive(Default)]
pub struct CommitGuards(Vec<Box<dyn CommitGuard>>);

impl CommitGuards {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    pub fn push(&mut self, guard: Box<dyn CommitGuard>) {
        self.0.push(guard);
    }

    /// Disarm every attached guard and release the list without triggering rollback.
    pub fn retain_unresolved(&mut self) {
        for guard in &mut self.0 {
            guard.indeterminate();
        }
        self.0.clear();
    }

    pub fn disarm_all(&mut self) {
        for guard in &mut self.0 {
            guard.disarm();
        }
        self.0.clear();
    }
}

impl Drop for CommitGuards {
    fn drop(&mut self) {
        while let Some(guard) = self.0.pop() {
            drop(guard);
        }
    }
}

/// Trusted bounded metadata operations. Never wait for client input while holding this writer.
pub struct Transaction<'a> {
    group: OrderedMutexGuard<'a, LOCK_LEVEL_GROUP, Group>,
    inner: &'a Inner,
    tree: Tree,
    overlay: overlay::Overlay,
    operations: usize,
    logical_bytes: usize,
    reserved: WriteCost,
    appended_bytes: usize,
    /// Pages the applied tree no longer reaches, queued once it is durable.
    retired: Vec<Address>,
    /// Writes data accepted before this transaction, so every floor is usable.
    pub(crate) projection_image: Option<contracts::storage::Replacement>,
    mandatory: bool,
    reserve: Option<&'a mut PageReserve>,
    epoch: Option<&'a super::delta_overlay::EpochClaim>,
    dirty: bool,
    failed: bool,
    closed: bool,
    _working: Lease,
    _permit: Permit,
    /// Must remain the last field so rollback guards drop after `group` and `_permit`.
    commit_guards: CommitGuards,
}

impl Transaction<'_> {
    pub fn project_replacement(&mut self, image: Option<contracts::storage::Replacement>) {
        self.projection_image = image;
    }

    pub fn belongs_to(&self, store: &crate::Store) -> bool {
        std::ptr::eq(self.inner, store.inner.as_ref())
    }

    pub fn id(&self) -> [u8; 16] {
        self.inner.id
    }
    pub fn limits(&self) -> &crate::budget::Limits {
        self.inner.budget.limits()
    }
    pub fn retain_bytes(&self, bytes: &[u8]) -> Result<Value> {
        super::read::retain_value(self.inner, bytes)
    }
    fn run<T>(
        &mut self,
        bytes: usize,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        if self.failed {
            return Err(Error::Conflict("raw transaction is already failed".into()));
        }
        let limit = self.limits().write_limit();
        let used = self.write_cost();
        let remaining = WriteCost {
            operations: limit.operations.saturating_sub(used.operations),
            bytes: limit.bytes.saturating_sub(used.bytes),
        };
        if let Err(error) = (WriteCost {
            operations: 1,
            bytes,
        })
        .check(remaining)
        {
            self.failed = true;
            return Err(error);
        }
        self.operations += 1;
        self.logical_bytes += bytes;
        let result = operation(self);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    /// Committed base root; deferred metadata receives its new physical root only during commit.
    pub fn root(&self) -> Option<Address> {
        self.tree.root()
    }
    pub fn generation(&self) -> u64 {
        self.group.generation()
    }
    /// Check for modifications, including deletions, in this writer's overlay.
    pub fn has_pending_prefix(&self, prefix: &[u8]) -> bool {
        self.overlay.has_prefix(prefix)
    }

    /// Conservative O(1) prefix existence check against this writer's overlay and committed filter.
    pub fn may_contain_prefix(&self, prefix: &[u8]) -> bool {
        if self.overlay.has_prefix(prefix) {
            return true;
        }
        let filter = self.inner.reads.filter_state.lock();
        if prefix.is_empty() {
            return !filter.is_empty();
        }
        filter.may_contain_prefix(prefix)
    }

    pub fn operations(&self) -> usize {
        self.operations.saturating_add(self.reserved.operations)
    }
    pub fn write_cost(&self) -> WriteCost {
        WriteCost {
            operations: self.operations.saturating_add(self.reserved.operations),
            bytes: self.logical_bytes.saturating_add(self.reserved.bytes),
        }
    }
    /// Reserve write-budget headroom for internal tail work (such as journal override
    /// retirement) so caller-side budget checks and `run()` enforcement account for it.
    pub(crate) fn set_reserved_write_cost(&mut self, reserved: WriteCost) {
        self.reserved = reserved;
    }
    pub fn appended_bytes(&self) -> usize {
        self.appended_bytes
    }

    /// Attach an armed external-resource rollback guard to this transaction's commit boundary.
    pub fn attach_commit_guard(&mut self, guard: Box<dyn CommitGuard>) {
        self.commit_guards.push(guard);
    }

    /// Deterministic recovery-test hook, matching the underlying Group's fault interface.
    pub fn inject_fault(&mut self, fault: Option<FaultInjection>) -> Result<()> {
        self.group.inject_fault(fault)
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.put_if_changed(key, value)?;
        self.dirty = true;
        Ok(())
    }

    /// Stage a value and let the tree determine whether it changes the durable root.
    pub fn put_if_changed(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        let bytes = key
            .len()
            .checked_add(value.len())
            .ok_or(Error::InvalidArgument(
                "raw mutation length overflow".into(),
            ))?;
        self.run(bytes, |transaction| {
            transaction.overlay.set(transaction.inner, key, Some(value))
        })
    }

    pub fn delete(&mut self, key: &[u8]) -> Result<()> {
        self.run(key.len(), |transaction| {
            transaction.overlay.set(transaction.inner, key, None)
        })
    }

    pub fn read_bytes(&mut self, address: Address, output: &mut [u8]) -> Result<()> {
        self.run(output.len(), |transaction| {
            if output.len() > transaction.inner.budget.limits().max_transfer_bytes {
                return Err(Error::InvalidArgument(
                    "raw read transfer exceeds configured bound".into(),
                ));
            }
            if crate::journal::is_segment_address(address) {
                return transaction.inner.read_journal_segment(address, output);
            }
            transaction.group.read_at(address, output)
        })
    }

    /// Read from the published root or an approved journal extent while this writer owns the Store.
    /// The callback borrows the writer's protection without admitting another read view.
    pub fn with_committed_payload_reader<T>(
        &self,
        read: impl FnOnce(&mut dyn FnMut(Address, &mut [u8]) -> Result<()>) -> Result<T>,
    ) -> Result<T> {
        let reader = self.inner.published_reader()?;
        read(&mut |address, output| super::read::read_payload(self.inner, &reader, address, output))
    }
}
