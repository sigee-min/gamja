//! In-memory [`StackStatePort`] test double with pluggable [`Clock`] for deterministic TTL tests.

use super::TestAuthority;
use crate::engine::{
    DeploymentRecord, Digest, JournalEntry, Lease, ResourceAddr, StackBranchBinding,
    StackStatePort, StackTarget, StateError,
};
use async_trait::async_trait;
use model::time::{Clock, SystemClock};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[derive(Debug, Default)]
struct TargetState {
    record: DeploymentRecord,
    lease: Option<Lease>,
    observing: bool,
    revoke_after_commit: Option<ResourceAddr>,
}

/// Test-only in-memory implementation of [`StackStatePort`].
#[derive(Clone)]
pub struct InMemoryStackState {
    clock: Arc<dyn Clock>,
    next_token: Arc<AtomicU64>,
    pub released: Arc<tokio::sync::Notify>,
    targets: Arc<Mutex<BTreeMap<StackTarget, TargetState>>>,
}

impl Default for InMemoryStackState {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryStackState {
    /// Creates a store backed by [`SystemClock`].
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    /// Creates a store backed by an explicit [`Clock`].
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            released: Arc::default(),
            next_token: Arc::new(AtomicU64::new(1)),
            targets: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn verify_lease(state: &TargetState, lease: &Lease, now_ms: u64) -> Result<(), StateError> {
        match &state.lease {
            Some(active) if active.token == lease.token && now_ms < active.expires_at_ms => Ok(()),
            _ => Err(StateError::LeaseLost {
                holder: lease.holder.clone(),
            }),
        }
    }

    fn ttl_ms(ttl: Duration) -> u64 {
        u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1)
    }

    pub fn revoke_after_inventory_commit(&self, target: &StackTarget, addr: ResourceAddr) {
        self.targets
            .lock()
            .entry(target.clone())
            .or_default()
            .revoke_after_commit = Some(addr);
    }

    pub fn clear_target(&self, target: &StackTarget) {
        self.targets.lock().remove(target);
    }
}

#[async_trait]
impl StackStatePort for InMemoryStackState {
    async fn load(&self, target: &StackTarget) -> Result<DeploymentRecord, StateError> {
        let guard = self.targets.lock();
        Ok(guard
            .get(target)
            .map(|s| s.record.clone())
            .unwrap_or_default())
    }

    async fn acquire_lease(
        &self,
        target: &StackTarget,
        holder: &str,
        intent: crate::engine::LeaseIntent,
        ttl: Duration,
    ) -> Result<Lease, StateError> {
        let now_ms = self.clock.now_ms();
        let mut guard = self.targets.lock();
        let entry = guard.entry(target.clone()).or_default();

        if let Some(active) = &entry.lease
            && now_ms < active.expires_at_ms
        {
            return Err(StateError::StackBusy {
                holder: active.holder.clone(),
                expires_at_ms: active.expires_at_ms,
            });
        }

        let seq = self.next_token.fetch_add(1, Ordering::Relaxed);
        let lease = Lease {
            token: format!("lease-{seq}"),
            holder: holder.to_owned(),
            expires_at_ms: now_ms.saturating_add(Self::ttl_ms(ttl)),
        };
        entry.observing = intent == crate::engine::LeaseIntent::Observe;
        entry.lease = Some(lease.clone());
        Ok(lease)
    }

    async fn renew_lease(
        &self,
        target: &StackTarget,
        lease: &Lease,
        ttl: Duration,
    ) -> Result<Lease, StateError> {
        let now_ms = self.clock.now_ms();
        let mut guard = self.targets.lock();
        let state = guard.get_mut(target).ok_or_else(|| StateError::LeaseLost {
            holder: lease.holder.clone(),
        })?;
        Self::verify_lease(state, lease, now_ms)?;

        let renewed = Lease {
            token: lease.token.clone(),
            holder: lease.holder.clone(),
            expires_at_ms: now_ms.saturating_add(Self::ttl_ms(ttl)),
        };
        state.lease = Some(renewed.clone());
        Ok(renewed)
    }

    async fn release_lease(&self, target: &StackTarget, lease: &Lease) -> Result<(), StateError> {
        let mut guard = self.targets.lock();
        if let Some(state) = guard.get_mut(target)
            && state
                .lease
                .as_ref()
                .is_some_and(|active| active.token == lease.token)
        {
            state.lease = None;
            self.released.notify_one();
        }
        Ok(())
    }

    async fn check_lease(&self, target: &StackTarget, lease: &Lease) -> Result<(), StateError> {
        self.with_lease(target, lease, || ())
    }

    async fn journal(
        &self,
        target: &StackTarget,
        lease: &Lease,
        entry: JournalEntry,
    ) -> Result<(), StateError> {
        let now_ms = self.clock.now_ms();
        let mut guard = self.targets.lock();
        if let JournalEntry::StackBranchOwned { stack_id, .. } = &entry {
            for (other_target, other_state) in guard.iter() {
                if other_target != target
                    && other_target.account == target.account
                    && other_state
                        .record
                        .stack_branch()
                        .and_then(StackBranchBinding::stack_id)
                        == Some(stack_id.as_str())
                {
                    return Err(StateError::OwnedByOther {
                        stack: other_target.stack.clone(),
                        target: other_target.target.clone(),
                    });
                }
            }
        }
        let state = guard.get_mut(target).ok_or_else(|| StateError::LeaseLost {
            holder: lease.holder.clone(),
        })?;
        Self::verify_lease(state, lease, now_ms)?;
        if state.observing {
            return Err(StateError::Storage("observation only".into()));
        }

        let revoke = matches!(&entry, JournalEntry::Committed { addr, .. }
            if state.revoke_after_commit.as_ref() == Some(addr));
        state.record.apply_journal(entry)?;
        if revoke {
            state.revoke_after_commit = None;
            state.lease = None;
        }
        Ok(())
    }

    async fn commit(
        &self,
        target: &StackTarget,
        lease: &Lease,
        generation: u64,
        spec_digest: &Digest,
    ) -> Result<DeploymentRecord, StateError> {
        let now_ms = self.clock.now_ms();
        let mut guard = self.targets.lock();
        let state = guard.get_mut(target).ok_or_else(|| StateError::LeaseLost {
            holder: lease.holder.clone(),
        })?;
        Self::verify_lease(state, lease, now_ms)?;
        if state.observing {
            return Err(StateError::Storage("observation only".into()));
        }

        let unresolved = state.record.pending().len()
            + state.record.retiring().len()
            + usize::from(
                state
                    .record
                    .stack_branch()
                    .is_some_and(StackBranchBinding::is_pending),
            );
        if unresolved > 0 {
            return Err(StateError::PendingNotEmpty(unresolved));
        }

        let expected = state.record.generation.saturating_add(1);
        if generation != expected {
            return Err(StateError::GenerationConflict {
                expected,
                actual: generation,
            });
        }

        state.record.generation = generation;
        state.record.spec_digest = spec_digest.clone();
        state.record.applied_digest = spec_digest.clone();
        Ok(state.record.clone())
    }
}

impl super::TestAuthority for InMemoryStackState {
    /// Fake authoritative mutation gateway: validation and publication share the
    /// same lock as takeover, so delayed driver completion cannot cross a fence.
    fn with_lease<T>(
        &self,
        target: &StackTarget,
        lease: &Lease,
        effect: impl FnOnce() -> T,
    ) -> Result<T, StateError> {
        let guard = self.targets.lock();
        let state = guard.get(target).ok_or_else(|| StateError::LeaseLost {
            holder: lease.holder.clone(),
        })?;
        Self::verify_lease(state, lease, self.clock.now_ms())?;
        Ok(effect())
    }
}
