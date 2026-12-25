#![forbid(unsafe_code)]
//! Process-wide retention fence and epoch ordering retention changes against gated deletions.
//!
//! A retention decision ("this key is unprotected") is derived from the WORM locks durably held
//! by the mounted shards *while this node holds write authority*. Two events can invalidate such
//! a decision, and each of them runs under the exclusive side of this fence and advances the
//! retention epoch:
//!
//! - a local WORM seal commit ([`super::WormLockStore::seal_worm_snapshot`]),
//! - a write-authority (role) change of any approval runtime (`approval::Runtime` attach, replace,
//!   demote, follower mode). A Follower can project retention records without advancing the
//!   epoch, including while sibling runtimes are already writable.
//!
//! A retention-gated deleter (background ILM expiration) approves each delete under the shared
//! side: it requires write authority across every mounted shard (not just the delete's
//! destination), compares the epoch its lock view was read at with [`WormRetentionFence::epoch`],
//! and re-reads the locks when they differ. It then commits the version-conditioned delete
//! before releasing the guard. Every follower projection is excluded by the node-wide authority
//! requirement, not by the fence alone, and a view read before the return to write authority
//! cannot approve a delete without being refreshed.
//!
//! Lock ordering: the fence is the outermost retention lock. Seals acquire it BEFORE
//! [`super::commit::lock_worm_id`] and the branch catalog/overlay guards; role changes acquire it
//! BEFORE the runtime quorum lock; deleters acquire it before any object approval barrier. No
//! holder of either side re-enters the fence or performs a role change or seal while holding it.

use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::sync::atomic::{AtomicU64, Ordering};

static RETENTION_FENCE: RwLock<()> = RwLock::new(());
/// Advanced only under the exclusive side of [`RETENTION_FENCE`], so it is stable while any shared
/// guard is held.
static RETENTION_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Shared side of the WORM retention fence held across one retention-gated delete approval.
///
/// While alive, no seal or role change can run. A lock view in the current
/// [`Self::epoch`] is reusable for approval only when all mounted shards are writable: follower
/// projection is not serialized by this fence.
#[must_use = "the retention decision is only current while the fence is held"]
pub struct WormRetentionFence {
    _shared: RwLockReadGuard<'static, ()>,
}

impl WormRetentionFence {
    /// Block until no retention change is running, then hold them off until the guard drops.
    ///
    /// The caller must not already hold a `WormRetentionFence` on this thread and must not seal a
    /// WORM lock or change a runtime's role while holding one (each would wait on its own guard).
    pub fn enter() -> Self {
        Self {
            _shared: RETENTION_FENCE.read(),
        }
    }

    /// Retention epoch in force while this guard is held. A lock view read in a different epoch
    /// is stale and must be re-read before it approves anything.
    pub fn epoch(&self) -> u64 {
        RETENTION_EPOCH.load(Ordering::Acquire)
    }
}

/// Exclusive side of the fence, held across one retention change.
pub(crate) struct RetentionChange {
    _exclusive: RwLockWriteGuard<'static, ()>,
}

/// Enter a retention change: wait out every in-flight gated delete approval, then advance the
/// epoch so any lock view read before this change is re-read before its next approval.
pub(crate) fn retention_change() -> RetentionChange {
    let exclusive = RETENTION_FENCE.write();
    RETENTION_EPOCH.fetch_add(1, Ordering::AcqRel);
    RetentionChange {
        _exclusive: exclusive,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Pool, SealWormSnapshotReq};
    use contracts::security_shield::WormLockTarget;
    use model::Result;
    use std::{sync::mpsc, time::Duration};
    use volume::Limits;

    fn seal_req(lock_id: &str) -> SealWormSnapshotReq {
        SealWormSnapshotReq {
            lock_id: lock_id.into(),
            target: WormLockTarget {
                scope: "bucket:fence".into(),
                snapshot_id: format!("snap-{lock_id}"),
                branch_id: None,
                base_generation: 1,
                principal_id: "user:alice".into(),
                reason: "retention fence ordering".into(),
            },
            sealed_at_ms: 10_000,
            retain_secs: 3600,
            sealed_by: "controller".into(),
            objects: Vec::new(),
            pinned_receipts: Vec::new(),
        }
    }

    #[test]
    fn seal_cannot_commit_while_a_retention_gated_deleter_holds_the_fence() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(dir.path().join("fence.img"), 32 << 20, Limits::default())?;
        let worm = pool.worm_lock_store();

        let shared = WormRetentionFence::enter();
        let epoch_before = shared.epoch();
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::scope(|scope| -> Result<()> {
            let worm = &worm;
            scope.spawn(move || {
                let _ = done_tx.send(worm.seal_worm_snapshot(&seal_req("worm-fence-1")));
            });
            // The seal must not commit while the deleter's retention decision is outstanding.
            assert!(
                done_rx.recv_timeout(Duration::from_millis(200)).is_err(),
                "seal committed while a retention-gated deletion batch held the fence"
            );
            assert!(worm.list_worm_locks()?.is_empty());
            drop(shared);
            let sealed = done_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("seal must proceed once the deleter releases the fence")?;
            assert_eq!(sealed.lock_id, "worm-fence-1");
            Ok(())
        })?;
        assert_eq!(worm.list_worm_locks()?.len(), 1);

        // A deleter entering after the seal observes the committed lock in a newer epoch.
        let shared = WormRetentionFence::enter();
        assert!(shared.epoch() > epoch_before);
        assert_eq!(worm.list_worm_locks()?[0].lock_id, "worm-fence-1");
        Ok(())
    }
}
