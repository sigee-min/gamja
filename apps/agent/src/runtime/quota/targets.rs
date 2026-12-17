#![forbid(unsafe_code)]
//! Per-object-target serialization for replacement accounting.
//!
//! A write that replaces, deletes, or renames onto an existing object credits the replaced
//! object's size. That size is only meaningful if no other mutation of the same target runs
//! between sampling it and settling the usage delta, otherwise two writers replacing the same
//! version would both credit it. [`ObjectTargets`] serializes the size read, publication, and
//! settlement per `(dataset, key)`; writes to distinct targets never wait on each other.

use model::DatasetId;
use parking_lot::{Condvar, Mutex};
use std::{
    collections::BTreeSet,
    hash::{BuildHasher, BuildHasherDefault, DefaultHasher},
    pin::pin,
    sync::Arc,
};
use tokio::sync::Notify;

const SHARDS: usize = 64;

type Target = (DatasetId, String);

#[derive(Default)]
struct Shard {
    held: Mutex<BTreeSet<Target>>,
    released: Condvar,
    released_async: Notify,
}

/// Set of object targets currently being mutated, striped to keep uncontended writes cheap.
/// Memory is bounded by the number of in-flight mutations.
pub(super) struct ObjectTargets {
    shards: Box<[Shard]>,
}

impl Default for ObjectTargets {
    fn default() -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Shard::default()).collect(),
        }
    }
}

impl ObjectTargets {
    fn shard_of(&self, target: &Target) -> usize {
        let hash = BuildHasherDefault::<DefaultHasher>::default().hash_one(target);
        (hash % self.shards.len() as u64) as usize
    }

    /// Block until every key in `keys` of `dataset` is exclusively held by the caller.
    ///
    /// Keys are acquired in one global order (shard, then key), so callers holding several
    /// targets (rename) can never deadlock against each other.
    pub(super) fn lock(self: &Arc<Self>, dataset: DatasetId, keys: &[&str]) -> TargetGuard {
        let mut targets: Vec<(usize, Target)> = keys
            .iter()
            .map(|key| {
                let target = (dataset, (*key).to_owned());
                (self.shard_of(&target), target)
            })
            .collect();
        targets.sort();
        targets.dedup();
        let mut guard = TargetGuard {
            owner: Arc::clone(self),
            targets: Vec::with_capacity(targets.len()),
        };
        for (shard_idx, target) in targets {
            let shard = &self.shards[shard_idx];
            let mut held = shard.held.lock();
            while held.contains(&target) {
                shard.released.wait(&mut held);
            }
            held.insert(target.clone());
            drop(held);
            guard.targets.push((shard_idx, target));
        }
        guard
    }

    /// Asynchronously wait until `key` of `dataset` is exclusively held by the caller.
    pub(super) async fn lock_async(self: &Arc<Self>, dataset: DatasetId, key: &str) -> TargetGuard {
        let target = (dataset, key.to_owned());
        let shard_idx = self.shard_of(&target);
        let shard = &self.shards[shard_idx];
        loop {
            let mut released = pin!(shard.released_async.notified());
            released.as_mut().enable();
            if shard.held.lock().insert(target.clone()) {
                return TargetGuard {
                    owner: Arc::clone(self),
                    targets: vec![(shard_idx, target)],
                };
            }
            released.await;
        }
    }

}

/// Exclusive hold on one or more object targets, released on drop.
pub(super) struct TargetGuard {
    owner: Arc<ObjectTargets>,
    targets: Vec<(usize, Target)>,
}

impl Drop for TargetGuard {
    fn drop(&mut self) {
        for (shard_idx, target) in self.targets.drain(..).rev() {
            let shard = &self.owner.shards[shard_idx];
            shard.held.lock().remove(&target);
            shard.released.notify_all();
            shard.released_async.notify_waiters();
        }
    }
}
