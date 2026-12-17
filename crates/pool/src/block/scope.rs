//! Cache a decoded block fence against the exact immutable Store root that supplied it.
use super::{Access, NativeBlockShard, Scope, State, VolumeId};
use model::{CachePadded, Error, Result, cache::ShardedCache};

const SCOPE_CACHE_CAPACITY: usize = 256;

#[derive(Clone, Copy)]
pub(super) struct ScopeEntry {
    generation: u64,
    state: State,
}

pub(super) fn new_scope_cache() -> CachePadded<ShardedCache<VolumeId, ScopeEntry>> {
    CachePadded::new(ShardedCache::new(SCOPE_CACHE_CAPACITY))
}

impl NativeBlockShard {
    /// Both journal adapters hold their request gate across this check and the I/O.
    pub(super) fn checked_journal_scope(&self, access: Access) -> Result<(Scope, u64)> {
        let scope = self.access_scope(access)?;
        let cached_entry = self.scope_cache.get(&access.volume);
        let read = match cached_entry {
            Some(entry) => self
                .store
                .get_if_gen_changed(scope.key(), entry.generation)?,
            None => {
                let view = self.store.snapshot()?;
                Some((view.generation(), view.get(scope.key())?))
            }
        };
        let state = match read {
            None => {
                cached_entry
                    .ok_or_else(|| Error::Corruption("missing cached block scope".into()))?
                    .state
            }
            Some((generation, value)) => {
                let state = self.load_state(value)?;
                self.scope_cache
                    .insert(access.volume, ScopeEntry { generation, state });
                state
            }
        };
        state.check_access(access)?;
        Ok((scope, state.bytes))
    }
}

