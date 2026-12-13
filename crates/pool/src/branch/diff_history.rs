#![forbid(unsafe_code)]
//! Resumable key order over a generation-ordered history window. A cold
//! continuation reconstructs the same sorted keys from the retained pins.
use super::diff_scan::ScanCtx;
use contracts::branch::BranchRef;
use model::{Error, Result, cache::ShardedTtlClockCache};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use volume::budget::MemoryLease;

pub(super) type Binding = [u8; 32];

pub(super) fn binding(source: &BranchRef, target: Option<&BranchRef>, prefix: &[u8]) -> Binding {
    let mut hash = blake3::Hasher::new();
    for member in std::iter::once(source).chain(target) {
        // Branch and scope identifiers reject NUL.
        for part in [
            member.branch_id.as_bytes(),
            member.scope.kind_str().as_bytes(),
            member.scope.target().as_bytes(),
        ] {
            hash.update(part).update(&[0]);
        }
        if !member.branch_id.is_main() {
            hash.update(&member.base_generation.to_be_bytes())
                .update(&member.created_at_ms.to_be_bytes());
        }
    }
    *hash.update(prefix).finalize().as_bytes()
}

// Store identity is local to the cache, never part of a portable continuation.
#[derive(Clone, Copy, Hash, Eq, PartialEq)]
struct Window {
    store: [u8; 16],
    binding: Binding,
    lower: u64,
    upper: u64,
}

struct Candidates {
    keys: Vec<Vec<u8>>,
    _memory: MemoryLease,
}

pub(super) struct CandidateCache(ShardedTtlClockCache<Window, Arc<Candidates>>);
impl Default for CandidateCache {
    fn default() -> Self {
        Self(ShardedTtlClockCache::new(64, Duration::from_secs(300)))
    }
}

impl CandidateCache {
    fn get_or_collect(
        &self,
        window: Window,
        collect: impl FnOnce() -> Result<Candidates>,
    ) -> Result<Arc<Candidates>> {
        if let Some(keys) = self.0.get(&window) {
            return Ok(keys);
        }
        // A different window can hold the entire budget. Drop expired cache
        // references before even fetching the first page. Readers retain theirs.
        self.0.purge_expired();
        collect().map(Arc::new)
    }
}

pub(super) struct HistoryScan {
    window: Window,
    sorted: Arc<Candidates>,
    position: usize,
}

impl HistoryScan {
    pub(super) fn open(
        ctx: &mut ScanCtx<'_>,
        binding: Binding,
        prefix: &[u8],
        lower: u64,
        upper: Option<u64>,
        after: Option<&[u8]>,
    ) -> Result<Self> {
        let window = Window {
            store: ctx.snap.id(),
            binding,
            lower,
            upper: match upper {
                Some(generation) => generation,
                None => branch::view::effective_latest_gen(ctx.snap)?,
            },
        };
        let cache = &ctx.registry.history;
        let sorted = cache.get_or_collect(window, || collect(ctx, prefix, lower, upper))?;
        let position = after.map_or(0, |key| {
            sorted.keys.partition_point(|k| k.as_slice() <= key)
        });
        Ok(Self {
            window,
            sorted,
            position,
        })
    }
    pub(super) fn head(&self) -> Option<&[u8]> {
        self.sorted.keys.get(self.position).map(Vec::as_slice)
    }
    pub(super) fn advance(&mut self) {
        self.position += 1;
    }
    pub(super) fn finish(self, cache: &CandidateCache, more: bool) {
        if more {
            cache.0.insert(self.window, self.sorted);
        } else {
            cache.0.remove(&self.window);
        }
    }
}

fn collect(
    ctx: &mut ScanCtx<'_>,
    prefix: &[u8],
    lower: u64,
    upper: Option<u64>,
) -> Result<Candidates> {
    let mut keys = BTreeSet::new();
    let mut memory = ctx.snap.reserve_memory(0)?;
    let mut cursor: Option<Vec<u8>> = None;
    let mut limit = 64usize.min(crate::SCAN_PAGE);
    loop {
        // Fetch raw pages so unrelated keys cannot hide the upper cut.
        let (page, stats) =
            branch::changed_since_counted(ctx.snap, None, lower, cursor.as_deref(), limit)?;
        ctx.history_index_visits += stats.index_keys_read;
        let mut done = false;
        for entry in page.keys {
            if upper.is_some_and(|max| entry.generation > max) {
                done = true;
                break;
            }
            if entry.key.starts_with(prefix) && !keys.contains(&entry.key) {
                // Charge the key and scratch for both the tree and packed vector.
                let bytes = entry.key.capacity() + 3 * size_of::<Vec<u8>>();
                let next = memory.bytes().checked_add(bytes).ok_or_else(|| {
                    Error::ResourceExhausted("diff candidate size overflow".into())
                })?;
                // A window may have expired during a long scan.
                if let Err(err) = memory.resize(next) {
                    if ctx.registry.history.0.purge_expired() == 0 {
                        return Err(err);
                    }
                    memory.resize(next)?;
                }
                keys.insert(entry.key);
            }
        }
        if done {
            break;
        }
        let Some(next) = page.next_cursor else {
            break;
        };
        cursor = Some(next);
        limit = limit.saturating_mul(2).min(crate::SCAN_PAGE);
    }
    Ok(Candidates {
        keys: keys.into_iter().collect(),
        _memory: memory,
    })
}

#[cfg(test)]
mod tests;
