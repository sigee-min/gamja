#![forbid(unsafe_code)]
//! Small generation windows use a bounded probe. Cold continuations
//! seek the durable, escaped user-key index without rebuilding a sorted run.
use super::diff_scan::ScanCtx;
use contracts::branch::BranchRef;
use model::{Result, cache::ShardedTtlClockCache};
use std::{sync::Arc, time::Duration};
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
        collect: impl FnOnce() -> Result<Option<Candidates>>,
    ) -> Result<Option<Arc<Candidates>>> {
        if let Some(keys) = self.0.get(&window) {
            return Ok(Some(keys));
        }
        // A different window can hold the entire budget. Drop expired cache
        // references before even fetching the first page. Readers retain theirs.
        self.0.purge_expired();
        Ok(collect()?.map(Arc::new))
    }
}

pub(super) struct HistoryScan {
    window: Window,
    run: Run,
}

enum Run {
    Small {
        sorted: Arc<Candidates>,
        position: usize,
    },
    Ordered {
        prefix: Vec<u8>,
        after: Option<Vec<u8>>,
        head: Option<Vec<u8>>,
        done: bool,
    },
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
        let sorted = cache.get_or_collect(window, || {
            const PROBE: usize = 64;
            if after.is_some() || window.upper.saturating_sub(lower) > PROBE as u64 {
                if !branch::is_history_index_ready(ctx.snap)? {
                    return Err(branch::branch_history_index_pending());
                }
                return Ok(None);
            }
            // Bound both unrelated records visited and distinct keys held.
            // Stop at the upper generation even if later writes fill the tail.
            let mut keys = Vec::new();
            let mut cursor = None;
            for _ in 0..3 {
                let (page, stats) =
                    branch::changed_since_counted(ctx.snap, None, lower, cursor.as_deref(), PROBE)?;
                ctx.history_index_visits += stats.index_keys_read;
                ctx.peak_history_keys = ctx.peak_history_keys.max(keys.len() + page.keys.len());
                let finished = page.next_cursor.is_none()
                    || page
                        .keys
                        .last()
                        .is_some_and(|k| k.generation > window.upper);
                keys.extend(
                    page.keys
                        .into_iter()
                        .take_while(|k| k.generation <= window.upper)
                        .filter(|k| k.key.starts_with(prefix))
                        .map(|k| k.key),
                );
                keys.sort_unstable();
                keys.dedup();
                if keys.len() > PROBE {
                    return Ok(None);
                }
                cursor = if finished { None } else { page.next_cursor };
                if cursor.is_none() {
                    break;
                }
            }
            if cursor.is_some() {
                return Ok(None);
            }
            let bytes = keys.capacity() * size_of::<Vec<u8>>()
                + keys.iter().map(Vec::capacity).sum::<usize>();
            Ok(Some(Candidates {
                keys,
                _memory: ctx.snap.reserve_memory(bytes)?,
            }))
        })?;
        let run = if let Some(sorted) = sorted {
            ctx.peak_history_keys = ctx.peak_history_keys.max(sorted.keys.len());
            let position = after.map_or(0, |key| {
                sorted.keys.partition_point(|k| k.as_slice() <= key)
            });
            Run::Small { sorted, position }
        } else {
            Run::Ordered {
                prefix: contracts::branch_cow::history_namespace(prefix),
                after: after
                    .map(|key| branch::keys::branch_hist_key(key, u64::MAX))
                    .transpose()?,
                head: None,
                done: false,
            }
        };
        Ok(Self { window, run })
    }

    pub(super) fn ensure_buffered(&mut self, ctx: &mut ScanCtx<'_>) -> Result<()> {
        let Run::Ordered {
            prefix,
            after,
            head,
            done,
        } = &mut self.run
        else {
            return Ok(());
        };
        while !*done && head.is_none() {
            let page = ctx.snap.scan_prefix(prefix, after.as_deref(), 1)?;
            let Some((raw, _)) = page.entries.first() else {
                *done = true;
                break;
            };
            ctx.history_index_visits += 1;
            ctx.peak_history_keys = ctx.peak_history_keys.max(page.entries.len());
            let (key, generation) = branch::keys::decode_branch_hist_key(raw)?;
            // Seek over all older versions at once. If the next key is
            // different it becomes the next candidate without any rescan.
            let seek = if generation <= self.window.lower {
                self.window.lower
            } else {
                u64::MAX
            };
            *after = Some(branch::keys::branch_hist_key(&key, seek)?);
            if generation > self.window.lower && generation <= self.window.upper {
                *head = Some(key);
            }
        }
        Ok(())
    }
    pub(super) fn head(&self) -> Option<&[u8]> {
        match &self.run {
            Run::Small { sorted, position } => sorted.keys.get(*position).map(Vec::as_slice),
            Run::Ordered { head, .. } => head.as_deref(),
        }
    }
    pub(super) fn advance(&mut self) {
        match &mut self.run {
            Run::Small { position, .. } => *position += 1,
            Run::Ordered { head, .. } => *head = None,
        }
    }
    pub(super) fn finish(self, cache: &CandidateCache, more: bool) {
        if let Run::Small { sorted, .. } = self.run {
            if more {
                cache.0.insert(self.window, sorted);
            } else {
                cache.0.remove(&self.window);
            }
        }
    }
}

#[cfg(test)]
mod tests;
