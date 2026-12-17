#![forbid(unsafe_code)]
//! Ordered main-history candidate traversal over `branch::changed_since_counted`.
//!
//! Small generation windows stay in a bounded, memory-leased vector; larger windows
//! or cold continuations spill to [`ordered::Run`] so peak heap stays O(1).

mod ordered;

use super::diff_scan::ScanCtx;
use contracts::branch::BranchRef;
use model::{Result, cache::ShardedTtlClockCache};
use parking_lot::Mutex;
use std::{
    sync::{Arc, LazyLock, Weak},
    time::Duration,
};
use volume::budget::MemoryLease;

pub(super) type Binding = [u8; 32];

pub(super) fn binding(source: &BranchRef, target: Option<&BranchRef>, prefix: &[u8]) -> Binding {
    let mut hash = blake3::Hasher::new();
    for member in std::iter::once(source).chain(target) {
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

type SharedRun = Arc<Mutex<HistoryRun>>;
static RUNS: LazyLock<ShardedTtlClockCache<Window, SharedRun>> =
    LazyLock::new(|| ShardedTtlClockCache::new(64, Duration::from_secs(300)));

struct HistoryRun {
    // A reopened or cloned volume can have the same on-disk UUID.
    owner: Weak<volume::Store>,
    storage: RunStorage,
}

enum RunStorage {
    Small {
        keys: Vec<Vec<u8>>,
        _memory: MemoryLease,
    },
    Spilled(ordered::Run),
}

fn get_or_collect_run(
    cache: &ShardedTtlClockCache<Window, SharedRun>,
    window: Window,
    owner: &Weak<volume::Store>,
    collect: impl FnOnce() -> Result<RunStorage>,
) -> Result<(SharedRun, bool)> {
    if let Some(cached) = cache.get(&window)
        && cached.lock().owner.ptr_eq(owner)
    {
        return Ok((cached, true));
    }
    // A different window can hold the entire budget. Drop expired cache
    // references before even fetching the first page. Readers retain theirs.
    cache.purge_expired();
    let run = Arc::new(Mutex::new(HistoryRun {
        owner: owner.clone(),
        storage: collect()?,
    }));
    Ok((run, false))
}

pub(super) struct HistoryScan {
    window: Window,
    run: SharedRun,
    position: u64,
    head: Option<Vec<u8>>,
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
        branch::change_index::require_history_index(ctx.snap)?;
        let owner = Arc::downgrade(ctx.catalog.store());
        let (run, cached) = get_or_collect_run(&RUNS, window, &owner, || {
            collect_run(ctx, window, prefix, after)
        })?;
        let mut guard = run.lock();
        if cached && let RunStorage::Small { keys, .. } = &guard.storage {
            ctx.peak_history_keys = ctx.peak_history_keys.max(keys.len());
        }
        let position = guard.seek(after)?;
        drop(guard);
        Ok(Self {
            window,
            run,
            position,
            head: None,
        })
    }

    pub(super) fn ensure_buffered(&mut self, ctx: &mut ScanCtx<'_>) -> Result<()> {
        if self.head.is_none() {
            let mut guard = self.run.lock();
            self.head = guard.next(&mut self.position)?;
            if self.head.is_some() && matches!(guard.storage, RunStorage::Spilled(_)) {
                ctx.peak_history_keys = ctx.peak_history_keys.max(1);
            }
        }
        Ok(())
    }

    pub(super) fn head(&self) -> Option<&[u8]> {
        self.head.as_deref()
    }

    pub(super) fn advance(&mut self) {
        self.head = None;
    }

    pub(super) fn finish(self, more: bool) {
        if more {
            RUNS.insert(self.window, self.run);
        } else {
            RUNS.remove(&self.window);
        }
    }
}

fn collect_run(
    ctx: &mut ScanCtx<'_>,
    window: Window,
    prefix: &[u8],
    after: Option<&[u8]>,
) -> Result<RunStorage> {
    const PROBE: usize = 64;
    if after.is_none()
        && window.upper.saturating_sub(window.lower) <= PROBE as u64
        && let Some(small) = collect_small(ctx, window, prefix, PROBE)?
    {
        return Ok(small);
    }
    collect_spilled(ctx, window, prefix)
}

fn collect_small(
    ctx: &mut ScanCtx<'_>,
    window: Window,
    prefix: &[u8],
    probe: usize,
) -> Result<Option<RunStorage>> {
    let mut keys = Vec::new();
    let mut cursor = None;
    for _ in 0..3 {
        let (page, stats) =
            branch::changed_since_counted(ctx.snap, None, window.lower, cursor.as_deref(), probe)?;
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
        if keys.len() > probe {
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
    let bytes =
        keys.capacity() * size_of::<Vec<u8>>() + keys.iter().map(Vec::capacity).sum::<usize>();
    Ok(Some(RunStorage::Small {
        keys,
        _memory: ctx.snap.reserve_memory(bytes)?,
    }))
}

fn collect_spilled(ctx: &mut ScanCtx<'_>, window: Window, prefix: &[u8]) -> Result<RunStorage> {
    let mut run = ordered::Run::new()?;
    let mut cursor = None;
    loop {
        let (page, stats) =
            branch::changed_since_counted(ctx.snap, None, window.lower, cursor.as_deref(), 1)?;
        ctx.history_index_visits += stats.index_keys_read;
        ctx.peak_history_keys = ctx.peak_history_keys.max(page.keys.len());
        let mut stopped = false;
        for entry in &page.keys {
            if entry.generation > window.upper {
                stopped = true;
                break;
            }
            if entry.key.starts_with(prefix) {
                run.push(&entry.key)?;
            }
        }
        if stopped || page.next_cursor.is_none() {
            break;
        }
        cursor = page.next_cursor;
    }
    run.sort()?;
    Ok(RunStorage::Spilled(run))
}

impl HistoryRun {
    fn seek(&mut self, after: Option<&[u8]>) -> Result<u64> {
        match &mut self.storage {
            RunStorage::Small { keys, .. } => Ok(after.map_or(0, |key| {
                keys.partition_point(|k| k.as_slice() <= key) as u64
            })),
            RunStorage::Spilled(run) => run.seek(after),
        }
    }

    fn next(&mut self, position: &mut u64) -> Result<Option<Vec<u8>>> {
        match &mut self.storage {
            RunStorage::Small { keys, .. } => {
                let idx = *position as usize;
                let Some(key) = keys.get(idx).cloned() else {
                    return Ok(None);
                };
                *position += 1;
                Ok(Some(key))
            }
            RunStorage::Spilled(run) => run.next(position),
        }
    }
}

#[cfg(test)]
mod tests;
