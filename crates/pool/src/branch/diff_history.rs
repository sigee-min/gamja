#![forbid(unsafe_code)]
//! Ordered main-history candidate traversal over `branch::changed_since_counted`.
//!
//! Small generation windows stay in a bounded, memory-leased vector; larger windows
//! or cold continuations spill to anonymous tempfiles so peak heap stays O(1).

use super::diff_scan::ScanCtx;
use contracts::branch::BranchRef;
use model::{Error, Result, cache::ShardedTtlClockCache};
use parking_lot::Mutex;
use std::{
    cmp::Ordering,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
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
    owner: Weak<volume::Store>,
    storage: RunStorage,
}

enum RunStorage {
    Small {
        keys: Vec<Vec<u8>>,
        _memory: MemoryLease,
    },
    Spilled {
        data: File,
        offsets: File,
        count: u64,
    },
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
        let store = ctx.catalog.store();
        let run = if let Some(cached) = RUNS.get(&window)
            && cached.lock().owner.ptr_eq(&Arc::downgrade(store))
        {
            if let RunStorage::Small { keys, .. } = &cached.lock().storage {
                ctx.peak_history_keys = ctx.peak_history_keys.max(keys.len());
            }
            cached
        } else {
            RUNS.purge_expired();
            let storage = collect_run(ctx, window, prefix, after)?;
            let run = Arc::new(Mutex::new(HistoryRun {
                owner: Arc::downgrade(store),
                storage,
            }));
            RUNS.insert(window, Arc::clone(&run));
            run
        };
        let position = run.lock().seek(after)?;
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
            if self.head.is_some() && matches!(guard.storage, RunStorage::Spilled { .. }) {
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
        if !more {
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
    let mut data = tempfile::tempfile()?;
    let mut offsets = tempfile::tempfile()?;
    let mut count = 0u64;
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
                offsets.write_all(&data.stream_position()?.to_le_bytes())?;
                data.write_all(&(entry.key.len() as u64).to_le_bytes())?;
                data.write_all(&entry.key)?;
                count += 1;
            }
        }
        if stopped || page.next_cursor.is_none() {
            break;
        }
        cursor = page.next_cursor;
    }
    sort_spilled(&mut data, &mut offsets, count)?;
    Ok(RunStorage::Spilled {
        data,
        offsets,
        count,
    })
}

fn read_u64_at(file: &mut File, offset: u64) -> Result<u64> {
    let mut bytes = [0; 8];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

fn compare_spilled(data: &mut File, a: u64, b: u64) -> Result<Ordering> {
    let left = read_u64_at(data, a)?;
    let right = read_u64_at(data, b)?;
    let (mut x, mut y, mut pos) = ([0; 256], [0; 256], 0);
    while pos < left.min(right) {
        let n = (left.min(right) - pos).min(256) as usize;
        data.seek(SeekFrom::Start(a + 8 + pos))?;
        data.read_exact(&mut x[..n])?;
        data.seek(SeekFrom::Start(b + 8 + pos))?;
        data.read_exact(&mut y[..n])?;
        let order = x[..n].cmp(&y[..n]);
        if !order.is_eq() {
            return Ok(order);
        }
        pos += n as u64;
    }
    Ok(left.cmp(&right))
}

fn sort_spilled(data: &mut File, offsets: &mut File, count: u64) -> Result<()> {
    let mut width = 1;
    while width < count {
        let mut output = tempfile::tempfile()?;
        let mut i = 0;
        while i < count {
            let mid = (i + width).min(count);
            let end = (mid + width).min(count);
            let mut j = mid;
            while i < mid || j < end {
                let take_left = if i == mid {
                    false
                } else if j == end {
                    true
                } else {
                    let a = read_u64_at(offsets, i * 8)?;
                    let b = read_u64_at(offsets, j * 8)?;
                    !compare_spilled(data, a, b)?.is_gt()
                };
                let index = if take_left { &mut i } else { &mut j };
                output.write_all(&read_u64_at(offsets, *index * 8)?.to_le_bytes())?;
                *index += 1;
            }
            i = end;
        }
        *offsets = output;
        width *= 2;
    }
    Ok(())
}

fn read_spilled_key(data: &mut File, offsets: &mut File, index: u64) -> Result<Vec<u8>> {
    let offset = read_u64_at(offsets, index * 8)?;
    let len = read_u64_at(data, offset)?;
    if len > volume::tree::MAX_KEY_BYTES as u64 {
        return Err(Error::Corruption(
            "invalid history scratch key length".into(),
        ));
    }
    let mut key = vec![0; len as usize];
    data.read_exact(&mut key)?;
    Ok(key)
}

impl HistoryRun {
    fn seek(&mut self, after: Option<&[u8]>) -> Result<u64> {
        let Some(key) = after else {
            return Ok(0);
        };
        match &mut self.storage {
            RunStorage::Small { keys, .. } => {
                Ok(keys.partition_point(|k| k.as_slice() <= key) as u64)
            }
            RunStorage::Spilled {
                data,
                offsets,
                count,
            } => {
                let (mut low, mut high) = (0, *count);
                while low < high {
                    let mid = low + (high - low) / 2;
                    if read_spilled_key(data, offsets, mid)?.as_slice() <= key {
                        low = mid + 1;
                    } else {
                        high = mid;
                    }
                }
                Ok(low)
            }
        }
    }

    fn next(&mut self, position: &mut u64) -> Result<Option<Vec<u8>>> {
        match &mut self.storage {
            RunStorage::Small { keys, .. } => {
                let Some(key) = keys.get(*position as usize).cloned() else {
                    return Ok(None);
                };
                *position += 1;
                Ok(Some(key))
            }
            RunStorage::Spilled {
                data,
                offsets,
                count,
            } => {
                if *position == *count {
                    return Ok(None);
                }
                let start = *position;
                let first = read_u64_at(offsets, start * 8)?;
                *position += 1;
                while *position < *count {
                    let other = read_u64_at(offsets, *position * 8)?;
                    if !compare_spilled(data, first, other)?.is_eq() {
                        break;
                    }
                    *position += 1;
                }
                read_spilled_key(data, offsets, start).map(Some)
            }
        }
    }
}
