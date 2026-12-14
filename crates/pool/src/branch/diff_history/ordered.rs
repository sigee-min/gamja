//! A disposable run, shared across short-lived service registries. Only
//! generation-index records in (lower, upper] can enter the run. A restart
//! or eviction rebuilds that window once, then seeks past the portable key.
//! Anonymous files keep both keys and the sort permutation off the heap.
use super::{ScanCtx, Window};
use branch::keys;
use model::{Result, cache::ShardedTtlClockCache};
use parking_lot::Mutex;
use std::{
    cmp::Ordering,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    sync::{Arc, LazyLock, Weak},
    time::Duration,
};

type Shared = Arc<Mutex<Run>>;
static RUNS: LazyLock<ShardedTtlClockCache<Window, Shared>> =
    LazyLock::new(|| ShardedTtlClockCache::new(32, Duration::from_secs(300)));

pub(super) fn release(window: &Window) {
    RUNS.remove(window);
}

pub(super) fn open(ctx: &mut ScanCtx<'_>, window: Window, prefix: &[u8]) -> Result<Shared> {
    let store = ctx.catalog.store();
    if let Some(run) = RUNS.get(&window)
        && run.lock().owner.ptr_eq(&Arc::downgrade(store))
    {
        return Ok(run);
    }
    RUNS.purge_expired();
    let mut run = Run {
        owner: Arc::downgrade(store),
        data: tempfile::tempfile()?,
        offsets: tempfile::tempfile()?,
        count: 0,
    };
    let end = keys::branch_hist_gen_seek_after(window.upper);
    let mut cursor = keys::branch_hist_gen_seek_after(window.lower).map(Vec::from);
    while let Some(start) = cursor {
        let page = ctx.snap.scan_prefix_until(
            keys::HIST_GEN,
            Some(&start),
            end.as_ref().map(|v| v.as_slice()),
            1,
        )?;
        ctx.history_index_visits += page.entries.len() as u64;
        ctx.peak_history_keys = ctx.peak_history_keys.max(page.entries.len());
        for (raw, value) in &page.entries {
            let (_, key) = keys::decode_branch_hist_gen_key(raw)?;
            keys::decode_history_change_kind(value)?;
            if key.starts_with(prefix) {
                run.push(key)?;
            }
        }
        cursor = page.next_cursor.clone();
    }
    run.sort()?;
    let run = Arc::new(Mutex::new(run));
    RUNS.insert(window, run.clone());
    Ok(run)
}

pub(super) struct Run {
    // A reopened or cloned volume can have the same on-disk UUID.
    owner: Weak<volume::Store>,
    data: File,
    offsets: File,
    count: u64,
}

fn number(file: &mut File, offset: u64) -> Result<u64> {
    let mut bytes = [0; 8];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

impl Run {
    fn push(&mut self, key: &[u8]) -> Result<()> {
        self.offsets
            .write_all(&self.data.stream_position()?.to_le_bytes())?;
        self.data.write_all(&(key.len() as u64).to_le_bytes())?;
        self.data.write_all(key)?;
        self.count += 1;
        Ok(())
    }

    fn offset(&mut self, index: u64) -> Result<u64> {
        number(&mut self.offsets, index * 8)
    }

    // Compare chunks without keeping a second candidate resident.
    fn compare(&mut self, a: u64, b: u64) -> Result<Ordering> {
        let left = number(&mut self.data, a)?;
        let right = number(&mut self.data, b)?;
        let mut x = [0; 256];
        let mut y = [0; 256];
        let mut pos = 0;
        while pos < left.min(right) {
            let n = (left.min(right) - pos).min(256) as usize;
            self.data.seek(SeekFrom::Start(a + 8 + pos))?;
            self.data.read_exact(&mut x[..n])?;
            self.data.seek(SeekFrom::Start(b + 8 + pos))?;
            self.data.read_exact(&mut y[..n])?;
            let order = x[..n].cmp(&y[..n]);
            if !order.is_eq() {
                return Ok(order);
            }
            pos += n as u64;
        }
        Ok(left.cmp(&right))
    }

    // Bottom-up merge sort only moves fixed-width offsets.
    fn sort(&mut self) -> Result<()> {
        let mut width = 1;
        while width < self.count {
            let mut output = tempfile::tempfile()?;
            let mut i = 0;
            while i < self.count {
                let mid = (i + width).min(self.count);
                let end = (mid + width).min(self.count);
                let mut j = mid;
                while i < mid || j < end {
                    let take_left = if i == mid {
                        false
                    } else if j == end {
                        true
                    } else {
                        let a = self.offset(i)?;
                        let b = self.offset(j)?;
                        !self.compare(a, b)?.is_gt()
                    };
                    let index = if take_left { &mut i } else { &mut j };
                    output.write_all(&self.offset(*index)?.to_le_bytes())?;
                    *index += 1;
                }
                i = end;
            }
            self.offsets = output;
            width *= 2;
        }
        Ok(())
    }

    fn key(&mut self, index: u64) -> Result<Vec<u8>> {
        let offset = self.offset(index)?;
        let len = number(&mut self.data, offset)?;
        if len > volume::tree::MAX_KEY_BYTES as u64 {
            return Err(model::Error::Corruption(
                "invalid history scratch key length".into(),
            ));
        }
        let mut key = vec![0; len as usize];
        self.data.read_exact(&mut key)?;
        Ok(key)
    }

    pub(super) fn seek(&mut self, after: Option<&[u8]>) -> Result<u64> {
        let Some(key) = after else { return Ok(0) };
        let (mut low, mut high) = (0, self.count);
        while low < high {
            let mid = low + (high - low) / 2;
            if self.key(mid)?.as_slice() <= key {
                low = mid + 1
            } else {
                high = mid
            }
        }
        Ok(low)
    }

    pub(super) fn next(&mut self, position: &mut u64) -> Result<Option<Vec<u8>>> {
        if *position == self.count {
            return Ok(None);
        }
        let start = *position;
        let first = self.offset(start)?;
        *position += 1;
        while *position < self.count {
            let other = self.offset(*position)?;
            if !self.compare(first, other)?.is_eq() {
                break;
            }
            *position += 1;
        }
        self.key(start).map(Some)
    }
}

#[test]
fn spill_orders_binary_prefixes_and_seeks_past_all_versions() -> Result<()> {
    let mut run = Run {
        owner: Weak::new(),
        data: tempfile::tempfile()?,
        offsets: tempfile::tempfile()?,
        count: 0,
    };
    let base = vec![0xff; 512];
    let low = [base.as_slice(), &[0]].concat();
    let high = [base.as_slice(), &[0xff]].concat();
    for key in [&high, &low, &base, &high, &low] {
        run.push(key)?;
    }
    run.sort()?;
    let mut index = 0;
    assert_eq!(run.next(&mut index)?, Some(base));
    assert_eq!(run.next(&mut index)?, Some(low.clone()));
    assert_eq!(index, run.seek(Some(&low))?);
    assert_eq!(run.next(&mut index)?, Some(high));
    assert_eq!(run.next(&mut index)?, None);
    Ok(())
}
