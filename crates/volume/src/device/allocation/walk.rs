//! Complete reachability proof over one committed root, for every allocated extent.
//!
//! The pages it finds dead are dead in root `generation`, not necessarily in the
//! other root slot or for an older reader. They are queued as retired at that
//! generation and pass the same release rules as any other retired page.

use super::pages::{ExtentId, PageBits, Released, SEGMENT_PAGES, page_of, set_bit};
use crate::{
    Address, Error, PAGE_BYTES, Result, SEGMENT_BYTES,
    device::{Group, SegmentRef, SnapshotReader},
    format,
    tree::Tree,
};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
};

/// Closed extents listed in one call.
const LIST_BATCH: usize = 256;

struct Candidate {
    generation: u64,
    /// Pages below this index have been allocated in the walked root's image.
    end: usize,
    live: Box<PageBits>,
}

pub(crate) struct Walk {
    pub(crate) generation: u64,
    epoch: u64,
    root: Option<Address>,
    /// The append cursors' extents and the pages each has used.
    open: Vec<(SegmentRef, usize)>,
    /// Where the allocated bytes of each walked member end.
    ends: BTreeMap<u32, u64>,
    /// Pages the map held at the start; they count as live.
    known: BTreeMap<ExtentId, Box<PageBits>>,
    extents: BTreeMap<ExtentId, Candidate>,
}

impl Walk {
    /// Runs without the writer: `reader` must stay registered until this returns.
    pub(crate) fn run(&mut self, reader: &SnapshotReader, cancel: &AtomicBool) -> Result<()> {
        let mut chosen = std::mem::take(&mut self.open);
        let mut cursor = Default::default();
        loop {
            let mut closed = Vec::new();
            let more = reader.allocated_closed_segments_batch(
                u64::MAX,
                &mut cursor,
                LIST_BATCH,
                &mut closed,
            )?;
            for segment in closed {
                let Some(&end) = self.ends.get(&segment.device) else {
                    continue;
                };
                let base = format::DATA_START + segment.segment * SEGMENT_BYTES;
                let pages = end.saturating_sub(base) / PAGE_BYTES as u64;
                chosen.push((segment, pages as usize));
            }
            if !more {
                break;
            }
        }
        for (segment, end) in chosen {
            let id = (segment.device, segment.segment);
            let live = self.known.remove(&id);
            self.extents.insert(
                id,
                Candidate {
                    generation: segment.generation,
                    end: end.min(SEGMENT_PAGES),
                    live: live.unwrap_or_else(|| Box::new([0; SEGMENT_PAGES / 64])),
                },
            );
        }
        let extents = &mut self.extents;
        if extents.is_empty() {
            return Ok(());
        }
        Tree::new(self.root).visit_pages(reader, |address| {
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Conflict("the store is closing".into()));
            }
            if let Some(candidate) = extents.get_mut(&(address.device, address.segment)) {
                set_bit(&mut candidate.live, page_of(address));
            }
            Ok(())
        })
    }
}

impl Group {
    /// Capture what a walk of the current root needs. The caller holds the writer,
    /// so no write is in flight. `None`: a walk is running or reuse has stopped.
    pub(crate) fn begin_walk(&mut self) -> Option<Walk> {
        if !self.pages.start_walk() {
            return None;
        }
        let excluded = self.excluded_device();
        let members = || {
            self.devices
                .iter()
                .filter(|d| Some(d.header.id) != excluded)
        };
        let open = members()
            .flat_map(|device| {
                let cursors = [&device.data, &device.metadata].into_iter().flatten();
                cursors.map(|active| {
                    let segment = SegmentRef {
                        device: device.header.id,
                        segment: active.segment,
                        generation: active.generation,
                    };
                    (segment, active.used as usize / PAGE_BYTES)
                })
            })
            .collect();
        let ends = members()
            .map(|d| (d.header.id, d.tail.min(d.capacity)))
            .collect();
        Some(Walk {
            generation: self.generation(),
            epoch: self.pages.epoch(),
            root: self.root(),
            open,
            ends,
            known: self.pages.known(),
            extents: BTreeMap::new(),
        })
    }

    /// Walk and release for a Group that no reader and no cache exists for yet.
    pub(crate) fn rebuild_pages_unshared(&mut self) -> Result<()> {
        let reader = self.snapshot_reader()?;
        if let Some(mut walk) = self.begin_walk() {
            let result = walk.run(&reader, &AtomicBool::new(false));
            self.finish_walk(walk, result);
        }
        drop(reader);
        self.release_unshared_pages()
    }

    /// Before an open writes anything: walk unless the floors and a recovered
    /// overlay of `overlay_bytes` are covered already.
    pub(crate) fn rebuild_pages_for_open(&mut self, overlay_bytes: usize) -> Result<()> {
        let need = self.page_floors().total() + 2 * (overlay_bytes / PAGE_BYTES) as u64;
        if self.writable_pages()? < need {
            self.rebuild_pages_unshared()?;
        }
        Ok(())
    }

    /// Release for a Group that no reader and no cache exists for.
    pub(crate) fn release_unshared_pages(&mut self) -> Result<()> {
        if self.retired_pages_need_root_commit() {
            self.commit(self.root())?;
        }
        let ready = self.releasable_pages(|_| true);
        self.pages.offer(ready);
        Ok(())
    }

    /// The oldest retired page is still named by a root slot.
    pub(crate) fn retired_pages_need_root_commit(&self) -> bool {
        self.pages
            .oldest_pending()
            .is_some_and(|retired_at| self.needs_pre_reclaim_commit(retired_at))
    }

    /// Retired pages that both root slots have passed and `unread` accepts. The
    /// caller evicts them from every cache before it offers them as holes.
    pub(crate) fn releasable_pages(&mut self, mut unread: impl FnMut(u64) -> bool) -> Released {
        let mut pages = std::mem::take(&mut self.pages);
        let ready = pages
            .ready(|retired_at| !self.needs_pre_reclaim_commit(retired_at) && unread(retired_at));
        self.pages = pages;
        ready
    }

    fn stop_page_reuse(&mut self, error: &crate::Error) {
        model::log::warn(
            "volume.pages",
            "metadata page reuse stopped: the reachability walk failed",
            &[model::log::Field::display("error", error)],
        );
        self.pages.stop();
    }

    /// Queue what a complete walk did not reach. A walk that outlived an extent being
    /// freed or the map being dropped adds nothing.
    pub(crate) fn finish_walk(&mut self, walk: Walk, result: Result<()>) {
        self.pages.end_walk();
        if walk.epoch != self.pages.epoch() {
            return;
        }
        if let Err(error) = result {
            return self.stop_page_reuse(&error);
        }
        let dead = walk.extents.into_iter().map(|(extent, candidate)| {
            let mut bits = candidate.live;
            for (index, word) in bits.iter_mut().enumerate() {
                let allocated = match candidate.end.saturating_sub(index * 64) {
                    pages if pages >= 64 => u64::MAX,
                    pages => (1 << pages) - 1,
                };
                *word = !*word & allocated;
            }
            // Page zero is the extent header.
            bits[0] &= !1;
            (extent, candidate.generation, bits)
        });
        let found = self.pages.retire_walked(walk.generation, dead);
        self.pages.walked(walk.generation, found);
    }
}
