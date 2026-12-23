//! Derived, memory-only record of metadata pages that may be written again.
//!
//! An empty map is always safe: it names nothing. A page enters `pending` only when a
//! durable commit dropped it from the new root, or a complete walk did not reach it.
//! It becomes a hole only through the release rules of the Group's owner: both root
//! slots past `retired_at`, that root published, no reader at or below it, and every
//! cached copy evicted.

use crate::{Address, PAGE_BYTES, SEGMENT_BYTES, SegmentRef};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

pub(crate) const SEGMENT_PAGES: usize = SEGMENT_BYTES as usize / PAGE_BYTES;
/// Listed pages that may wait for release. Past it a page is simply not reused until a walk.
const MAX_LISTED_PAGES: usize = 1 << 16;
/// Commits to wait after a walk found nothing: commits name the pages they replace,
/// so an immediate walk would only pay for the whole tree again.
const BARREN_WALK_GAP: u64 = 64;

/// `(device, segment)`.
pub(crate) type ExtentId = (u32, u64);
pub(crate) type PageBits = [u64; SEGMENT_PAGES / 64];

pub(crate) fn extent_of(address: Address) -> ExtentId {
    (address.device, address.segment)
}

pub(crate) fn page_of(address: Address) -> usize {
    address.offset as usize / PAGE_BYTES
}

pub(crate) fn set_bit(bits: &mut PageBits, page: usize) -> bool {
    let mask = 1 << (page % 64);
    let added = bits[page / 64] & mask == 0;
    bits[page / 64] |= mask;
    added
}

struct Holes {
    generation: u64,
    bits: Box<PageBits>,
    count: u32,
}

/// At most 2 KiB per extent of the region.
type HoleMap = BTreeMap<ExtentId, Holes>;

/// Pages a commit replaced are listed; pages a walk did not reach are bits.
struct Batch {
    retired_at: u64,
    listed: Vec<Address>,
    walked: HoleMap,
}

/// Pages that met the release rules and may still be cached.
#[derive(Default)]
pub(crate) struct Released {
    listed: Vec<Address>,
    walked: Vec<HoleMap>,
}

impl Released {
    pub(crate) fn is_empty(&self) -> bool {
        self.listed.is_empty() && self.walked.is_empty()
    }

    /// The pages to evict one by one, `None` when a walk found some and every cache
    /// is to be emptied.
    pub(crate) fn addresses(&self) -> Option<&[Address]> {
        self.walked.is_empty().then_some(&self.listed)
    }
}

#[derive(Default)]
pub(crate) struct PageMap {
    holes: HoleMap,
    /// Holes per member device.
    free: BTreeMap<u32, u64>,
    pending: VecDeque<Batch>,
    listed_pages: usize,
    walked_pages: u64,
    /// Holes handed to the write that has not committed yet.
    taken: HashSet<Address>,
    /// Generation of the last write that filled a hole, per extent.
    filled: BTreeMap<ExtentId, u64>,
    /// Extents queued to be freed whole. None of their pages may become a hole.
    retiring: BTreeSet<SegmentRef>,
    /// Changes when extents are freed or the map is dropped; a walk begun before is void.
    epoch: u64,
    /// Generation from which another walk is worth its cost.
    next_walk: u64,
    /// Capacity changed without a commit since the last walk began.
    woken: bool,
    /// A reader holds back the oldest pending pages.
    held: bool,
    /// A walk has begun and not ended. At most one at a time: the result of an
    /// older one could name a page that was filled since.
    walking: bool,
    /// A walk could not read the tree: nothing is reused until the next open.
    stopped: bool,
}

impl PageMap {
    #[cfg(test)]
    pub(crate) fn is_hole(&self, address: Address) -> bool {
        let held = self.holes.get(&extent_of(address));
        let page = page_of(address);
        held.is_some_and(|held| held.bits[page / 64] & (1 << (page % 64)) != 0)
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn walk_due(&self, generation: u64) -> bool {
        !self.stopped && (self.woken || generation >= self.next_walk)
    }

    pub(crate) fn wake(&mut self) {
        self.woken = true;
    }

    /// `false`: a walk is running, or nothing is ever reused again.
    pub(crate) fn start_walk(&mut self) -> bool {
        if self.walking || self.stopped {
            return false;
        }
        (self.walking, self.woken) = (true, false);
        true
    }

    /// The walk's own pin held pages back, which is no news for the next walk.
    pub(crate) fn end_walk(&mut self) {
        (self.walking, self.held) = (false, false);
    }

    /// A walk finished; `generation` is the root it read.
    pub(crate) fn walked(&mut self, generation: u64, found: bool) {
        self.next_walk = if found {
            0
        } else {
            generation + BARREN_WALK_GAP
        };
    }

    /// The outcome of one release: a reader that let go needs no commit to do so.
    pub(crate) fn note_release(&mut self, held: bool, released: bool) {
        self.woken |= self.held && released;
        self.held = held;
    }

    /// Unknown bounds disqualify all space: drop the map and add nothing more.
    pub(crate) fn stop(&mut self) {
        self.clear();
        self.stopped = true;
    }

    pub(crate) fn pending_pages(&self) -> u64 {
        self.listed_pages as u64 + self.walked_pages
    }

    pub(crate) fn free_pages(&self, usable: impl Fn(u32) -> bool) -> u64 {
        let usable = self.free.iter().filter(|(device, _)| usable(**device));
        usable.map(|(_, pages)| pages).sum()
    }

    pub(crate) fn retire(&mut self, retired_at: u64, pages: Vec<Address>) {
        if self.stopped || pages.is_empty() {
            return;
        }
        if self.listed_pages + pages.len() > MAX_LISTED_PAGES {
            // Only a walk finds these again.
            self.next_walk = 0;
            return;
        }
        self.listed_pages += pages.len();
        self.pending.push_back(Batch {
            retired_at,
            listed: pages,
            walked: HoleMap::new(),
        });
    }

    /// Queue what a walk of root `retired_at` did not reach, as `(extent, extent
    /// generation, pages)`. `false`: it named nothing.
    pub(crate) fn retire_walked(
        &mut self,
        retired_at: u64,
        dead: impl Iterator<Item = (ExtentId, u64, Box<PageBits>)>,
    ) -> bool {
        let walked: HoleMap = dead
            .filter_map(|(extent, generation, bits)| {
                let count = bits.iter().map(|word| word.count_ones()).sum();
                let holes = Holes {
                    generation,
                    bits,
                    count,
                };
                (count != 0).then_some((extent, holes))
            })
            .collect();
        if self.stopped || walked.is_empty() {
            return false;
        }
        self.walked_pages += walked.values().map(|h| u64::from(h.count)).sum::<u64>();
        self.pending.push_back(Batch {
            retired_at,
            listed: Vec::new(),
            walked,
        });
        true
    }

    /// The oldest generation still waiting for release.
    pub(crate) fn oldest_pending(&self) -> Option<u64> {
        self.pending.iter().map(|batch| batch.retired_at).min()
    }

    /// Remove and return the pages of every batch `safe` accepts. The caller evicts
    /// them from all caches and then hands them to [`Self::offer`].
    pub(crate) fn ready(&mut self, mut safe: impl FnMut(u64) -> bool) -> Released {
        let mut ready = Released::default();
        self.pending.retain_mut(|batch| {
            let release = safe(batch.retired_at);
            if release {
                ready.listed.append(&mut batch.listed);
                if !batch.walked.is_empty() {
                    let walked = std::mem::take(&mut batch.walked);
                    self.walked_pages -= walked.values().map(|h| u64::from(h.count)).sum::<u64>();
                    ready.walked.push(walked);
                }
            }
            !release
        });
        self.listed_pages -= ready.listed.len();
        ready
    }

    pub(crate) fn offer(&mut self, released: Released) {
        self.offer_pages(&released.listed);
        for (extent, holes) in released.walked.into_iter().flatten() {
            let words = holes.bits.iter().copied().enumerate();
            self.add(extent, holes.generation, words);
        }
    }

    fn offer_pages(&mut self, pages: &[Address]) {
        for &address in pages {
            // Page zero is the extent header and is never a hole.
            let page = page_of(address);
            if page != 0 {
                let word = (page / 64, 1 << (page % 64));
                self.add(extent_of(address), address.generation, [word]);
            }
        }
    }

    /// Mark holes, unless the extent is queued to be freed or was rewritten.
    fn add(
        &mut self,
        extent: ExtentId,
        generation: u64,
        words: impl IntoIterator<Item = (usize, u64)>,
    ) {
        let segment = SegmentRef {
            device: extent.0,
            segment: extent.1,
            generation,
        };
        if self.retiring.contains(&segment) {
            return;
        }
        let holes = self.holes.entry(extent).or_insert_with(|| Holes {
            generation,
            bits: Box::new([0; SEGMENT_PAGES / 64]),
            count: 0,
        });
        if holes.generation != generation {
            return;
        }
        let mut added = 0;
        for (word, bits) in words {
            added += (bits & !holes.bits[word]).count_ones();
            holes.bits[word] |= bits;
        }
        holes.count += added;
        *self.free.entry(extent.0).or_default() += u64::from(added);
    }

    /// Hand out the lowest hole on a usable device, so neighbours stay adjacent.
    pub(crate) fn take(
        &mut self,
        generation: u64,
        usable: impl Fn(u32) -> bool,
    ) -> Option<Address> {
        let (&extent, holes) = self
            .holes
            .iter_mut()
            .find(|((device, _), _)| usable(*device))?;
        let (word, bits) = holes
            .bits
            .iter_mut()
            .enumerate()
            .find(|(_, bits)| **bits != 0)?;
        let bit = bits.trailing_zeros() as usize;
        *bits &= !(1 << bit);
        holes.count -= 1;
        let address = Address {
            device: extent.0,
            segment: extent.1,
            generation: holes.generation,
            offset: ((word * 64 + bit) * PAGE_BYTES) as u32,
        };
        if holes.count == 0 {
            self.holes.remove(&extent);
        }
        *self.free.entry(extent.0).or_default() -= 1;
        self.taken.insert(address);
        self.filled.insert(extent, generation);
        Some(address)
    }

    /// True for a hole the uncommitted write has filled: its content is not committed.
    pub(crate) fn is_taken(&self, address: Address) -> bool {
        !self.taken.is_empty() && self.taken.contains(&address)
    }

    pub(crate) fn committed(&mut self) {
        self.taken.clear();
    }

    pub(crate) fn roll_back(&mut self) {
        let taken: Vec<_> = self.taken.drain().collect();
        self.offer_pages(&taken);
    }

    /// The generation of the last write that filled a hole in `extent`.
    pub(crate) fn filled_at(&self, extent: ExtentId) -> Option<u64> {
        self.filled.get(&extent).copied()
    }

    /// Every page the map already accounts for, as a hole or as pending.
    pub(crate) fn known(&self) -> BTreeMap<ExtentId, Box<PageBits>> {
        let mut known = BTreeMap::new();
        let empty = || Box::new([0; SEGMENT_PAGES / 64]);
        let walked = self.pending.iter().flat_map(|batch| &batch.walked);
        for (&extent, holes) in self.holes.iter().chain(walked) {
            let bits: &mut Box<PageBits> = known.entry(extent).or_insert_with(empty);
            for (out, held) in bits.iter_mut().zip(holes.bits.iter()) {
                *out |= held;
            }
        }
        for address in self.pending.iter().flat_map(|batch| &batch.listed) {
            let bits = known.entry(extent_of(*address)).or_insert_with(empty);
            set_bit(bits, page_of(*address));
        }
        known
    }

    /// An extent leaves page accounting before extent accounting owns it.
    pub(crate) fn retire_extent(&mut self, segment: SegmentRef) {
        self.forget((segment.device, segment.segment));
        self.retiring.insert(segment);
    }

    /// Drop everything recorded about an extent that is freed or rewritten.
    pub(crate) fn forget(&mut self, extent: ExtentId) {
        if let Some(holes) = self.holes.remove(&extent) {
            *self.free.entry(extent.0).or_default() -= u64::from(holes.count);
        }
        for batch in &mut self.pending {
            let before = batch.listed.len();
            batch.listed.retain(|address| extent_of(*address) != extent);
            self.listed_pages -= before - batch.listed.len();
            if let Some(holes) = batch.walked.remove(&extent) {
                self.walked_pages -= u64::from(holes.count);
            }
        }
        self.pending
            .retain(|batch| !batch.listed.is_empty() || !batch.walked.is_empty());
        self.filled.remove(&extent);
        self.retiring
            .retain(|segment| (segment.device, segment.segment) != extent);
        self.epoch += 1;
        self.woken = true;
    }

    /// Forget holes and pending pages. What forbids reuse stays.
    pub(crate) fn clear(&mut self) {
        let (epoch, walking, stopped) = (self.epoch + 1, self.walking, self.stopped);
        *self = Self {
            epoch,
            walking,
            stopped,
            filled: std::mem::take(&mut self.filled),
            retiring: std::mem::take(&mut self.retiring),
            ..Self::default()
        };
    }
}
