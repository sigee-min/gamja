use super::super::*;
use super::{CollectionStats, OnlineReclaimStats};
use crate::space;
use std::collections::BTreeSet;

impl Group {
    pub(super) fn rebuild_free_banks(
        &mut self,
        epoch: u64,
        bank2: &[Vec<[u8; PAGE_BYTES]>],
    ) -> Result<CollectionStats> {
        let mut stats = CollectionStats::default();
        let mut free_pages: Vec<[u8; PAGE_BYTES]> = Vec::with_capacity(format::BANK_PAGES);
        for (i, live_pages) in bank2.iter().enumerate() {
            let bank = 1 - self.devices[i].bank;
            let high = (self.devices[i].tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let mut digest = blake3::Hasher::new();
            free_pages.clear();
            for (page, live) in live_pages.iter().enumerate() {
                if space::verify(live, self.devices[i].header.id, 2, page)? != epoch {
                    return Err(Error::Corruption("stale GC live bitmap epoch".into()));
                }
                let mut free = space::blank(self.devices[i].header.id, bank, epoch, page);
                let begin = page as u64 * space::BITS_PER_PAGE;
                let end = (begin + space::BITS_PER_PAGE).min(high);
                for segment in begin..end {
                    let yes = space::bit(live, segment - begin);
                    if yes {
                        stats.retained_segments += 1;
                    } else {
                        stats.free_segments += 1;
                        space::set(&mut free, segment - begin, true);
                    }
                }
                space::seal(&mut free);
                digest.update(&free);
                free_pages.push(free);
            }
            if !free_pages.is_empty() {
                self.write_pages(i, space::offset(bank, 0)?, free_pages.as_flattened())?;
            }
            self.devices[i].bank = bank;
            self.devices[i].bank_digest = *digest.finalize().as_bytes();
            self.devices[i].free_cursor = 0;
        }
        self.mode.metadata_headroom = None;
        stats.generation = self.commit(self.root())?;
        Ok(stats)
    }

    /// Close open payload append cursors without requiring drained maintenance mode.
    /// Existing committed bytes remain readable; subsequent payload appends open fresh segments.
    pub(crate) fn seal_active_data_segments(&mut self) -> Result<bool> {
        self.healthy()?;
        let mut closed_any = false;
        for d in &mut self.devices {
            if d.data.take().is_some() {
                closed_any = true;
            }
        }
        Ok(closed_any)
    }

    /// Atomically mark verified, closed, epoch-safe segments as reusable in the alternate
    /// allocation bank without draining concurrent readers or writers.
    ///
    /// Caller (`Store::reclaim_eligible_segments`) MUST ensure:
    /// 1. Every segment in `segments` was verified unreachable at `G_retire` and no active
    ///    un-revoked reader holds a generation `<= G_retire`.
    /// 2. No active un-revoked reader holds a generation `< self.bank_history.last_bank_swap_gen()` so
    ///    overwriting `1 - current_bank` cannot disturb any live snapshot reader.
    /// 3. `needs_pre_reclaim_commit(max_retired_at)` is already satisfied so both recovery root
    ///    slots reference `current_bank` and generations `>= max_retired_at`.
    pub(crate) fn reclaim_closed_segments_online(
        &mut self,
        segments: &mut [SegmentRef],
    ) -> Result<OnlineReclaimStats> {
        self.healthy()?;
        self.rollback_uncommitted()?;
        if segments.is_empty() {
            return Ok(OnlineReclaimStats::default());
        }

        let (per_device, reclaimed_segments, reclaimed_bytes) =
            self.collect_reclaimable_segments(segments)?;
        if reclaimed_segments == 0 {
            return Ok(OnlineReclaimStats::default());
        }

        let epoch = self
            .generation()
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("GC epoch exhausted".into()))?;
        // A freed extent leaves page accounting before extent accounting may reuse it.
        for segment in segments.iter() {
            self.pages.forget((segment.device, segment.segment));
        }
        self.rewrite_reclaimed_banks(epoch, &per_device)?;

        self.mode.metadata_headroom = None;
        let generation = self.commit(self.root())?;
        Ok(OnlineReclaimStats {
            reclaimed_segments,
            reclaimed_bytes,
            generation,
        })
    }

    fn rewrite_reclaimed_banks(&mut self, epoch: u64, per_device: &[BTreeSet<u64>]) -> Result<()> {
        for (i, newly_free) in per_device.iter().enumerate() {
            if newly_free.is_empty() {
                continue;
            }
            let old_bank = self.devices[i].bank;
            let new_bank = 1 - old_bank;
            let dev_id = self.devices[i].header.id;
            let high = (self.devices[i].tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
            let free_cursor = self.devices[i].free_cursor;
            let active_data = self.devices[i].data.as_ref().map(|c| c.segment);
            let active_meta = self.devices[i].metadata.as_ref().map(|c| c.segment);
            let mut digest = blake3::Hasher::new();

            for page in 0..format::BANK_PAGES {
                let mut old_page = [0; PAGE_BYTES];
                io::read(
                    &self.devices[i].physical.file,
                    space::offset(old_bank, page)?,
                    &mut old_page,
                )?;
                space::verify(&old_page, dev_id, old_bank, page)?;

                let mut free = space::blank(dev_id, new_bank, epoch, page);
                let begin = page as u64 * space::BITS_PER_PAGE;
                let end = (begin + space::BITS_PER_PAGE).min(high);

                if begin < end {
                    // Preserve unconsumed free bits from the current bank.
                    for segment in begin.max(free_cursor)..end {
                        if Some(segment) == active_data || Some(segment) == active_meta {
                            continue;
                        }
                        if space::bit(&old_page, segment - begin) {
                            space::set(&mut free, segment - begin, true);
                        }
                    }
                    // Mark newly verified unreachable closed segments as reusable.
                    for &segment in newly_free.range(begin..end) {
                        space::set(&mut free, segment - begin, true);
                    }
                }

                space::seal(&mut free);
                digest.update(&free);
                self.write_page(i, space::offset(new_bank, page)?, &free)?;
            }

            self.devices[i].bank = new_bank;
            self.devices[i].bank_digest = *digest.finalize().as_bytes();
            self.devices[i].free_cursor = 0;
        }
        Ok(())
    }
}
