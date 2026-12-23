use super::{BitRotScrubber, ScrubFinding, ScrubPassSummary, ScrubReport};
use crate::blob::references::payload_reference_header;
use model::{Error, Result, STRIPE_CHUNK_BYTES, log};
use std::{
    cell::{Cell, RefCell},
    num::NonZeroUsize,
    ops::Range,
};
use volume::{
    Address, PAGE_BYTES, Snapshot,
    page::PageRead,
    tree::{PageCursor, PageVisit, Tree},
};

impl BitRotScrubber {
    pub(super) fn scrub_extents_inner(&self) -> Result<ScrubReport> {
        self.scrub_extents_with(|snap, address, output| snap.read_bytes(address, output))
    }

    pub(super) fn scrub_extents_with(
        &self,
        mut read_bytes: impl FnMut(&Snapshot, Address, &mut [u8]) -> Result<()>,
    ) -> Result<ScrubReport> {
        // Serialize local ticks before checking admission or opening the snapshot so
        // a queued tick cannot use stale health or replace a newer root checkpoint.
        let mut continuation = self.local_pages.lock();
        if self.store.is_fenced() || self.store.is_draining() {
            return Ok(ScrubReport::default());
        }
        let snap = match self.store.snapshot() {
            Ok(snap) => snap,
            Err(error) => {
                *continuation = None;
                log_incomplete(None, &error);
                return Ok(ScrubReport::default());
            }
        };
        self.scrub_snapshot(&snap, &mut continuation, |address, output| {
            read_bytes(&snap, address, output)
        })
    }

    pub(super) fn scrub_snapshot(
        &self,
        snap: &Snapshot,
        continuation: &mut Option<(u64, PageCursor)>,
        read_bytes: impl FnMut(Address, &mut [u8]) -> Result<()>,
    ) -> Result<ScrubReport> {
        let mut report = ScrubReport::default();
        let mut cursor = continuation
            .take()
            .filter(|(generation, pages)| {
                *generation == snap.generation() && pages.root() == snap.root()
            })
            .map(|(_, pages)| pages)
            .unwrap_or_else(|| Tree::new(snap.root()).page_cursor());
        if snap.is_pin_revoked() {
            log_incomplete(None, &"snapshot pin revoked");
            return Ok(report);
        }
        let limit = NonZeroUsize::new(self.effective_max_extents_per_tick())
            .ok_or_else(|| Error::InvalidArgument("scrub extent limit must be nonzero".into()))?;
        let max_step = STRIPE_CHUNK_BYTES.min(self.store.limits().max_transfer_bytes);
        let mut buf = self.config.verify_payload_read.then(|| vec![0u8; max_step]);
        let reader = PhysicalReader {
            read_bytes: RefCell::new(read_bytes),
            max_step,
            last_extent: Cell::new(None),
        };

        // Enumerate through fresh physical reads, not the Snapshot's page cache.
        // The tree traversal owns both framed-page verification and packed-value
        // digests; PageVisit::Page is emitted only after the owning check succeeds.
        let extents_pass_done = cursor.visit_batch(&reader, limit, true, |visit| {
            if let PageVisit::ValueHeader { key, inline } = visit {
                let Some((addr, len)) = payload_reference_header(key, inline)?
                    .filter(|(address, _)| !volume::journal::is_segment_address(*address))
                else {
                    return Ok(());
                };
                let Some(buf) = buf.as_mut() else {
                    return Ok(());
                };
                reader.read_extent(addr, len, |read, chunk, range| {
                    read(chunk, &mut buf[..range.len()])
                })?;
            }
            reader.last_extent.set(None);
            report.extents_checked += 1;
            Ok(())
        });

        match extents_pass_done {
            Err(error) => {
                if let Error::Corruption(detail) = &error {
                    report.corruptions_detected += 1;
                    if let Some((addr, len)) = reader.last_extent.get() {
                        self.record_finding(
                            &mut report,
                            ScrubFinding::ExtentCorruption {
                                device: addr.device,
                                segment: addr.segment,
                                generation: addr.generation,
                                offset: addr.offset,
                                bytes: len as u64,
                                detail: detail.to_string(),
                            },
                        )?;
                    }
                }
                // The cursor contract requires discarding it on any error.
                // Never declare an incomplete pass complete; report what was
                // checked, and allow the caller to scrub other local/Tier 2 scopes.
                log_incomplete(reader.last_extent.get(), &error);
            }
            Ok(_) if snap.is_pin_revoked() => {
                log_incomplete(None, &"snapshot pin revoked");
            }
            Ok(true) => {
                let finding = ScrubFinding::PassCompleted(ScrubPassSummary::Extents {
                    extents_checked: report.extents_checked,
                    corruptions_detected: report.corruptions_detected,
                });
                self.record_finding(&mut report, finding)?;
            }
            Ok(false) => *continuation = Some((snap.generation(), cursor)),
        }
        Ok(report)
    }
}

/// Feed the existing tree codecs physical bytes. In particular, packed values
/// have no embedded page header: the tree verifies them against their parent
/// digest. Remember the current extent so even a cold-cache checksum failure
/// before a visit is emitted can be located.
struct PhysicalReader<F> {
    read_bytes: RefCell<F>,
    max_step: usize,
    last_extent: Cell<Option<(Address, usize)>>,
}

impl<F: FnMut(Address, &mut [u8]) -> Result<()>> PhysicalReader<F> {
    fn read_extent(
        &self,
        addr: Address,
        len: usize,
        mut consume: impl FnMut(&mut F, Address, Range<usize>) -> Result<()>,
    ) -> Result<()> {
        self.last_extent.set(Some((addr, len)));
        let mut read = self.read_bytes.borrow_mut();
        let mut off = 0;
        while off < len {
            let step = (len - off).min(self.max_step);
            let chunk_addr = Address {
                offset: u32::try_from(off)
                    .ok()
                    .and_then(|off| addr.offset.checked_add(off))
                    .ok_or_else(|| {
                        Error::Corruption("extent offset overflow during scrub".into())
                    })?,
                ..addr
            };
            consume(&mut read, chunk_addr, off..off + step)?;
            off += step;
        }
        Ok(())
    }
}

impl<F: FnMut(Address, &mut [u8]) -> Result<()>> PageRead for PhysicalReader<F> {
    fn read_page(&self, addr: Address) -> Result<[u8; PAGE_BYTES]> {
        let mut page = [0; PAGE_BYTES];
        self.read_extent(addr, PAGE_BYTES, |read, chunk, range| {
            read(chunk, &mut page[range])
        })?;
        Ok(page)
    }
}

fn log_incomplete(extent: Option<(Address, usize)>, error: &dyn std::fmt::Display) {
    log::warn(
        "gamja-pool",
        "local scrub pass incomplete",
        &[
            log::Field::debug("extent", &extent),
            log::Field::display("error", error),
        ],
    );
}
