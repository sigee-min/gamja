use super::range::{
    RangeStep, ScanRange, clamp_forward_cursor, classify_range_step, init_reverse_cursor,
    update_cursor,
};
use crate::keys::{
    self, HIST, OverlayEntry, OverlayHistoryEntry, decode_hist_suffix,
    decode_overlay_history_value, decode_overlay_value,
};
use contracts::branch::BranchId;
use model::Result;
use std::sync::Arc;
use volume::{Scan, Snapshot, tree::MAX_SCAN};

#[derive(Debug)]
enum OwnedHistoryValue {
    // Keep the scan lease with the validated payload. Only the last pending
    // key can carry a previous page across a refill.
    Live {
        page: Arc<Scan>,
        row: usize,
        offset: usize,
    },
    Tombstone,
    Absent,
}

impl OwnedHistoryValue {
    fn as_entry(&self) -> OverlayHistoryEntry<'_> {
        match self {
            Self::Live { page, row, offset } => {
                OverlayHistoryEntry::Live(&page.entries[*row].1[*offset..])
            }
            Self::Tombstone => OverlayHistoryEntry::Tombstone,
            Self::Absent => OverlayHistoryEntry::Absent,
        }
    }

    fn as_option_bytes(&self) -> Option<&[u8]> {
        match self.as_entry() {
            OverlayHistoryEntry::Live(bytes) => Some(bytes),
            OverlayHistoryEntry::Tombstone | OverlayHistoryEntry::Absent => None,
        }
    }
}

/// Streaming `\x82branch_hi2/` or `\x82branch_oh2/<id>\0` scanner resolving pre-image values
/// for historical `as_of` and nested branch cutoff reads.
pub(super) struct HistoryIter<'a> {
    snap: &'a Snapshot,
    prefix: Vec<u8>,
    allow_absent: bool,
    as_of_gen: u64,
    range: ScanRange<'a>,
    hist_start: Vec<u8>,
    hist_end: Option<Vec<u8>>,
    cursor: Option<Vec<u8>>,
    exhausted: bool,
    refill_limit: usize,
    current_uk: Option<Vec<u8>>,
    current_emitted: bool,
    pending_val: Option<OwnedHistoryValue>,
    buf: Vec<(Vec<u8>, OwnedHistoryValue)>,
    pos: usize,
}

impl<'a> HistoryIter<'a> {
    /// Open a streaming COW pre-image history scanner over `\x82branch_hi2/` pinned to `as_of_gen`.
    pub(super) fn new(snap: &'a Snapshot, as_of_gen: u64, range: ScanRange<'a>) -> Result<Self> {
        Self::with_prefix(snap, HIST.to_vec(), as_of_gen, range, false)
    }

    /// Open a streaming parent-overlay history scanner over `\x82branch_oh2/<branch_id>\0`
    /// pinned to `cutoff_gen`.
    pub(super) fn new_overlay_history(
        snap: &'a Snapshot,
        branch_id: &BranchId,
        cutoff_gen: u64,
        range: ScanRange<'a>,
    ) -> Result<Self> {
        Self::with_prefix(
            snap,
            keys::branch_ohist_branch_prefix(branch_id),
            cutoff_gen,
            range,
            true,
        )
    }

    fn with_prefix(
        snap: &'a Snapshot,
        prefix: Vec<u8>,
        as_of_gen: u64,
        range: ScanRange<'a>,
        allow_absent: bool,
    ) -> Result<Self> {
        crate::require_ordered_history(snap)?;
        let hist_start = keys::history_bound(&prefix, range.start_inclusive);
        let hist_end = range.end_exclusive.map(|e| keys::history_bound(&prefix, e));

        let mut exhausted = range.is_empty() || !snap.may_contain_prefix(&prefix);
        let mut cursor = None;
        if !exhausted {
            if range.forward {
                let seek = match range.after_exclusive {
                    Some(a) if a >= range.start_inclusive => {
                        let mut v = keys::history_bound(&prefix, a);
                        v.extend_from_slice(&u64::MAX.to_be_bytes());
                        clamp_forward_cursor(&v)
                    }
                    _ => clamp_forward_cursor(&hist_start),
                };
                cursor = Some(seek);
            } else {
                (cursor, exhausted) = init_reverse_cursor(&range, keys::prefix_end(&prefix), |e| {
                    keys::history_bound(&prefix, e)
                });
            }
        }

        Ok(Self {
            snap,
            prefix,
            allow_absent,
            as_of_gen,
            range,
            hist_start,
            hist_end,
            cursor,
            exhausted,
            refill_limit: 1,
            current_uk: None,
            current_emitted: false,
            pending_val: None,
            buf: Vec::new(),
            pos: 0,
        })
    }

    /// Returns `true` when no further historical pre-images remain in `range`.
    pub(super) const fn is_exhausted(&self) -> bool {
        self.exhausted && self.pos >= self.buf.len()
    }

    fn decode_value(&self, page: &Arc<Scan>, row: usize) -> Result<OwnedHistoryValue> {
        let raw = &page.entries[row].1;
        let entry = if self.allow_absent {
            decode_overlay_history_value(raw)?
        } else {
            match decode_overlay_value(raw)? {
                OverlayEntry::Live(bytes) => OverlayHistoryEntry::Live(bytes),
                OverlayEntry::Tombstone => OverlayHistoryEntry::Tombstone,
            }
        };
        Ok(match entry {
            OverlayHistoryEntry::Live(bytes) => OwnedHistoryValue::Live {
                page: Arc::clone(page),
                row,
                offset: raw.len() - bytes.len(),
            },
            OverlayHistoryEntry::Tombstone => OwnedHistoryValue::Tombstone,
            OverlayHistoryEntry::Absent => OwnedHistoryValue::Absent,
        })
    }

    fn flush_reverse_pending(&mut self) {
        if let (Some(uk), Some(val_opt)) = (self.current_uk.take(), self.pending_val.take()) {
            self.buf.push((uk, val_opt));
        }
    }

    /// Advance the internal pre-image buffer until an entry is ready or the scanner is exhausted.
    pub(super) fn ensure_buffered(&mut self) -> Result<()> {
        self.fill(None)
    }

    /// A short scan should pay only for a small lookahead. Grow refills for
    /// sustained scans so a full traversal still batches history reads.
    pub(super) fn ensure_through(&mut self, key: Option<&[u8]>) -> Result<()> {
        self.fill(key)
    }

    fn fill(&mut self, through: Option<&[u8]>) -> Result<()> {
        while self.pos >= self.buf.len() && !self.exhausted {
            // Equal keys may span pages. In reverse the pending pre-image is
            // final only once we cross into the next key or exhaust the range.
            if let (Some(bound), Some(current)) = (through, self.current_uk.as_deref())
                && (if self.range.forward {
                    current > bound
                } else {
                    current < bound
                })
            {
                break;
            }
            let page = self.snap.scan_prefix_bounded(
                &self.prefix,
                self.cursor.as_deref(),
                std::ops::Bound::Unbounded,
                !self.range.forward,
                if through.is_some() {
                    self.refill_limit
                } else {
                    MAX_SCAN
                },
            )?;
            if through.is_some() {
                self.refill_limit = (self.refill_limit * 2).min(MAX_SCAN);
            }
            if page.entries.is_empty() {
                self.exhausted = true;
                if !self.range.forward {
                    self.flush_reverse_pending();
                }
                break;
            }
            let page = Arc::new(page);
            for (row, (hk, _)) in page.entries.iter().enumerate() {
                let out_of_bounds = !hk.starts_with(&self.prefix)
                    || if self.range.forward {
                        self.hist_end
                            .as_deref()
                            .is_some_and(|he| hk.as_slice() >= he)
                    } else {
                        hk.as_slice() < self.hist_start.as_slice()
                    };
                if out_of_bounds {
                    self.exhausted = true;
                    break;
                }
                let (decoded, wgen) = decode_hist_suffix(&hk[self.prefix.len()..])?;
                let uk = decoded.as_slice();
                if classify_range_step(&self.range, uk) != RangeStep::Accept {
                    continue;
                }
                if self.current_uk.as_deref() != Some(uk) {
                    if !self.range.forward {
                        self.flush_reverse_pending();
                    }
                    update_cursor(&mut self.current_uk, uk);
                    self.current_emitted = false;
                }
                if wgen > self.as_of_gen {
                    if self.range.forward {
                        if !self.current_emitted {
                            let val = self.decode_value(&page, row)?;
                            self.buf.push((uk.to_vec(), val));
                            self.current_emitted = true;
                        }
                    } else {
                        // Check even candidates discarded before the next head is visible.
                        self.pending_val = Some(self.decode_value(&page, row)?);
                    }
                }
            }
            if !self.exhausted {
                match page.next_cursor.as_deref() {
                    Some(next) => update_cursor(&mut self.cursor, next),
                    None => self.exhausted = true,
                }
            }
            if !self.range.forward && self.exhausted {
                self.flush_reverse_pending();
            }
        }
        Ok(())
    }

    /// Peek the current user key without advancing.
    pub(super) fn head_key(&self) -> Option<&[u8]> {
        self.buf.get(self.pos).map(|(k, _)| k.as_slice())
    }

    /// Peek the current `(user_key, Some(live_bytes) | None /* tombstone */)` without advancing.
    pub(super) fn head_entry(&self) -> Option<(&[u8], Option<&[u8]>)> {
        let (k, v) = self.buf.get(self.pos)?;
        Some((k.as_slice(), v.as_option_bytes()))
    }

    /// Peek the current `(user_key, OverlayHistoryEntry)` without advancing.
    pub(super) fn head_history_entry(&self) -> Option<(&[u8], OverlayHistoryEntry<'_>)> {
        let (k, v) = self.buf.get(self.pos)?;
        Some((k.as_slice(), v.as_entry()))
    }

    /// Consume the current head entry.
    pub(super) fn discard_head(&mut self) {
        self.pos += 1;
        if self.pos >= self.buf.len() {
            // Release scan leases even when the last page exhausted the iterator.
            self.buf.clear();
            self.pos = 0;
        }
    }
}
