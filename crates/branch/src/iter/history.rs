use super::range::{
    RangeStep, ScanRange, clamp_forward_cursor, clamp_reverse_cursor, classify_range_step,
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

#[cfg(test)]
thread_local! {
    pub(super) static VERSION_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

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
pub struct HistoryIter<'a> {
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
    pub fn new(snap: &'a Snapshot, as_of_gen: u64, range: ScanRange<'a>) -> Result<Self> {
        Self::with_prefix(snap, HIST.to_vec(), as_of_gen, range, false)
    }

    /// Open a streaming parent-overlay history scanner over `\x82branch_oh2/<branch_id>\0`
    /// pinned to `cutoff_gen`.
    pub(crate) fn new_overlay_history(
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
                let eff_end = range.reverse_upper_bound();
                if eff_end.is_some_and(|e| e <= range.start_inclusive) {
                    exhausted = true;
                } else {
                    cursor = match eff_end {
                        Some(e) => {
                            let v = keys::history_bound(&prefix, e);
                            clamp_reverse_cursor(&v).or_else(|| keys::prefix_end(&prefix))
                        }
                        None => keys::prefix_end(&prefix),
                    };
                }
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
    pub const fn is_exhausted(&self) -> bool {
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
    pub fn ensure_buffered(&mut self) -> Result<()> {
        self.ensure_buffered_with_limit(MAX_SCAN)
    }

    pub(crate) fn ensure_buffered_with_limit(&mut self, limit: usize) -> Result<()> {
        self.fill(None, limit)
    }

    /// A short scan should pay only for a small lookahead. Grow refills for
    /// sustained scans so a full traversal still batches history reads.
    pub(super) fn ensure_through(&mut self, key: Option<&[u8]>) -> Result<()> {
        self.fill(key, MAX_SCAN)
    }

    fn fill(&mut self, through: Option<&[u8]>, limit: usize) -> Result<()> {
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
                    limit
                },
            )?;
            #[cfg(test)]
            VERSION_VISITS.update(|visits| visits + page.entries.len());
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
                if self.range.forward {
                    if !hk.starts_with(&self.prefix)
                        || self
                            .hist_end
                            .as_deref()
                            .is_some_and(|he| hk.as_slice() >= he)
                    {
                        self.exhausted = true;
                        break;
                    }
                    let rest = &hk[self.prefix.len()..];
                    let (decoded, wgen) = decode_hist_suffix(rest)?;
                    let uk = decoded.as_slice();
                    if classify_range_step(&self.range, uk) != RangeStep::Accept {
                        continue;
                    }
                    if self.current_uk.as_deref() != Some(uk) {
                        update_cursor(&mut self.current_uk, uk);
                        self.current_emitted = false;
                    }
                    if !self.current_emitted && wgen > self.as_of_gen {
                        let val = self.decode_value(&page, row)?;
                        self.buf.push((uk.to_vec(), val));
                        self.current_emitted = true;
                    }
                } else {
                    if !hk.starts_with(&self.prefix) || hk.as_slice() < self.hist_start.as_slice() {
                        self.exhausted = true;
                        break;
                    }
                    let rest = &hk[self.prefix.len()..];
                    let (decoded, wgen) = decode_hist_suffix(rest)?;
                    let uk = decoded.as_slice();
                    if classify_range_step(&self.range, uk) != RangeStep::Accept {
                        continue;
                    }
                    if self.current_uk.as_deref() != Some(uk) {
                        self.flush_reverse_pending();
                        update_cursor(&mut self.current_uk, uk);
                    }
                    if wgen > self.as_of_gen {
                        let val = self.decode_value(&page, row)?;
                        // Check even candidates discarded before the next head is visible.
                        #[cfg(test)]
                        if let Some(bytes) = val.as_option_bytes() {
                            let raw = &page.entries[row].1;
                            assert_eq!(bytes.as_ptr_range().end, raw.as_ptr_range().end);
                        }
                        self.pending_val = Some(val);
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
    pub fn head_key(&self) -> Option<&[u8]> {
        self.buf.get(self.pos).map(|(k, _)| k.as_slice())
    }

    /// Peek the current `(user_key, Some(live_bytes) | None /* tombstone */)` without advancing.
    pub fn head_entry(&self) -> Option<(&[u8], Option<&[u8]>)> {
        let (k, v) = self.buf.get(self.pos)?;
        Some((k.as_slice(), v.as_option_bytes()))
    }

    /// Peek the current `(user_key, OverlayHistoryEntry)` without advancing.
    pub(crate) fn head_history_entry(&self) -> Option<(&[u8], OverlayHistoryEntry<'_>)> {
        let (k, v) = self.buf.get(self.pos)?;
        Some((k.as_slice(), v.as_entry()))
    }

    /// Consume the current head entry.
    pub fn discard_head(&mut self) {
        self.pos += 1;
        if self.pos >= self.buf.len() {
            // Release scan leases even when the last page exhausted the iterator.
            self.buf.clear();
            self.pos = 0;
        }
    }
}
