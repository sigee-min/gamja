use super::{
    history::HistoryIter,
    range::{PagedCursor, ScanRange},
};
use crate::keys::{
    self, OverlayEntry, OverlayHistoryEntry, decode_overlay_value, decode_overlay_value_owner,
    is_internal_branch_key,
};
use bytes::Bytes;
use contracts::branch::BranchId;
use model::{Error, Result};
use std::cmp::Ordering;
use volume::Snapshot;

/// Borrowed `(user_key, Some(live_bytes) | None /* tombstone */)` yielded by branch scanners.
pub(super) type HeadEntry<'a> = (&'a [u8], Option<&'a [u8]>);

struct RawOverlayScanner<'a>(PagedCursor<'a>);

impl<'a> RawOverlayScanner<'a> {
    fn new(snap: &'a Snapshot, branch_id: &BranchId, range: ScanRange<'a>) -> Result<Self> {
        let branch_prefix = keys::branch_overlay_prefix(branch_id);
        let pre_exhausted = branch_id.is_main() || !snap.may_contain_prefix(&branch_prefix);
        let pager = PagedCursor::init(
            snap,
            &branch_prefix,
            range,
            pre_exhausted,
            decode_overlay_value_owner,
        )?;
        Ok(Self(pager))
    }

    fn ensure_buffered(&mut self) -> Result<()> {
        self.0.refill_matching(|_, ov| {
            let _ = decode_overlay_value(ov)?;
            Ok(true)
        })
    }

    fn head_entry(&self) -> Result<Option<HeadEntry<'_>>> {
        if let Some(entry) = self.0.initial_entry() {
            return Ok(Some(entry));
        }
        let Some((ok, ov)) = self.0.current_entry() else {
            return Ok(None);
        };
        let Some(uk) = ok.strip_prefix(self.0.key_prefix()) else {
            return Err(Error::corruption(
                "overlay scanner encountered key outside branch overlay prefix",
            ));
        };
        let val = match decode_overlay_value(ov)? {
            OverlayEntry::Live(bytes) => Some(bytes),
            OverlayEntry::Tombstone => None,
        };
        Ok(Some((uk, val)))
    }
}

struct CappedHead {
    key: Vec<u8>,
    val: Option<Vec<u8>>,
    consume_raw: bool,
    consume_hist: bool,
}

/// Streaming scanner over a single branch's `\x82br/<branch_id>\0` overlay entries,
/// optionally capped at `cutoff_gen` via `\x82branch_ohist/<branch_id>\0`.
pub struct RangeScanner<'a> {
    raw: RawOverlayScanner<'a>,
    ohist: Option<Box<HistoryIter<'a>>>,
    capped_head: Option<CappedHead>,
}

impl<'a> RangeScanner<'a> {
    /// Open a streaming overlay scanner for `branch_id` across `range`.
    pub fn new(snap: &'a Snapshot, branch_id: &BranchId, range: ScanRange<'a>) -> Result<Self> {
        Self::new_at(snap, branch_id, None, range)
    }

    /// Open a streaming overlay scanner for `branch_id` across `range`, respecting `cutoff_gen`.
    pub fn new_at(
        snap: &'a Snapshot,
        branch_id: &BranchId,
        cutoff_gen: Option<u64>,
        range: ScanRange<'a>,
    ) -> Result<Self> {
        let raw = RawOverlayScanner::new(snap, branch_id, range)?;
        let ohist = match cutoff_gen {
            Some(cutoff)
                if !branch_id.is_main()
                    && snap.may_contain_prefix(&keys::branch_ohist_branch_prefix(branch_id)) =>
            {
                let iter = HistoryIter::new_overlay_history(snap, branch_id, cutoff, range)?;
                (!iter.is_exhausted()).then(|| Box::new(iter))
            }
            _ => None,
        };
        Ok(Self {
            raw,
            ohist,
            capped_head: None,
        })
    }

    /// Returns `true` when no further overlay entries remain in `range`.
    pub fn is_exhausted(&self) -> bool {
        self.capped_head.is_none()
            && self.raw.0.is_exhausted()
            && self.ohist.as_deref().is_none_or(HistoryIter::is_exhausted)
    }

    /// Advance the internal page buffer until a matching entry is ready or the scanner is exhausted.
    pub fn ensure_buffered(&mut self) -> Result<()> {
        let Some(hist) = self.ohist.as_mut() else {
            return self.raw.ensure_buffered();
        };
        if self.capped_head.is_some() {
            return Ok(());
        }
        let forward = self.raw.0.range.forward;
        loop {
            self.raw.ensure_buffered()?;
            hist.ensure_buffered()?;
            let pick_hist = match (hist.head_key(), self.raw.0.head_key()) {
                (None, None) => return Ok(()),
                (Some(_), None) => Some(false),
                (None, Some(_)) => None,
                (Some(hk), Some(rk)) => {
                    let ord = hk.cmp(rk);
                    if ord == Ordering::Equal {
                        Some(true)
                    } else if (forward && ord == Ordering::Less)
                        || (!forward && ord == Ordering::Greater)
                    {
                        Some(false)
                    } else {
                        None
                    }
                }
            };
            if let Some(same_raw_key) = pick_hist {
                let Some((hk, entry)) = hist.head_history_entry() else {
                    return Ok(());
                };
                match entry {
                    OverlayHistoryEntry::Absent => {
                        hist.discard_head();
                        if same_raw_key {
                            self.raw.0.discard_head();
                        }
                    }
                    OverlayHistoryEntry::Tombstone => {
                        self.capped_head = Some(CappedHead {
                            key: hk.to_vec(),
                            val: None,
                            consume_raw: same_raw_key,
                            consume_hist: true,
                        });
                        return Ok(());
                    }
                    OverlayHistoryEntry::Live(bytes) => {
                        self.capped_head = Some(CappedHead {
                            key: hk.to_vec(),
                            val: Some(bytes.to_vec()),
                            consume_raw: same_raw_key,
                            consume_hist: true,
                        });
                        return Ok(());
                    }
                }
            } else if let Some((rk, rv)) = self.raw.head_entry()? {
                self.capped_head = Some(CappedHead {
                    key: rk.to_vec(),
                    val: rv.map(<[u8]>::to_vec),
                    consume_raw: true,
                    consume_hist: false,
                });
                return Ok(());
            } else {
                return Ok(());
            }
        }
    }

    /// Peek the current user key without advancing.
    pub fn head_key(&self) -> Option<&[u8]> {
        if self.ohist.is_some() {
            return self.capped_head.as_ref().map(|h| h.key.as_slice());
        }
        self.raw.0.head_key()
    }

    /// Peek the current `(user_key, Some(live_bytes) | None /* tombstone */)` without advancing.
    pub fn head_entry(&self) -> Result<Option<HeadEntry<'_>>> {
        if self.ohist.is_some() {
            return Ok(self
                .capped_head
                .as_ref()
                .map(|h| (h.key.as_slice(), h.val.as_deref())));
        }
        self.raw.head_entry()
    }

    /// Consume the current head entry.
    pub fn discard_head(&mut self) {
        if let Some(capped) = self.capped_head.take() {
            if capped.consume_raw {
                self.raw.0.discard_head();
            }
            if capped.consume_hist
                && let Some(hist) = &mut self.ohist
            {
                hist.discard_head();
            }
            return;
        }
        self.raw.0.discard_head();
    }
}

/// Streaming scanner over the base `volume::Snapshot`, skipping internal `\x82branch*`/`\x82br/` keys.
pub(super) struct BaseRangeScanner<'a>(PagedCursor<'a>);

impl<'a> BaseRangeScanner<'a> {
    pub(super) fn new(snap: &'a Snapshot, range: ScanRange<'a>) -> Result<Self> {
        let pager = PagedCursor::init(snap, &[], range, false, |raw| {
            Ok(Some(Bytes::from_owner(raw)))
        })?;
        Ok(Self(pager))
    }

    pub(super) fn is_exhausted(&self) -> bool {
        self.0.is_exhausted()
    }

    pub(super) fn ensure_buffered(&mut self) -> Result<()> {
        self.0
            .refill_matching(|k, _| Ok(!is_internal_branch_key(k)))
    }

    pub(super) fn head_key(&self) -> Option<&[u8]> {
        self.0.head_key()
    }

    pub(super) fn head_entry(&self) -> Option<HeadEntry<'_>> {
        if let Some(entry) = self.0.initial_entry() {
            return Some(entry);
        }
        let (k, v) = self.0.current_entry()?;
        Some((k.as_slice(), Some(v.as_slice())))
    }

    pub(super) fn discard_head(&mut self) {
        self.0.discard_head();
    }
}
