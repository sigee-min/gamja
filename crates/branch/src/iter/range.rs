use crate::keys::{self, is_internal_branch_key};
use model::Result;
use volume::{
    Scan, Snapshot,
    tree::{MAX_KEY_BYTES, MAX_SCAN},
};

/// Inclusive-start / exclusive-end scan window with optional cursor (`after_exclusive`).
#[derive(Clone, Copy, Debug)]
pub struct ScanRange<'a> {
    pub start_inclusive: &'a [u8],
    pub end_exclusive: Option<&'a [u8]>,
    pub after_exclusive: Option<&'a [u8]>,
    pub forward: bool,
}

impl<'a> ScanRange<'a> {
    /// Returns `true` when no key can satisfy this range window.
    pub fn is_empty(&self) -> bool {
        if self
            .end_exclusive
            .is_some_and(|e| self.start_inclusive >= e)
        {
            return true;
        }
        if self.forward {
            self.after_exclusive
                .is_some_and(|a| self.end_exclusive.is_some_and(|e| a >= e))
        } else {
            self.after_exclusive
                .is_some_and(|a| a <= self.start_inclusive)
        }
    }

    /// Tightest exclusive upper bound for reverse scans.
    pub fn reverse_upper_bound(&self) -> Option<&'a [u8]> {
        match (self.end_exclusive, self.after_exclusive) {
            (Some(e), Some(a)) => Some(if e < a { e } else { a }),
            (Some(e), None) => Some(e),
            (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RangeStep {
    Accept,
    Skip,
    Stop,
}

pub(super) fn classify_range_step(range: &ScanRange<'_>, user_key: &[u8]) -> RangeStep {
    if range.forward {
        if range.end_exclusive.is_some_and(|e| user_key >= e) {
            return RangeStep::Stop;
        }
        if user_key < range.start_inclusive || range.after_exclusive.is_some_and(|a| user_key <= a)
        {
            return RangeStep::Skip;
        }
    } else {
        if user_key < range.start_inclusive {
            return RangeStep::Stop;
        }
        if range.end_exclusive.is_some_and(|e| user_key >= e)
            || range.after_exclusive.is_some_and(|a| user_key >= a)
        {
            return RangeStep::Skip;
        }
    }
    RangeStep::Accept
}

pub(super) fn clamp_forward_cursor(key: &[u8]) -> Vec<u8> {
    if key.len() <= MAX_KEY_BYTES {
        key.to_vec()
    } else {
        key[..MAX_KEY_BYTES].to_vec()
    }
}

pub(super) fn clamp_reverse_cursor(key: &[u8]) -> Option<Vec<u8>> {
    if key.len() <= MAX_KEY_BYTES {
        Some(key.to_vec())
    } else {
        keys::prefix_end(&key[..MAX_KEY_BYTES])
    }
}

pub(super) fn update_cursor(cursor: &mut Option<Vec<u8>>, next: &[u8]) {
    match cursor {
        Some(buf) => {
            buf.clear();
            buf.extend_from_slice(next);
        }
        None => *cursor = Some(next.to_vec()),
    }
}

pub(super) fn prefixed_key(prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + suffix.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(suffix);
    out
}

/// Shared cursor + page buffer state for prefix-backed B+Tree range scanners.
pub(super) struct PagedCursor<'a> {
    snap: &'a Snapshot,
    pub(super) range: ScanRange<'a>,
    key_prefix: Vec<u8>,
    cursor: Option<Vec<u8>>,
    exhausted: bool,
    page: Option<Scan>,
    pub(super) pos: usize,
}

impl<'a> PagedCursor<'a> {
    pub(super) fn init(
        snap: &'a Snapshot,
        key_prefix: &[u8],
        range: ScanRange<'a>,
        pre_exhausted: bool,
    ) -> Result<(Self, Option<volume::Value>)> {
        let mut initial = None;
        let mut cursor = None;
        let mut exhausted = pre_exhausted || range.is_empty();

        if !exhausted {
            if range.forward {
                match range.after_exclusive {
                    Some(a) if a >= range.start_inclusive => {
                        let sought = prefixed_key(key_prefix, a);
                        cursor = Some(clamp_forward_cursor(&sought));
                    }
                    _ => {
                        let start_key = prefixed_key(key_prefix, range.start_inclusive);
                        if start_key.len() <= MAX_KEY_BYTES
                            && (!key_prefix.is_empty() || !is_internal_branch_key(&start_key))
                        {
                            initial = snap.get(&start_key)?;
                        }
                        cursor = Some(clamp_forward_cursor(&start_key));
                    }
                }
            } else {
                let eff_end = range.reverse_upper_bound();
                if eff_end.is_some_and(|e| e <= range.start_inclusive) {
                    exhausted = true;
                } else {
                    let fallback = (!key_prefix.is_empty())
                        .then(|| keys::prefix_end(key_prefix))
                        .flatten();
                    cursor = match eff_end {
                        Some(e) => {
                            let end_key = prefixed_key(key_prefix, e);
                            clamp_reverse_cursor(&end_key).or(fallback)
                        }
                        None => fallback,
                    };
                }
            }
        }

        Ok((
            Self {
                snap,
                range,
                key_prefix: key_prefix.to_vec(),
                cursor,
                exhausted,
                page: None,
                pos: 0,
            },
            initial,
        ))
    }

    pub(super) fn is_exhausted(&self, has_initial: bool) -> bool {
        self.exhausted
            && !has_initial
            && self
                .page
                .as_ref()
                .is_none_or(|p| self.pos >= p.entries.len())
    }

    fn stop_scan(&mut self) {
        self.exhausted = true;
        self.page = None;
        self.pos = 0;
    }

    pub(super) fn refill_matching(
        &mut self,
        mut inspect: impl FnMut(&[u8], &[u8]) -> Result<Option<RangeStep>>,
    ) -> Result<()> {
        loop {
            if let Some(page) = &self.page {
                while self.pos < page.entries.len() {
                    let (k, v) = &page.entries[self.pos];
                    let Some(step) = inspect(k, v)? else {
                        self.stop_scan();
                        return Ok(());
                    };
                    match step {
                        RangeStep::Stop => {
                            self.stop_scan();
                            return Ok(());
                        }
                        RangeStep::Skip => self.pos += 1,
                        RangeStep::Accept => return Ok(()),
                    }
                }
                match page.next_cursor.as_deref() {
                    Some(next) => update_cursor(&mut self.cursor, next),
                    None => self.exhausted = true,
                }
                self.page = None;
                self.pos = 0;
            }
            if self.exhausted {
                return Ok(());
            }
            let page = if !self.key_prefix.is_empty() {
                self.snap.scan_prefix_bounded(
                    &self.key_prefix,
                    self.cursor.as_deref(),
                    std::ops::Bound::Unbounded,
                    !self.range.forward,
                    MAX_SCAN,
                )?
            } else if self.range.forward {
                self.snap.scan(self.cursor.as_deref(), MAX_SCAN)?
            } else {
                self.snap.scan_reverse(self.cursor.as_deref(), MAX_SCAN)?
            };
            if page.entries.is_empty() {
                self.exhausted = true;
                return Ok(());
            }
            self.page = Some(page);
            self.pos = 0;
        }
    }

    pub(super) fn current_entry(&self) -> Option<&(Vec<u8>, Vec<u8>)> {
        self.page.as_ref()?.entries.get(self.pos)
    }
}
