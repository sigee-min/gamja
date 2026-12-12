//! Bounded cross-pod delivery window: visibility-based activation, exact-row duplicate
//! suppression, and fail-closed window faults.
//!
//! Sort keys are stamped by each publishing pod's own clock *before* its asynchronous
//! write commits, so rows become visible out of sort-key order. The delivery contract
//! (Redis semantics: only what is published after the subscribe reply, never history,
//! at most once) is enforced per active stripe as follows:
//!
//! - **Delivery window.** Every cycle starting at reader time `now` delivers rows with
//!   `ts >= floor`, where `floor = now - PUBSUB_MAX_CLOCK_SKEW_MS` (monotonic, never moved
//!   back by a local clock regression). A publication is in contract when
//!   *publisher clock lag + commit delay + one poll interval* `<= PUBSUB_MAX_CLOCK_SKEW_MS`.
//! - **Observation band.** The poller reads `[floor - PUBSUB_MAX_CLOCK_SKEW_MS, ∞)` so rows
//!   that become visible only after falling below `floor` are observed once, counted as
//!   skew-dropped (`pubsub_skew_dropped`), and never delivered or replayed.
//! - **Exact suppression.** Every row read is remembered by exact identity in a seen set
//!   pruned to the observation band and capped at [`PUBSUB_MAX_WINDOW_ROWS`]. The floor is
//!   never raised to make room: exceeding the cap is a [`WindowFault::Overflow`].
//! - **Baseline.** The first cycle marks every visible row seen without delivery; the
//!   subscription is confirmed only after it completes, so history is never delivered and
//!   every row that becomes visible afterwards is judged by the window above.
//! - **Coverage.** If a cycle's observation band starts above the delivery floor of the
//!   last *completed* cycle (poll gap or forward clock jump beyond the skew bound), rows in
//!   between could have become visible unseen: a [`WindowFault::Gap`].

use std::borrow::Cow;
use std::collections::BTreeSet;

use super::ddb_fanout::{DdbPubSubEvent, window_floor_sk};

/// Maximum supported cross-pod lag (ms): publisher clock behind the reader plus commit
/// delay plus one poll interval. Also the width of the observation band below the floor.
pub const PUBSUB_MAX_CLOCK_SKEW_MS: u64 = 2_000;

/// Maximum rows one stripe window (delivery window + observation band) may hold. Exceeding
/// it fails a baseline activation or resets the stripe in steady state.
pub const PUBSUB_MAX_WINDOW_ROWS: usize = 4_096;

/// Retain the exact suffix, including for legacy rows. A fingerprint can
/// alias distinct publishers at the same millisecond and sequence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RowKey<'a> {
    ts_ms: u64,
    seq: u32,
    origin: Cow<'a, str>,
}

impl<'a> RowKey<'a> {
    fn of(event: &'a DdbPubSubEvent) -> Self {
        Self {
            ts_ms: event.ts_ms,
            seq: event.seq,
            origin: Cow::Borrowed(&event.origin_pod),
        }
    }

    const fn floor(ts_ms: u64) -> Self {
        Self {
            ts_ms,
            seq: 0,
            origin: Cow::Borrowed(""),
        }
    }
}

/// What to do with one row read from the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// First sighting inside the delivery window after the baseline: deliver once.
    Deliver,
    /// Already seen, baseline history, or below the observation band: never deliver.
    Suppress,
    /// First sighting below the delivery floor (beyond the skew bound): count, never deliver.
    SkewDropped,
}

/// The window can no longer guarantee exact suppression and delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowFault {
    /// More than [`PUBSUB_MAX_WINDOW_ROWS`] rows in the window.
    Overflow,
    /// Part of the delivery window was never observed by a completed cycle.
    Gap,
}

/// Per-stripe delivery-window cursor (see the module docs for the contract).
#[derive(Debug)]
pub struct LookbackCursor {
    floor_ms: u64,
    covered_floor_ms: Option<u64>,
    seen: BTreeSet<RowKey<'static>>,
}

impl Default for LookbackCursor {
    fn default() -> Self {
        Self::new()
    }
}

impl LookbackCursor {
    /// A cursor whose first cycle is the activation baseline.
    pub const fn new() -> Self {
        Self {
            floor_ms: 0,
            covered_floor_ms: None,
            seen: BTreeSet::new(),
        }
    }

    /// `true` until the baseline cycle completes.
    pub const fn in_baseline(&self) -> bool {
        self.covered_floor_ms.is_none()
    }

    /// Start a cycle at reader time `now_ms`: advance the monotonic floor, prune the seen
    /// set to the observation band, and return the exclusive query cursor.
    pub fn begin_cycle(&mut self, now_ms: u64) -> Result<String, WindowFault> {
        let floor = self
            .floor_ms
            .max(now_ms.saturating_sub(PUBSUB_MAX_CLOCK_SKEW_MS));
        let observe = floor.saturating_sub(PUBSUB_MAX_CLOCK_SKEW_MS);
        if let Some(covered) = self.covered_floor_ms
            && observe > covered
        {
            return Err(WindowFault::Gap);
        }
        self.floor_ms = floor;
        self.seen = self.seen.split_off(&RowKey::floor(observe));
        Ok(window_floor_sk(observe))
    }

    /// Classify one row of the current cycle; each row identity is admitted at most once.
    pub fn admit(&mut self, event: &DdbPubSubEvent) -> Result<Admission, WindowFault> {
        // Repeated window scans borrow the suffix. Allocate only on first sight.
        let key = RowKey::of(event);
        if event.ts_ms < self.observe_floor_ms() || self.seen.contains(&key) {
            return Ok(Admission::Suppress);
        }
        self.seen.insert(RowKey {
            ts_ms: key.ts_ms,
            seq: key.seq,
            origin: Cow::Owned(key.origin.into_owned()),
        });
        if self.seen.len() > PUBSUB_MAX_WINDOW_ROWS {
            return Err(WindowFault::Overflow);
        }
        Ok(if self.in_baseline() {
            Admission::Suppress
        } else if event.ts_ms >= self.floor_ms {
            Admission::Deliver
        } else {
            Admission::SkewDropped
        })
    }

    /// Mark the end of one complete scan of the window (all pages read).
    pub const fn end_cycle(&mut self) {
        self.covered_floor_ms = Some(self.floor_ms);
    }

    /// Current inclusive delivery floor timestamp (ms).
    pub const fn floor_ms(&self) -> u64 {
        self.floor_ms
    }

    /// Current inclusive observation-band floor timestamp (ms).
    pub const fn observe_floor_ms(&self) -> u64 {
        self.floor_ms.saturating_sub(PUBSUB_MAX_CLOCK_SKEW_MS)
    }

    /// Number of remembered row keys (bounded by [`PUBSUB_MAX_WINDOW_ROWS`] + 1).
    pub fn seen_len(&self) -> usize {
        self.seen.len()
    }
}
