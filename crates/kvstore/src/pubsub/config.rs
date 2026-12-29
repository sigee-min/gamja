//! Pub/Sub broker configuration, hard limits, and exported fan-out counters.

use std::sync::atomic::AtomicU64;
use std::time::Duration;

use contracts::table::TableId;
use model::jitter::DEFAULT_JITTER_BPS;

use super::cursor::PUBSUB_MAX_CLOCK_SKEW_MS;
use super::ddb_fanout::DEFAULT_POLL_INTERVAL;

/// Minimum supported active-stripe poll interval (`10 ms`).
pub const MIN_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Maximum supported active-stripe poll interval (`PUBSUB_MAX_CLOCK_SKEW_MS / 2 = 1_000 ms`).
///
/// Paired with deadline-bounded jitter (`JitterSchedule::next_bounded_interval`, which
/// never exceeds `poll_interval`), this leaves at least half of the `PUBSUB_MAX_CLOCK_SKEW_MS`
/// delivery window for scan latency and timer wake-up so a healthy stripe never trips a gap fault.
pub const MAX_POLL_INTERVAL: Duration = Duration::from_millis(PUBSUB_MAX_CLOCK_SKEW_MS / 2);

/// Default maximum queued messages per subscriber before slow-consumer disconnect.
const DEFAULT_MAX_SUBSCRIBER_QUEUE_MSGS: usize = 256;

/// Default maximum queued bytes per subscriber (`256 KiB`) before slow-consumer disconnect.
const DEFAULT_MAX_SUBSCRIBER_QUEUE_BYTES: usize = 256 * 1024;

/// Hard maximum active subscriptions (exact channels + patterns) per connection.
pub(super) const MAX_SUBSCRIPTIONS_PER_CONN: usize = 1_024;

/// Maximum UTF-8 byte length for a Pub/Sub channel or pattern name.
pub(super) const MAX_CHANNEL_BYTES: usize = 512;

/// Default broker-wide cap on outstanding (queued or executing) blocking poll queries.
/// Baselines and steady polls share agent RPC workers with AUTH and PUBLISH.
/// At three per broker, two busy pods leave two of eight workers for foreground
/// requests. This is a per-pod bound, not a cluster-wide reservation.
pub const DEFAULT_MAX_INFLIGHT_POLLS: usize = 3;

/// Default bound on how long a `(P)SUBSCRIBE` waits for its stripes' baseline scans.
pub const DEFAULT_ACTIVATION_TIMEOUT: Duration = Duration::from_secs(5);

/// Case-sensitive origin used verbatim for row keys and local echo suppression.
/// Assign a unique ID to each live publisher. Before reusing an ID produced by
/// legacy filtering or truncation, stop all aliases and wait out the row TTL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PubSubOrigin(String);

impl std::str::FromStr for PubSubOrigin {
    type Err = model::Error;

    fn from_str(raw: &str) -> model::Result<Self> {
        if !(1..=64).contains(&raw.len())
            || !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(model::Error::InvalidArgument(
                "invalid Pub/Sub pod_id: expected 1–64 ASCII characters from [A-Za-z0-9._-]".into(),
            ));
        }
        Ok(Self(raw.to_owned()))
    }
}

impl std::ops::Deref for PubSubOrigin {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

/// Configuration for [`PubSubBroker`].
#[derive(Debug, Clone)]
pub struct PubSubConfig {
    /// Unique pod identifier stamped into `_gamja.kvstore.pubsub` sort keys to avoid local echo.
    pub pod_id: PubSubOrigin,
    /// Resolved `TableId` of `_gamja.kvstore.pubsub`.
    pub pubsub_table_id: TableId,
    /// Per-subscriber outbound message cap (default `256`).
    pub max_subscriber_queue_msgs: usize,
    /// Per-subscriber outbound byte cap (default `256 KiB`).
    pub max_subscriber_queue_bytes: usize,
    /// Maximum exact + pattern subscriptions per connection (default `1_024`).
    pub max_subscriptions_per_conn: usize,
    /// Base interval for active-stripe DDB polling, bounded to
    /// [`MIN_POLL_INTERVAL`]..=[`MAX_POLL_INTERVAL`] and jittered downward via
    /// `JitterSchedule::next_bounded_interval` so a healthy cycle never exceeds the delivery window.
    pub poll_interval: Duration,
    /// Jitter amplitude in basis points (`0..=5_000`, default `2_000` = ±20%).
    pub poll_jitter_bps: u16,
    /// Broker-wide cap on outstanding blocking poll queries across all stripe pollers,
    /// including queries of stopped pollers that are still executing.
    pub max_inflight_polls: usize,
    /// Maximum time a `(P)SUBSCRIBE` waits for the baseline of every stripe it activates
    /// before failing (and rolling back) with an explicit error.
    pub activation_timeout: Duration,
}

impl PubSubConfig {
    pub fn new(pod_id: PubSubOrigin, pubsub_table_id: TableId) -> Self {
        Self {
            pod_id,
            pubsub_table_id,
            max_subscriber_queue_msgs: DEFAULT_MAX_SUBSCRIBER_QUEUE_MSGS,
            max_subscriber_queue_bytes: DEFAULT_MAX_SUBSCRIBER_QUEUE_BYTES,
            max_subscriptions_per_conn: MAX_SUBSCRIPTIONS_PER_CONN,
            poll_interval: DEFAULT_POLL_INTERVAL,
            poll_jitter_bps: DEFAULT_JITTER_BPS,
            max_inflight_polls: DEFAULT_MAX_INFLIGHT_POLLS,
            activation_timeout: DEFAULT_ACTIVATION_TIMEOUT,
        }
    }
}

/// Monotonic Pub/Sub fan-out counters exported as gateway metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PubSubCounters {
    /// Cross-pod rows observed only below the delivery floor (beyond the skew bound).
    pub skew_dropped: u64,
    /// Stripe windows that exceeded `PUBSUB_MAX_WINDOW_ROWS` (baseline or steady state).
    pub window_overflows: u64,
    /// Stripe windows reset because part of the delivery window went unobserved.
    pub window_gaps: u64,
    /// Subscribers disconnected for overflowing their outbound queue caps.
    pub slow_consumer_evictions: u64,
    /// Baseline query retries performed during stripe activation due to back-pressure.
    pub activation_backpressure_retries: u64,
}

#[derive(Default)]
pub(crate) struct AtomicCounters {
    pub(crate) skew_dropped: AtomicU64,
    pub(crate) window_overflows: AtomicU64,
    pub(crate) window_gaps: AtomicU64,
    pub(crate) slow_consumer_evictions: AtomicU64,
    pub(crate) activation_backpressure_retries: AtomicU64,
}
