//! Hybrid bounded Pub/Sub broker: microsecond in-pod delivery paired with
//! short-TTL `_gamja.kvstore.pubsub` cross-pod fan-out and OOM-proof per-subscriber queues.
//!
//! ## Cross-pod stripe activation (#699, round 4)
//!
//! For each new SUBSCRIBE or PSUBSCRIBE registration, let `T0` be when the pod
//! receives the command and `Tr` when it sends the confirmation.
//!
//! - Rows visible before `T0` are history and are never delivered. After `T0`,
//!   one pass per required stripe reads the whole lookback window in ascending sort-key
//!   order, with no upper sort-key bound, and remembers every returned row.
//!   Each page starts strictly after the last returned sort key, so rows present
//!   throughout the pass cannot be skipped. Older rows outside the lookback
//!   window are not replayed.
//! - On active stripes the shared poller continues dispatching to existing
//!   listeners. Only a complete pass started after registration qualifies.
//!   The broker routes new names together before replying. Duplicate names
//!   retain their existing routes.
//! - Rows becoming visible in `[T0, Tr]` race activation and are delivered at
//!   most once: an observed row is suppressed, while an in-window row that
//!   becomes visible behind an already scanned page may be delivered later.
//!   A paginated query is not a visibility snapshot; no verification pass is
//!   needed to establish this Redis-style boundary.
//! - Rows becoming visible after `Tr` within [`PUBSUB_MAX_CLOCK_SKEW_MS`] are
//!   delivered exactly once, subject to the existing skew-drop, queue and
//!   window-fault rules. Baseline overflow fails activation; steady-state
//!   overflow or an unobserved window gap disconnects the affected stripe.

pub mod broker;
pub mod config;
pub mod cursor;
pub mod ddb_fanout;
mod poller;
mod state;

pub use broker::PubSubBroker;
pub use config::{
    DEFAULT_ACTIVATION_TIMEOUT, DEFAULT_MAX_INFLIGHT_POLLS, DEFAULT_MAX_SUBSCRIBER_QUEUE_BYTES,
    DEFAULT_MAX_SUBSCRIBER_QUEUE_MSGS, MAX_CHANNEL_BYTES, MAX_POLL_INTERVAL,
    MAX_SUBSCRIPTIONS_PER_CONN, MIN_POLL_INTERVAL, PubSubConfig, PubSubCounters, PubSubOrigin,
};
pub use cursor::{
    Admission, LookbackCursor, PUBSUB_MAX_CLOCK_SKEW_MS, PUBSUB_MAX_WINDOW_ROWS, WindowFault,
};
pub use ddb_fanout::{
    ATTR_CH, ATTR_PAYLOAD, ATTR_PK, ATTR_SK, ATTR_TTL_SECS, DEFAULT_POLL_INTERVAL, DdbPubSubEvent,
    PUBSUB_QUERY_LIMIT, PUBSUB_STRIPES, PUBSUB_TTL_SECS, PubSubRow, PubSubSortKey, channel_stripe,
    parse_origin_pod, parse_pubsub_sk, poll_pubsub_stripe, pubsub_pk, pubsub_sk, window_floor_sk,
};
pub use state::{DisconnectReason, PubSubScope, SubscriberHandle, queued_frame_charge};
