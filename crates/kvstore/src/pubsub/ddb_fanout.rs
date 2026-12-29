//! Cross-pod Pub/Sub fan-out row format over `_gamja.kvstore.pubsub` (`TablePort`) with
//! deterministic 16-way channel striping and a 30-second TTL.

use std::collections::BTreeMap;
use std::time::Duration;

use bytes::Bytes;
use contracts::table::{
    AttributeValue, Item, KeyCondition, MAX_ITEM_BYTES, MAX_PARTITION_KEY_BYTES,
    MAX_PLATFORM_WIRE_FRAME_BYTES, MAX_SORT_KEY_BYTES, PutItemReq, QueryReq, ReturnValues, TableId,
    TablePort, validated_item_bytes,
};

use super::state::PubSubScope;
use crate::resp::RespValue;

/// Number of partition stripes (`00..=15`) per `(namespace, cluster, db)` for Pub/Sub fan-out.
pub(super) const PUBSUB_STRIPES: u8 = crate::engine::KEYSPACE_STRIPES;

/// Short TTL (seconds) for cross-pod Pub/Sub fan-out rows in `_gamja.kvstore.pubsub`.
const PUBSUB_TTL_SECS: u64 = 30;

/// Rows per physical Query RPC. Each of the five flat attributes needs two
/// u32 lengths and a tag in addition to validated name/value bytes. Reserve
/// both continuation scalars and 64 bytes for frame tags, counts and lengths.
pub(super) const PUBSUB_PAGE_ROWS: usize = {
    const MAX_ROWS: usize = 256;
    let row = MAX_ITEM_BYTES + 4 + 5 * (4 + 1 + 4);
    let page = MAX_PARTITION_KEY_BYTES + MAX_SORT_KEY_BYTES + 64;
    let rows = (MAX_PLATFORM_WIRE_FRAME_BYTES - page) / row;
    assert!(rows > 0);
    if rows < MAX_ROWS { rows } else { MAX_ROWS }
};

/// Default base interval for active-stripe DDB polling (jittered via `JitterSchedule`).
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Primary key and payload attribute names for `_gamja.kvstore.pubsub`.
const ATTR_PK: &str = "pk";
const ATTR_SK: &str = "sk";
const ATTR_CH: &str = "ch";
const ATTR_PAYLOAD: &str = "payload";
const ATTR_TTL_SECS: &str = "ttl_secs";

/// Decoded cross-pod Pub/Sub event read from `_gamja.kvstore.pubsub`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DdbPubSubEvent {
    pub ts_ms: u64,
    pub seq: u32,
    pub origin_pod: String,
    pub channel: String,
    pub payload: Bytes,
}

/// Deterministic 16-way stripe index (`0..16`) for a Pub/Sub channel name.
pub(super) fn channel_stripe(channel: &[u8]) -> u8 {
    crate::engine::schema::key_stripe(channel)
}

/// Format the `_gamja.kvstore.pubsub` partition key: `P:{ns}:{cluster}:{db}:{stripe:02}`.
pub(super) fn pubsub_pk(namespace: &str, cluster: &str, db: u8, stripe: u8) -> String {
    format!("P:{namespace}:{cluster}:{db}:{stripe:02}")
}

/// Format the `_gamja.kvstore.pubsub` sort key: `{ts_ms_hex16}:{seq_hex8}:{pod_id}`.
fn pubsub_sk(ts_ms: u64, seq: u32, pod_id: &str) -> String {
    format!("{ts_ms:016x}:{seq:08x}:{pod_id}")
}

/// Format the inclusive lookback floor cursor at `ts_ms`: every row published at
/// `>= ts_ms` (with `seq >= 1`) satisfies `sk > window_floor_sk(ts_ms)`.
pub(super) fn window_floor_sk(ts_ms: u64) -> String {
    format!("{ts_ms:016x}:00000000:")
}

/// Parsed `{ts_ms_hex16}:{seq_hex8}:{pod_id}` sort key components.
struct PubSubSortKey<'a> {
    ts_ms: u64,
    seq: u32,
    origin_pod: &'a str,
}

/// Parse a `_gamja.kvstore.pubsub` sort key; `None` for malformed rows.
fn parse_pubsub_sk(sk: &str) -> Option<PubSubSortKey<'_>> {
    let mut parts = sk.splitn(3, ':');
    let ts = parts.next()?;
    let seq = parts.next()?;
    let pod = parts.next()?;
    if ts.len() != 16 || seq.len() != 8 || pod.is_empty() {
        return None;
    }
    Some(PubSubSortKey {
        ts_ms: u64::from_str_radix(ts, 16).ok()?,
        seq: u32::from_str_radix(seq, 16).ok()?,
        origin_pod: pod,
    })
}

/// One fully validated `_gamja.kvstore.pubsub` fan-out row, built before any local delivery
/// so a rejected publish never mutates subscriber queues.
pub(super) struct PubSubRow {
    item: Item,
}

impl PubSubRow {
    /// Build and validate one short-TTL (`ts_secs + 30`) fan-out row.
    pub(super) fn build(
        scope: &PubSubScope,
        channel: &str,
        payload: &[u8],
        ts_ms: u64,
        seq: u32,
        pod_id: &str,
    ) -> Result<Self, RespValue> {
        let stripe = channel_stripe(channel.as_bytes());
        let pk = pubsub_pk(&scope.namespace, &scope.cluster, scope.db, stripe);
        let sk = pubsub_sk(ts_ms, seq, pod_id);
        let ttl_secs = (ts_ms / 1_000).saturating_add(PUBSUB_TTL_SECS);

        let mut item: Item = BTreeMap::new();
        item.insert(ATTR_PK.to_owned(), AttributeValue::S(pk));
        item.insert(ATTR_SK.to_owned(), AttributeValue::S(sk));
        item.insert(ATTR_CH.to_owned(), AttributeValue::S(channel.to_owned()));
        item.insert(ATTR_PAYLOAD.to_owned(), AttributeValue::B(Vec::new()));
        item.insert(
            ATTR_TTL_SECS.to_owned(),
            AttributeValue::N(ttl_secs.to_string()),
        );
        let metadata = validated_item_bytes(&item, MAX_ITEM_BYTES)
            .map_err(|e| RespValue::error(format!("ERR pubsub payload invalid: {e}")))?;
        // Binary values are charged by length. The placeholder includes the attribute name.
        if payload.len() > MAX_ITEM_BYTES - metadata {
            return Err(RespValue::error(
                "ERR pubsub payload invalid: item exceeds size bound",
            ));
        }
        item.insert(ATTR_PAYLOAD.to_owned(), AttributeValue::B(payload.to_vec()));
        Ok(Self { item })
    }

    /// Persist this validated row to `_gamja.kvstore.pubsub`.
    pub(super) fn put(self, table: &dyn TablePort, table_id: TableId) -> Result<(), RespValue> {
        let req = PutItemReq {
            table_id,
            item: self.item,
            condition: None,
            return_values: ReturnValues::None,
        };
        table
            .put_item(&req)
            .map_err(|e| RespValue::error(format!("ERR pubsub fanout write failed: {e}")))?;
        Ok(())
    }
}

pub(super) struct StripePage {
    pub events: Vec<DdbPubSubEvent>,
    pub next: Option<String>,
}

pub(super) fn poll_page(
    table: &dyn TablePort,
    table_id: TableId,
    pk: &str,
    after_sk: &str,
    limit: usize,
) -> model::Result<StripePage> {
    let bounded_limit = limit.min(PUBSUB_PAGE_ROWS);
    let mut expr_attr_values = BTreeMap::new();
    expr_attr_values.insert(":pk".to_owned(), AttributeValue::S(pk.to_owned()));
    expr_attr_values.insert(":after".to_owned(), AttributeValue::S(after_sk.to_owned()));

    let req = QueryReq {
        table_id,
        index_name: None,
        key_condition: KeyCondition {
            expression: "pk = :pk AND sk > :after".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values,
        },
        filter: None,
        selection: Default::default(),
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
        scan_index_forward: true,
        limit: bounded_limit,
        exclusive_start_key: None,
    };
    let resp = table.query(&req)?;
    // Count physical rows before filtering malformed events. An exact page
    // still needs a follow-up probe when no continuation key is supplied.
    let rows = resp.items.len();
    if rows > bounded_limit {
        return Err(model::Error::corruption("oversized Pub/Sub query page"));
    }
    let next = if rows == bounded_limit || resp.last_evaluated_key.is_some() {
        match resp.items.last().and_then(|item| item.get(ATTR_SK)) {
            Some(AttributeValue::S(sk)) if sk.as_str() > after_sk => Some(sk.clone()),
            _ => return Err(model::Error::corruption("non-advancing Pub/Sub page")),
        }
    } else {
        None
    };
    let mut events = Vec::with_capacity(rows);
    for mut item in resp.items {
        let Some(AttributeValue::S(sk)) = item.remove(ATTR_SK) else {
            continue;
        };
        let Some(key) = parse_pubsub_sk(&sk) else {
            continue;
        };
        let Some(AttributeValue::S(channel)) = item.remove(ATTR_CH) else {
            continue;
        };
        let payload = match item.remove(ATTR_PAYLOAD) {
            Some(AttributeValue::B(b)) => Bytes::from(b.into_boxed_slice()),
            _ => Bytes::new(),
        };
        events.push(DdbPubSubEvent {
            ts_ms: key.ts_ms,
            seq: key.seq,
            origin_pod: key.origin_pod.to_owned(),
            channel,
            payload,
        });
    }
    Ok(StripePage { events, next })
}
