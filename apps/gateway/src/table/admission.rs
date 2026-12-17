//! Per-table RCU/WCU token-bucket admission and aggregate in-flight HTTP
//! request body-byte budgeting.

use crate::table::error::DynamoError;
use contracts::table::{ProvisionedThroughput, TableId};
use gateway_kit::http::BodyByteBudget;
use model::Error;
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

const SHARD_COUNT: usize = model::cache::DEFAULT_SHARDS;
const PRUNE_TARGET_BUCKETS: usize = 4096;
const MAX_DEPLETED_BUCKETS: usize = 262_144;

#[derive(Clone, Debug)]
struct TableBucket {
    rcu_rate: u64,
    wcu_rate: u64,
    rcu_tokens: f64,
    wcu_tokens: f64,
    rcu_capacity: f64,
    wcu_capacity: f64,
    last_refill: Instant,
}

impl TableBucket {
    fn new(rcu: u64, wcu: u64, burst_secs: u64, now: Instant) -> Self {
        let burst = burst_secs.max(1) as f64;
        let rcu_cap = (rcu as f64) * burst;
        let wcu_cap = (wcu as f64) * burst;
        Self {
            rcu_rate: rcu,
            wcu_rate: wcu,
            rcu_tokens: rcu_cap,
            wcu_tokens: wcu_cap,
            rcu_capacity: rcu_cap,
            wcu_capacity: wcu_cap,
            last_refill: now,
        }
    }

    fn sync_rates(&mut self, rcu: u64, wcu: u64, burst_secs: u64, now: Instant) {
        self.refill(now);
        if self.rcu_rate != rcu || self.wcu_rate != wcu {
            let burst = burst_secs.max(1) as f64;
            let prev_rcu_rate = self.rcu_rate;
            let prev_wcu_rate = self.wcu_rate;
            self.rcu_rate = rcu;
            self.wcu_rate = wcu;
            self.rcu_capacity = (rcu as f64) * burst;
            self.wcu_capacity = (wcu as f64) * burst;
            self.rcu_tokens = if prev_rcu_rate == 0 && rcu > 0 {
                self.rcu_capacity
            } else {
                self.rcu_tokens.min(self.rcu_capacity)
            };
            self.wcu_tokens = if prev_wcu_rate == 0 && wcu > 0 {
                self.wcu_capacity
            } else {
                self.wcu_tokens.min(self.wcu_capacity)
            };
        }
    }

    fn refill(&mut self, now: Instant) {
        if now <= self.last_refill {
            return;
        }
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        if self.rcu_rate > 0 {
            self.rcu_tokens =
                (self.rcu_tokens + elapsed * (self.rcu_rate as f64)).min(self.rcu_capacity);
        }
        if self.wcu_rate > 0 {
            self.wcu_tokens =
                (self.wcu_tokens + elapsed * (self.wcu_rate as f64)).min(self.wcu_capacity);
        }
    }

    fn is_full_at(&self, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        let rcu_full = self.rcu_rate == 0
            || self.rcu_tokens + elapsed * (self.rcu_rate as f64) + 1e-9 >= self.rcu_capacity;
        let wcu_full = self.wcu_rate == 0
            || self.wcu_tokens + elapsed * (self.wcu_rate as f64) + 1e-9 >= self.wcu_capacity;
        rcu_full && wcu_full
    }

    fn full_at(&self) -> Instant {
        let rcu_secs = if self.rcu_rate == 0 || self.rcu_tokens + 1e-9 >= self.rcu_capacity {
            0.0
        } else {
            (self.rcu_capacity - self.rcu_tokens - 1e-9).max(0.0) / (self.rcu_rate as f64)
        };
        let wcu_secs = if self.wcu_rate == 0 || self.wcu_tokens + 1e-9 >= self.wcu_capacity {
            0.0
        } else {
            (self.wcu_capacity - self.wcu_tokens - 1e-9).max(0.0) / (self.wcu_rate as f64)
        };
        let secs = rcu_secs.max(wcu_secs);
        if secs <= 0.0 || !secs.is_finite() {
            return self.last_refill;
        }
        let candidate = self.last_refill + Duration::from_secs_f64(secs);
        if self.is_full_at(candidate) {
            candidate
        } else {
            candidate + Duration::from_nanos(1)
        }
    }

    fn try_consume(
        &mut self,
        table_id: TableId,
        limit: u64,
        cost: f64,
        is_write: bool,
    ) -> Result<(), DynamoError> {
        let tokens = if is_write {
            &mut self.wcu_tokens
        } else {
            &mut self.rcu_tokens
        };
        if *tokens + 1e-9 < cost {
            let (op, unit) = if is_write {
                ("write", "wcu")
            } else {
                ("read", "rcu")
            };
            return Err(DynamoError::throughput_exceeded(format!(
                "{op} capacity exceeded for table {table_id} ({unit}={limit})"
            )));
        }
        *tokens = (*tokens - cost).max(0.0);
        Ok(())
    }
}

struct BucketShard {
    entries: HashMap<TableId, TableBucket>,
    prune_target: usize,
    hard_cap: usize,
    next_prune_len: usize,
    last_prune: Option<Instant>,
    clock_floor: Option<Instant>,
    earliest_full_at: Option<Instant>,
}

impl BucketShard {
    fn new(prune_target: usize, hard_cap: usize) -> Self {
        Self {
            entries: HashMap::new(),
            prune_target,
            hard_cap,
            next_prune_len: prune_target,
            last_prune: None,
            clock_floor: None,
            earliest_full_at: None,
        }
    }

    fn monotonic_now(&mut self, now: Instant) -> Instant {
        let effective = self.clock_floor.map_or(now, |floor| floor.max(now));
        self.clock_floor = Some(effective);
        effective
    }

    fn note_bucket_full_at(&mut self, full_at: Instant) {
        self.earliest_full_at = Some(
            self.earliest_full_at
                .map_or(full_at, |cur| cur.min(full_at)),
        );
    }

    fn prune_full(&mut self, now: Instant) {
        let mut earliest_full: Option<Instant> = None;
        self.entries.retain(|_, bucket| {
            if bucket.is_full_at(now) {
                false
            } else {
                let full_at = bucket.full_at();
                earliest_full = Some(earliest_full.map_or(full_at, |cur| cur.min(full_at)));
                true
            }
        });
        self.earliest_full_at = earliest_full;
        self.last_prune = Some(now);
        if self.entries.capacity() > self.prune_target.saturating_mul(4)
            && self.entries.len() <= self.prune_target
        {
            self.entries.shrink_to(self.prune_target);
        }
        self.next_prune_len = self
            .entries
            .len()
            .saturating_mul(2)
            .max(self.prune_target)
            .min(self.hard_cap);
    }

    fn maybe_prune_before_insert(&mut self, now: Instant, burst_dur: Duration) {
        if self.entries.len() < self.prune_target {
            return;
        }
        if self.earliest_full_at.is_some_and(|earliest| now < earliest) {
            return;
        }
        let time_due = self
            .last_prune
            .is_none_or(|last| now.saturating_duration_since(last) >= burst_dur);
        if self.entries.len() >= self.next_prune_len || time_due {
            self.prune_full(now);
        }
    }
}

#[repr(align(128))]
struct PaddedBucketShard(Mutex<BucketShard>);

/// Sharded per-table token-bucket store that only reclaims buckets once their
/// tokens have fully refilled, and fails closed if depleted tables exceed the
/// hard memory cap.
struct ShardedBucketStore {
    shards: Box<[PaddedBucketShard]>,
}

impl ShardedBucketStore {
    fn new(prune_target: usize, hard_cap: usize) -> Self {
        let per_shard_prune = prune_target.max(SHARD_COUNT).div_ceil(SHARD_COUNT);
        let per_shard_cap = hard_cap.max(prune_target).div_ceil(SHARD_COUNT);
        let shards = (0..SHARD_COUNT)
            .map(|_| {
                PaddedBucketShard(Mutex::new(BucketShard::new(per_shard_prune, per_shard_cap)))
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self { shards }
    }

    #[inline]
    fn shard_for(&self, table_id: TableId) -> &Mutex<BucketShard> {
        &self.shards[(table_id.0 as usize) % self.shards.len()].0
    }

    fn remove(&self, table_id: TableId) {
        let mut shard = self.shard_for(table_id).lock();
        shard.entries.remove(&table_id);
        if shard.entries.is_empty() {
            shard.earliest_full_at = None;
        }
    }
}

/// Admission guard combining the single authoritative process-wide [`BodyByteBudget`]
/// and a sharded per-table RCU/WCU token-bucket store that preserves depleted quota
/// state across table churn.
pub struct TableAdmissionController {
    body_budget: Arc<BodyByteBudget>,
    buckets: ShardedBucketStore,
    default_rcu: u64,
    default_wcu: u64,
    burst_seconds: u64,
}

impl TableAdmissionController {
    pub fn new(
        max_total_bytes: usize,
        default_rcu: u64,
        default_wcu: u64,
        burst_seconds: u64,
    ) -> model::Result<Self> {
        Self::with_bucket_limits(
            max_total_bytes,
            default_rcu,
            default_wcu,
            burst_seconds,
            PRUNE_TARGET_BUCKETS,
            MAX_DEPLETED_BUCKETS,
        )
    }

    fn with_bucket_limits(
        max_total_bytes: usize,
        default_rcu: u64,
        default_wcu: u64,
        burst_seconds: u64,
        prune_target: usize,
        hard_cap: usize,
    ) -> model::Result<Self> {
        if max_total_bytes == 0 {
            return Err(Error::InvalidArgument(
                "table admission body-byte limit must be positive".into(),
            ));
        }
        Ok(Self {
            body_budget: Arc::new(BodyByteBudget::new(max_total_bytes)),
            buckets: ShardedBucketStore::new(prune_target, hard_cap),
            default_rcu,
            default_wcu,
            burst_seconds: burst_seconds.max(1),
        })
    }

    /// Single authoritative aggregate buffered-body byte budget shared across concurrent requests.
    pub fn body_budget(&self) -> &Arc<BodyByteBudget> {
        &self.body_budget
    }

    pub fn admit_read(
        &self,
        table_id: TableId,
        throughput: ProvisionedThroughput,
        rcu_cost: f64,
    ) -> Result<(), DynamoError> {
        self.admit_tokens(table_id, throughput, rcu_cost, false, None)
    }

    pub fn admit_write(
        &self,
        table_id: TableId,
        throughput: ProvisionedThroughput,
        wcu_cost: f64,
    ) -> Result<(), DynamoError> {
        self.admit_tokens(table_id, throughput, wcu_cost, true, None)
    }

    fn admit_tokens(
        &self,
        table_id: TableId,
        throughput: ProvisionedThroughput,
        cost: f64,
        is_write: bool,
        explicit_now: Option<Instant>,
    ) -> Result<(), DynamoError> {
        let rcu = effective_limit(throughput.read_capacity_units, self.default_rcu);
        let wcu = effective_limit(throughput.write_capacity_units, self.default_wcu);
        let limit = if is_write { wcu } else { rcu };
        if limit == 0 || cost <= 0.0 {
            return Ok(());
        }
        let mut shard = self.buckets.shard_for(table_id).lock();
        let now = shard.monotonic_now(explicit_now.unwrap_or_else(Instant::now));
        if let Some(bucket) = shard.entries.get_mut(&table_id) {
            bucket.sync_rates(rcu, wcu, self.burst_seconds, now);
            let res = bucket.try_consume(table_id, limit, cost, is_write);
            let full_at = bucket.full_at();
            shard.note_bucket_full_at(full_at);
            return res;
        }

        let mut bucket = TableBucket::new(rcu, wcu, self.burst_seconds, now);
        bucket.try_consume(table_id, limit, cost, is_write)?;

        shard.maybe_prune_before_insert(now, Duration::from_secs(self.burst_seconds));
        if shard.entries.len() >= shard.hard_cap {
            return Err(DynamoError::throughput_exceeded(format!(
                "admission tracker capacity exceeded for table {table_id}"
            )));
        }
        let full_at = bucket.full_at();
        shard.entries.insert(table_id, bucket);
        shard.note_bucket_full_at(full_at);
        Ok(())
    }

    pub fn invalidate(&self, table_id: TableId) {
        self.buckets.remove(table_id);
    }
}

fn effective_limit(table_limit: u64, default_limit: u64) -> u64 {
    if table_limit > 0 {
        table_limit
    } else {
        default_limit
    }
}

/// DynamoDB read capacity cost: 1 RCU per 4 KiB strongly consistent, 0.5 RCU eventual.
pub fn read_cost_rcu(consistent_read: bool, bytes: usize) -> f64 {
    let units_4k = bytes.div_ceil(4096).max(1) as f64;
    if consistent_read {
        units_4k
    } else {
        units_4k * 0.5
    }
}

/// DynamoDB write capacity cost: 1 WCU per 1 KiB.
pub fn write_cost_wcu(bytes: usize) -> f64 {
    bytes.div_ceil(1024).max(1) as f64
}

/// DynamoDB transactional read capacity cost: 2x strongly-consistent RCU per 4 KiB item.
pub fn transact_cost_rcu(items: usize) -> f64 {
    read_cost_rcu(true, 4096 * items.max(1)) * 2.0
}

/// DynamoDB transactional write capacity cost: 2x WCU per item.
pub fn transact_cost_wcu(items: usize, total_bytes: usize) -> f64 {
    let base = total_bytes.div_ceil(1024).max(items).max(1) as f64;
    base * 2.0
}
