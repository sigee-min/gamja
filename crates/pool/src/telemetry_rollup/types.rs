use contracts::binary_serde::{LenWidth, WireConfig, decode_sealed, encode_sealed};
use model::{
    Error, Result,
    binary::{Endian, Magic},
};
use serde::{Deserialize, Serialize};

pub use contracts::ops::{OPS_KEY_PREFIX, ROLLUP_1H_PREFIX, ROLLUP_1M_PREFIX, ROLLUP_5M_PREFIX};

pub const ROLLUP_1M_BUCKET_MS: u64 = 60_000;
pub const ROLLUP_5M_BUCKET_MS: u64 = 300_000;
pub const ROLLUP_1H_BUCKET_MS: u64 = 3_600_000;

/// Retention TTLs: 1m -> 24h, 5m -> 7d, 1h -> 30d.
pub const ROLLUP_1M_TTL_SECS: u64 = 86_400;
pub const ROLLUP_5M_TTL_SECS: u64 = 604_800;
pub const ROLLUP_1H_TTL_SECS: u64 = 2_592_000;

pub(super) const MAX_METRIC_NAME_BYTES: usize = 128;
const BUCKET_FIXED_BODY_BYTES: usize = 59;
pub(super) const MAX_ENCODED_BUCKET_BYTES: usize = ROLLUP_BUCKET_MAGIC.len()
    + 2
    + BUCKET_FIXED_BODY_BYTES
    + MAX_METRIC_NAME_BYTES
    + model::binary::BLAKE3_TRAILER_LEN;
pub(super) const MAX_PENDING_BUCKETS: usize = 4096;
const ROLLUP_BUCKET_MAGIC: &[u8; 4] = &Magic::PoolTelemetryRollupBucket.as_4();
// Version 1 discarded observation timestamps; it cannot establish temporal order.
const ROLLUP_BUCKET_VERSION: u16 = 2;
const RING_ENVELOPE_MAGIC: &[u8; 4] = &Magic::PoolTelemetryRingEnvelope.as_4();
const RING_ENVELOPE_VERSION: u16 = 2;
const ROLLUP_WIRE: WireConfig = WireConfig {
    endian: Endian::Little,
    str_len: LenWidth::U16,
    seq_len: LenWidth::U16,
    max_str_bytes: MAX_METRIC_NAME_BYTES,
    max_bytes: MAX_METRIC_NAME_BYTES,
    max_seq_len: 0,
    max_depth: 4,
    reject_non_finite_floats: false,
    label: "rollup bucket record",
};

const RING_ENV_WIRE: WireConfig = WireConfig {
    label: "ring rollup envelope",
    ..ROLLUP_WIRE
};

/// Resolution tier for `_gamja_ops` telemetry rollups under `b"\x82ops/"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RollupResolution {
    OneMinute,
    FiveMinutes,
    OneHour,
}

impl RollupResolution {
    pub const fn prefix(self) -> &'static [u8] {
        match self {
            Self::OneMinute => ROLLUP_1M_PREFIX,
            Self::FiveMinutes => ROLLUP_5M_PREFIX,
            Self::OneHour => ROLLUP_1H_PREFIX,
        }
    }
    pub const fn bucket_ms(self) -> u64 {
        match self {
            Self::OneMinute => ROLLUP_1M_BUCKET_MS,
            Self::FiveMinutes => ROLLUP_5M_BUCKET_MS,
            Self::OneHour => ROLLUP_1H_BUCKET_MS,
        }
    }
    pub const fn ttl_ms(self) -> u64 {
        match self {
            Self::OneMinute => ROLLUP_1M_TTL_SECS * 1000,
            Self::FiveMinutes => ROLLUP_5M_TTL_SECS * 1000,
            Self::OneHour => ROLLUP_1H_TTL_SECS * 1000,
        }
    }
    pub const fn align_ts(self, timestamp_ms: u64) -> u64 {
        (timestamp_ms / self.bucket_ms()) * self.bucket_ms()
    }

    pub(super) const fn to_wire_tag(self) -> u8 {
        self as u8
    }
}

/// Raw sample fed into [`super::TelemetryRollupStore`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetrySample {
    pub metric: String,
    /// Observation time of `last`, even when the sample summarizes multiple values.
    pub timestamp_ms: u64,
    pub count: u64,
    pub sum: u64,
    pub min: u64,
    pub max: u64,
    pub last: u64,
}

impl TelemetrySample {
    pub fn point(metric: impl Into<String>, timestamp_ms: u64, value: u64) -> Self {
        Self {
            metric: metric.into(),
            timestamp_ms,
            count: 1,
            sum: value,
            min: value,
            max: value,
            last: value,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.metric.is_empty()
            || self.metric.len() > MAX_METRIC_NAME_BYTES
            || self.metric.contains('\0')
        {
            return Err(Error::InvalidArgument(
                "invalid telemetry metric name".into(),
            ));
        }
        if self.count == 0 {
            return Err(Error::InvalidArgument(
                "telemetry sample count must be >= 1".into(),
            ));
        }
        Ok(())
    }
}

/// Aggregated rollup bucket stored under `b"\x82ops/{1m,5m,1h}/..."`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupBucket {
    pub metric: String,
    pub resolution: RollupResolution,
    pub bucket_start_ms: u64,
    pub count: u64,
    pub sum: u64,
    pub min: u64,
    pub max: u64,
    /// Value at the latest observation timestamp; equal timestamps prefer the larger value.
    pub last: u64,
    /// Original observation time, not the aligned bucket start.
    pub last_observed_at_ms: u64,
}

impl RollupBucket {
    pub fn from_sample(resolution: RollupResolution, sample: &TelemetrySample) -> Self {
        Self {
            metric: sample.metric.clone(),
            resolution,
            bucket_start_ms: resolution.align_ts(sample.timestamp_ms),
            count: sample.count,
            sum: sample.sum,
            min: sample.min,
            max: sample.max,
            last: sample.last,
            last_observed_at_ms: sample.timestamp_ms,
        }
    }

    pub fn merge(&mut self, other: &Self) {
        self.count = self.count.saturating_add(other.count);
        self.sum = self.sum.saturating_add(other.sum);
        self.min = self.min.min(other.min);
        self.max = self.max.max(other.max);
        // Lexicographic max makes the last observation independent of arrival,
        // replay, and aggregation order, including ties at millisecond precision.
        if (other.last_observed_at_ms, other.last) > (self.last_observed_at_ms, self.last) {
            self.last_observed_at_ms = other.last_observed_at_ms;
            self.last = other.last;
        }
    }

    pub const fn mean(&self) -> Option<u64> {
        self.sum.checked_div(self.count)
    }

    fn validate_observation_timestamp(&self) -> Result<()> {
        if self.resolution.align_ts(self.last_observed_at_ms) != self.bucket_start_ms {
            return Err(Error::corruption(
                "rollup bucket last observation outside bucket",
            ));
        }
        Ok(())
    }
    fn validate_decoded(&self) -> Result<()> {
        if self.metric.is_empty() || self.metric.contains('\0') {
            return Err(Error::Corruption(
                "corrupt rollup bucket: invalid metric name".into(),
            ));
        }
        self.validate_observation_timestamp()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlushReport {
    pub flushed_to_store: usize,
    pub spilled_to_ring: usize,
    /// Buckets whose merge write ended with an unknown outcome; they are not
    /// replayed because the merge is not idempotent.
    pub dropped_indeterminate: usize,
    /// Spilled ring records skipped because envelope decoding failed or had an unsupported kind.
    pub corrupt_ring_envelopes: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DownsampleReport {
    pub flushed_1m: usize,
    pub visited_5m_windows: usize,
    pub visited_1h_windows: usize,
    pub visited_source_rows: usize,
    pub written_5m: usize,
    pub written_1h: usize,
    pub pruned_1m: usize,
    pub pruned_5m: usize,
    pub pruned_1h: usize,
    pub spilled_to_ring: usize,
    pub dropped_indeterminate: usize,
    pub corrupt_ring_envelopes: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct RingRollupEnvelope {
    pub(super) kind: u8,
    pub(super) bucket: RollupBucket,
}

pub(super) fn encode_prefixed_key(prefix: &[u8], bucket_start_ms: u64, metric: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(prefix.len() + 8 + 1 + metric.len());
    key.extend_from_slice(prefix);
    key.extend_from_slice(&bucket_start_ms.to_be_bytes());
    key.push(b'/');
    key.extend_from_slice(metric.as_bytes());
    key
}

pub(super) fn decode_prefixed_key<'a>(prefix: &[u8], key: &'a [u8]) -> Option<(u64, &'a str)> {
    let rest = key.strip_prefix(prefix)?;
    if rest.len() < 10 || rest[8] != b'/' {
        return None;
    }
    let ts = u64::from_be_bytes(rest[0..8].try_into().ok()?);
    let metric = std::str::from_utf8(&rest[9..]).ok()?;
    Some((ts, metric))
}

pub(super) fn decode_rollup_key_ref(
    resolution: RollupResolution,
    key: &[u8],
) -> Option<(u64, &str)> {
    decode_prefixed_key(resolution.prefix(), key)
}

pub fn encode_rollup_key(
    resolution: RollupResolution,
    bucket_start_ms: u64,
    metric: &str,
) -> Vec<u8> {
    encode_prefixed_key(resolution.prefix(), bucket_start_ms, metric)
}

pub fn decode_rollup_key(resolution: RollupResolution, key: &[u8]) -> Option<(u64, String)> {
    decode_rollup_key_ref(resolution, key).map(|(ts, metric)| (ts, metric.to_owned()))
}

pub(super) fn encode_bucket(bucket: &RollupBucket) -> Result<Vec<u8>> {
    bucket.validate_observation_timestamp()?;
    encode_sealed(
        ROLLUP_BUCKET_MAGIC,
        ROLLUP_BUCKET_VERSION,
        BUCKET_FIXED_BODY_BYTES + bucket.metric.len(),
        bucket,
        ROLLUP_WIRE,
    )
}

pub(super) fn decode_bucket(bytes: &[u8]) -> Result<RollupBucket> {
    if bytes.len() > 4096 {
        return Err(Error::Corruption(
            "corrupt rollup bucket record: exceeds bound".into(),
        ));
    }
    let bucket: RollupBucket = decode_sealed(
        bytes,
        ROLLUP_BUCKET_MAGIC,
        ROLLUP_BUCKET_VERSION,
        ROLLUP_WIRE,
    )?;
    bucket.validate_decoded()?;
    Ok(bucket)
}

pub(super) fn encode_ring_envelope(env: &RingRollupEnvelope) -> Result<Vec<u8>> {
    env.bucket.validate_observation_timestamp()?;
    encode_sealed(
        RING_ENVELOPE_MAGIC,
        RING_ENVELOPE_VERSION,
        60 + env.bucket.metric.len(),
        env,
        RING_ENV_WIRE,
    )
}

pub(super) fn decode_ring_envelope(bytes: &[u8]) -> Result<RingRollupEnvelope> {
    if bytes.len() > 4096 {
        return Err(Error::Corruption(
            "corrupt ring rollup envelope: exceeds bound".into(),
        ));
    }
    let env: RingRollupEnvelope = decode_sealed(
        bytes,
        RING_ENVELOPE_MAGIC,
        RING_ENVELOPE_VERSION,
        RING_ENV_WIRE,
    )?;
    env.bucket.validate_decoded()?;
    Ok(env)
}

pub(super) fn is_expired(resolution: RollupResolution, bucket_start_ms: u64, now_ms: u64) -> bool {
    now_ms
        .checked_sub(resolution.ttl_ms())
        .is_some_and(|cutoff| bucket_start_ms <= cutoff)
}
