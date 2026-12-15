use model::{
    Error, Result,
    binary::{
        BinaryReader, BinaryWriter, Decode, Encode, Endian, Magic, decode_sealed_frame,
        encode_sealed_frame,
    },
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
const MAX_ROLLUP_RECORD_BYTES: usize = 4096;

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
        match self {
            Self::OneMinute => 0,
            Self::FiveMinutes => 1,
            Self::OneHour => 2,
        }
    }

    pub(super) fn from_wire_tag(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::OneMinute),
            1 => Ok(Self::FiveMinutes),
            2 => Ok(Self::OneHour),
            _ => Err(Error::Corruption(
                "corrupt rollup bucket: invalid resolution tag".into(),
            )),
        }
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
}

impl Encode for RollupBucket {
    fn encode(&self, w: &mut BinaryWriter) -> Result<()> {
        self.validate_observation_timestamp()?;
        w.write_str_u16(
            &self.metric,
            MAX_METRIC_NAME_BYTES,
            "rollup metric",
            Endian::Little,
        )?;
        w.write_u8(self.resolution.to_wire_tag());
        w.write_u64_le(self.bucket_start_ms);
        w.write_u64_le(self.count);
        w.write_u64_le(self.sum);
        w.write_u64_le(self.min);
        w.write_u64_le(self.max);
        w.write_u64_le(self.last);
        w.write_u64_le(self.last_observed_at_ms);
        Ok(())
    }
}

impl Decode for RollupBucket {
    fn decode(r: &mut BinaryReader<'_>) -> Result<Self> {
        let metric = r
            .read_str_u16(MAX_METRIC_NAME_BYTES, "rollup metric", Endian::Little)?
            .to_owned();
        if metric.is_empty() || metric.contains('\0') {
            return Err(Error::Corruption(
                "corrupt rollup bucket: invalid metric name".into(),
            ));
        }
        let resolution = RollupResolution::from_wire_tag(r.read_u8()?)?;
        let bucket_start_ms = r.read_u64_le()?;
        let count = r.read_u64_le()?;
        let sum = r.read_u64_le()?;
        let min = r.read_u64_le()?;
        let max = r.read_u64_le()?;
        let last = r.read_u64_le()?;
        let last_observed_at_ms = r.read_u64_le()?;
        let bucket = Self {
            metric,
            resolution,
            bucket_start_ms,
            count,
            sum,
            min,
            max,
            last,
            last_observed_at_ms,
        };
        bucket.validate_observation_timestamp()?;
        Ok(bucket)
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

#[derive(Debug, PartialEq, Eq)]
pub(super) struct RingRollupEnvelope {
    pub(super) kind: u8,
    pub(super) bucket: RollupBucket,
}

impl Encode for RingRollupEnvelope {
    fn encode(&self, w: &mut BinaryWriter) -> Result<()> {
        w.write_u8(self.kind);
        self.bucket.encode(w)
    }
}

impl Decode for RingRollupEnvelope {
    fn decode(r: &mut BinaryReader<'_>) -> Result<Self> {
        let kind = r.read_u8()?;
        let bucket = RollupBucket::decode(r)?;
        Ok(Self { kind, bucket })
    }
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
    encode_sealed_frame(
        ROLLUP_BUCKET_MAGIC,
        ROLLUP_BUCKET_VERSION,
        Endian::Little,
        BUCKET_FIXED_BODY_BYTES + bucket.metric.len(),
        bucket,
    )
}

pub(super) fn decode_bucket(bytes: &[u8]) -> Result<RollupBucket> {
    if bytes.len() > MAX_ROLLUP_RECORD_BYTES {
        return Err(Error::Corruption(
            "corrupt rollup bucket record: exceeds bound".into(),
        ));
    }
    decode_sealed_frame(
        bytes,
        ROLLUP_BUCKET_MAGIC,
        ROLLUP_BUCKET_VERSION,
        Endian::Little,
        "rollup bucket record",
    )
}

pub(super) fn encode_ring_envelope(env: &RingRollupEnvelope) -> Result<Vec<u8>> {
    encode_sealed_frame(
        RING_ENVELOPE_MAGIC,
        RING_ENVELOPE_VERSION,
        Endian::Little,
        60 + env.bucket.metric.len(),
        env,
    )
}

pub(super) fn decode_ring_envelope(bytes: &[u8]) -> Result<RingRollupEnvelope> {
    if bytes.len() > MAX_ROLLUP_RECORD_BYTES {
        return Err(Error::Corruption(
            "corrupt ring rollup envelope: exceeds bound".into(),
        ));
    }
    decode_sealed_frame(
        bytes,
        RING_ENVELOPE_MAGIC,
        RING_ENVELOPE_VERSION,
        Endian::Little,
        "ring rollup envelope",
    )
}

pub(super) fn is_expired(resolution: RollupResolution, bucket_start_ms: u64, now_ms: u64) -> bool {
    now_ms
        .checked_sub(resolution.ttl_ms())
        .is_some_and(|cutoff| bucket_start_ms <= cutoff)
}

/// Reconstruct a historical sealed frame for fixtures only. Production has no
/// v1 encoder or decoder.
#[cfg(test)]
pub(super) fn version_one_frame_for_test(bytes: &[u8], magic: &[u8]) -> Result<Vec<u8>> {
    let mut body = model::binary::verify_blake3_frame(bytes, magic, 2)?.to_vec();
    body[..2].copy_from_slice(&1_u16.to_le_bytes());
    body.truncate(body.len() - size_of::<u64>());
    Ok(model::binary::seal_blake3_frame(magic, &body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_observation_is_independent_of_merge_order_including_equal_timestamps() {
        let buckets = [(60_000, 99), (119_999, 7), (119_999, 8)].map(|(ts, value)| {
            RollupBucket::from_sample(
                RollupResolution::OneMinute,
                &TelemetrySample::point("m", ts, value),
            )
        });
        for [a, b, c] in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let mut merged = buckets[a].clone();
            merged.merge(&buckets[b]);
            merged.merge(&buckets[c]);
            assert_eq!(
                (
                    merged.count,
                    merged.sum,
                    merged.min,
                    merged.max,
                    merged.last,
                    merged.last_observed_at_ms
                ),
                (3, 114, 7, 99, 8, 119_999)
            );
            let mut grouped = buckets[b].clone();
            grouped.merge(&buckets[c]);
            let mut first = buckets[a].clone();
            first.merge(&grouped);
            assert_eq!(first, merged);
        }
    }

    #[test]
    fn rollup_bucket_and_ring_envelope_binary_codecs_roundtrip_and_reject_corrupt_or_json()
    -> Result<()> {
        let bucket = RollupBucket {
            metric: "s3_get_latency_us".into(),
            resolution: RollupResolution::FiveMinutes,
            bucket_start_ms: 300_000,
            count: 3,
            sum: 600,
            min: 100,
            max: 300,
            last: 250,
            last_observed_at_ms: 599_999,
        };
        model::binary::assert_sealed_codec_contract(
            &bucket,
            Magic::PoolTelemetryRollupBucket,
            encode_bucket,
            decode_bucket,
        );
        let legacy_json = serde_json::to_vec(&bucket).unwrap();
        assert!(matches!(
            decode_bucket(&legacy_json),
            Err(Error::Corruption(_))
        ));

        let env = RingRollupEnvelope {
            kind: 1,
            bucket: bucket.clone(),
        };
        model::binary::assert_sealed_codec_contract(
            &env,
            Magic::PoolTelemetryRingEnvelope,
            encode_ring_envelope,
            decode_ring_envelope,
        );
        assert!(matches!(
            decode_ring_envelope(br#"{"kind":1}"#),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn rollup_codecs_enforce_timestamp_bounds_and_reject_version_one() -> Result<()> {
        use model::binary::{seal_blake3_frame, verify_blake3_frame};

        // Alignment must work at the epoch and at the largest representable timestamp.
        for timestamp in [0, 59_999, 60_000, u64::MAX] {
            let bucket = RollupBucket::from_sample(
                RollupResolution::OneMinute,
                &TelemetrySample::point("m", timestamp, 5),
            );
            assert_eq!(decode_bucket(&encode_bucket(&bucket)?)?, bucket);
            let env = RingRollupEnvelope { kind: 1, bucket };
            assert_eq!(decode_ring_envelope(&encode_ring_envelope(&env)?)?, env);
        }

        let mut bucket = RollupBucket::from_sample(
            RollupResolution::OneMinute,
            &TelemetrySample::point("m", 60_000, 5),
        );
        let encoded = encode_bucket(&bucket)?;
        let encoded_env = encode_ring_envelope(&RingRollupEnvelope {
            kind: 1,
            bucket: bucket.clone(),
        })?;
        for timestamp in [59_999_u64, 120_000] {
            bucket.last_observed_at_ms = timestamp;
            assert!(matches!(encode_bucket(&bucket), Err(Error::Corruption(_))));
            let mut body = verify_blake3_frame(&encoded, ROLLUP_BUCKET_MAGIC, 2)?.to_vec();
            let offset = body.len() - size_of::<u64>();
            body[offset..].copy_from_slice(&timestamp.to_le_bytes());
            assert!(matches!(
                decode_bucket(&seal_blake3_frame(ROLLUP_BUCKET_MAGIC, &body)),
                Err(Error::Corruption(_))
            ));
        }

        // Reconstruct the sealed v1 formats, whose payloads ended at `last`.
        assert!(matches!(
            decode_bucket(&version_one_frame_for_test(&encoded, ROLLUP_BUCKET_MAGIC)?),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            decode_ring_envelope(&version_one_frame_for_test(
                &encoded_env,
                RING_ENVELOPE_MAGIC
            )?),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
