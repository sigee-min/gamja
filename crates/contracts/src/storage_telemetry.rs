#![forbid(unsafe_code)]
//! Feature-independent storage I/O and concurrency telemetry contracts shared by
//! `volume`, `pool`, `agent`, and control-plane observers without pulling `control`
//! or JSON dependencies into storage crates.

use serde::{Deserialize, Serialize};

/// Constant-space store I/O counters and power-of-two nanosecond latency histogram.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoTelemetryCounters {
    pub reads: u64,
    pub writes: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub errors: u64,
    #[serde(with = "latency_histogram_serde")]
    pub latency: [u64; 64],
}

impl Default for IoTelemetryCounters {
    fn default() -> Self {
        Self {
            reads: 0,
            writes: 0,
            read_bytes: 0,
            write_bytes: 0,
            errors: 0,
            latency: [0; 64],
        }
    }
}

/// Live store concurrency and drain state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreActivity {
    pub transactions: usize,
    pub journal_appends: usize,
    pub journal_waiters: usize,
    pub read_views: usize,
    pub write_waiters: usize,
    pub draining: bool,
}

// Mirrors `ops::telemetry::latency_histogram_serde` (which stays gated on `control`/`table`
// outside this module's ownership) so `volume` can use `IoTelemetryCounters` feature-free.
mod latency_histogram_serde {
    use serde::{Deserializer, Serializer, de, ser::SerializeTuple};
    use std::fmt;

    pub fn serialize<S: Serializer>(buckets: &[u64; 64], s: S) -> Result<S::Ok, S::Error> {
        let mut tup = s.serialize_tuple(64)?;
        for &count in buckets {
            tup.serialize_element(&count)?;
        }
        tup.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u64; 64], D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = [u64; 64];
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 64-element latency histogram array of u64")
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<[u64; 64], A::Error> {
                let mut out = [0u64; 64];
                for (index, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(index, &self))?;
                }
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(65, &self));
                }
                Ok(out)
            }
        }
        d.deserialize_tuple(64, Visitor)
    }
}
