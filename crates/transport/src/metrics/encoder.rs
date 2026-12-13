//! Builder-style OpenMetrics / Prometheus 0.0.4 text format encoder.

use std::fmt::{self, Display, Write as _};

/// Standard power-of-two nanosecond histogram bucket shifts (from 1us to ~17s).
pub const POW2_LATENCY_SHIFTS: [usize; 12] = [10, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32, 34];

/// Builder-style OpenMetrics / Prometheus 0.0.4 exposition encoder.
#[derive(Debug, Default)]
pub struct PrometheusEncoder {
    buf: String,
}

impl PrometheusEncoder {
    /// Create an empty encoder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an empty encoder with pre-allocated buffer capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: String::with_capacity(capacity),
        }
    }

    /// Emit `# HELP` / `# TYPE ... counter` header and return a family builder.
    pub fn counter<'a>(&'a mut self, name: &'a str, help: &str) -> MetricFamily<'a> {
        self.begin_family(name, "counter", help);
        MetricFamily {
            buf: &mut self.buf,
            name,
        }
    }

    /// Emit `# HELP` / `# TYPE ... gauge` header and return a family builder.
    pub fn gauge<'a>(&'a mut self, name: &'a str, help: &str) -> MetricFamily<'a> {
        self.begin_family(name, "gauge", help);
        MetricFamily {
            buf: &mut self.buf,
            name,
        }
    }

    /// Emit `# HELP` / `# TYPE ... histogram` header and return a histogram builder.
    pub fn histogram<'a>(&'a mut self, name: &'a str, help: &str) -> HistogramFamily<'a> {
        self.begin_family(name, "histogram", help);
        HistogramFamily {
            buf: &mut self.buf,
            name,
        }
    }

    /// Borrow the rendered Prometheus text buffer.
    pub fn as_str(&self) -> &str {
        &self.buf
    }

    /// Consume the encoder and return the rendered Prometheus text buffer.
    pub fn into_string(self) -> String {
        self.buf
    }

    fn begin_family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.buf, "# HELP {name} {help}");
        let _ = writeln!(self.buf, "# TYPE {name} {kind}");
    }
}

/// Active counter or gauge metric family builder.
pub struct MetricFamily<'a> {
    buf: &'a mut String,
    name: &'a str,
}

impl MetricFamily<'_> {
    /// Emit an unlabeled sample line `<name> <value>`.
    pub fn value(&mut self, value: impl Display) -> &mut Self {
        let _ = writeln!(self.buf, "{} {value}", self.name);
        self
    }

    /// Emit a labeled sample line `<name>{k1="v1",...} <value>`, escaping label values.
    pub fn sample(&mut self, labels: &[(&str, &str)], value: impl Display) -> &mut Self {
        if labels.is_empty() {
            return self.value(value);
        }
        let mut rec = self.labeled();
        for &(key, val) in labels {
            rec = rec.label(key, val);
        }
        rec.finish(value);
        self
    }

    /// Start building a labeled sample line with arbitrary [`Display`] label values.
    pub fn labeled(&mut self) -> LabeledSample<'_> {
        self.buf.push_str(self.name);
        LabeledSample {
            buf: self.buf,
            has_labels: false,
        }
    }
}

/// Streaming label writer for a single Prometheus sample line.
pub struct LabeledSample<'a> {
    buf: &'a mut String,
    has_labels: bool,
}

impl LabeledSample<'_> {
    /// Append `key="escaped(value)"` to this sample's label set.
    pub fn label(mut self, key: &str, value: impl Display) -> Self {
        self.buf.push(if self.has_labels { ',' } else { '{' });
        self.has_labels = true;
        self.buf.push_str(key);
        self.buf.push_str("=\"");
        let _ = write!(EscapedLabelWriter(self.buf), "{value}");
        self.buf.push('"');
        self
    }

    /// Terminate the label set and append the sample `value`.
    pub fn finish(self, value: impl Display) {
        if self.has_labels {
            self.buf.push('}');
        }
        let _ = writeln!(self.buf, " {value}");
    }
}

/// Active histogram metric family builder.
pub struct HistogramFamily<'a> {
    buf: &'a mut String,
    name: &'a str,
}

impl HistogramFamily<'_> {
    fn sample<'a>(&'a mut self, suffix: &str, labels: &[(&str, &str)]) -> LabeledSample<'a> {
        self.buf.push_str(self.name);
        self.buf.push_str(suffix);
        let mut sample = LabeledSample {
            buf: self.buf,
            has_labels: false,
        };
        for &(key, value) in labels {
            sample = sample.label(key, value);
        }
        sample
    }

    /// Emit cumulative finite buckets, the implicit infinite bucket, sum and count.
    pub fn cumulative(
        &mut self,
        labels: &[(&str, &str)],
        buckets: impl IntoIterator<Item = (f64, u64)>,
        sum: impl Display,
        total: u64,
    ) -> &mut Self {
        for (bound, count) in buckets {
            self.sample("_bucket", labels)
                .label("le", bound)
                .finish(count);
        }
        self.sample("_bucket", labels)
            .label("le", "+Inf")
            .finish(total);
        self.sample("_sum", labels).finish(sum);
        self.sample("_count", labels).finish(total);
        self
    }

    /// Emit one `<name>_bucket{le="<le>"} <cumulative>` line.
    pub fn bucket(&mut self, le: impl Display, cumulative: u64) -> &mut Self {
        self.sample("_bucket", &[])
            .label("le", le)
            .finish(cumulative);
        self
    }

    /// Emit `<name>_bucket{le="+Inf"} <cumulative>`.
    pub fn inf(&mut self, cumulative: u64) -> &mut Self {
        self.bucket("+Inf", cumulative)
    }

    /// Emit `<name>_count <total>`.
    pub fn count(&mut self, total: u64) -> &mut Self {
        self.sample("_count", &[]).finish(total);
        self
    }

    /// Export power-of-two nanosecond latency buckets as cumulative Prometheus seconds buckets plus `+Inf` and `_count`.
    pub fn pow2_nanos(&mut self, buckets: &[u64], shifts: &[usize]) -> &mut Self {
        let mut cumulative = 0u64;
        let mut idx = 0usize;
        for &shift in shifts {
            while idx <= shift && idx < buckets.len() {
                cumulative = cumulative.saturating_add(buckets[idx]);
                idx += 1;
            }
            let bound = std::time::Duration::from_nanos(1u64 << shift);
            self.bucket(
                format_args!("{}.{:09}", bound.as_secs(), bound.subsec_nanos()),
                cumulative,
            );
        }
        while idx < buckets.len() {
            cumulative = cumulative.saturating_add(buckets[idx]);
            idx += 1;
        }
        self.inf(cumulative).count(cumulative)
    }
}

struct EscapedLabelWriter<'a>(&'a mut String);

impl fmt::Write for EscapedLabelWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for ch in s.chars() {
            match ch {
                '\\' => self.0.push_str("\\\\"),
                '"' => self.0.push_str("\\\""),
                '\n' => self.0.push_str("\\n"),
                c => self.0.push(c),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoder_formats_counter_gauge_labels_and_histogram_cleanly() {
        let mut enc = PrometheusEncoder::new();
        enc.gauge("demo_ready", "Ready state.").value(1);
        enc.counter("demo_ops_total", "Total ops.")
            .sample(&[("op", "read")], 12)
            .labeled()
            .label("op", "a\"b\\c\nd")
            .label("code", 200u16)
            .finish(3);

        let mut buckets = [0u64; 36];
        buckets[10] = 2; // <= 1024ns (0.000001024s)
        buckets[35] = 1; // > 2^34ns (+Inf only)
        enc.histogram("demo_lat_seconds", "Latency.")
            .pow2_nanos(&buckets, &[10, 20]);

        let text = enc.into_string();
        assert_eq!(
            text,
            concat!(
                "# HELP demo_ready Ready state.\n",
                "# TYPE demo_ready gauge\n",
                "demo_ready 1\n",
                "# HELP demo_ops_total Total ops.\n",
                "# TYPE demo_ops_total counter\n",
                "demo_ops_total{op=\"read\"} 12\n",
                "demo_ops_total{op=\"a\\\"b\\\\c\\nd\",code=\"200\"} 3\n",
                "# HELP demo_lat_seconds Latency.\n",
                "# TYPE demo_lat_seconds histogram\n",
                "demo_lat_seconds_bucket{le=\"0.000001024\"} 2\n",
                "demo_lat_seconds_bucket{le=\"0.001048576\"} 2\n",
                "demo_lat_seconds_bucket{le=\"+Inf\"} 3\n",
                "demo_lat_seconds_count 3\n",
            )
        );
    }

    #[test]
    fn escaped_cumulative_histogram() {
        let mut enc = PrometheusEncoder::new();
        enc.histogram("lat", "Latency").cumulative(
            &[("kind", "a\"\\\n")],
            [(0.5, 1), (1.0, 2)],
            4,
            3,
        );
        assert_eq!(
            enc.as_str(),
            r#"# HELP lat Latency
# TYPE lat histogram
lat_bucket{kind="a\"\\\n",le="0.5"} 1
lat_bucket{kind="a\"\\\n",le="1"} 2
lat_bucket{kind="a\"\\\n",le="+Inf"} 3
lat_sum{kind="a\"\\\n"} 4
lat_count{kind="a\"\\\n"} 3
"#
        );
    }
}
