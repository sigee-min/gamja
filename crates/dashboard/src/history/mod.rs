//! Three fixed rings. Rates are sample means; latency and memory are sampled maxima.
use crate::model::Sample;
use model::BoundedRing;
pub(crate) struct History {
    rings: [Ring; 3],
}
struct Ring {
    width: u64,
    buckets: BoundedRing<Bucket>,
}
struct Bucket {
    sample: Sample,
    read_sum: f64,
    reads: u64,
    write_sum: f64,
    writes: u64,
}
impl History {
    pub(crate) fn new(limit: usize) -> Self {
        let limit = limit.clamp(1, 60);
        Self {
            rings: [900_000u64, 3_600_000, 21_600_000].map(|window| Ring {
                width: window.div_ceil(limit as u64),
                buckets: BoundedRing::new(limit),
            }),
        }
    }
    pub(crate) fn push(&mut self, sample: Sample) {
        for ring in &mut self.rings {
            ring.push(sample.clone());
        }
    }
    pub(crate) fn series(&self, index: usize) -> Vec<Sample> {
        self.rings[index]
            .buckets
            .iter()
            .map(|b| {
                let mut s = b.sample.clone();
                s.read_iops = (b.reads > 0).then(|| b.read_sum / b.reads as f64);
                s.write_iops = (b.writes > 0).then(|| b.write_sum / b.writes as f64);
                s
            })
            .collect()
    }
}
impl Ring {
    fn push(&mut self, mut sample: Sample) {
        let start = sample.at_ms / self.width * self.width;
        if self.buckets.back().is_some_and(|b| b.sample.at_ms > start) {
            self.buckets.clear();
        }
        let window = self.width * self.buckets.capacity() as u64;
        while self
            .buckets
            .front()
            .is_some_and(|b| b.sample.at_ms.saturating_add(window) <= start)
        {
            self.buckets.pop_front();
        }
        if self.buckets.back().is_none_or(|b| b.sample.at_ms != start) {
            sample.at_ms = start;
            self.buckets.push_back(Bucket {
                sample: sample.clone(),
                read_sum: 0.,
                reads: 0,
                write_sum: 0.,
                writes: 0,
            });
        }
        let Some(b) = self.buckets.back_mut() else {
            return;
        };
        if let Some(v) = sample.read_iops {
            b.read_sum += v;
            b.reads += 1;
        }
        if let Some(v) = sample.write_iops {
            b.write_sum += v;
            b.writes += 1;
        }
        b.sample.p99_ms = maximum(b.sample.p99_ms, sample.p99_ms);
        b.sample.rss_bytes = b.sample.rss_bytes.max(sample.rss_bytes);
        b.sample.accounted_bytes = b.sample.accounted_bytes.max(sample.accounted_bytes);
    }
}
fn maximum(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}
