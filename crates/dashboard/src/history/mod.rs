//! Three fixed rings. Rates are sample means; latency and memory are sampled maxima.
use crate::model::Sample;
use model::BoundedRing;

#[derive(Clone)]
pub(crate) struct History {
    recent: Ring,
    hour: Ring,
    six_hours: Ring,
}

pub(crate) struct HistoryWindows {
    pub(crate) recent: Vec<Sample>,
    pub(crate) hour: Vec<Sample>,
    pub(crate) six_hours: Vec<Sample>,
}

#[derive(Clone)]
struct Ring {
    width: u64,
    buckets: BoundedRing<Bucket>,
}

#[derive(Clone)]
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
            recent: Ring::new(900_000, limit),
            hour: Ring::new(3_600_000, limit),
            six_hours: Ring::new(21_600_000, limit),
        }
    }

    pub(crate) fn push(&mut self, sample: &Sample) {
        self.recent.push(sample);
        self.hour.push(sample);
        self.six_hours.push(sample);
    }

    pub(crate) fn windows(&self) -> HistoryWindows {
        HistoryWindows {
            recent: self.recent.series(),
            hour: self.hour.series(),
            six_hours: self.six_hours.series(),
        }
    }
}

impl HistoryWindows {
    pub(crate) fn latest(&self) -> [Option<&Sample>; 3] {
        [self.recent.last(), self.hour.last(), self.six_hours.last()]
    }
}

impl Ring {
    fn new(window_ms: u64, limit: usize) -> Self {
        Self {
            width: window_ms.div_ceil(limit as u64),
            buckets: BoundedRing::new(limit),
        }
    }

    fn push(&mut self, sample: &Sample) {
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
            let mut s = sample.clone();
            s.at_ms = start;
            self.buckets.push_back(Bucket {
                sample: s,
                read_sum: 0.0,
                reads: 0,
                write_sum: 0.0,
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

    fn series(&self) -> Vec<Sample> {
        self.buckets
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

fn maximum(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}
