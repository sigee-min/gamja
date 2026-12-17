//! Shared histogram bucket calculations.

/// Returns the index in a 64-bucket nanosecond latency histogram.
///
/// Bucket 0 covers 0 and 1 ns. Buckets 1 through 62 have inclusive upper
/// bounds of `2^index` ns. Bucket 63 includes all values above `2^62` ns.
#[inline]
pub fn latency_bucket_index(nanos: u64) -> usize {
    (u64::BITS - nanos.saturating_sub(1).leading_zeros()).min(u64::BITS - 1) as usize
}

