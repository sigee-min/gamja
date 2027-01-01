//! Re-export of the shared lock-free [`AtomicTokenBucket`] from `model` and serialized all-or-nothing
//! multi-scope rate-limit debit helpers for [`super::QuotaEnforcer`].

use super::{QuotaEnforcer, QuotaScope};
use contracts::ops::QuotaRule;
use model::Result;
pub use model::token_bucket::{AtomicTokenBucket, RateLimitDecision};
use parking_lot::MutexGuard;
use std::collections::BTreeSet;

/// Per-scope IOPS and bandwidth token buckets.
///
/// ## Burst and Overshoot Policy
/// Each bucket starts full at a 1-second burst (`burst = rate_per_sec`). Burst caps accumulated
/// idle credit rather than the maximum supported request size: a single supported charge larger
/// than `burst` is admitted once the bucket has refilled to full burst and carries the overshoot
/// as refill debt so subsequent writes see a finite `retry_after_ms` and make finite progress.
///
/// ## Rejection Charging Policy
/// Multi-bucket and multi-scope checks are all-or-nothing: if either IOPS or bandwidth on any
/// matched scope is throttled, no debit is performed. The enforcer holds every matched scope
/// lock in scope-key order across refill, check and commit.
#[derive(Default)]
pub(super) struct ScopeRateBuckets {
    iops: Option<AtomicTokenBucket>,
    bw: Option<AtomicTokenBucket>,
}

/// A prepared per-rate change. Unchanged buckets retain their balance, debt and refill time;
/// replacements (including removal) are constructed only for changed limits.
enum BucketUpdate {
    Keep,
    Replace(Option<AtomicTokenBucket>),
}

impl BucketUpdate {
    fn prepare(previous: Option<u64>, next: Option<u64>, now_ms: u64) -> Result<Self> {
        if previous == next {
            return Ok(Self::Keep);
        }
        let replacement = next
            .map(|rate| AtomicTokenBucket::new(rate, now_ms))
            .transpose()?;
        Ok(Self::Replace(replacement))
    }

    fn apply(self, bucket: &mut Option<AtomicTokenBucket>) {
        if let Self::Replace(replacement) = self {
            *bucket = replacement;
        }
    }
}

/// Rate changes are prepared separately so an invalid snapshot cannot partly replace live
/// buckets. Both single-rule and snapshot refresh use this same per-rate reconciliation.
pub(super) struct ScopeRateUpdate {
    iops: BucketUpdate,
    bw: BucketUpdate,
}

impl ScopeRateUpdate {
    pub(super) fn prepare(
        previous: Option<&QuotaRule>,
        rule: &QuotaRule,
        now_ms: u64,
    ) -> Result<Self> {
        Ok(Self {
            iops: BucketUpdate::prepare(previous.and_then(|r| r.max_iops), rule.max_iops, now_ms)?,
            bw: BucketUpdate::prepare(
                previous.and_then(|r| r.max_bandwidth_bps),
                rule.max_bandwidth_bps,
                now_ms,
            )?,
        })
    }

    pub(super) fn apply(self, buckets: &mut ScopeRateBuckets) {
        self.iops.apply(&mut buckets.iops);
        self.bw.apply(&mut buckets.bw);
    }
}

impl ScopeRateBuckets {
    /// Check every bucket before spending anything. The guards keep the entire admission
    /// isolated from competing admissions and budget/refill observations.
    pub(super) fn consume_all_or_nothing(
        scopes: &[MutexGuard<'_, Self>],
        iops: u64,
        bytes: u64,
        now_ms: u64,
    ) -> (RateLimitDecision, RateLimitDecision) {
        let iops_dec = decision(scopes.iter().filter_map(|s| s.iops.as_ref()), iops, now_ms);
        let bw_dec = decision(scopes.iter().filter_map(|s| s.bw.as_ref()), bytes, now_ms);
        if (iops_dec, bw_dec) == (RateLimitDecision::Allow, RateLimitDecision::Allow) {
            for scope in scopes {
                if let Some(bucket) = &scope.iops {
                    bucket.spend(iops);
                }
                if let Some(bucket) = &scope.bw {
                    bucket.spend(bytes);
                }
            }
        }
        (iops_dec, bw_dec)
    }
}

fn decision<'a>(
    buckets: impl Iterator<Item = &'a AtomicTokenBucket>,
    units: u64,
    now_ms: u64,
) -> RateLimitDecision {
    match retry_after(buckets, units, now_ms) {
        0 => RateLimitDecision::Allow,
        retry_after_ms => RateLimitDecision::Throttled { retry_after_ms },
    }
}

fn retry_after<'a>(
    buckets: impl Iterator<Item = &'a AtomicTokenBucket>,
    units: u64,
    now_ms: u64,
) -> u64 {
    buckets
        .filter_map(|bucket| match bucket.peek_with_debt(units, now_ms) {
            RateLimitDecision::Allow => None,
            RateLimitDecision::Throttled { retry_after_ms } => Some(retry_after_ms),
        })
        .max()
        .unwrap_or(0)
}

impl QuotaEnforcer {
    /// Atomically consume IOPS and bandwidth tokens across all deduplicated installed `scopes` at
    /// `now_ms`, all-or-nothing.
    ///
    /// If any scope throttles, no debit is committed to any scope or bucket.
    pub(in crate::quota_ilm) fn check_rate_limits(
        &self,
        scopes: &[QuotaScope],
        iops: u64,
        bytes: u64,
        now_ms: u64,
    ) -> Result<(RateLimitDecision, RateLimitDecision)> {
        if scopes.is_empty() || (iops == 0 && bytes == 0) {
            return Ok((RateLimitDecision::Allow, RateLimitDecision::Allow));
        }
        Ok(self.with_rate_scopes(scopes, |rates| {
            ScopeRateBuckets::consume_all_or_nothing(rates, iops, bytes, now_ms)
        }))
    }

    fn with_rate_scopes<T>(
        &self,
        scopes: &[QuotaScope],
        f: impl FnOnce(&[MutexGuard<'_, ScopeRateBuckets>]) -> T,
    ) -> T {
        // Retain the map read lock throughout the transaction: rule refresh cannot replace
        // a scope while its buckets are in use. Every operation takes scope locks in key order.
        let map = self.scopes.read();
        let ordered = scopes.iter().collect::<BTreeSet<_>>();
        let rates: Vec<_> = ordered
            .iter()
            .filter_map(|scope| map.get(*scope))
            .map(|e| e.rate.lock())
            .collect();
        f(&rates)
    }
}

#[cfg(test)]
mod tests {
    use super::{RateLimitDecision::*, *};

    #[test]
    fn rate_admission_is_all_or_nothing_over_scopes() {
        let both = ["a", "b"].map(QuotaScope::tenant);
        let twice = [both[0].clone(), both[0].clone()];
        let (a, b) = (&both[..1], &both[1..]);
        let rule = |iops, bytes| QuotaRule {
            soft_bytes: None,
            hard_bytes: None,
            max_iops: Some(iops),
            max_bandwidth_bps: Some(bytes),
            warn_at_pct: 80,
        };
        let wait = |retry_after_ms| Throttled { retry_after_ms };
        let cases = [
            (
                "a refusal by the second scope and a repeated scope cost the first nothing",
                [rule(10, 1_000), rule(2, 100)],
                vec![
                    (b, 2, 100, 0, (Allow, Allow)),
                    (&both[..], 1, 50, 0, (wait(500), wait(500))),
                    (&twice[..], 5, 500, 0, (Allow, Allow)),
                    (a, 5, 500, 0, (Allow, Allow)),
                    (&both[..], 1, 100, 500, (Allow, wait(500))),
                    (&both[..], 2, 100, 1_000, (Allow, Allow)),
                    (&both[..], 10, 1_000, 1_000, (wait(1_000), wait(1_000))),
                ],
            ),
            (
                "an oversized charge needs the full burst and repays its debt",
                [rule(10, 100), rule(10, 1_000)],
                vec![
                    (a, 1, 1, 0, (Allow, Allow)),
                    (a, 1, 250, 0, (Allow, wait(10))),
                    (a, 1, 250, 10, (Allow, Allow)),
                    (&both[..], 1, 50, 2_009, (Allow, wait(1))),
                    (&both[..], 1, 50, 2_010, (Allow, Allow)),
                ],
            ),
        ];
        for (name, [first, second], steps) in cases {
            let quota = QuotaEnforcer::new();
            let rules = [(both[0].clone(), first), (both[1].clone(), second)];
            quota.sync_rules(&rules, 0).unwrap();
            for (scopes, iops, bytes, now, answer) in steps {
                let got = quota.check_rate_limits(scopes, iops, bytes, now).unwrap();
                assert_eq!(got, answer, "{name}: {iops} ops, {bytes} bytes at {now}");
            }
        }
    }
}
