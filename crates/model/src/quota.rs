//! Pure fair-share quota stripe allocation arithmetic.

/// Bounded fair-share capacity partition across `1..=max_stripes` active stripes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaStripes {
    total: u64,
    active: usize,
}

impl QuotaStripes {
    /// Partition `total` across `1..=max_stripes` active stripes sized by positive `unit`.
    #[inline]
    pub fn new(total: u64, max_stripes: usize, unit: u64) -> Self {
        assert!(max_stripes > 0, "max_stripes must be positive");
        assert!(unit > 0, "unit must be positive");
        let active = usize::try_from(total / unit)
            .unwrap_or(max_stripes)
            .clamp(1, max_stripes);
        Self { total, active }
    }

    /// Active stripe count clamped to `1..=max_stripes`.
    #[inline]
    pub const fn active(self) -> usize {
        self.active
    }

    /// Capacity for `stripe`; zero outside active lanes, assigning
    /// `total % active` remainder to the lowest indices without overflow.
    #[inline]
    pub const fn cap(self, stripe: usize) -> u64 {
        if stripe >= self.active {
            return 0;
        }
        let active = self.active as u64;
        let rem = self.total % active;
        self.total / active + if (stripe as u64) < rem { 1 } else { 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_stripes_matches_partition_contract() {
        const B: usize = 64;
        const U: u64 = 64 * 1024;
        for unit in [1, U] {
            for total in [
                0,
                unit.saturating_sub(1),
                unit,
                unit + 1,
                63 * unit,
                64 * unit - 1,
                64 * unit,
                65 * unit,
                65 * unit + 17,
                u64::MAX,
            ] {
                let quota = QuotaStripes::new(total, B, unit);
                let old_active = usize::try_from(total / unit).unwrap_or(B).clamp(1, B);
                assert_eq!(quota.active(), old_active);
                let (base, rem) = (total / old_active as u64, total % old_active as u64);
                let mut sum = 0u64;
                for s in 0..=B {
                    let want = if s < old_active {
                        base + u64::from((s as u64) < rem)
                    } else {
                        0
                    };
                    assert_eq!(quota.cap(s), want);
                    sum = sum.checked_add(want).expect("no overflow");
                }
                assert_eq!(sum, total);
            }
        }
    }
}
