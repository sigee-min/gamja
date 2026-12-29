#[path = "token_bucket.rs"]
mod token_bucket;
pub use contracts::ops::QuotaRule;
use model::Result;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
pub use token_bucket::{AtomicTokenBucket, RateLimitDecision};
use token_bucket::{ScopeRateBuckets, ScopeRateUpdate};

/// Scope to which a [`QuotaRule`] applies.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum QuotaScope {
    Tenant(String),
    Bucket(String),
    Volume(String),
}

impl QuotaScope {
    pub fn tenant(id: impl Into<String>) -> Self {
        Self::Tenant(id.into())
    }

    pub fn bucket(id: impl Into<String>) -> Self {
        Self::Bucket(id.into())
    }

    pub fn volume(id: impl Into<String>) -> Self {
        Self::Volume(id.into())
    }
}

/// Tracked logical and physical bytes for a [`QuotaScope`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaUsage {
    pub logical_bytes: u64,
    pub physical_bytes: u64,
}

/// Committed usage and in-flight reservations of one scope, guarded by a single lock so hard-cap
/// admission, reservation, and usage settlement are serialized against each other: an admission
/// can never combine a stale committed value with a reservation counter another writer has
/// already settled.
#[derive(Clone, Copy, Debug, Default)]
struct LedgerState {
    logical_bytes: u64,
    physical_bytes: u64,
    /// Bytes admitted to in-flight writes that have not yet been settled or released.
    reserved_bytes: u64,
}

impl LedgerState {
    const fn usage(&self) -> QuotaUsage {
        QuotaUsage {
            logical_bytes: self.logical_bytes,
            physical_bytes: self.physical_bytes,
        }
    }
}

/// Shared across rule refreshes of the same scope so committed usage and outstanding
/// [`QuotaReservation`]s survive a policy change; a removed and re-created scope starts a new one.
type ScopeLedger = Mutex<LedgerState>;

struct ScopeEntry {
    rule: QuotaRule,
    ledger: Arc<ScopeLedger>,
    rate: Mutex<ScopeRateBuckets>,
}

/// A validated rule change whose potentially fallible bucket construction has completed.
/// Preparing every change before applying any of them keeps snapshot refresh atomic.
struct PreparedRule {
    rule: QuotaRule,
    rates: ScopeRateUpdate,
}

impl PreparedRule {
    fn prepare(
        rule: QuotaRule,
        previous: Option<&ScopeEntry>,
        now_ms: u64,
    ) -> Result<Option<Self>> {
        let previous = previous.map(|entry| &entry.rule);
        if previous == Some(&rule) {
            return Ok(None);
        }
        let rates = ScopeRateUpdate::prepare(previous, &rule, now_ms)?;
        Ok(Some(Self { rule, rates }))
    }

    fn apply(self, map: &mut BTreeMap<QuotaScope, ScopeEntry>, scope: QuotaScope) {
        let entry = map.entry(scope).or_insert_with(|| ScopeEntry {
            rule: self.rule,
            ledger: Arc::default(),
            rate: Mutex::default(),
        });
        entry.rule = self.rule;
        // The map write lock excludes all rate operations, so no scope lock is needed.
        self.rates.apply(entry.rate.get_mut());
    }
}

/// Thread-safe per-tenant/bucket/volume quota tracker and atomic rate-limiter.
pub struct QuotaEnforcer {
    scopes: RwLock<BTreeMap<QuotaScope, ScopeEntry>>,
    rule_count: AtomicUsize,
}

impl Default for QuotaEnforcer {
    fn default() -> Self {
        Self::new()
    }
}

impl QuotaEnforcer {
    pub fn new() -> Self {
        Self {
            scopes: RwLock::new(BTreeMap::new()),
            rule_count: AtomicUsize::new(0),
        }
    }

    /// Lock-free check indicating whether at least one quota rule is currently installed.
    #[inline]
    pub fn has_rules(&self) -> bool {
        self.rule_count.load(Ordering::Acquire) > 0
    }

    /// Return whether a quota rule is currently installed for `scope`.
    pub fn has_scope(&self, scope: &QuotaScope) -> bool {
        self.scopes.read().contains_key(scope)
    }

    /// Return the currently installed [`QuotaRule`] for `scope`, if any.
    pub fn rule(&self, scope: &QuotaScope) -> Option<QuotaRule> {
        self.scopes.read().get(scope).map(|entry| entry.rule)
    }

    /// Return all currently active quota scopes in deterministic order.
    pub fn active_scopes(&self) -> Vec<QuotaScope> {
        self.scopes.read().keys().cloned().collect()
    }

    /// Atomically replace the active rule set with `rules`, preserving existing byte counters
    /// and unchanged rate-limit buckets for retained scopes. Fails closed without mutating
    /// existing rules if any incoming rule fails validation.
    pub(super) fn sync_rules(&self, rules: &[(QuotaScope, QuotaRule)], now_ms: u64) -> Result<()> {
        // Validate every input, including overwritten duplicates; the last valid rule for
        // each scope wins. This index borrows the input instead of cloning scope keys.
        let mut desired = BTreeMap::new();
        for (scope, rule) in rules {
            rule.validate()?;
            desired.insert(scope, rule);
        }

        let mut map = self.scopes.write();
        let mut changes = Vec::new();
        for (&scope, &rule) in &desired {
            if let Some(change) = PreparedRule::prepare(*rule, map.get(scope), now_ms)? {
                changes.push((scope, change));
            }
        }

        // Only after preparation succeeds, remove absent scopes and apply changes in place.
        // Retained unchanged entries are neither constructed nor moved into a new map.
        map.retain(|scope, _| desired.contains_key(scope));
        for (scope, change) in changes {
            change.apply(&mut map, scope.clone());
        }
        self.rule_count.store(map.len(), Ordering::Release);
        Ok(())
    }

    /// Initialize or overwrite usage counters for an existing `scope`.
    /// Returns `false` if `scope` has no active rule.
    pub(super) fn set_usage(
        &self,
        scope: &QuotaScope,
        logical_bytes: u64,
        physical_bytes: u64,
    ) -> bool {
        let map = self.scopes.read();
        let Some(entry) = map.get(scope) else {
            return false;
        };
        let mut state = entry.ledger.lock();
        state.reserved_bytes = 0;
        state.logical_bytes = logical_bytes;
        state.physical_bytes = physical_bytes;
        true
    }

    pub fn usage(&self, scope: &QuotaScope) -> Result<QuotaUsage> {
        let map = self.scopes.read();
        Ok(map
            .get(scope)
            .map_or(QuotaUsage::default(), |entry| entry.ledger.lock().usage()))
    }

    /// The policy snapshot stays sealed against replacement for the lifetime
    /// of the decision. Keep exactly the counters that authorized this image.
    pub(super) fn reserve(&self, scopes: &[QuotaScope], delta: i64) -> Option<QuotaReservation> {
        let map = self.scopes.read();
        let mut pending = QuotaReservation {
            holds: Vec::with_capacity(scopes.len()),
            delta,
        };
        for scope in scopes {
            let entry = map.get(scope)?;
            let growth = delta.max(0) as u64;
            if growth > 0 {
                let mut state = entry.ledger.lock();
                let reserved = state.reserved_bytes.checked_add(growth)?;
                let total = state.logical_bytes.checked_add(reserved)?;
                if entry.rule.hard_bytes.is_some_and(|cap| total > cap) {
                    return None;
                }
                state.reserved_bytes = reserved;
            }
            pending.holds.push((entry.ledger.clone(), entry.rule));
        }
        Some(pending)
    }
}

pub(super) struct QuotaReservation {
    holds: Vec<(Arc<ScopeLedger>, QuotaRule)>,
    delta: i64,
}

impl QuotaReservation {
    pub(super) fn commit(&mut self) -> Option<u64> {
        let mut warnings = 0;
        for (ledger, rule) in self.holds.drain(..) {
            let mut state = ledger.lock();
            state.logical_bytes = state.logical_bytes.checked_add_signed(self.delta)?;
            state.reserved_bytes = state.reserved_bytes.checked_sub(self.delta.max(0) as u64)?;
            if let Some(base) = rule.soft_bytes.or(rule.hard_bytes)
                && u128::from(state.logical_bytes)
                    >= u128::from(base) * u128::from(rule.warn_at_pct) / 100
            {
                warnings += 1;
            }
        }
        Some(warnings)
    }

    /// Recovery reloads the authoritative counters before reopening admission.
    pub(super) fn unresolved(&mut self) {
        self.holds.clear();
    }
}

impl Drop for QuotaReservation {
    fn drop(&mut self) {
        if self.delta > 0 {
            for (ledger, _) in self.holds.drain(..) {
                ledger.lock().reserved_bytes -= self.delta as u64;
            }
        }
    }
}
