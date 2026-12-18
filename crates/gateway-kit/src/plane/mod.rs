//! Two-phase soft Control-Plane (CP) vs Data-Plane (DP) isolation SSOT.
//!
//! Enforces a fail-closed Pre-Auth gate before authentication and hands off
//! authenticated requests to completely independent Control-Plane and Data-Plane
//! concurrency semaphores and `model::AtomicTokenBucket` rate limiters.

mod metrics;

pub use metrics::{PlaneCounterSnapshot, PlaneMetricsSnapshot};

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use model::{
    AtomicTokenBucket, RateLimitDecision, Result, time::Clock, token_bucket::MonotonicClock,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::{PlaneBudgetLimits, PlaneIsolationLimits};
use metrics::PlaneCounters;

/// Post-authentication execution plane classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlaneClass {
    /// Control-plane administrative, metadata, or management traffic.
    Control,
    /// Data-plane bulk read/write traffic (and default for unclassified traffic).
    Data,
}

impl PlaneClass {
    /// Canonical default for unknown, unclassified, or anonymous traffic.
    ///
    /// Unclassified requests MUST NEVER enter [`PlaneClass::Control`].
    #[must_use]
    pub const fn default_unclassified() -> Self {
        Self::Data
    }

    /// Static Prometheus label value for this plane class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Data => "data",
        }
    }
}

impl Default for PlaneClass {
    fn default() -> Self {
        Self::default_unclassified()
    }
}

/// Admission plane identifier across both pre-auth and post-auth phases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdmissionPlane {
    PreAuth,
    Control,
    Data,
}

impl AdmissionPlane {
    /// Static Prometheus label value for this admission plane.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreAuth => "preauth",
            Self::Control => "control",
            Self::Data => "data",
        }
    }
}

impl From<PlaneClass> for AdmissionPlane {
    fn from(class: PlaneClass) -> Self {
        match class {
            PlaneClass::Control => Self::Control,
            PlaneClass::Data => Self::Data,
        }
    }
}

/// Reason a request was rejected by [`PlaneIsolation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RejectionReason {
    ConcurrencyLimit,
    RateLimit,
}

impl RejectionReason {
    /// Static Prometheus label value for this rejection reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConcurrencyLimit => "concurrency",
            Self::RateLimit => "rate_limit",
        }
    }
}

/// Structured fail-closed admission rejection carrying `Retry-After` guidance (`>= 1` second).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaneRejection {
    pub plane: AdmissionPlane,
    pub reason: RejectionReason,
    pub retry_after_secs: u64,
}

impl fmt::Display for PlaneRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "gateway {} plane rejected request due to {} (retry after {}s)",
            self.plane.as_str(),
            self.reason.as_str(),
            self.retry_after_secs
        )
    }
}

impl std::error::Error for PlaneRejection {}

struct PlaneSlot {
    plane: AdmissionPlane,
    max_concurrent: usize,
    semaphore: Arc<Semaphore>,
    bucket: Option<AtomicTokenBucket>,
    counters: PlaneCounters,
}

impl PlaneSlot {
    fn new(
        plane: AdmissionPlane,
        budget: PlaneBudgetLimits,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        let bucket = if budget.rate_limit_rps > 0 {
            Some(AtomicTokenBucket::with_clock(
                budget.rate_limit_rps,
                budget.burst,
                clock,
            )?)
        } else {
            None
        };
        Ok(Self {
            plane,
            max_concurrent: budget.max_concurrent,
            semaphore: Arc::new(Semaphore::new(budget.max_concurrent)),
            bucket,
            counters: PlaneCounters::new(budget.max_concurrent),
        })
    }

    fn try_acquire(
        &self,
        concurrency_retry_after_secs: u64,
    ) -> std::result::Result<OwnedSemaphorePermit, PlaneRejection> {
        let Ok(permit) = Arc::clone(&self.semaphore).try_acquire_owned() else {
            self.counters
                .record_reject(RejectionReason::ConcurrencyLimit);
            return Err(PlaneRejection {
                plane: self.plane,
                reason: RejectionReason::ConcurrencyLimit,
                retry_after_secs: concurrency_retry_after_secs.max(1),
            });
        };

        if let Some(bucket) = &self.bucket {
            match bucket.try_consume_now(1) {
                RateLimitDecision::Allow => {}
                RateLimitDecision::Throttled { retry_after_ms } => {
                    // Release concurrency slot immediately when rate-limited.
                    drop(permit);
                    self.counters.record_reject(RejectionReason::RateLimit);
                    return Err(PlaneRejection {
                        plane: self.plane,
                        reason: RejectionReason::RateLimit,
                        retry_after_secs: retry_after_ms.div_ceil(1_000).max(1),
                    });
                }
            }
        }

        self.counters.record_admit();
        Ok(permit)
    }

    async fn drain(&self) {
        self.drain_with_after_acquire_hook(|| {}).await;
    }

    async fn drain_with_after_acquire_hook(&self, after_acquire: impl FnOnce()) {
        let held = if let Ok(max_permits) = u32::try_from(self.max_concurrent) {
            self.semaphore.acquire_many(max_permits).await.ok()
        } else {
            None
        };
        after_acquire();
        // Seal the semaphore while still holding all capacity permits so a
        // request that passed `is_draining()` before drain started cannot
        // acquire a slot between permit release and `close()`.
        self.semaphore.close();
        drop(held);
    }
}

/// Two-phase soft Control-Plane / Data-Plane isolation controller.
///
/// Holds completely independent `(Semaphore, AtomicTokenBucket)` pairs for
/// `PreAuth`, `Control`, and `Data` so floods on one plane cannot starve another.
pub struct PlaneIsolation {
    limits: PlaneIsolationLimits,
    draining: AtomicBool,
    preauth: PlaneSlot,
    control: PlaneSlot,
    data: PlaneSlot,
}

impl fmt::Debug for PlaneIsolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlaneIsolation")
            .field("limits", &self.limits)
            .field("draining", &self.is_draining())
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl PlaneIsolation {
    /// Construct a production [`PlaneIsolation`] using [`MonotonicClock`].
    pub fn new(limits: PlaneIsolationLimits) -> Result<Arc<Self>> {
        Self::with_clock(limits, Arc::new(MonotonicClock::new()))
    }

    /// Construct a [`PlaneIsolation`] with an injectable [`Clock`] (used by deterministic tests).
    pub fn with_clock(limits: PlaneIsolationLimits, clock: Arc<dyn Clock>) -> Result<Arc<Self>> {
        limits.validate("invalid gateway plane isolation limits")?;
        let preauth = PlaneSlot::new(AdmissionPlane::PreAuth, limits.preauth, Arc::clone(&clock))?;
        let control = PlaneSlot::new(AdmissionPlane::Control, limits.control, Arc::clone(&clock))?;
        let data = PlaneSlot::new(AdmissionPlane::Data, limits.data, clock)?;
        Ok(Arc::new(Self {
            limits,
            draining: AtomicBool::new(false),
            preauth,
            control,
            data,
        }))
    }

    /// Return the validated limits configured on this controller.
    #[must_use]
    pub const fn limits(&self) -> PlaneIsolationLimits {
        self.limits
    }

    /// Return `true` once [`Self::drain`] has begun.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    /// Phase 1: acquire a fail-closed Pre-Auth admission permit before authentication.
    pub fn try_acquire_preauth(
        self: &Arc<Self>,
    ) -> std::result::Result<PreAuthPermit, PlaneRejection> {
        if self.is_draining() {
            self.preauth
                .counters
                .record_reject(RejectionReason::ConcurrencyLimit);
            return Err(PlaneRejection {
                plane: AdmissionPlane::PreAuth,
                reason: RejectionReason::ConcurrencyLimit,
                retry_after_secs: self.limits.concurrency_retry_after_secs.max(1),
            });
        }

        let permit = self
            .preauth
            .try_acquire(self.limits.concurrency_retry_after_secs)?;
        Ok(PreAuthPermit {
            isolation: Arc::clone(self),
            permit: Some(permit),
        })
    }

    /// Phase 2: acquire an independent post-auth `Control` or `Data` plane permit.
    pub fn try_acquire_post_auth(
        self: &Arc<Self>,
        class: PlaneClass,
    ) -> std::result::Result<PlanePermit, PlaneRejection> {
        let slot = self.slot_for(class);
        if self.is_draining() {
            slot.counters
                .record_reject(RejectionReason::ConcurrencyLimit);
            return Err(PlaneRejection {
                plane: class.into(),
                reason: RejectionReason::ConcurrencyLimit,
                retry_after_secs: self.limits.concurrency_retry_after_secs.max(1),
            });
        }

        let permit = slot.try_acquire(self.limits.concurrency_retry_after_secs)?;
        Ok(PlanePermit {
            isolation: Arc::clone(self),
            class,
            permit: Some(permit),
        })
    }

    /// Stop admitting new requests and wait until all active Pre-Auth, Control, and Data
    /// permits are released.
    pub async fn drain(&self) {
        self.draining.store(true, Ordering::Release);
        tokio::join!(
            self.preauth.drain(),
            self.control.drain(),
            self.data.drain()
        );
    }

    /// Capture a point-in-time snapshot of all three planes' counters and gauges.
    #[must_use]
    pub fn snapshot(&self) -> PlaneMetricsSnapshot {
        PlaneMetricsSnapshot {
            preauth: self.preauth.counters.snapshot(),
            control: self.control.counters.snapshot(),
            data: self.data.counters.snapshot(),
        }
    }

    /// Render Prometheus OpenMetrics lines for all three planes.
    #[must_use]
    pub fn render_openmetrics(&self) -> String {
        self.snapshot().render_openmetrics()
    }

    #[inline]
    fn slot_for(&self, class: PlaneClass) -> &PlaneSlot {
        match class {
            PlaneClass::Control => &self.control,
            PlaneClass::Data => &self.data,
        }
    }
}

/// RAII Phase-1 admission permit for pre-authentication processing.
///
/// Automatically releases the pre-auth semaphore slot and decrements the inflight
/// gauge on drop or future cancellation.
#[derive(Debug)]
pub struct PreAuthPermit {
    isolation: Arc<PlaneIsolation>,
    permit: Option<OwnedSemaphorePermit>,
}

impl PreAuthPermit {
    /// Atomically release the Pre-Auth permit FIRST (preventing double-limiting and
    /// self-deadlock) and acquire the classified post-auth plane permit.
    pub fn handoff(
        mut self,
        class: PlaneClass,
    ) -> std::result::Result<PlanePermit, PlaneRejection> {
        self.release_inner();
        self.isolation.try_acquire_post_auth(class)
    }

    #[inline]
    fn release_inner(&mut self) {
        if let Some(permit) = self.permit.take() {
            // Decrement inflight BEFORE releasing the semaphore permit so
            // `inflight <= capacity` holds under all concurrent interleavings.
            self.isolation.preauth.counters.record_release();
            drop(permit);
        }
    }
}

impl Drop for PreAuthPermit {
    fn drop(&mut self) {
        self.release_inner();
    }
}

/// RAII Phase-2 admission permit for an authenticated `Control` or `Data` request.
///
/// Automatically releases the plane's semaphore slot and decrements its inflight
/// gauge on drop or future cancellation.
#[derive(Debug)]
pub struct PlanePermit {
    isolation: Arc<PlaneIsolation>,
    class: PlaneClass,
    permit: Option<OwnedSemaphorePermit>,
}

impl PlanePermit {
    /// Return the post-auth plane class owned by this permit.
    #[must_use]
    pub const fn class(&self) -> PlaneClass {
        self.class
    }
}

impl Drop for PlanePermit {
    fn drop(&mut self) {
        if let Some(permit) = self.permit.take() {
            self.isolation
                .slot_for(self.class)
                .counters
                .record_release();
            drop(permit);
        }
    }
}
