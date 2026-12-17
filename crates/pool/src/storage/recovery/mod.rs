use super::{Finalization, ReconcileBatch, Storage, validation::decision_cursor};
use contracts::{BlobPort, MAX_DECISION_BATCH, MetadataPort};
use model::{Error, ExponentialBackoff, OperationCursor, OperationDecision, Result};
use parking_lot::Mutex;
use std::{sync::atomic::Ordering, time::Instant};

/// Cumulative, externally visible progress of live deferred-publication reconciliation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublicationRetryProgress {
    /// Ticks that drained at least one armed outbox batch.
    pub attempts: u64,
    /// Outbox decisions applied and acknowledged by live reconciliation.
    pub applied: u64,
    /// Attempts that left delivery or acknowledgement failures behind.
    pub failures: u64,
    /// Durable outbox work is known to remain after the last attempt.
    pub pending: bool,
    /// Earliest instant the next attempt may run after a failure (exponential backoff).
    pub retry_at: Option<Instant>,
}

/// Outcome of one bounded live reconciliation attempt.
#[derive(Debug)]
pub struct PublicationRetryAttempt {
    pub applied: usize,
    /// More outbox work remains: a failed delivery or a full bounded batch.
    pub pending: bool,
    /// First delivery or acknowledgement failure; the entry stays queued for the next retry.
    pub error: Option<Error>,
}

struct PublicationRetryState {
    backoff: ExponentialBackoff,
    progress: PublicationRetryProgress,
}

/// Single live owner of deferred publication notification retries.
///
/// [`Storage::notify`] arms its role after a durable decision's delivery or acknowledgement
/// fails; each [`Self::tick`] drains at most one [`MAX_DECISION_BATCH`] batch per armed role,
/// re-arming the role while work remains and backing off exponentially after failures. Ticks
/// with nothing armed never scan metadata.
pub struct PublicationRetry {
    state: Mutex<PublicationRetryState>,
}

impl PublicationRetry {
    pub const fn new(backoff: ExponentialBackoff) -> Self {
        Self {
            state: Mutex::new(PublicationRetryState {
                backoff,
                progress: PublicationRetryProgress {
                    attempts: 0,
                    applied: 0,
                    failures: 0,
                    pending: false,
                    retry_at: None,
                },
            }),
        }
    }

    pub fn progress(&self) -> PublicationRetryProgress {
        self.state.lock().progress.clone()
    }

    /// Run one bounded reconciliation attempt over `roles`, or return `None` when nothing is
    /// armed or the failure backoff has not elapsed at `now`.
    pub fn tick<M: MetadataPort, B: BlobPort>(
        &self,
        roles: &[&Storage<M, B>],
        now: Instant,
    ) -> Option<PublicationRetryAttempt> {
        let mut state = self.state.lock();
        if state.progress.retry_at.is_some_and(|at| now < at) {
            return None;
        }
        let mut attempt = PublicationRetryAttempt {
            applied: 0,
            pending: false,
            error: None,
        };
        let mut drained = false;
        for role in roles {
            // Disarm before scanning: a deferral racing this scan re-arms after its durable
            // outbox write, so it is either observed now or retried on the next tick.
            if !role.deferred.swap(false, Ordering::AcqRel) {
                continue;
            }
            drained = true;
            let (batch, error) = role.reconcile_outbox_partial(MAX_DECISION_BATCH);
            attempt.applied = attempt.applied.saturating_add(batch.applied);
            match error {
                None => {
                    if batch.scanned == MAX_DECISION_BATCH {
                        role.arm_deferred();
                        attempt.pending = true;
                    }
                }
                Some(error) => {
                    role.arm_deferred();
                    attempt.pending = true;
                    attempt.error.get_or_insert(error);
                }
            }
        }
        let PublicationRetryState { backoff, progress } = &mut *state;
        progress.pending = attempt.pending;
        if !drained {
            progress.retry_at = None;
            return None;
        }
        progress.attempts = progress.attempts.saturating_add(1);
        progress.applied = progress
            .applied
            .saturating_add(u64::try_from(attempt.applied).unwrap_or(u64::MAX));
        if attempt.error.is_some() {
            progress.failures = progress.failures.saturating_add(1);
            progress.retry_at = now.checked_add(backoff.next_delay());
        } else {
            backoff.reset();
            progress.retry_at = None;
        }
        Some(attempt)
    }
}

impl<M: MetadataPort, B: BlobPort> Storage<M, B> {
    /// Deliver only the bounded pending notification queue; retained history is never scanned.
    /// Successfully delivered entries are acknowledged individually. Failure leaves remaining work
    /// and returns `Err` (fail-closed for open-time recovery).
    pub fn reconcile_outbox(&self, limit: usize) -> Result<ReconcileBatch> {
        match self.reconcile_outbox_partial(limit) {
            (batch, None) => Ok(batch),
            (_, Some(error)) => Err(error),
        }
    }

    /// Single canonical outbox batch drainer that preserves partial applied progress when a later
    /// entry in the same batch fails delivery or acknowledgement.
    fn reconcile_outbox_partial(&self, limit: usize) -> (ReconcileBatch, Option<Error>) {
        let mut batch = ReconcileBatch {
            next_cursor: None,
            scanned: 0,
            applied: 0,
        };
        let decisions = match self.scan_valid_outbox(limit) {
            Ok(decisions) => decisions,
            Err(error) => return (batch, Some(error)),
        };
        batch.scanned = decisions.len();
        for (decision, cursor) in decisions {
            if let Err(error) = self.finalize_decision(&decision) {
                return (batch, Some(error));
            }
            batch.applied += 1;
            batch.next_cursor = Some(cursor);
        }
        (batch, None)
    }

    fn scan_valid_outbox(&self, limit: usize) -> Result<Vec<(OperationDecision, OperationCursor)>> {
        if limit == 0 || limit > MAX_DECISION_BATCH {
            return Err(Error::InvalidArgument(
                "outbox batch must contain 1..=128 entries".into(),
            ));
        }
        let decisions = self.metadata.decision_outbox().scan_outbox(None, limit)?;
        if decisions.len() > limit {
            return Err(Error::Corruption(
                "metadata exceeded outbox batch limit".into(),
            ));
        }
        let mut validated = Vec::with_capacity(decisions.len());
        let mut previous = None;
        for decision in decisions {
            let cursor = decision_cursor(&decision)?;
            if matches!(decision, OperationDecision::Pending(_))
                || previous.is_some_and(|prev| cursor <= prev)
            {
                return Err(Error::Corruption(
                    "invalid terminal outbox order or state".into(),
                ));
            }
            previous = Some(cursor);
            validated.push((decision, cursor));
        }
        Ok(validated)
    }

    /// Acknowledge only after the blob port fully applied the decision (an abort has released
    /// every upload reference); any failure keeps the outbox entry as the replay continuation.
    fn finalize_decision(&self, decision: &OperationDecision) -> Result<()> {
        self.blob.apply_decision(decision)?;
        self.metadata.decision_outbox().acknowledge(decision)?;
        Ok(())
    }

    pub(crate) fn notify(&self, decision: &OperationDecision) -> Finalization {
        match self.finalize_decision(decision) {
            Ok(()) => Finalization::Applied,
            Err(error) => {
                // The decision is durable in the outbox; hand it to the live retry owner.
                self.arm_deferred();
                Finalization::Deferred(error)
            }
        }
    }

    fn arm_deferred(&self) {
        self.deferred.store(true, Ordering::Release);
    }
}

