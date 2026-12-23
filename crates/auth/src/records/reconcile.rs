//! Reconcile the stripe counts of a class with its records.

use super::{
    Kind,
    policy::{COUNTER_STRIPES, reconcile_target, sum_stripes, swap_stripes},
};
use crate::{
    Authority,
    table_store::{CounterStripeState, Placement},
};
use contracts::table::TableKey;
use model::{Error, Result};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::time::Instant;

type Stripes = [CounterStripeState; COUNTER_STRIPES];
const PAGES_PER_CALL: usize = 16;
/// How long a complete pass is trusted.
const VERIFIED_FOR: Duration = Duration::from_secs(60);

/// What this process holds about the recounts of the counted classes.
#[derive(Default)]
pub(crate) struct Recounts {
    classes: [tokio::sync::Mutex<Class>; Kind::ALL.len()],
    unavailable_reported: AtomicBool,
}

#[derive(Default)]
struct Class {
    round: Option<Round>,
    /// Counts published by a complete pass that had no row to rewrite, and when.
    verified: Option<([u64; COUNTER_STRIPES], Instant)>,
}

struct Round {
    sealed: Stripes,
    placement: Placement,
    after: Option<TableKey>,
    rows: u64,
    rewrote: bool,
}

impl Authority {
    /// Advance the recount of a full class by a bounded number of pages. `true` when it published
    /// counts, so that the caller reads them again.
    pub(super) async fn recount(&self, kind: Kind) -> Result<bool> {
        // One request at a time advances a class; the others are refused as before.
        let Ok(mut class) = self.recounts.classes[kind.index()].try_lock() else {
            return Ok(false);
        };
        let Some(placement) = self.sole_placement().await? else {
            return Ok(false);
        };
        let stripes = self.load_stripes(kind).await?;
        let held = class.round.take();
        let held = held.filter(|round| round.sealed == stripes && round.placement == placement);
        let mut round = match held {
            Some(round) => round,
            None if class.verified.is_some_and(|(counts, at)| {
                counts == stripes.map(|s| s.count) && at.elapsed() < VERIFIED_FOR
            }) =>
            {
                return Ok(false);
            }
            None => {
                let mut sealed = stripes;
                // Another process may have sealed already, and its seal serves both.
                if !stripes.iter().all(|s| s.draining && s.seal > 0) {
                    sealed = stripes.map(|s| CounterStripeState {
                        draining: true,
                        seal: s.seal + 1,
                        ..s
                    });
                    if !self.swap(kind, &stripes, &sealed).await? {
                        return Ok(false);
                    }
                }
                Round {
                    sealed,
                    placement,
                    after: None,
                    rows: 0,
                    rewrote: false,
                }
            }
        };
        let published = match self.count_rows(kind, &mut round).await {
            Ok(true) => self.publish(kind, &round).await,
            Ok(false) => {
                class.round = Some(round);
                return Ok(false);
            }
            Err(error) => Err(error),
        };
        match published {
            Ok(counts) => {
                let proven = counts.filter(|_| !round.rewrote);
                class.verified = proven.map(|counts| (counts, Instant::now()));
                Ok(counts.is_some())
            }
            Err(error) => {
                // A partial count changes nothing. The next refusal starts again.
                let _ = self.unseal(kind, &round.sealed).await;
                Err(error)
            }
        }
    }

    /// `true` once the last page is counted.
    async fn count_rows(&self, kind: Kind, round: &mut Round) -> Result<bool> {
        for _ in 0..PAGES_PER_CALL {
            let (store, after) = (self.records.clone(), round.after.take());
            let (rows, rewrote, next) = self
                .run_state_blocking("authority list worker failed", move || {
                    store.count_page(kind.stripe_tag(), after, 128)
                })
                .await?;
            round.rows += rows;
            round.rewrote |= rewrote;
            round.after = next;
            if round.after.is_none() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The published counts, or `None` when the stripes or the table layout moved.
    async fn publish(&self, kind: Kind, round: &Round) -> Result<Option<[u64; COUNTER_STRIPES]>> {
        if self.sole_placement().await?.as_ref() != Some(&round.placement) {
            self.report_unavailable();
            self.unseal(kind, &round.sealed).await?;
            return Ok(None);
        }
        let mut counted = round.sealed;
        let total = sum_stripes(&counted)?;
        let mut surplus = total.saturating_sub(round.rows);
        for stripe in counted.iter_mut().rev() {
            let take = surplus.min(stripe.count);
            stripe.count -= take;
            surplus -= take;
        }
        counted[0].count += round.rows.saturating_sub(total);
        let policy = counted[0];
        let mut target = reconcile_target(&counted, policy.limit, policy.generation, round.rows);
        target.iter_mut().for_each(|stripe| stripe.seal += 1);
        let published = self.swap(kind, &round.sealed, &target).await?;
        Ok(published.then(|| target.map(|s| s.count)))
    }

    async fn unseal(&self, kind: Kind, sealed: &Stripes) -> Result<()> {
        let policy = sealed[0];
        let total = sum_stripes(sealed)?;
        let target = reconcile_target(sealed, policy.limit, policy.generation, total);
        self.swap(kind, sealed, &target).await.map(drop)
    }

    /// `false` when a stripe is no longer as expected, and nothing was written.
    async fn swap(&self, kind: Kind, expected: &Stripes, target: &Stripes) -> Result<bool> {
        let updates = swap_stripes(kind, expected, target);
        match self.apply_with_counters(updates, Vec::new()).await {
            Ok(()) => Ok(true),
            Err(Error::Conflict(_)) => Ok(false),
            // The stripes say whether it was applied, and anything else is not taken for success.
            // It is never sent again: every write here holds only over the state it expected.
            Err(Error::OutcomeUnknown(_)) => Ok(self.load_stripes(kind).await? == *target),
            Err(error) => Err(error),
        }
    }

    async fn sole_placement(&self) -> Result<Option<Placement>> {
        let store = self.records.clone();
        let placement = self
            .run_state_blocking("authority state worker failed", move || {
                store.sole_placement()
            })
            .await?;
        if placement.is_none() {
            self.report_unavailable();
        }
        Ok(placement)
    }

    /// Once per process, however often it is met.
    fn report_unavailable(&self) {
        let said = &self.recounts.unavailable_reported;
        if !said.swap(true, Ordering::Relaxed) {
            let message = "count maintenance is not available for this table layout";
            model::log::warn("auth", message, &[]);
        }
    }

    /// End the seals of the rounds this process leaves unfinished. A later drain exit or start
    /// would do the same.
    pub(crate) async fn release_recounts(&self) {
        for kind in Kind::ALL {
            let round = self.recounts.classes[kind.index()]
                .lock()
                .await
                .round
                .take();
            if let Some(round) = round {
                let _ = self.unseal(kind, &round.sealed).await;
            }
        }
    }
}
