//! A reservation spans HTTP and the external commit. Dropping the owner
//! closes the watch channel so cancellation cannot turn into a successful skip.
use super::{HookDispatchReport, HookEngine};
use contracts::events::{CloudEvent, HookDlqEntry};
use model::{Error, Result};
use std::{collections::BTreeMap, future::Future};
use tokio::sync::watch;

/// A replicated dispatcher supplies the sequence, durable lookup and commit.
/// A returned dead letter alone is never evidence of durable completion.
pub trait DeliveryProgress: Clone + Send + Sync + 'static {
    /// Check the authority that admitted this dispatch, including after backoff.
    fn check_active(&self) -> Result<()>;
    fn sequence(&self) -> Option<u64>;
    fn completed(&self, hook: &str, incarnation: u64) -> bool;
    /// Consume a dead letter on durable commit. Only an untracked caller
    /// may return false and leave the entry in the report for its owner.
    fn commit(
        &self,
        hook: &str,
        incarnation: u64,
        entry: &mut Option<HookDlqEntry>,
    ) -> impl Future<Output = Result<bool>> + Send;
}

impl DeliveryProgress for () {
    fn check_active(&self) -> Result<()> {
        Ok(())
    }
    fn sequence(&self) -> Option<u64> {
        None
    }
    fn completed(&self, _: &str, _: u64) -> bool {
        false
    }
    async fn commit(&self, _: &str, _: u64, entry: &mut Option<HookDlqEntry>) -> Result<bool> {
        Ok(entry.is_none())
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Key {
    hook: String,
    incarnation: u64,
    event_type: String,
    subject: String,
    // Without a suppression window only exact duplicates share a flight.
    exact: Option<EventIdentity>,
}

type EventIdentity = (String, String, Option<u64>);
type Reply = Option<Result<HookDispatchReport>>;
pub(super) type Reservations = BTreeMap<Key, (EventIdentity, watch::Receiver<Reply>)>;

struct Owner<'a> {
    engine: &'a HookEngine,
    key: &'a Key,
    sender: watch::Sender<Reply>,
    armed: bool,
}

fn clone_result(result: &Result<HookDispatchReport>) -> Result<HookDispatchReport> {
    match result {
        Ok(report) => Ok(report.clone()),
        Err(err) => Err(err.duplicate()),
    }
}

impl Owner<'_> {
    fn finish(mut self, result: &Result<HookDispatchReport>) {
        self.engine.lock_state().pending.remove(self.key);
        self.armed = false;
        if self.sender.receiver_count() > 0 {
            self.sender.send_replace(Some(clone_result(result)));
        }
    }
}

impl Drop for Owner<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.engine.lock_state().pending.remove(self.key);
        }
    }
}

enum Slot<'a> {
    Owner(Owner<'a>),
    Wait(watch::Receiver<Reply>, bool),
}

impl HookEngine {
    fn reserve<'a>(&'a self, key: &'a Key, identity: &EventIdentity) -> Result<Slot<'a>> {
        let mut state = self.lock_state();
        if let Some((current, rx)) = state.pending.get(key) {
            return Ok(Slot::Wait(rx.clone(), current == identity));
        }
        if state.pending.len()
            >= self
                .config
                .max_dedup_entries
                .max(super::MAX_CONCURRENT_FANOUT)
        {
            return Err(Error::outcome_unknown(
                "hook pending delivery limit reached",
            ));
        }
        let (sender, rx) = watch::channel(None);
        state.pending.insert(key.clone(), (identity.clone(), rx));
        Ok(Slot::Owner(Owner {
            engine: self,
            key,
            sender,
            armed: true,
        }))
    }

    pub(super) async fn dispatch_reserved<P: DeliveryProgress>(
        &self,
        id: &str,
        incarnation: u64,
        event: &CloudEvent,
        now: u64,
        progress: P,
    ) -> Result<HookDispatchReport> {
        let window = self
            .lock_state()
            .hooks
            .get(id)
            .ok_or(Error::NotFound)?
            .config
            .dedup_window_secs;
        let identity = (event.source.clone(), event.id.clone(), progress.sequence());
        let key = Key {
            hook: id.into(),
            incarnation,
            event_type: event.event_type.clone(),
            subject: event.subject.clone(),
            exact: (window == 0 || self.config.max_dedup_entries == 0).then(|| identity.clone()),
        };
        let owner = loop {
            progress.check_active()?;
            match self.reserve(&key, &identity)? {
                Slot::Owner(owner) => break owner,
                Slot::Wait(mut rx, same) => {
                    rx.changed()
                        .await
                        .map_err(|_| Error::outcome_unknown("pending hook delivery cancelled"))?;
                    if same {
                        return rx
                            .borrow()
                            .as_ref()
                            .map(clone_result)
                            .ok_or_else(|| Error::outcome_unknown("missing hook result"))?;
                    }
                    // A distinct event in this window must pass its own filter
                    // and persist its own progress after the owner finishes.
                }
            }
        };
        let result = async {
            if progress.completed(id, incarnation) {
                return Ok(HookDispatchReport::suppressed_dedup(id));
            }
            let mut report = self
                .dispatch_to_hook(
                    id,
                    event,
                    now,
                    super::delivery::Mode::Automatic(incarnation),
                    &progress,
                )
                .await?;
            // Only a filter miss is ineligible. A deferred target must pass
            // through the same durable commit as a failed HTTP attempt.
            if !report.skipped_filter {
                if report.skipped_circuit_open && report.dlq_entry.is_none() {
                    return Err(Error::outcome_unknown("missing circuit deferral"));
                }
                let confirmed = progress
                    .commit(id, incarnation, &mut report.dlq_entry)
                    .await?;
                if !confirmed && progress.sequence().is_some() {
                    return Err(Error::outcome_unknown("hook progress not confirmed"));
                }
                if confirmed && report.record.is_some() {
                    let mut state = self.lock_state();
                    if state
                        .hooks
                        .get(id)
                        .is_some_and(|h| h.incarnation == incarnation)
                    {
                        state.record_dedup(id, event, window, now, self.config.max_dedup_entries);
                    }
                }
            }
            Ok(report)
        }
        .await;
        owner.finish(&result);
        result
    }
}
