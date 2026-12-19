//! Typed one-shot completion slots and panic-safe batch unwind guards.

use crate::{Error, Result};
use parking_lot::Mutex;
use std::sync::Arc;

/// Thread-safe one-shot result slot retaining the first pending outcome until taken.
pub struct CompletionSlot<T> {
    outcome: Mutex<Option<Result<T>>>,
}

impl<T> Default for CompletionSlot<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> CompletionSlot<T> {
    pub fn new() -> Self {
        Self {
            outcome: Mutex::new(None),
        }
    }

    pub fn set_once(&self, res: Result<T>) {
        let mut guard = self.outcome.lock();
        if guard.is_none() {
            *guard = Some(res);
        }
    }

    pub fn try_take(&self) -> Option<Result<T>> {
        self.outcome.lock().take()
    }
}

/// Panic-safe guard completing any still-pending slots with `OutcomeUnknown` on unwind.
pub struct BatchCompletionGuard<T> {
    pending_slots: Vec<Arc<CompletionSlot<T>>>,
    unknown_outcome_message: &'static str,
}

impl<T> BatchCompletionGuard<T> {
    pub fn new(
        slots: impl IntoIterator<Item = Arc<CompletionSlot<T>>>,
        unknown_outcome_message: &'static str,
    ) -> Self {
        Self {
            pending_slots: slots.into_iter().collect(),
            unknown_outcome_message,
        }
    }

    pub fn disarm(&mut self) {
        self.pending_slots.clear();
    }
}

impl<T> Drop for BatchCompletionGuard<T> {
    fn drop(&mut self) {
        for slot in self.pending_slots.drain(..) {
            slot.set_once(Err(Error::outcome_unknown(self.unknown_outcome_message)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn disarmed_batch_delivers_each_result_once() {
        let s0 = Arc::new(CompletionSlot::<Option<u64>>::new());
        let s1 = Arc::new(CompletionSlot::<Option<u64>>::new());
        let mut guard = BatchCompletionGuard::new([Arc::clone(&s0), Arc::clone(&s1)], "panicked");
        s0.set_once(Ok(Some(42)));
        s1.set_once(Ok(None));
        guard.disarm();
        drop(guard);
        assert_eq!(s0.try_take().unwrap().unwrap(), Some(42));
        assert!(s0.try_take().is_none());
        assert_eq!(s1.try_take().unwrap().unwrap(), None);
        assert!(s1.try_take().is_none());

        let u = Arc::new(CompletionSlot::<()>::new());
        let mut ug = BatchCompletionGuard::new([Arc::clone(&u)], "unit panicked");
        ug.disarm();
        drop(ug);
        assert!(u.try_take().is_none());
    }

    #[test]
    fn unwind_preserves_first_result_and_completes_unresolved_slots() {
        let delivered = Arc::new(CompletionSlot::<()>::new());
        let pending = Arc::new(CompletionSlot::<()>::new());
        let msg = "caller specific leader panicked";
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let _guard =
                BatchCompletionGuard::new([Arc::clone(&delivered), Arc::clone(&pending)], msg);
            delivered.set_once(Ok(()));
            delivered.set_once(Err(Error::outcome_unknown("must not overwrite")));
            panic!("simulated leader unwind");
        }));
        assert!(panicked.is_err());
        assert!(delivered.try_take().unwrap().is_ok());
        assert!(delivered.try_take().is_none());
        match pending.try_take().unwrap() {
            Err(Error::OutcomeUnknown(text)) => assert_eq!(text.as_ref(), msg),
            other => panic!("expected OutcomeUnknown({msg}), got {other:?}"),
        }
        assert!(pending.try_take().is_none());
    }
}
