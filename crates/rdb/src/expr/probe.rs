//! Power-of-two linear probing shared by open-addressed slot tables.

/// Walk `slots` starting at `hash & (slots.len() - 1)` using linear probing until
/// `inspect` returns `Some(outcome)`, returning `(slot_index, outcome)`.
#[inline]
pub(crate) fn probe_slots<T, R>(
    slots: &[T],
    hash: u64,
    mut inspect: impl FnMut(&T) -> Option<R>,
) -> (usize, R) {
    debug_assert!(slots.len().is_power_of_two());
    let mask = slots.len() - 1;
    let mut pos = (hash as usize) & mask;
    loop {
        if let Some(outcome) = inspect(&slots[pos]) {
            return (pos, outcome);
        }
        pos = (pos + 1) & mask;
    }
}
