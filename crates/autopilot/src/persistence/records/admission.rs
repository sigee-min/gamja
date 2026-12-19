//! Select the committed set before staging so evicted chunks remain reclaimable.
use super::{CARD_BYTES, HumanApprovalCard, MAX_RECORD, RESERVE, Record};

pub(super) fn retain(
    cards: &mut Vec<(&HumanApprovalCard, Record)>,
    previous_sequence: u64,
) -> bool {
    let mut bytes = 0usize;
    for (card, record) in cards.iter() {
        // Card numbers are allocated monotonically. A transition changes the
        // digest but keeps its number and its reserved space.
        if record.bytes > MAX_RECORD - RESERVE
            && card.sequence().is_none_or(|seq| seq >= previous_sequence)
        {
            return false;
        }
        bytes += record.bytes;
    }
    let mut count = cards.len();
    cards.retain(|(card, record)| {
        if (bytes > CARD_BYTES || count > crate::MAX_RETAINED_CARDS) && card.is_resolved() {
            bytes -= record.bytes;
            count -= 1;
            return false;
        }
        true
    });
    bytes <= CARD_BYTES && count <= crate::MAX_RETAINED_CARDS
}
