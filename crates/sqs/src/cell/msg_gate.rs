//! Canonical per-message operation gate (`(cell_idx, seq)` stripes).
//!
//! Canonical lock order across `QueueRuntime`:
//! `write_fence` -> `attempt_gates` -> (`fifo_publish` | `msg_ops[ascending]`) -> `cells[cell_idx]`
//! -> (`wheel` | `receive_attempts`).
//!
//! - `send_message` acquires `write_fence.read` -> `fifo_publish` (FIFO) or
//!   `msg_ops(cell_idx, seq)` (Standard) -> `cells[cell_idx]` -> `wheel`.
//!   Standard holds the message gate through commit and runtime publication, so an exact
//!   cursor receive cannot reserve a committed row before its sender publishes it.
//! - `delete_message`, `change_visibility`, `handle_visibility_expire`, `try_receive` (per popped
//!   message), and DLQ redrive (`load_dlq_payload` / `remove_after_dlq_move` / `abort_dlq_move`)
//!   acquire `write_fence.read` -> `msg_ops(cell_idx, seq)` -> `cells[cell_idx]` -> `wheel` and
//!   never acquire `fifo_publish`.
//! - Multi-message FIFO `ReceiveRequestAttemptId` replays acquire all unique `msg_ops` stripes for
//!   the batch in strictly ascending stripe-index order (`lock_many`), preserving a deadlock-free
//!   DAG against single-stripe and multi-stripe callers, and never across cross-queue calls.
//! - `purge` / `drain_writers` acquire `write_fence.write` -> `cells[0..NUM_CELLS]` -> `wheel`.

use parking_lot::{Mutex, MutexGuard};

const MSG_OP_STRIPES: usize = 64;

/// Fixed bounded stripe table serializing validate -> durable CAS -> runtime publish/release per
/// `(cell_idx, seq)` with zero per-message allocations.
pub(crate) struct MsgOpStripes {
    stripes: [Mutex<()>; MSG_OP_STRIPES],
}

impl MsgOpStripes {
    pub(crate) fn new() -> Self {
        Self {
            stripes: std::array::from_fn(|_| Mutex::new(())),
        }
    }

    fn stripe_idx(cell_idx: usize, seq: u64) -> usize {
        let mixed = (cell_idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ seq.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        ((mixed ^ (mixed >> 32)) as usize) % MSG_OP_STRIPES
    }

    pub(crate) fn lock_key(&self, key: &str) -> MutexGuard<'_, ()> {
        let h = blake3::hash(key.as_bytes());
        self.stripes[usize::from(h.as_bytes()[0]) % MSG_OP_STRIPES].lock()
    }

    pub(crate) fn lock(&self, cell_idx: usize, seq: u64) -> MutexGuard<'_, ()> {
        self.stripes[Self::stripe_idx(cell_idx, seq)].lock()
    }

    /// Acquire the unique `msg_ops` stripes for `keys` in strictly ascending stripe-index order.
    pub(crate) fn lock_many(&self, keys: &[(usize, u64)]) -> Vec<MutexGuard<'_, ()>> {
        let mut indices: Vec<usize> = keys
            .iter()
            .map(|&(cell_idx, seq)| Self::stripe_idx(cell_idx, seq))
            .collect();
        indices.sort_unstable();
        indices.dedup();
        indices
            .into_iter()
            .map(|idx| self.stripes[idx].lock())
            .collect()
    }
}
