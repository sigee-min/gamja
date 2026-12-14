//! Canonical per-message operation gate (`(cell_idx, seq)` stripes).
//!
//! Canonical lock order across `QueueRuntime`:
//! `write_fence` -> (`fifo_publish` | `msg_ops`) -> `cells[cell_idx]` -> `wheel`.
//!
//! - `send_message` acquires `write_fence.read` -> `fifo_publish` (FIFO) or
//!   `msg_ops(cell_idx, seq)` (Standard) -> `cells[cell_idx]` -> `wheel`.
//!   Standard holds the message gate through commit and runtime publication, so an exact
//!   cursor receive cannot reserve a committed row before its sender publishes it.
//! - `delete_message`, `change_visibility`, `handle_visibility_expire`, `try_receive` (per popped
//!   message), and DLQ redrive (`load_dlq_payload` / `remove_after_dlq_move` / `abort_dlq_move`)
//!   acquire `write_fence.read` -> `msg_ops(cell_idx, seq)` -> `cells[cell_idx]` -> `wheel` and
//!   never acquire `fifo_publish`.
//! - At most one `msg_ops` stripe is held by a thread at a time, and never across cross-queue
//!   calls (such as DLQ `send_message`).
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

    pub(crate) fn lock(&self, cell_idx: usize, seq: u64) -> MutexGuard<'_, ()> {
        let mixed = (cell_idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ seq.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let idx = ((mixed ^ (mixed >> 32)) as usize) % MSG_OP_STRIPES;
        self.stripes[idx].lock()
    }
}
