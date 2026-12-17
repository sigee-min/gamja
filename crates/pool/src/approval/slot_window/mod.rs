//! Fixed-table allocation-free bounded approval projection window with
//! upfront `MemoryLease` accounting, 128-bit occupancy bitmap, and seqlock readers.

mod window;

pub(crate) use window::{LANES, SlotEntry, SlotWindow, WINDOW, lane_of};

#[cfg(test)]
mod tests;
