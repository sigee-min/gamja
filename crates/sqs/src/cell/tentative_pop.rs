use super::{CellShard, QueueRuntime};

/// RAII guard reserving `tentative_pop_count` slots on a cell until `try_receive`
/// commits or requeues its popped items.
pub(crate) struct TentativePopGuard<'a> {
    runtime: &'a QueueRuntime,
    cell_idx: usize,
    reserved: usize,
}

impl<'a> TentativePopGuard<'a> {
    pub(crate) fn new(runtime: &'a QueueRuntime, cell_idx: usize, reserved: usize) -> Self {
        Self {
            runtime,
            cell_idx,
            reserved,
        }
    }

    pub(crate) fn add(&mut self, count: usize) {
        self.reserved = self.reserved.saturating_add(count);
    }

    pub(crate) fn release_in_shard(&mut self, shard: &mut CellShard, count: usize) {
        let n = count.min(self.reserved);
        self.reserved -= n;
        shard.tentative_pop_count = shard.tentative_pop_count.saturating_sub(n);
    }

    pub(crate) fn release_all_in_shard(&mut self, shard: &mut CellShard) {
        let n = std::mem::take(&mut self.reserved);
        shard.tentative_pop_count = shard.tentative_pop_count.saturating_sub(n);
    }
}

impl Drop for TentativePopGuard<'_> {
    fn drop(&mut self) {
        if self.reserved > 0 {
            let mut shard = self.runtime.cells[self.cell_idx].lock();
            shard.tentative_pop_count = shard.tentative_pop_count.saturating_sub(self.reserved);
            self.reserved = 0;
        }
    }
}
