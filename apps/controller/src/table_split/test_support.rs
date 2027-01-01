//! Deterministic controller interruption points for the cross-binary K=4 fixture.
use super::*;
use std::cell::Cell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Copy,
    /// The source range has shrunk and the catch-up has not run.
    Fenced,
    Sealed,
    Restored,
}

thread_local! {
    static STOP: Cell<Option<Stop>> = const { Cell::new(None) };
    static REFUSE: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn page_bytes(normal: usize) -> usize {
    if STOP.get() == Some(Stop::Copy) {
        64 * 1024
    } else {
        normal
    }
}

pub(super) fn interrupt(point: Stop) -> Result<()> {
    if STOP.get() == Some(point) {
        STOP.set(None);
        return Err(if REFUSE.replace(false) {
            Error::resource_exhausted("refused split")
        } else {
            Error::outcome_unknown("interrupted split")
        });
    }
    Ok(())
}

pub fn start(
    consensus: &ConsensusEngine,
    caller: &PeerPrincipal,
    req: SplitPartitionRequest,
    stop: Stop,
) -> Result<SplitPartitionReply> {
    STOP.set(Some(stop));
    execute_split_partition(consensus, caller, req).map_err(Into::into)
}

/// The next stop is a refusal that a retry would meet again.
pub fn refuse_next() {
    REFUSE.set(true);
}

pub fn recover(consensus: &ConsensusEngine, stop: Option<Stop>) -> Result<usize> {
    STOP.set(stop);
    reconcile_all_table_splits(consensus).map_err(Into::into)
}

pub fn delayed_flip(
    op: &TableSplitOp,
    directory: &PartitionDirectorySnapshot,
) -> Result<ControllerCommand> {
    let index = directory
        .partitions
        .iter()
        .position(|p| p == &op.source_partition)
        .ok_or(Error::NotFound)?;
    Ok(ControllerCommand::FlipPartitionDirectory {
        table_id: op.table_id,
        expected_epoch: op.expected_epoch,
        op_id: std::num::NonZeroU64::new(op.op_id),
        directory: Box::new(build_split_directory(directory, index, op)?.0),
        replica_groups: vec![op.source_group.clone(), op.target_group.clone()].into_boxed_slice(),
        audit: None,
    })
}
