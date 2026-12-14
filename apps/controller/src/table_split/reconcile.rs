//! Deterministic reconciliation, conditional unfencing, and paginated purge drain for
//! durable [`TableSplitOp`] records (B5, B6, P2).

use super::{binding, gsi};
use crate::{
    consensus::{ConsensusEngine, ProposeError},
    store::{ControllerCommand, ControllerStore, TableSplitOp, TableSplitPhase},
};
use contracts::{
    controller::ReplicaGroupRecord,
    replication::ReplicaId,
    table::{SplitGsiAction, SplitPurgeReq, SplitSealReq, TableId},
};
use model::{Error, Result};
use parking_lot::Mutex;
use std::{collections::BTreeSet, fmt, sync::LazyLock};
use transport::{SplitPartitionReply, SplitPartitionRequest, TableClient, TableSplitPort};

static IN_FLIGHT_SPLITS: LazyLock<Mutex<BTreeSet<TableId>>> =
    LazyLock::new(|| Mutex::new(BTreeSet::new()));

/// RAII guard marking a table's split as actively driven by this controller process so the
/// background reconciler does not race with a live in-flight `execute_split_partition`.
pub(crate) struct InFlightSplitGuard(TableId);

impl InFlightSplitGuard {
    pub(crate) fn try_acquire(table_id: TableId) -> Result<Self> {
        let mut guard = IN_FLIGHT_SPLITS.lock();
        if !guard.insert(table_id) {
            return Err(Error::Conflict(
                format!("table {table_id} already has an in-flight split on this controller")
                    .into(),
            ));
        }
        Ok(Self(table_id))
    }
}

impl Drop for InFlightSplitGuard {
    fn drop(&mut self) {
        IN_FLIGHT_SPLITS.lock().remove(&self.0);
    }
}

/// Resolve the current target primary for a split, failing closed if the target group is empty
/// or overlaps `source_leader` (B6).
pub(crate) fn resolve_target_primary(
    consensus: &ConsensusEngine,
    store: &ControllerStore,
    group: &ReplicaGroupRecord,
    source_leader: ReplicaId,
) -> Result<TableClient> {
    if group.members.is_empty() {
        return Err(Error::Conflict(
            "partition split target group has no replicas".into(),
        ));
    }
    if group.members.contains(&source_leader) {
        return Err(Error::conflict("source leader in target group"));
    }
    // The primary replicates table writes through the shard durability port.
    let agent = store
        .find_agent_by_replica_id(group.leader_replica)?
        .ok_or(Error::NotFound)?;
    binding::client(consensus, group, &agent)
}

/// Drain all out-of-range keys on `source_client` across bounded write-budget continuation pages
/// until `complete == true` (P2).
pub(crate) fn drain_split_purge(
    source_client: &TableClient,
    table_id: TableId,
    op_id: u64,
    keep_start_pk: &[u8],
    keep_end_pk: Option<&[u8]>,
    check: impl Fn() -> std::result::Result<(), ProposeError>,
) -> std::result::Result<u64, ProposeError> {
    let mut total = 0u64;
    let mut after_row_key: Option<Vec<u8>> = None;
    loop {
        check()?;
        let page = source_client.purge_fenced_out_split_range(&SplitPurgeReq {
            table_id,
            keep_start_pk: keep_start_pk.to_vec(),
            keep_end_pk: keep_end_pk.map(<[u8]>::to_vec),
            after_row_key,
            op_id,
        })?;
        total = total.saturating_add(page.purged);
        if page.complete {
            return Ok(total);
        }
        after_row_key = page.next_cursor;
    }
}

/// Abort a non-committed split op in Raft first, then conditionally unfence source using
/// `op.owner_token`, then delete the completed op record.
pub(crate) fn abort_and_unfence_split(
    consensus: &ConsensusEngine,
    op: &TableSplitOp,
    source_client: &TableClient,
) -> std::result::Result<(), ProposeError> {
    if op.phase != TableSplitPhase::Aborting {
        let abort_outcome = consensus.propose(ControllerCommand::AbortTableSplit {
            table_id: op.table_id,
            op_id: op.op_id,
        })?;
        abort_outcome.into_result()?;
    }

    if let Some(settlement) = restore_source(consensus, op, source_client)? {
        let target = resolve_target_primary(
            consensus,
            consensus.store(),
            &op.target_group,
            op.source_group.leader_replica,
        )?;
        abort_target(op, &target, Some(settlement))?;
    }
    complete_split(consensus, op)
}

fn restore_source<'a>(
    consensus: &'a ConsensusEngine,
    op: &TableSplitOp,
    source_client: &TableClient,
) -> std::result::Result<Option<gsi::Settlement<'a>>, ProposeError> {
    let settlement = gsi::settle_owners(consensus, op, SplitGsiAction::Abort)?;
    // Only unfence if source is still owned by `op.owner_token` (or unfenced on the same range),
    // advancing `retired_op_watermark` to `op.op_id` so delayed first seals from a former leader
    // are rejected fail-closed.
    source_client.seal_split_range(&SplitSealReq::source_abort(
        op.table_id,
        op.source_partition.start_key.clone(),
        op.source_partition.end_key.clone(),
        op.owner_token,
        op.op_id,
    ))?;
    Ok(settlement)
}

fn abort_target(
    op: &TableSplitOp,
    target: &TableClient,
    settlement: Option<gsi::Settlement<'_>>,
) -> std::result::Result<(), ProposeError> {
    if let Some(gsi) = settlement {
        // An abort before the first import leaves no schema on this target.
        match gsi.drain(target) {
            Err(ProposeError::Other(Error::NotFound)) => {}
            other => other?,
        }
    }
    target.seal_split_range(&SplitSealReq::target_abort(
        op.table_id,
        op.split_key.clone(),
        op.source_partition.end_key.clone(),
        op.op_id,
    ))?;
    Ok(())
}

fn complete_split(
    consensus: &ConsensusEngine,
    op: &TableSplitOp,
) -> std::result::Result<(), ProposeError> {
    let complete_outcome = consensus.propose(ControllerCommand::CompleteTableSplit {
        table_id: op.table_id,
        op_id: op.op_id,
    })?;
    complete_outcome.into_result()?;
    Ok(())
}

/// Finish a committed split op (`Purging` phase): ensure targets are sealed, drain paginated
/// source purge, clear source `owner_token` while keeping `[start_key, split_key)`, and delete
/// the split op record from Raft.
pub(crate) fn finalize_committed_split(
    consensus: &ConsensusEngine,
    op: &TableSplitOp,
    source_client: &TableClient,
    target_client: Option<&TableClient>,
    binding: Option<&binding::Binding<'_>>,
) -> std::result::Result<(), ProposeError> {
    let check = || binding.map_or(Ok(()), |b| b.verify(op));
    check()?;
    if let Some(client) = target_client {
        client.seal_split_range(&SplitSealReq::target_seal(
            op.table_id,
            op.split_key.clone(),
            op.source_partition.end_key.clone(),
            op.op_id,
        ))?;
    }

    gsi::settle_owners(consensus, op, SplitGsiAction::Publish)?;
    drain_split_purge(
        source_client,
        op.table_id,
        op.op_id,
        &op.source_partition.start_key,
        Some(&op.split_key),
        check,
    )?;
    check()?;

    // Clear owner_token to 0 and advance retired_op_watermark while keeping [start_key, split_key),
    // permanently blocking any stale delayed unfence or purge for `op.op_id`.
    source_client.seal_split_range(&SplitSealReq::source_release(
        op.table_id,
        op.source_partition.start_key.clone(),
        Some(op.split_key.clone()),
        op.owner_token,
        op.op_id,
    ))?;

    check()?;
    complete_split(consensus, op)
}

/// Deterministically reconcile an in-flight [`TableSplitOp`] for `table_id` after `OutcomeUnknown`
/// or controller failover (B5).
///
/// Returns `Ok(true)` if an active split op was reconciled, or `Ok(false)` if none existed.
pub fn reconcile_table_split(
    consensus: &ConsensusEngine,
    table_id: TableId,
) -> std::result::Result<bool, ProposeError> {
    let term = consensus.require_leader()?;
    let store = consensus.store();
    let Some(mut op) = store.get_table_split_op(table_id) else {
        return Ok(false);
    };

    let replicated = binding::replicated(store, &op)?;
    if replicated
        && matches!(
            op.phase,
            TableSplitPhase::Preparing | TableSplitPhase::Sealing
        )
    {
        let target = store
            .find_replica_group(op.target_group.group_id)?
            .ok_or(Error::NotFound)?;
        if crate::store::same_membership(&op.target_group.members, &target.members) {
            super::drive_split(consensus, term, op, None)?;
            return Ok(true);
        }
        consensus
            .propose(ControllerCommand::AbortTableSplit {
                table_id,
                op_id: op.op_id,
            })?
            .into_result()?;
        op.phase = TableSplitPhase::Aborting;
    }
    let source = store
        .find_replica_group(op.source_group.group_id)?
        .ok_or(Error::NotFound)?;
    let source_agent = store
        .find_agent_by_replica_id(source.leader_replica)?
        .ok_or(Error::NotFound)?;
    let source_client = binding::client(consensus, &source, &source_agent)?;

    if op.phase == TableSplitPhase::Aborting && replicated {
        // Restore service even while the replacement group is still converging.
        // Keep Aborting until the live target acknowledges idempotent cleanup.
        op.validate()?;
        if !binding::successor(&op.source_group, &source)
            || store.get_table_split_op(table_id).as_ref() != Some(&op)
            || !store.get_partition_directory(table_id)?.is_some_and(|d| {
                d.epoch == op.expected_epoch && d.partitions.contains(&op.source_partition)
            })
        {
            return Err(Error::conflict("stale split abort").into());
        }
        binding::probe(consensus, &source)?;
        consensus.require_leader_term(term)?;
        let settlement = restore_source(consensus, &op, &source_client)?;
        #[cfg(feature = "test-support")]
        super::test_support::interrupt(super::test_support::Stop::Restored)?;
        let active = binding::resolve(consensus, term, &op, source)?.ok_or(Error::NotFound)?;
        let client = resolve_target_primary(
            consensus,
            store,
            &active.target,
            active.source.leader_replica,
        )?;
        abort_target(&op, &client, settlement)?;
        active.check(&op)?;
        complete_split(consensus, &op)?;
        return Ok(true);
    }
    let binding = binding::resolve(consensus, term, &op, source.clone())?;
    match op.phase {
        TableSplitPhase::Purging => {
            let target_client = resolve_target_primary(
                consensus,
                store,
                binding
                    .as_ref()
                    .map_or(&op.target_group, |b| b.target.as_ref()),
                source.leader_replica,
            )?;
            finalize_committed_split(
                consensus,
                &op,
                &source_client,
                Some(&target_client),
                binding.as_ref(),
            )?;
        }
        TableSplitPhase::Sealing => return Err(Error::conflict("invalid standalone seal").into()),
        TableSplitPhase::Preparing | TableSplitPhase::Aborting => {
            // In Preparing/Aborting, FlipPartitionDirectory has NOT committed in Raft.
            // Commit AbortTableSplit (blocking any stale flip) and conditionally unfence source.
            abort_and_unfence_split(consensus, &op, &source_client)?;
        }
    }
    Ok(true)
}

pub(super) fn recovered_reply(
    store: &ControllerStore,
    req: &SplitPartitionRequest,
    previous: TableSplitOp,
) -> Result<SplitPartitionReply> {
    let directory = store
        .get_partition_directory(req.table_id)?
        .ok_or(Error::NotFound)?;
    if req.partition_id != previous.source_partition.id
        || req
            .expected_epoch
            .is_some_and(|epoch| epoch != previous.expected_epoch)
        || req
            .split_key
            .as_ref()
            .is_some_and(|key| key != &previous.split_key)
        || directory.epoch != previous.expected_epoch + 1
    {
        return Err(Error::conflict(
            "previous split reconciled, refresh the directory",
        ));
    }
    let partition = |id| {
        directory
            .partitions
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .ok_or(Error::NotFound)
    };
    Ok(SplitPartitionReply {
        table_id: req.table_id,
        epoch: directory.epoch,
        split_key: previous.split_key,
        lower_partition: partition(previous.source_partition.id)?,
        upper_partition: partition(previous.new_partition_id)?,
        directory,
    })
}

/// Aggregate failure returned by [`reconcile_all_table_splits`] when one or more
/// independent table split operations fail during a sweep.
#[derive(Debug)]
pub struct TableSplitReconcileSweepError {
    pub reconciled: usize,
    pub failures: Vec<(TableId, Error)>,
}

impl fmt::Display for TableSplitReconcileSweepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "table split reconcile sweep failed for {} table(s) (reconciled {}): ",
            self.failures.len(),
            self.reconciled
        )?;
        for (idx, (table_id, err)) in self.failures.iter().enumerate() {
            if idx > 0 {
                f.write_str("; ")?;
            }
            write!(f, "table {table_id}: {err}")?;
        }
        Ok(())
    }
}

impl std::error::Error for TableSplitReconcileSweepError {}

fn run_reconcile_sweep<F>(
    table_ids: impl IntoIterator<Item = TableId>,
    mut reconcile_one: F,
) -> std::result::Result<usize, ProposeError>
where
    F: FnMut(TableId) -> std::result::Result<bool, ProposeError>,
{
    let mut reconciled = 0usize;
    let mut failures: Vec<(TableId, Error)> = Vec::new();
    for table_id in table_ids {
        let Ok(_guard) = InFlightSplitGuard::try_acquire(table_id) else {
            continue;
        };
        match reconcile_one(table_id) {
            Ok(true) => reconciled += 1,
            Ok(false) => {}
            Err(err @ (ProposeError::NotLeader(_) | ProposeError::NoQuorum(_))) => {
                return Err(err);
            }
            Err(ProposeError::Other(err)) => {
                failures.push((table_id, err));
            }
        }
    }
    if failures.is_empty() {
        Ok(reconciled)
    } else {
        Err(ProposeError::Other(Error::backend(
            TableSplitReconcileSweepError {
                reconciled,
                failures,
            },
        )))
    }
}

/// Deterministically reconcile all persisted in-flight [`TableSplitOp`] records on the leader
/// that are not actively driven by this controller process.
///
/// Each table is reconciled independently: per-table failures are retained for retry and
/// collected into a [`TableSplitReconcileSweepError`] instead of aborting the sweep, while
/// leadership or quorum loss stops advancing further operations immediately.
pub fn reconcile_all_table_splits(
    consensus: &ConsensusEngine,
) -> std::result::Result<usize, ProposeError> {
    let _ = consensus.require_leader()?;
    let ops = consensus.store().list_table_split_ops();
    run_reconcile_sweep(ops.into_iter().map(|op| op.table_id), |table_id| {
        reconcile_table_split(consensus, table_id)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::controller::LeaderRedirect;

    #[test]
    fn sweep_continues_past_per_table_failures_and_aggregates_all_failed_tables() {
        let t1 = TableId(90_001);
        let t2 = TableId(90_002);
        let t3 = TableId(90_003);
        let t4 = TableId(90_004);
        let mut visited = Vec::new();

        let err = run_reconcile_sweep([t1, t2, t3, t4], |table_id| {
            visited.push(table_id);
            match table_id {
                id if id == t1 => Err(ProposeError::Other(Error::NotFound)),
                id if id == t2 => Ok(true),
                id if id == t3 => Err(ProposeError::Other(Error::conflict("source unreachable"))),
                id if id == t4 => Ok(true),
                _ => Ok(false),
            }
        })
        .expect_err("sweep with per-table failures must return an aggregate error");

        assert_eq!(visited, vec![t1, t2, t3, t4]);
        let ProposeError::Other(Error::Backend(inner)) = err else {
            panic!("expected ProposeError::Other(Error::Backend(..)), got {err:?}");
        };
        let sweep_err = inner
            .downcast_ref::<TableSplitReconcileSweepError>()
            .expect("aggregate error must be TableSplitReconcileSweepError");
        assert_eq!(sweep_err.reconciled, 2);
        assert_eq!(sweep_err.failures.len(), 2);
        assert_eq!(sweep_err.failures[0].0, t1);
        assert_eq!(sweep_err.failures[1].0, t3);

        let rendered = sweep_err.to_string();
        assert!(rendered.contains(&format!("table {t1}")), "{rendered}");
        assert!(rendered.contains(&format!("table {t3}")), "{rendered}");
        assert!(rendered.contains("source unreachable"), "{rendered}");
        assert!(rendered.contains("reconciled 2"), "{rendered}");
    }

    #[test]
    fn sweep_stops_immediately_on_leadership_or_quorum_loss() {
        let t1 = TableId(90_011);
        let t2 = TableId(90_012);
        let t3 = TableId(90_013);

        let mut visited = Vec::new();
        let err = run_reconcile_sweep([t1, t2, t3], |table_id| {
            visited.push(table_id);
            if table_id == t2 {
                Err(ProposeError::NotLeader(LeaderRedirect {
                    leader_id: None,
                    leader_addr: None,
                    term: contracts::replication::AuthorityTerm(2),
                    message: "stepped down".into(),
                }))
            } else {
                Ok(true)
            }
        })
        .expect_err("NotLeader must abort the sweep");
        assert_eq!(visited, vec![t1, t2]);
        assert!(matches!(err, ProposeError::NotLeader(_)));

        let mut visited_quorum = Vec::new();
        let err = run_reconcile_sweep([t1, t2, t3], |table_id| {
            visited_quorum.push(table_id);
            if table_id == t1 {
                Err(ProposeError::NoQuorum("quorum lost".into()))
            } else {
                Ok(true)
            }
        })
        .expect_err("NoQuorum must abort the sweep");
        assert_eq!(visited_quorum, vec![t1]);
        assert!(matches!(err, ProposeError::NoQuorum(_)));
    }

    #[test]
    fn sweep_skips_in_flight_guarded_table_without_failing_others() {
        let t_busy = TableId(90_021);
        let t_ready = TableId(90_022);
        let _guard = InFlightSplitGuard::try_acquire(t_busy).expect("acquire in-flight guard");
        let mut visited = Vec::new();

        let reconciled = run_reconcile_sweep([t_busy, t_ready], |table_id| {
            visited.push(table_id);
            Ok(true)
        })
        .expect("healthy non-guarded table should reconcile");

        assert_eq!(visited, vec![t_ready]);
        assert_eq!(reconciled, 1);
    }
}
