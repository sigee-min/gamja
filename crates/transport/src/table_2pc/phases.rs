//! Parallel `FanoutPool` 2PC Phase-1 Prepare, parallel Abort, and bounded-retry Phase-2 Commit.

use super::{ResolvedTxAction, Tx2pcCancelKind, Tx2pcError, Tx2pcItemFailure};
use contracts::table::{
    AbortTransactReq, CommitTransactReq, PartitionId, PrepareTransactReq, TableConflictReason,
    TableId, TablePort, TransactId, TransactWriteAction, TransactWriteReq,
    is_partition_moved_error,
};
use std::{
    collections::BTreeSet,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
};

const MAX_COMMIT_ATTEMPTS: usize = 4;
const COMMIT_BACKOFF_BASE_MS: u64 = 5;
const COMMIT_BACKOFF_MAX_MS: u64 = 40;

#[derive(Clone)]
pub(super) struct PreparedEntry {
    table_id: TableId,
    tx_id: TransactId,
    partition_id: PartitionId,
    port: Arc<dyn TablePort>,
}

struct PrepareJob {
    index: usize,
    table_id: TableId,
    tx_id: TransactId,
    partition_id: PartitionId,
    port: Arc<dyn TablePort>,
    action: TransactWriteAction,
}

impl PrepareJob {
    fn new(base_tx: TransactId, action: &TransactWriteAction, meta: &ResolvedTxAction) -> Self {
        Self {
            index: meta.index,
            table_id: meta.table_id,
            tx_id: base_tx.derive_sub_tx_id(meta.index),
            partition_id: meta.partition_id,
            port: Arc::clone(&meta.port),
            action: action.clone(),
        }
    }

    fn entry(&self) -> PreparedEntry {
        PreparedEntry {
            table_id: self.table_id,
            tx_id: self.tx_id,
            partition_id: self.partition_id,
            port: Arc::clone(&self.port),
        }
    }
}

pub enum PrepareFailure {
    Cancel(Tx2pcCancelKind, String),
    Request(model::Error),
    Indeterminate(String),
}

impl PrepareFailure {
    pub fn from_error(err: model::Error) -> Self {
        match err {
            model::Error::Conflict(msg) => {
                match Tx2pcCancelKind::for_conflict(TableConflictReason::classify(&msg)) {
                    Some(kind) => Self::Cancel(kind, msg.into_owned()),
                    None => Self::Request(model::Error::Conflict(msg)),
                }
            }
            model::Error::InvalidArgument(msg) => {
                Self::Cancel(Tx2pcCancelKind::ValidationError, msg.into_owned())
            }
            model::Error::ResourceExhausted(msg) => Self::Cancel(
                Tx2pcCancelKind::ProvisionedThroughputExceeded,
                msg.into_owned(),
            ),
            err @ (model::Error::OutcomeUnknown(_)
            | model::Error::Io(_)
            | model::Error::Backend(_)) => {
                Self::Indeterminate(err.message().map_or_else(|| err.to_string(), str::to_owned))
            }
            err @ (model::Error::DatasetRetiring
            | model::Error::FeatureNotActive
            | model::Error::NotFound
            | model::Error::Unauthorized
            | model::Error::Corruption(_)) => Self::Request(err),
        }
    }
}

enum PrepareSlot {
    Prepared(PreparedEntry),
    Failed {
        index: usize,
        failure: PrepareFailure,
        entry: PreparedEntry,
    },
    PartitionMoved(TableId),
    Panicked(PreparedEntry),
}

fn run_prepare_job(job: PrepareJob) -> PrepareSlot {
    let entry = job.entry();
    let prep_req = PrepareTransactReq {
        tx_id: job.tx_id,
        partition_id: job.partition_id,
        action: job.action,
    };
    match catch_unwind(AssertUnwindSafe(|| {
        job.port.prepare_transact_item(&prep_req)
    })) {
        Ok(Ok(resp)) if resp.prepared => PrepareSlot::Prepared(entry),
        Ok(Ok(_)) => PrepareSlot::Failed {
            index: job.index,
            failure: PrepareFailure::Cancel(
                Tx2pcCancelKind::ConditionalCheckFailed,
                "Transaction item prepare returned false".to_owned(),
            ),
            entry,
        },
        Ok(Err(err)) if is_partition_moved_error(&err) => PrepareSlot::PartitionMoved(job.table_id),
        Ok(Err(err)) => PrepareSlot::Failed {
            index: job.index,
            failure: PrepareFailure::from_error(err),
            entry,
        },
        Err(_) => PrepareSlot::Panicked(entry),
    }
}

pub(super) fn prepare_parallel(
    base_tx: TransactId,
    req: &TransactWriteReq,
    resolved: &[ResolvedTxAction],
) -> std::result::Result<Vec<PreparedEntry>, Tx2pcError> {
    let slots: Vec<PrepareSlot> = if resolved.len() <= 1 {
        req.items
            .iter()
            .zip(resolved)
            .map(|(item, meta)| run_prepare_job(PrepareJob::new(base_tx, item, meta)))
            .collect()
    } else {
        let jobs: Vec<PrepareJob> = req
            .items
            .iter()
            .zip(resolved)
            .map(|(item, meta)| PrepareJob::new(base_tx, item, meta))
            .collect();
        let attempted: Vec<PreparedEntry> = jobs.iter().map(PrepareJob::entry).collect();
        match model::exec::global_fanout_pool().map(jobs, run_prepare_job) {
            Ok(slots) => slots,
            Err(_) => {
                let msg = if abort_all(&attempted) {
                    "2PC prepare fan-out failed; attempted participants aborted"
                } else {
                    "2PC prepare fan-out failed and participant abort was not confirmed; item locks may persist"
                };
                return Err(Tx2pcError::OutcomeUnknown(msg.to_owned()));
            }
        }
    };

    let mut prepared = Vec::with_capacity(resolved.len());
    let mut indeterminate = Vec::new();
    let mut moved_tables = BTreeSet::new();
    let mut cancel_failures: Vec<Tx2pcItemFailure> = Vec::new();
    let mut request_failure: Option<model::Error> = None;
    let mut panicked = false;

    for slot in slots {
        match slot {
            PrepareSlot::Prepared(entry) => prepared.push(entry),
            PrepareSlot::Failed {
                index,
                failure,
                entry,
            } => match failure {
                PrepareFailure::Cancel(kind, message) => cancel_failures.push(Tx2pcItemFailure {
                    index,
                    kind,
                    message,
                }),
                PrepareFailure::Request(err) => {
                    request_failure.get_or_insert(err);
                }
                PrepareFailure::Indeterminate(message) => {
                    cancel_failures.push(Tx2pcItemFailure {
                        index,
                        kind: Tx2pcCancelKind::TransactionConflict,
                        message,
                    });
                    indeterminate.push(entry);
                }
            },
            PrepareSlot::PartitionMoved(tid) => {
                moved_tables.insert(tid);
            }
            PrepareSlot::Panicked(entry) => {
                panicked = true;
                indeterminate.push(entry);
            }
        }
    }

    if !moved_tables.is_empty()
        || !cancel_failures.is_empty()
        || request_failure.is_some()
        || panicked
    {
        prepared.extend(indeterminate);
        abort_all_confirmed(&prepared)?;
        if !moved_tables.is_empty() {
            return Err(Tx2pcError::PartitionMoved(
                moved_tables.into_iter().collect(),
            ));
        }
        if let Some(err) = request_failure {
            return Err(Tx2pcError::Request(err));
        }
        if !cancel_failures.is_empty() {
            return Err(Tx2pcError::Canceled {
                total_items: req.items.len(),
                failures: cancel_failures,
            });
        }
        return Err(Tx2pcError::Internal("2PC prepare worker panicked".into()));
    }

    Ok(prepared)
}

pub(super) fn commit_prepared(prepared: &[PreparedEntry]) -> std::result::Result<(), Tx2pcError> {
    if prepared.is_empty() {
        return Ok(());
    }
    if prepared.len() == 1 {
        return commit_entry_with_retry(&prepared[0]).map_err(|err| {
            Tx2pcError::OutcomeUnknown(format!(
                "2PC commit failed after prepare; transaction outcome unknown: {err}"
            ))
        });
    }

    let jobs: Vec<PreparedEntry> = prepared.to_vec();
    let outcomes = model::exec::global_fanout_pool()
        .map(jobs, |entry| commit_entry_with_retry(&entry))
        .map_err(|_| Tx2pcError::Internal("2PC commit worker panicked".into()))?;

    for outcome in outcomes {
        if let Err(err) = outcome {
            return Err(Tx2pcError::OutcomeUnknown(format!(
                "2PC commit failed after prepare; transaction outcome unknown: {err}"
            )));
        }
    }
    Ok(())
}

fn is_retryable_commit_error(err: &model::Error) -> bool {
    match err {
        model::Error::Io(_)
        | model::Error::OutcomeUnknown(_)
        | model::Error::Backend(_)
        | model::Error::ResourceExhausted(_)
        | model::Error::FeatureNotActive => true,
        model::Error::Conflict(msg) => {
            TableConflictReason::classify(msg) == TableConflictReason::Unavailable
        }
        model::Error::InvalidArgument(_)
        | model::Error::DatasetRetiring
        | model::Error::NotFound
        | model::Error::Unauthorized
        | model::Error::Corruption(_) => false,
    }
}

fn commit_entry_with_retry(entry: &PreparedEntry) -> std::result::Result<(), model::Error> {
    let mut backoff =
        model::ExponentialBackoff::from_millis(COMMIT_BACKOFF_BASE_MS, COMMIT_BACKOFF_MAX_MS);
    let req = CommitTransactReq {
        table_id: entry.table_id,
        tx_id: entry.tx_id,
        partition_id: entry.partition_id,
    };
    let mut attempt = 0usize;
    loop {
        match catch_unwind(AssertUnwindSafe(|| entry.port.commit_transact(&req))) {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(err)) => {
                attempt += 1;
                if attempt < MAX_COMMIT_ATTEMPTS && is_retryable_commit_error(&err) {
                    // Blocking FanoutPool worker thread; bounded backoff between idempotent commit_transact retries.
                    #[allow(clippy::disallowed_methods)]
                    std::thread::sleep(backoff.next_delay());
                    continue;
                }
                return Err(err);
            }
            Err(_) => return Err(model::Error::outcome_unknown("2PC commit worker panicked")),
        }
    }
}

/// Aborts every participant that may hold a prepared lock through one canonical path;
/// returns `OutcomeUnknown` whenever any abort is not confirmed so callers never treat
/// an incomplete rollback as a clean cancel or retry after a partition move.
fn abort_all_confirmed(entries: &[PreparedEntry]) -> std::result::Result<(), Tx2pcError> {
    if abort_all(entries) {
        Ok(())
    } else {
        Err(Tx2pcError::OutcomeUnknown(
            "2PC prepare failed and participant abort was not confirmed; item locks may persist"
                .to_owned(),
        ))
    }
}

fn abort_entry(entry: &PreparedEntry) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        entry.port.abort_transact(&AbortTransactReq {
            table_id: entry.table_id,
            tx_id: entry.tx_id,
            partition_id: entry.partition_id,
        })
    }))
    .is_ok_and(|res| res.is_ok())
}

/// Abort every entry in parallel; returns `true` only when every abort was confirmed.
fn abort_all(entries: &[PreparedEntry]) -> bool {
    match entries {
        [] => true,
        [entry] => abort_entry(entry),
        _ => {
            let jobs: Vec<PreparedEntry> = entries.to_vec();
            model::exec::global_fanout_pool()
                .map(jobs, |entry| abort_entry(&entry))
                .is_ok_and(|results| results.into_iter().all(|ok| ok))
        }
    }
}
