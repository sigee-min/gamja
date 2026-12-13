//! Parallel `FanoutPool` 2PC Phase-1 Prepare, parallel Abort, and bounded-retry Phase-2 Commit.

use super::{ResolvedTxAction, Tx2pcCancelKind, Tx2pcError, Tx2pcItemFailure};
use contracts::table::decision::*;
use contracts::table::{
    AbortTransactReq, CommitTransactReq, PrepareTransactReq, TableConflictReason, TableId,
    TablePort, TransactId, TransactWriteReq, TransactWriteResp, is_partition_moved_error,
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
struct PreparedEntry {
    decision_id: DecisionId,
    participant: Participant,
    port: Arc<dyn TablePort>,
}

fn uncertain() -> Tx2pcError {
    Tx2pcError::OutcomeUnknown("2PC decision or delivery could not be confirmed".into())
}

fn entries(id: DecisionId, attempt: u64, resolved: &[ResolvedTxAction]) -> Vec<PreparedEntry> {
    resolved
        .iter()
        .map(|meta| PreparedEntry {
            decision_id: id,
            participant: Participant {
                table: meta.table_id,
                partition: meta.partition_id,
                action: id.action(attempt, meta.index),
            },
            port: meta.port.clone(),
        })
        .collect()
}

// A directory refresh may change the participant set. Discover the durable
// generation, then replay its exact Reserve so the authority checks retention.
// Only a settled outcome can be reused across routes.
fn reserve(
    authority: &dyn DecisionPort,
    requested: &Reservation,
) -> Result<(DecisionRecord, bool), Tx2pcError> {
    let send = |request| authority.decision(&request).map_err(|_| uncertain());
    let mut expected = requested.clone();
    let mut reply = send(DecisionRequest::Reserve(expected.clone()))?;
    if reply == DecisionReply::Rejected {
        let DecisionReply::Record(current) = send(DecisionRequest::Lookup(requested.id))? else {
            return Err(uncertain());
        };
        if current.reservation.id.key() != requested.id.key()
            || (requested.id.authority.is_some() && current.reservation.id != requested.id)
            || current.reservation.attempt < requested.attempt
        {
            return Err(uncertain());
        }
        if current.reservation.commit_before_ms != requested.commit_before_ms {
            return Err(Tx2pcError::Request(
                contracts::table::TableConflict::ClientRequestTokenReused.into(),
            ));
        }
        expected = current.reservation;
        reply = send(DecisionRequest::Reserve(expected.clone()))?;
    }
    // Only an unbound initial Reserve may learn the primary's durable identity.
    if expected.id.authority.is_none()
        && let DecisionReply::Record(r) | DecisionReply::Expired(r) = &reply
    {
        expected.id.authority = r.reservation.id.authority;
    }
    match reply {
        DecisionReply::Record(r) if r.reservation == expected => {
            TransactWriteReq::check_token_digest(&r.reservation.digest, &requested.digest)
                .map_err(Tx2pcError::Request)?;
            Ok((r, false))
        }
        DecisionReply::Expired(r) if r.reservation == expected && r.settled() => Ok((r, true)),
        _ => Err(uncertain()),
    }
}

// The authority starts retention in the final Ack CAS. Reconstruct the same
// response after a lost reply without consulting a gateway clock.
fn committed(record: &DecisionRecord) -> Result<TransactWriteResp, Tx2pcError> {
    if !record.settled() || record.decision != Some(Outcome::Commit) {
        return Err(uncertain());
    }
    Ok(TransactWriteResp {
        committed_at_ms: record
            .deadline_ms
            .checked_sub(TX_TOKEN_TTL_MS)
            .ok_or_else(uncertain)?,
    })
}

/// A refresh carries the bound authority and exact successor across resolution.
/// Reissuing an initial Reserve could recreate attempt one on a missing authority.
pub(super) struct Attempt {
    id: DecisionId,
    number: u64,
}

impl Attempt {
    pub(super) fn initial(base: TransactId) -> Self {
        Self {
            id: DecisionId::table(base),
            number: 1,
        }
    }

    pub(super) fn publication(base: TransactId) -> Self {
        Self {
            id: DecisionId::publication(base),
            number: 1,
        }
    }

    pub(super) fn is_initial(&self) -> bool {
        self.number == 1
    }
}

type OwnerVote<'a> = &'a mut dyn FnMut(&Reservation) -> model::Result<()>;

pub(super) fn coordinate(
    authority: &dyn DecisionPort,
    cursor: &mut Attempt,
    digest: [u8; 32],
    req: &TransactWriteReq,
    resolved: &[ResolvedTxAction],
    commit_before_ms: Option<u64>,
    prepare_owner: Option<OwnerVote<'_>>,
) -> Result<TransactWriteResp, Tx2pcError> {
    let mut id = cursor.id;
    let mut attempt = cursor.number;
    let mut advanced = !cursor.is_initial();
    let (jobs, mut record) = loop {
        let mut jobs = entries(id, attempt, resolved);
        let mut routes: Vec<_> = jobs
            .iter()
            .zip(resolved)
            .map(|(j, r)| (j.participant, r.group))
            .collect();
        routes.sort_unstable();
        let participants = routes.iter().map(|r| r.0).collect();
        let groups = routes.into_iter().filter_map(|r| r.1).collect();
        let mut reservation = Reservation {
            groups,
            commit_before_ms,
            id,
            digest,
            attempt,
            participants,
        };
        let (existing, expired) = reserve(authority, &reservation)?;
        id = existing.reservation.id;
        reservation.id = id;
        for job in &mut jobs {
            job.decision_id = id;
        }
        if existing.settled() {
            if existing.decision == Some(Outcome::Commit) && !expired {
                return committed(&existing);
            }
            if prepare_owner.is_some() {
                return Err(Tx2pcError::Request(
                    contracts::table::TableConflict::TransactionAborted.into(),
                ));
            }
            if !advanced {
                attempt = existing
                    .reservation
                    .attempt
                    .checked_add(1)
                    .ok_or_else(uncertain)?;
                advanced = true;
                continue;
            }
        }
        if attempt == 1 && existing.reservation.attempt > 1 {
            attempt = existing.reservation.attempt;
            continue;
        }
        if existing.reservation != reservation || expired {
            return Err(uncertain());
        }
        break (jobs, existing);
    };
    let mut failure = None;
    if record.decision.is_none() {
        failure = prepare_parallel(id, req, &jobs).err();
        // All registry conditions are now reserved. The owner must durably
        // stage its immutable effect before we can vote for commit. Recovery
        // can only abort an abandoned vote through the same revision CAS.
        if failure.is_none()
            && let Some(prepare) = prepare_owner
        {
            failure = prepare(&record.reservation).err().map(Tx2pcError::Request);
        }
        let outcome = if failure.is_some() {
            Outcome::Abort
        } else {
            Outcome::Commit
        };
        let decision = DecisionRequest::Decide {
            reservation: record.reservation.clone(),
            revision: record.revision,
            outcome,
            votes: if outcome == Outcome::Commit {
                record.reservation.participants.clone()
            } else {
                Vec::new()
            },
        };
        let winner = match authority.decision(&decision) {
            Ok(DecisionReply::Record(winner)) => winner,
            _ if commit_before_ms.is_some() => {
                // Lost response or a cleanup race. Only the matching durable
                // generation can resolve this request.
                let Ok(DecisionReply::Record(winner)) =
                    authority.decision(&DecisionRequest::Lookup(id))
                else {
                    return Err(uncertain());
                };
                winner
            }
            _ => return Err(uncertain()),
        };
        if winner.reservation != record.reservation
            || (commit_before_ms.is_none() && winner.decision != Some(outcome))
        {
            return Err(uncertain());
        }
        record = winner;
    }
    let outcome = record.decision.ok_or_else(uncertain)?;
    deliver(authority, &mut record, outcome, jobs)?;
    if outcome == Outcome::Abort && matches!(failure, Some(Tx2pcError::PartitionMoved(_))) {
        cursor.id = id;
        cursor.number = record
            .reservation
            .attempt
            .checked_add(1)
            .ok_or_else(uncertain)?;
    }
    match outcome {
        Outcome::Commit => committed(&record),
        Outcome::Abort => Err(failure.unwrap_or(Tx2pcError::Request(
            contracts::table::TableConflict::TransactionAborted.into(),
        ))),
    }
}

// A publication may include multiple keys on the same local approval
// lane (at least the header and receipt). Issue this bounded set in order,
// without serializing independent publications or ordinary table requests.
fn run_phase<T: Send + 'static, U: Send + 'static>(
    id: DecisionId,
    jobs: Vec<T>,
    apply: impl Fn(T) -> U + Send + Sync + 'static,
) -> Result<Vec<U>, Tx2pcError> {
    if id.scope == DecisionId::publication(id.transaction).scope {
        return Ok(jobs.into_iter().map(apply).collect());
    }
    model::exec::global_fanout_pool()
        .map(jobs, apply)
        .map_err(|_| uncertain())
}

fn deliver(
    authority: &dyn DecisionPort,
    record: &mut DecisionRecord,
    outcome: Outcome,
    jobs: Vec<PreparedEntry>,
) -> Result<(), Tx2pcError> {
    let pending = jobs
        .into_iter()
        .filter(|j| record.acknowledged.binary_search(&j.participant).is_err())
        .collect();
    let results = run_phase(record.reservation.id, pending, move |job: PreparedEntry| {
        let delivered = match outcome {
            Outcome::Commit => commit_entry_with_retry(&job).is_ok(),
            Outcome::Abort => abort_entry(&job),
        };
        (job.participant, delivered)
    })?;
    let mut confirmed = true;
    for (participant, delivered) in results {
        if !delivered {
            confirmed = false;
            continue;
        }
        // Keep the last successful acknowledgment as settlement evidence.
        // Continue acknowledging healthy siblings even after an ambiguous RPC.
        let ack = DecisionRequest::Ack {
            reservation: record.reservation.clone(),
            outcome,
            participant,
        };
        match authority.decision(&ack) {
            Ok(DecisionReply::Record(next))
                if next.reservation == record.reservation
                    && next.decision == Some(outcome)
                    && next.acknowledged.binary_search(&participant).is_ok() =>
            {
                *record = next
            }
            _ => confirmed = false,
        }
    }
    if !confirmed || !record.settled() {
        return Err(uncertain());
    }
    Ok(())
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
    Prepared,
    Failed {
        index: usize,
        failure: PrepareFailure,
    },
    PartitionMoved(TableId),
    Panicked,
}

fn prepare_parallel(
    decision_id: DecisionId,
    req: &TransactWriteReq,
    entries: &[PreparedEntry],
) -> Result<(), Tx2pcError> {
    let jobs = req
        .items
        .iter()
        .map(Arc::clone)
        .zip(entries.iter().cloned())
        .enumerate()
        .collect();
    let slots = run_phase(decision_id, jobs, move |(index, (action, entry))| {
        let p = entry.participant;
        let request = PrepareTransactReq {
            decision_id,
            tx_id: p.action,
            partition_id: p.partition,
            action,
        };
        match catch_unwind(AssertUnwindSafe(|| {
            entry.port.prepare_transact_item(&request)
        })) {
            Ok(Ok(resp)) if resp.prepared => PrepareSlot::Prepared,
            Ok(Ok(_)) => PrepareSlot::Failed {
                index,
                failure: PrepareFailure::Cancel(
                    Tx2pcCancelKind::ConditionalCheckFailed,
                    "Transaction item prepare returned false".into(),
                ),
            },
            Ok(Err(err)) if is_partition_moved_error(&err) => PrepareSlot::PartitionMoved(p.table),
            Ok(Err(err)) => PrepareSlot::Failed {
                index,
                failure: PrepareFailure::from_error(err),
            },
            Err(_) => PrepareSlot::Panicked,
        }
    })?;
    let mut moved_tables = BTreeSet::new();
    let mut cancel_failures: Vec<Tx2pcItemFailure> = Vec::new();
    let mut request_failure: Option<model::Error> = None;
    let mut panicked = false;

    for slot in slots {
        match slot {
            PrepareSlot::Prepared => (),
            PrepareSlot::Failed { index, failure } => match failure {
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
                }
            },
            PrepareSlot::PartitionMoved(tid) => {
                moved_tables.insert(tid);
            }
            PrepareSlot::Panicked => {
                panicked = true;
            }
        }
    }

    if !moved_tables.is_empty()
        || !cancel_failures.is_empty()
        || request_failure.is_some()
        || panicked
    {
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
        decision_id: entry.decision_id,
        table_id: entry.participant.table,
        tx_id: entry.participant.action,
        partition_id: entry.participant.partition,
    };
    let mut attempt = 0usize;
    loop {
        match catch_unwind(AssertUnwindSafe(|| entry.port.commit_transact(&req))) {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(err)) => {
                attempt += 1;
                if attempt < MAX_COMMIT_ATTEMPTS && is_retryable_commit_error(&err) {
                    // Blocking FanoutPool worker thread; bounded backoff between idempotent commit_transact retries.
                    std::thread::park_timeout(backoff.next_delay());
                    continue;
                }
                return Err(err);
            }
            Err(_) => return Err(model::Error::outcome_unknown("2PC commit worker panicked")),
        }
    }
}

fn abort_entry(entry: &PreparedEntry) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        entry.port.abort_transact(&AbortTransactReq {
            decision_id: entry.decision_id,
            table_id: entry.participant.table,
            tx_id: entry.participant.action,
            partition_id: entry.participant.partition,
        })
    }))
    .is_ok_and(|res| res.is_ok())
}
