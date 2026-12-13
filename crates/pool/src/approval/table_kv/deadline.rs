//! Only guarded TKV1 entries carry an extension. The first quorum entry
//! reserves identity without touching user data. Under batch order, after
//! that quorum and a fresh authority round, the primary seals the outcome.
//! Replicating the sealed record may finish later. Neither replay nor
//! projection can promote an intent into a decision.
use super::*;
use model::{KvCommitDeadline, OperationId, binary::BinaryReader};
use volume::journal::approval::BatchRecord;

const STAMP: usize = TABLE_KV_MUTATION_BYTES + 16 + 8;
pub(super) const GUARDED_BYTES: usize = STAMP + 9;
const UNDECIDED: u8 = 3;

#[derive(Clone, Copy)]
pub(in crate::approval) enum DeadlinePhase {
    Intent(KvCommitDeadline),
    Decide(KvCommitDeadline),
}

impl DeadlinePhase {
    pub(super) fn encode(self, dst: &mut [u8]) {
        let (guard, phase) = match self {
            Self::Intent(d) => (d, 0),
            Self::Decide(d) => (d, UNDECIDED),
        };
        dst[..16].copy_from_slice(&guard.operation.0.to_be_bytes());
        dst[16..24].copy_from_slice(&guard.before_ms.to_be_bytes());
        dst[24] = phase;
    }
}

fn binding(mutation: &[u8]) -> Result<(u64, KvCommitDeadline)> {
    let (scope, _, _) = decode_mutation_header(mutation)?;
    let mut reader = BinaryReader::new(&mutation[TABLE_KV_MUTATION_BYTES..], "TKV1 deadline");
    Ok((
        scope,
        KvCommitDeadline {
            operation: OperationId(reader.read_u128_be()?),
            before_ms: reader.read_u64_be()?,
        },
    ))
}

pub(in crate::approval) fn has_deadline(record: &BatchRecord<'_>) -> bool {
    let m = &record.encoded[Decision::HEADER_BYTES..];
    m.len() == GUARDED_BYTES && m.starts_with(TKV1_MAGIC)
}

pub(in crate::approval) fn decide_batch(
    store: &Store,
    coord: &replication::QuorumCoordinator,
    records: &mut [BatchRecord<'_>],
) -> Result<()> {
    let mut confirmed = false;
    for record in records.iter_mut().filter(|r| has_deadline(r)) {
        let mutation = &mut record.encoded[Decision::HEADER_BYTES..];
        if mutation[STAMP] != UNDECIDED {
            continue;
        }
        if !confirmed {
            coord.read_fence(coord.committed_order())?;
            confirmed = true;
        }
        let (scope, deadline) = binding(mutation)?;
        let decoder = tkv1_decoder(store, record.frames[0])?;
        let _reservation = ApplyReservation::new(store, decoder.operation_count())?;
        let (guards, ops, _) = decode_edits(decoder, 0)?;
        let mut receipt = DeadlineReceipt::new(scope, deadline, &guards, &ops);
        let snapshot = store.snapshot()?;
        let previous = snapshot
            .get(receipt.key())?
            .ok_or_else(|| Error::outcome_unknown("missing quorum intent"))?;
        if receipt.retained(&previous)?.is_some() {
            // A concurrent identical retry won while this request queued.
            mutation[STAMP..].copy_from_slice(&previous[previous.len() - 9..]);
        } else {
            let held = snapshot.kv_guards_hold(&guards)?;
            receipt.decide(held);
            mutation[STAMP..].copy_from_slice(receipt.stamp());
        }
    }
    Ok(())
}

pub(in crate::approval) fn commit_before(
    runtime: &super::super::Runtime,
    scope: u64,
    payload: Bytes,
    deadline: KvCommitDeadline,
    standalone: bool,
) -> Result<bool> {
    let store = &runtime.bound.pool.store;
    let decoder = tkv1_decoder(store, &payload)?;
    let reservation = ApplyReservation::new(store, decoder.operation_count())?;
    let (guards, ops, physical) = decode_edits(decoder, 0)?;
    if physical || ops.is_empty() {
        return Err(Error::InvalidArgument(
            "commit deadline requires pure KV edits".into(),
        ));
    }
    if standalone {
        return store.commit_kv_ops_before(scope, deadline, &guards, &ops, Duration::from_secs(10));
    }
    let receipt = DeadlineReceipt::new(scope, deadline, &guards, &ops);
    drop((guards, ops, reservation));
    // Terminal receipts are immutable. A missing receipt is never proof of
    // abort: the intent round must first commit and project any earlier tail.
    if let Some(value) = store.get(receipt.key())?
        && let Some(applied) = receipt.retained(&value)?
    {
        return Ok(applied);
    }
    let read = || -> Result<Option<bool>> {
        let value = store
            .get(receipt.key())?
            .ok_or_else(|| Error::outcome_unknown("missing KV decision receipt"))?;
        receipt.retained(&value)
    };
    for phase in [
        DeadlinePhase::Intent(deadline),
        DeadlinePhase::Decide(deadline),
    ] {
        let mut batch = ValidatedTableKvBatch::new(store, payload.clone())?;
        batch.deadline = Some(phase);
        runtime.submit_table_batch(scope, batch)?;
        if let Some(applied) = read()? {
            return Ok(applied);
        }
    }
    Err(Error::outcome_unknown("KV intent did not settle"))
}

pub(super) fn project(
    store: &Store,
    decoder: Tkv1Decoder<'_>,
    observer: Option<&TableKvProjectObserver>,
    origin: ProjectionOrigin,
    mutation: &[u8],
) -> Result<Option<u64>> {
    let (scope, deadline) = binding(mutation)?;
    let _extra = store.reserve_memory(size_of::<KvOp<'_>>())?;
    let (guards, mut ops, physical) = decode_edits(decoder, 2)?;
    if physical || ops.is_empty() {
        return Err(Error::corruption("invalid guarded edits"));
    }
    let mut receipt = DeadlineReceipt::new(scope, deadline, &guards, &ops);
    let pending = receipt.clone();
    let stamp = &mutation[STAMP..];
    let (predicate, apply) = if stamp == [0; 9] {
        (KvGuard::Absent(pending.key()), false)
    } else {
        (
            KvGuard::Equal(pending.key(), pending.value()),
            receipt.restore(stamp)?,
        )
    };
    if !apply {
        ops.clear();
    }
    let edits = ops.len();
    let key = origin.key();
    ops.push(KvOp::Put(receipt.key(), receipt.value()));
    ops.push(KvOp::Put(&key, origin.value()));
    let generation =
        store.commit_approved_projection(&[predicate], &ops, Duration::from_secs(10))?;
    if apply
        && generation.is_some()
        && let Some(observer) = observer
    {
        observer(&ops[..edits]);
    }
    Ok(generation.filter(|_| apply))
}
