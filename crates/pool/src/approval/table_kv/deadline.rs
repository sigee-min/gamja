//! Only guarded TKV1 entries carry an extension. The first quorum entry
//! reserves identity without touching user data. Under batch order, after
//! that quorum and a fresh authority round, the primary seals the outcome.
//! Replicating the sealed record may finish later. Neither replay nor
//! projection can promote an intent into a decision.
use super::*;
use model::{KvCommitDeadline, OperationId, binary::BinaryReader};
use volume::journal::approval::BatchItems;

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

pub(super) fn binding(mutation: &[u8]) -> Result<(u64, KvCommitDeadline)> {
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

fn descriptor(encoded: &[u8]) -> &[u8] {
    let raw = &encoded[Decision::HEADER_BYTES..];
    Decision::descriptor_bytes(raw).unwrap_or_default()
}

pub(in crate::approval) fn has_deadline(encoded: &[u8]) -> bool {
    let m = descriptor(encoded);
    m.len() == GUARDED_BYTES && m.starts_with(TKV1_MAGIC)
}

pub(in crate::approval) fn decide_batch(
    runtime: &super::super::Runtime,
    coord: Option<&replication::QuorumCoordinator>,
    survivors: &mut BatchItems<(usize, super::super::runtime::PreparedWrite)>,
) -> Result<()> {
    let store = &runtime.bound.pool.store;
    for (_, write) in survivors.iter() {
        if let super::super::runtime::PreparedPayload::TableKv { checkpoint, .. } = write.payload {
            checkpoint.materialize(runtime)?;
        }
    }
    let Some(last) = survivors
        .iter()
        .enumerate()
        .filter_map(|(i, (_, w))| {
            let mutation = descriptor(w.encoded.as_slice());
            (mutation.starts_with(TKV1_MAGIC) && mutation[GUARD] == 0 && !is_intent(mutation))
                .then_some(i)
        })
        .last()
    else {
        return Ok(());
    };
    if survivors.iter().any(|(_, w)| {
        has_deadline(w.encoded.as_slice()) && !is_intent(descriptor(w.encoded.as_slice()))
    }) {
        let coord = coord.ok_or_else(|| Error::conflict("deadline without quorum"))?;
        coord.read_fence(coord.committed_order())?;
    }
    let snapshot = store.snapshot()?;

    // Admission scopes do not partition the keyspace. Simulate successful
    // TKV1 edits in journal order up to the last decision, borrowing payloads.
    let mut count = 0;
    for (_, w) in survivors.iter().take(last) {
        let mutation = descriptor(w.encoded.as_slice());
        if mutation.starts_with(TKV1_MAGIC) && !is_intent(mutation) {
            count += decode_mutation_header(mutation)?.2;
        }
    }
    // Allow for hash table load factor, bucket rounding and control bytes.
    let _memory = store.reserve_memory(4 * count * (size_of::<(&[u8], Option<&[u8]>)>() + 1))?;
    let mut prefix = Prefix::with_capacity(count);
    for (index, (_, w)) in survivors.iter_mut().take(last + 1).enumerate() {
        let len = descriptor(w.encoded.as_slice()).len();
        let mutation = &mut w.encoded.as_mut_slice()[Decision::HEADER_BYTES..][..len];
        if !mutation.starts_with(TKV1_MAGIC) || is_intent(mutation) {
            continue;
        }
        let decoder = tkv1_decoder(store, w.payload.record_parts().1)?;
        let _reservation = ApplyReservation::new(store, decoder.operation_count())?;
        // Ordinary approved entries in the prefix can include acquisition receipts.
        let allowed = if mutation.len() == GUARDED_BYTES {
            acquisition::projection_key
        } else {
            super::approved_key
        };
        let Edits { guards, ops, .. } = decode_edits(decoder, 0, allowed)?;
        let held = guards_hold(&snapshot, &prefix, &guards)?;
        mutation[GUARD] = if held { 1 } else { 2 };
        let applied = if mutation.len() == GUARDED_BYTES {
            let (scope, deadline) = binding(mutation)?;
            let mut receipt = owner_receipt(scope, deadline, &guards, &ops);
            let previous = snapshot
                .get(receipt.key())?
                .ok_or_else(|| Error::outcome_unknown("missing quorum intent"))?;
            if receipt.retained(&previous)?.is_some() {
                // Projection skips this retry. Its original edits are already
                // reflected in the snapshot and may have been overwritten.
                mutation[GUARD] = UNDECIDED;
                mutation[STAMP..].copy_from_slice(&previous[previous.len() - 9..]);
                continue;
            }
            let applied = receipt.decide(store, held);
            mutation[STAMP..].copy_from_slice(receipt.stamp());
            applied
        } else {
            held
        };
        if applied && index < last {
            prefix.extend(ops.into_iter().map(|op| match op {
                KvOp::Put(k, v) => (k, Some(v)),
                KvOp::Delete(k) => (k, None),
            }));
        }
    }
    Ok(())
}

// The application deadline identifies the logical KV request. A retry
// may have freshly staged acquisitions, whose guards still participate in
// the ordered decision but must not change the request binding.
fn owner_receipt(
    scope: u64,
    deadline: KvCommitDeadline,
    guards: &[KvGuard<'_>],
    ops: &[KvOp<'_>],
) -> DeadlineReceipt {
    let owner_guards = guards
        .iter()
        .take_while(|g| !matches!(g,KvGuard::Equal(k,_) if *k == acquisition::FLOOR || acquisition::ledger_key(k) || acquisition::release_key(k)))
        .count();
    let owner_ops = ops
        .iter()
        .take_while(|op| !matches!(op,KvOp::Put(k,_) if acquisition::ledger_key(k) || acquisition::release_key(k)))
        .count();
    DeadlineReceipt::new(scope, deadline, &guards[..owner_guards], &ops[..owner_ops])
}

fn is_intent(mutation: &[u8]) -> bool {
    mutation.len() == GUARDED_BYTES && mutation[STAMP] == 0
}

/// Whether the sealed decision of an unbound mutation installs its edits. A
/// refusal, an intent and a retry install nothing: the decision that applies
/// the edits carries them again.
pub(super) fn installs(mutation: &[u8]) -> Result<bool> {
    if mutation.len() != GUARDED_BYTES {
        return verdict(mutation);
    }
    if is_intent(mutation) || mutation[GUARD] == UNDECIDED {
        return Ok(false);
    }
    let (scope, deadline) = binding(mutation)?;
    DeadlineReceipt::new(scope, deadline, &[], &[]).restore(&mutation[STAMP..])
}

type Prefix<'a> = std::collections::HashMap<&'a [u8], Option<&'a [u8]>>;

fn guards_hold(
    snapshot: &volume::Snapshot,
    prefix: &Prefix<'_>,
    guards: &[KvGuard<'_>],
) -> Result<bool> {
    for guard in guards {
        let (key, expected) = match *guard {
            KvGuard::Absent(k) => (k, None),
            KvGuard::Equal(k, v) => (k, Some(v)),
        };
        let held = match prefix.get(key) {
            Some(value) => *value == expected,
            None => snapshot.kv_guards_hold(std::slice::from_ref(guard))?,
        };
        if !held {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(in crate::approval) fn commit_before(
    runtime: &super::super::Runtime,
    scope: u64,
    payload: Bytes,
    deadline: KvCommitDeadline,
    standalone: bool,
    term: Option<contracts::replication::AuthorityTerm>,
) -> Result<bool> {
    let store = &runtime.bound.pool.store;
    let decoder = tkv1_decoder(store, &payload)?;
    let reservation = ApplyReservation::new(store, decoder.operation_count())?;
    let Edits {
        guards,
        ops,
        needs_cow: physical,
        first_receipt,
        ..
    } = decode_edits(
        decoder,
        0,
        if term.is_some() {
            acquisition::projection_key
        } else {
            is_allowed_tkv1_kv_key
        },
    )?;
    if physical || ops.is_empty() {
        return Err(Error::InvalidArgument(
            "commit deadline requires pure KV edits".into(),
        ));
    }
    if standalone {
        let _permit = runtime.publish(replication::lane::Ticket::default())?;
        let applied =
            store.commit_kv_ops_before(scope, deadline, &guards, &ops, Duration::from_secs(10))?;
        if applied {
            edits::project_receipts(store, Some(runtime.pool()), &ops, first_receipt, true)?;
        }
        return Ok(applied);
    }
    let receipt = owner_receipt(scope, deadline, &guards, &ops);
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
        let mut batch = match term {
            Some(term) => ValidatedTableKvBatch::acquisition(store, payload.clone(), term)?,
            None => ValidatedTableKvBatch::new(store, payload.clone())?,
        };
        batch.deadline = Some(phase);
        runtime.submit_kv_batch(scope, batch)?;
        if let Some(applied) = read()? {
            return Ok(applied);
        }
    }
    Err(Error::outcome_unknown("KV intent did not settle"))
}

pub(super) fn project(
    slabs: ProjectionSlabs<'_>,
    store: &Store,
    decoder: Tkv1Decoder<'_>,
    observer: Option<&TableKvProjectObserver>,
    origin: ProjectionOrigin,
    mutation: &[u8],
) -> Result<Option<u64>> {
    let (scope, deadline) = binding(mutation)?;
    let _extra = store.reserve_memory(size_of::<KvOp<'_>>())?;
    let Edits {
        guards,
        mut ops,
        needs_cow: physical,
        checkpoint,
        first_receipt,
    } = decode_edits(decoder, 2, acquisition::projection_key)?;
    if let Some(runtime) = slabs.runtime {
        checkpoint.materialize(runtime)?;
    }
    if physical || ops.is_empty() {
        return Err(Error::corruption("invalid guarded edits"));
    }
    let mut receipt = owner_receipt(scope, deadline, &guards, &ops);
    let pending = receipt.clone();
    let stamp = &mutation[STAMP..];
    if stamp != [0; 9] {
        let value = store
            .get(receipt.key())?
            .ok_or_else(|| Error::corruption("missing deadline intent"))?;
        if mutation[GUARD] == UNDECIDED {
            if receipt.retained(&value)?.is_none() || !value.ends_with(stamp) {
                return Err(Error::corruption("deadline retry disagrees with receipt"));
            }
        } else if receipt.retained(&value)?.is_some()
            || store.snapshot()?.kv_guards_hold(&guards)? != verdict(mutation)?
        {
            return Err(Error::corruption("deadline guards disagree with decision"));
        }
    }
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
        store.commit_approved_projection(&[predicate], &ops, Duration::from_secs(10), None)?;
    if apply {
        edits::project_receipts(
            store,
            slabs.pool,
            &ops[..edits],
            first_receipt,
            generation.is_none(),
        )?;
    }
    if apply
        && generation.is_some()
        && let Some(observer) = observer
    {
        observer(&ops[..edits]);
    }
    Ok(generation.filter(|_| apply))
}
