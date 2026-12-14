//! Time-ordered `2pc_gc/` secondary index, `2pc_done/` (status, timestamp and owner) codec,
//! 10-minute `tx_token/` TTL encoding, and `O(expired)` unified 2PC state reaper.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind, codec::encode_lock_holder,
        store_io::scan_snapshot_range, write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::decision::*;
use contracts::table::{PartitionId, TableId, TransactId};
use model::{Error, Result};

pub use contracts::table::decision::TX_TOKEN_TTL_MS;

/// Retention window for `2pc_done/` commit/abort decision markers (10 minutes, matching `TX_TOKEN_TTL_MS`).
pub const TX_DONE_TTL_MS: u64 = TX_TOKEN_TTL_MS;

const DONE_MARKER_BYTES: usize = 9;
const BOUND_MARKER_BYTES: usize = DONE_MARKER_BYTES + 8 + 32;
const TOKEN_RECORD_BYTES: usize = 40;
const GC_KIND_PREPARE: u8 = b'p';
const GC_KIND_DONE: u8 = b'd';
const GC_KIND_TOKEN: u8 = b't';

pub(super) fn encode_done_marker(committed: bool, decided_at_ms: u64) -> [u8; DONE_MARKER_BYTES] {
    let mut out = [0u8; DONE_MARKER_BYTES];
    out[0] = u8::from(committed);
    out[1..9].copy_from_slice(&decided_at_ms.to_be_bytes());
    out
}

pub(super) fn decode_done_marker(done: &[u8]) -> Result<(bool, u64)> {
    if done.len() != DONE_MARKER_BYTES && done.len() != BOUND_MARKER_BYTES {
        return Err(Error::corruption("invalid 2pc_done marker length"));
    }
    let committed = match done[0] {
        0 => false,
        1 => true,
        _ => return Err(Error::corruption("invalid 2pc_done status byte")),
    };
    let decided_at_ms = model::binary::read_u64_be(&done[1..9])?;
    Ok((committed, decided_at_ms))
}

pub(super) fn encode_token_record(
    req_digest: &[u8; 32],
    committed_at_ms: u64,
) -> [u8; TOKEN_RECORD_BYTES] {
    let mut out = [0u8; TOKEN_RECORD_BYTES];
    out[..32].copy_from_slice(req_digest);
    out[32..40].copy_from_slice(&committed_at_ms.to_be_bytes());
    out
}

pub(super) fn decode_token_record(raw: &[u8]) -> Result<([u8; 32], u64)> {
    if raw.len() != TOKEN_RECORD_BYTES {
        return Err(Error::corruption("invalid client_request_token record"));
    }
    let digest = model::binary::read_bytes::<32>(&raw[..32])?;
    let committed_at_ms = model::binary::read_u64_be(&raw[32..40])?;
    Ok((digest, committed_at_ms))
}

pub(super) fn tx_token_key(token: &str) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(9 + token.len());
    suffix.extend_from_slice(b"tx_token/");
    suffix.extend_from_slice(token.as_bytes());
    keys::global_meta_key(&suffix)
}

pub(super) fn tx_done_key(tx_id: TransactId, partition_id: PartitionId) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(9 + 16 + 8);
    suffix.extend_from_slice(b"2pc_done/");
    suffix.extend_from_slice(&tx_id.0);
    suffix.extend_from_slice(&partition_id.get().to_be_bytes());
    keys::global_meta_key(&suffix)
}

pub(super) fn gc_prefix() -> Result<Vec<u8>> {
    keys::global_meta_key(b"2pc_gc/")
}

fn gc_upper_bound(now_ms: u64) -> Result<Option<Vec<u8>>> {
    let mut p = gc_prefix()?;
    p.extend_from_slice(&now_ms.to_be_bytes());
    p.push(b'/');
    Ok(keys::prefix_end(&p))
}

fn build_gc_key(expires_at_ms: u64, kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(7 + 8 + 3 + payload.len());
    suffix.extend_from_slice(b"2pc_gc/");
    suffix.extend_from_slice(&expires_at_ms.to_be_bytes());
    suffix.push(b'/');
    suffix.push(kind);
    suffix.push(b'/');
    suffix.extend_from_slice(payload);
    keys::global_meta_key(&suffix)
}

pub(super) fn gc_prepare_key(
    expires_at_ms: u64,
    tx_id: TransactId,
    partition_id: PartitionId,
) -> Result<Vec<u8>> {
    let payload = encode_lock_holder(tx_id, partition_id);
    build_gc_key(expires_at_ms, GC_KIND_PREPARE, &payload)
}

pub(super) fn gc_done_key(
    expires_at_ms: u64,
    tx_id: TransactId,
    partition_id: PartitionId,
) -> Result<Vec<u8>> {
    let payload = encode_lock_holder(tx_id, partition_id);
    build_gc_key(expires_at_ms, GC_KIND_DONE, &payload)
}

pub(super) fn gc_token_key(expires_at_ms: u64, token: &str) -> Result<Vec<u8>> {
    build_gc_key(expires_at_ms, GC_KIND_TOKEN, token.as_bytes())
}

// Retain the exact decision in the expiry index for recovery. The marker
// only needs a fixed-size commitment for equality checks on the fast path.
fn owner_digest(id: DecisionId, incarnation: u64) -> [u8; 32] {
    let mut bytes = Vec::with_capacity(DecisionId::ENCODED_LEN + 8);
    id.encode_into(&mut bytes);
    bytes.extend_from_slice(&incarnation.to_be_bytes());
    model::ChunkId::from_bytes(&bytes).0
}

// The table namespace and absent authority are implicit for local decisions.
// All other decisions retain their full scope and authority. Legacy evidence
// has the full decision but no incarnation. Each form has a distinct length.
fn decode_owner(mut owner: model::binary::ByteCursor<'_>) -> Result<(DecisionId, Option<u64>)> {
    let id = if owner.remaining().len() == 16 + 8 {
        DecisionId::table(TransactId(owner.read_bytes()?))
    } else {
        DecisionId::decode_from(&mut owner)?
    };
    let incarnation = if owner.is_empty() {
        None
    } else {
        Some(owner.read_u64_be()?)
    };
    owner.finish()?;
    Ok((id, incarnation))
}

pub(super) fn replay(
    raw: &[u8],
    table: TableId,
    id: DecisionId,
    incarnation: Option<u64>,
) -> Result<(bool, u64)> {
    let result = decode_done_marker(raw)?;
    let owner = &raw[DONE_MARKER_BYTES..];
    let matches = match incarnation {
        None => owner.is_empty(),
        Some(i) => owner
            .strip_prefix(&table.get().to_be_bytes())
            .is_some_and(|digest| digest == owner_digest(id, i)),
    };
    if !matches {
        return Err(contracts::table::TableConflict::PreparedItemChanged.into());
    }
    Ok(result)
}

// A delivery may have lost its ACK before the table was retired. Check both
// records from one snapshot without consulting the replacement incarnation.
pub(super) fn terminal_result(
    snap: &volume::Snapshot,
    id: DecisionId,
    p: Participant,
) -> Result<Option<bool>> {
    let Some(raw) = snap.get(&tx_done_key(p.action, p.partition)?)? else {
        return Ok(None);
    };
    let (_, at) = decode_done_marker(&raw)?;
    let key = gc_done_key(at.saturating_add(TX_DONE_TTL_MS), p.action, p.partition)?;
    let owner = snap
        .get(&key)?
        .ok_or_else(|| Error::corruption("missing decision owner"))?;
    let mut evidence = model::binary::ByteCursor::new(&owner);
    let table = TableId(evidence.read_u64_be()?);
    let (stored, incarnation) = decode_owner(evidence)?;
    if table != p.table || stored != id {
        return Err(contracts::table::TableConflict::PreparedItemChanged.into());
    }
    Ok(Some(replay(&raw, table, id, incarnation)?.0))
}

pub(super) fn write_done_marker_tx(
    tx: &mut TableWriteTx,
    decision_id: DecisionId,
    participant: Participant,
    incarnation: u64,
    committed: bool,
    decided_at_ms: u64,
) -> Result<()> {
    let Participant {
        table,
        action,
        partition,
    } = participant;
    let done_key = tx_done_key(action, partition)?;
    let expires_at_ms = decided_at_ms.saturating_add(TX_DONE_TTL_MS);
    let gc_key = gc_done_key(expires_at_ms, action, partition)?;
    let mut marker = Vec::with_capacity(BOUND_MARKER_BYTES);
    marker.extend_from_slice(&encode_done_marker(committed, decided_at_ms));
    marker.extend_from_slice(&table.get().to_be_bytes());
    marker.extend_from_slice(&owner_digest(decision_id, incarnation));
    tx.put(&done_key, &marker)?;
    let mut evidence = Vec::with_capacity(16 + DecisionId::ENCODED_LEN);
    evidence.extend_from_slice(&table.get().to_be_bytes());
    if decision_id == DecisionId::table(decision_id.transaction) {
        evidence.extend_from_slice(&decision_id.transaction.0);
    } else {
        decision_id.encode_into(&mut evidence);
    }
    evidence.extend_from_slice(&incarnation.to_be_bytes());
    tx.put(&gc_key, &evidence)
}

enum GcEntry {
    Prepare {
        expires_at_ms: u64,
        tx_id: TransactId,
        partition_id: PartitionId,
        table_id: TableId,
    },
    Done {
        incarnation: Option<u64>,
        decision_id: DecisionId,
        expires_at_ms: u64,
        tx_id: TransactId,
        partition_id: PartitionId,
        table_id: TableId,
        gc_key: Vec<u8>,
    },
    Token {
        expires_at_ms: u64,
        token: String,
        table_id: TableId,
        gc_key: Vec<u8>,
    },
}

fn decode_gc_entry(prefix: &[u8], gc_key: &[u8], val: &[u8]) -> Result<GcEntry> {
    let rest = gc_key
        .strip_prefix(prefix)
        .ok_or_else(|| Error::corruption("2pc_gc key prefix mismatch"))?;
    if rest.len() < 11 || rest[8] != b'/' || rest[10] != b'/' {
        return Err(Error::corruption("truncated 2pc_gc key"));
    }
    let expires_at_ms = model::binary::read_u64_be(&rest[..8])?;
    let kind = rest[9];
    let payload = &rest[11..];
    let mut value = model::binary::ByteCursor::new(val);
    let table_id = TableId(value.read_u64_be()?);
    if kind != GC_KIND_DONE && val.len() != 8 {
        return Err(Error::corruption("invalid 2pc_gc value length"));
    }
    table_id.validate()?;

    match kind {
        GC_KIND_PREPARE | GC_KIND_DONE => {
            let (tx_id, partition_id) = crate::engine::codec::decode_lock_holder(payload)?;
            if kind == GC_KIND_PREPARE {
                Ok(GcEntry::Prepare {
                    expires_at_ms,
                    tx_id,
                    partition_id,
                    table_id,
                })
            } else {
                let (decision_id, incarnation) = decode_owner(value)?;
                Ok(GcEntry::Done {
                    incarnation,
                    decision_id,
                    expires_at_ms,
                    tx_id,
                    partition_id,
                    table_id,
                    gc_key: gc_key.to_vec(),
                })
            }
        }
        GC_KIND_TOKEN => {
            let token = std::str::from_utf8(payload)
                .map_err(|_| Error::corruption("invalid UTF-8 in 2pc_gc token key"))?
                .to_owned();
            Ok(GcEntry::Token {
                expires_at_ms,
                token,
                table_id,
                gc_key: gc_key.to_vec(),
            })
        }
        _ => Err(Error::corruption("unknown 2pc_gc kind byte")),
    }
}

/// Sweeps up to `batch_limit` expired `2pc/` prepare locks, `2pc_done/` decision markers,
/// and 10-minute `tx_token/` idempotency records in `O(expired)` via the time-ordered
/// `2pc_gc/<expires_at_ms>/` index.
pub(super) fn sweep_expired_2pc_state_impl(
    engine: &TableEngine,
    batch_limit: usize,
) -> Result<usize> {
    if batch_limit == 0 {
        return Ok(0);
    }
    let now_ms = (engine.now_ms)();
    let prefix = gc_prefix()?;
    // Freeze the pass horizon so a stream of new expirations cannot starve
    // a deferred entry at the head of the index.
    let resume = engine.tx_gc_resume.lock().clone();
    let horizon = resume
        .as_ref()
        .map_or(now_ms, |(until, _)| now_ms.min(*until));
    let upper = gc_upper_bound(horizon)?;
    let snap = engine.store.snapshot()?;
    let mut expired = Vec::new();

    let mut next = None;
    scan_snapshot_range(
        &snap,
        &prefix,
        upper.as_deref(),
        resume.as_ref().map(|(_, key)| key.as_slice()),
        true,
        |k, v| {
            expired.push(decode_gc_entry(&prefix, k, v)?);
            if expired.len() == batch_limit {
                next = Some((horizon, k.to_vec()));
                return Ok(false);
            }
            Ok(true)
        },
    )?;
    drop(snap);
    // Advance even when an authority is unavailable. Never hold the cursor
    // mutex across an RPC or a write. A short page wraps the next sweep.
    *engine.tx_gc_resume.lock() = next;
    let mut swept = 0;
    let mut first_error = None;
    for entry in expired {
        match sweep_one_gc_entry(engine, entry) {
            Ok(removed) => swept += usize::from(removed),
            Err(error @ Error::Corruption(_)) => return Err(error),
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    first_error.map_or(Ok(swept), Err)
}

fn sweep_one_gc_entry(engine: &TableEngine, entry: GcEntry) -> Result<bool> {
    let table_id = match &entry {
        GcEntry::Prepare {
            table_id,
            tx_id,
            partition_id,
            expires_at_ms,
        } => return engine.recover_expired(*table_id, *tx_id, *partition_id, *expires_at_ms),
        GcEntry::Done {
            incarnation,
            decision_id,
            table_id,
            partition_id,
            tx_id,
            ..
        } => {
            // A lost phase-two reply can outlive the local marker TTL. Before
            // deleting the proof of application, make its acknowledgment durable.
            let port = engine
                .decisions
                .get()
                .ok_or_else(|| Error::outcome_unknown("missing 2PC authority"))?;
            let DecisionReply::Record(r) = port.decision(&DecisionRequest::Lookup(*decision_id))?
            else {
                return Err(Error::outcome_unknown("missing 2PC decision"));
            };
            let participant = Participant {
                table: *table_id,
                partition: *partition_id,
                action: *tx_id,
            };
            if r.reservation.id != *decision_id {
                return Err(Error::corruption("misaddressed decision"));
            }
            if r.reservation
                .participants
                .binary_search(&participant)
                .is_ok()
            {
                if r.acknowledged.binary_search(&participant).is_err() {
                    let key = tx_done_key(*tx_id, *partition_id)?;
                    let Some((committed, _)) = engine.store.snapshot()?.get_with(&key, |raw| {
                        replay(raw, *table_id, *decision_id, *incarnation)
                    })?
                    else {
                        return Ok(false);
                    };
                    let outcome = if committed {
                        Outcome::Commit
                    } else {
                        Outcome::Abort
                    };
                    if r.decision != Some(outcome) {
                        return Err(Error::corruption("inconsistent 2PC decision"));
                    }
                    r.acknowledge(port.as_ref(), participant)?;
                }
            } else if r.reservation.attempt <= 1 {
                return Err(Error::corruption("unknown 2PC participant"));
            }
            *table_id
        }
        GcEntry::Token { table_id, .. } => *table_id,
    };
    let ctx = WriteContext {
        table_id,
        kind: WriteOpKind::AbortTransact,
    };
    engine.bridge.before_write(&ctx)?;
    let did_sweep = engine.execute_write_tx(table_id, &ctx, |tx| {
        let now_ms = (engine.now_ms)();
        match &entry {
            GcEntry::Prepare { .. } => {
                Err(Error::corruption("prepare requires decision resolution"))
            }
            GcEntry::Done {
                decision_id,
                incarnation,
                expires_at_ms,
                tx_id,
                partition_id,
                gc_key,
                ..
            } => {
                if now_ms < *expires_at_ms {
                    return Ok(false);
                }
                let done_key = tx_done_key(*tx_id, *partition_id)?;
                tx.delete(gc_key)?;
                if let Some((_, decided_at_ms)) = tx.with_value(&done_key, |raw| {
                    replay(raw, table_id, *decision_id, *incarnation)
                })? && *expires_at_ms == decided_at_ms.saturating_add(TX_DONE_TTL_MS)
                {
                    tx.delete(&done_key)?;
                }
                Ok(true)
            }
            GcEntry::Token {
                expires_at_ms,
                token,
                gc_key,
                ..
            } => {
                if now_ms < *expires_at_ms {
                    return Ok(false);
                }
                let tk = tx_token_key(token)?;
                tx.delete(gc_key)?;
                if let Some((_, committed_at_ms)) = tx.with_value(&tk, decode_token_record)?
                    && now_ms >= committed_at_ms.saturating_add(TX_TOKEN_TTL_MS)
                {
                    tx.delete(&tk)?;
                }
                Ok(true)
            }
        }
    })?;
    if did_sweep {
        engine
            .bridge
            .after_commit(&ctx, engine.store.generation()?)?;
    }
    Ok(did_sweep)
}
