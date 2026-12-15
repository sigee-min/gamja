//! Decode approved edits without exposing internal commands to public KV writers.
use super::*;
pub(super) struct Edits<'a> {
    pub(super) guards: Vec<KvGuard<'a>>,
    pub(super) ops: Vec<KvOp<'a>>,
    pub(super) needs_cow: bool,
    pub(super) first_receipt: Option<usize>,
}
pub(super) fn decode_edits(
    decoder: Tkv1Decoder<'_>,
    extra: usize,
    allowed: fn(&[u8]) -> bool,
) -> Result<Edits<'_>> {
    let mut first_receipt = None;
    let count = decoder.operation_count();
    let mut needs_cow = false;
    let mut guards = Vec::with_capacity(count);
    let mut kv_ops = Vec::with_capacity(count + extra);
    decoder.visit(allowed, |op| match op {
        TableKvOp::Put(k, v) => {
            if acquisition::ledger_key(k) {
                first_receipt.get_or_insert(kv_ops.len());
            }
            needs_cow |= is_cow_gen_key(k);
            kv_ops.push(KvOp::Put(k, v));
        }
        TableKvOp::Delete(k) => {
            needs_cow |= is_cow_gen_key(k);
            kv_ops.push(KvOp::Delete(k));
        }
        TableKvOp::AssertAbsent(k) => guards.push(KvGuard::Absent(k)),
        TableKvOp::AssertEq(k, v) => guards.push(KvGuard::Equal(k, v)),
    })?;
    Ok(Edits {
        guards,
        ops: kv_ops,
        needs_cow,
        first_receipt,
    })
}

pub(super) fn approved_key(key: &[u8]) -> bool {
    acquisition::projection_key(key) || dataset::is_command(key)
}

// A persisted origin can precede the MetaWal side effect. Validate the whole
// approved payload before projecting the winning ledger rows.
pub(super) fn replay(
    store: &Store,
    pool: Option<&crate::Pool>,
    decoder: Tkv1Decoder<'_>,
) -> Result<()> {
    let edits = decode_edits(decoder, 0, approved_key)?;
    project_receipts(store, pool, &edits.ops, edits.first_receipt, true)
}

pub(super) fn project_receipts(
    store: &Store,
    pool: Option<&crate::Pool>,
    ops: &[KvOp<'_>],
    first: Option<usize>,
    may_have_lost_guard: bool,
) -> Result<()> {
    let Some(start) = first else { return Ok(()) };
    let fabric = pool.and_then(|p| p.blob.fabric().map(Arc::as_ref));
    // A DDL release is owned by the durable intent on each replica. Leave
    // those pins for the drain, including on replay after a lost reply.
    use contracts::slab::{
        acquisition::{AcquisitionState, Receipt},
        release_intent::{RELEASE_INTENT_PREFIX, decode_acquisition_intent, is_acquisition_intent},
    };
    let mut deferred = std::collections::HashSet::new();
    for op in &ops[start..] {
        if let KvOp::Put(k, v) = op
            && k.starts_with(RELEASE_INTENT_PREFIX)
            && is_acquisition_intent(v)
        {
            for release in decode_acquisition_intent(k, v)? {
                deferred.insert((release.extent.id.token(), release.item));
            }
        }
    }
    for op in &ops[start..] {
        if let KvOp::Put(k, v) = op
            && acquisition::ledger_key(k)
        {
            if !deferred.is_empty()
                && let Receipt(id, AcquisitionState::Retired(_, item, _)) = Receipt::decode(k, v)?
                && deferred.contains(&(id.token(), item))
            {
                continue;
            }
            if may_have_lost_guard && store.read_projection_value(k, |_| Ok(()))?.is_none() {
                continue;
            }
            acquisition::project(store, fabric, k)?;
        }
    }
    Ok(())
}
