//! Decode approved edits without exposing internal commands to public KV writers.
use super::*;
pub(super) struct Edits<'a> {
    pub(super) guards: Vec<KvGuard<'a>>,
    pub(super) ops: Vec<KvOp<'a>>,
    pub(super) needs_cow: bool,
    pub(super) receipt: Option<&'a [u8]>,
}
pub(super) fn decode_edits(
    decoder: Tkv1Decoder<'_>,
    extra: usize,
    allowed: fn(&[u8]) -> bool,
) -> Result<Edits<'_>> {
    let mut receipt = None;
    let count = decoder.operation_count();
    let mut needs_cow = false;
    let mut guards = Vec::with_capacity(count);
    let mut kv_ops = Vec::with_capacity(count + extra);
    decoder.visit(allowed, |op| match op {
        TableKvOp::Put(k, v) => {
            if acquisition::ledger_key(k) {
                receipt = Some(k);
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
        receipt,
    })
}

pub(super) fn approved_key(key: &[u8]) -> bool {
    acquisition::projection_key(key) || dataset::is_command(key)
}
