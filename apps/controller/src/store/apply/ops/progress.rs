use crate::store::{
    ApplyOutcome, HOOK_BATCH, HOOK_CONFIGS_TABLE, HOOK_OUTCOMES, HookTarget,
    OUTBOX_DISPATCH_BATCH_LIMIT, OUTBOX_EVENTS_TABLE, RaftMeta,
    apply::{ApplyRejection, ApplyResult},
    snapshot::SnapshotDelta,
};
use contracts::events::HookDlqEntry;

fn unchanged(meta: &RaftMeta) -> ApplyResult {
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        SnapshotDelta::default(),
    ))
}

// Resolve sequences from Raft state, never from a caller-supplied payload.
// A lost reply or a new leader must resume the same batch before admitting more.
pub(super) fn pin(tx: &kv::WriteTransaction<'_>, meta: &RaftMeta, first: u64) -> ApplyResult {
    let mut batch = tx.open_table(HOOK_BATCH.def())?;
    if batch.get(first.to_be_bytes().as_slice())?.is_some() {
        return unchanged(meta);
    }
    let oldest = meta
        .outbox_head_seq
        .saturating_sub(crate::store::MAX_OUTBOX_EVENTS as u64)
        .max(meta.outbox_dispatch_cursor)
        .saturating_add(1);
    if first != oldest
        || first > meta.outbox_head_seq
        || batch.iter()?.next().transpose()?.is_some()
    {
        return Err(ApplyRejection::conflict("outbox batch changed").into());
    }
    let outbox = tx.open_table(OUTBOX_EVENTS_TABLE.def())?;
    let (result, mut delta) = unchanged(meta)?;
    for seq in (first..=meta.outbox_head_seq).take(OUTBOX_DISPATCH_BATCH_LIMIT) {
        let record = OUTBOX_EVENTS_TABLE
            .get_from(&outbox, &seq.to_be_bytes())?
            .ok_or_else(|| model::Error::Corruption("missing outbox record".into()))?;
        HOOK_BATCH.put_into(&mut batch, &seq.to_be_bytes(), &record)?;
        delta.ops.pinned.push(record);
    }
    Ok((result, delta))
}

pub(super) fn complete(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    target: HookTarget,
    entry: Option<Box<HookDlqEntry>>,
) -> ApplyResult {
    if target.seq <= meta.outbox_dispatch_cursor {
        return unchanged(meta);
    }
    let registration = HOOK_CONFIGS_TABLE.get_from(
        &tx.open_table(HOOK_CONFIGS_TABLE.def())?,
        target.hook_id.as_bytes(),
    )?;
    if !registration.is_some_and(|r| r.incarnation == target.incarnation) {
        return Err(ApplyRejection::conflict("stale hook incarnation").into());
    }
    let key = target.key();
    if tx
        .open_table(HOOK_OUTCOMES.def())?
        .get(key.as_slice())?
        .is_some()
    {
        return unchanged(meta);
    }
    let record = HOOK_BATCH
        .get_from(&tx.open_table(HOOK_BATCH.def())?, &target.seq.to_be_bytes())?
        .ok_or_else(|| ApplyRejection::not_found("outbox record not admitted"))?;
    if record.event.source != target.source
        || entry
            .as_ref()
            .is_some_and(|e| e.hook_id != target.hook_id || e.event != record.event)
    {
        return Err(ApplyRejection::invalid_arg("hook target does not match outbox record").into());
    }
    let (result, mut delta) = if let Some(mut entry) = entry {
        // Sequence and creation revision identify a delivery independently
        // of the engine instance. Generation zero also needs the hook id.
        entry.entry_id = format!(
            "outbox-{}-{}-{}",
            target.seq, target.incarnation, target.hook_id
        );
        super::catalog::apply_upsert_hook_dlq(tx, meta, *entry)?
    } else {
        unchanged(meta)?
    };
    HOOK_OUTCOMES.put(tx, &key, &target)?;
    delta.ops.hook_outcomes.push(target);
    Ok((result, delta))
}

pub(super) fn advance(tx: &kv::WriteTransaction<'_>, meta: &mut RaftMeta, seq: u64) -> ApplyResult {
    if seq <= meta.outbox_dispatch_cursor {
        return unchanged(meta);
    }
    for definition in [HOOK_BATCH.def(), HOOK_OUTCOMES.def()] {
        let mut table = tx.open_table(definition)?;
        // Remove only the ordered prefix that the new cursor makes unreachable.
        loop {
            let mut keys = Vec::new();
            for row in table.iter()?.take(256) {
                let (key, _) = row?;
                let prefix = key
                    .value()
                    .get(..8)
                    .ok_or_else(|| model::Error::Corruption("short hook progress key".into()))?;
                if prefix > seq.to_be_bytes().as_slice() {
                    break;
                }
                keys.push(key.value().to_vec());
            }
            if keys.is_empty() {
                break;
            }
            for key in keys {
                table.remove(key.as_slice())?;
            }
        }
    }
    meta.outbox_dispatch_cursor = seq;
    let (result, mut delta) = unchanged(meta)?;
    delta.ops.completed_through = seq;
    Ok((result, delta))
}
