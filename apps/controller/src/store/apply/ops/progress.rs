use crate::store::{
    ApplyOutcome, HOOK_BATCH, HOOK_CONFIGS_TABLE, HOOK_OUTCOMES, HookTarget,
    OUTBOX_DISPATCH_BATCH_LIMIT, OUTBOX_EVENTS_TABLE, RaftMeta,
    apply::{ApplyRejection, ApplyResult},
    snapshot::SnapshotDelta,
};
use crate::store::{PinnedEvent, apply::ApplyContext};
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
pub(super) fn pin(
    tx: &kv::WriteTransaction<'_>,
    meta: &RaftMeta,
    first: u64,
    ctx: ApplyContext<'_>,
) -> ApplyResult {
    if first != 0 && first <= meta.outbox_dispatch_cursor {
        return unchanged(meta);
    }
    if let Some((start, _)) = ctx.hook_batch.borrow().first_key_value() {
        return if *start == first {
            unchanged(meta)
        } else {
            Err(ApplyRejection::conflict("outbox batch changed").into())
        };
    }
    let oldest = meta
        .outbox_head_seq
        .saturating_sub(crate::store::MAX_OUTBOX_EVENTS as u64)
        .max(meta.outbox_dispatch_cursor)
        .saturating_add(1);
    if first != oldest || first > meta.outbox_head_seq {
        return Err(ApplyRejection::conflict("outbox batch changed").into());
    }
    let mut batch = tx.open_table(HOOK_BATCH.def())?;
    let outbox = tx.open_table(OUTBOX_EVENTS_TABLE.def())?;
    let (result, mut delta) = unchanged(meta)?;
    for seq in (first..=meta.outbox_head_seq).take(OUTBOX_DISPATCH_BATCH_LIMIT) {
        let key = seq.to_be_bytes();
        let raw = outbox
            .get(key.as_slice())?
            .ok_or_else(|| model::Error::Corruption("missing outbox record".into()))?;
        let record = std::sync::Arc::new(OUTBOX_EVENTS_TABLE.codec().decode(raw.value())?);
        if record.seq != seq {
            return Err(
                model::Error::Corruption("outbox key does not match sequence".into()).into(),
            );
        }
        batch.insert(key.as_slice(), raw.value())?;
        ctx.hook_batch.borrow_mut().insert(seq, record.clone());
        delta.ops.pinned.push(record);
    }
    Ok((result, delta))
}

pub(super) fn complete(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    target: HookTarget,
    entry: Option<Box<HookDlqEntry<PinnedEvent>>>,
    ctx: ApplyContext<'_>,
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
    let pins = ctx.hook_batch.borrow();
    let record = pins
        .get(&target.seq)
        .ok_or_else(|| ApplyRejection::not_found("outbox record not admitted"))?;
    if record.event.source != target.source {
        return Err(ApplyRejection::invalid_arg("hook target does not match outbox record").into());
    }
    let (result, mut delta) = if let Some(entry) = entry {
        if entry.hook_id != target.hook_id
            || entry.incarnation.is_some_and(|i| i != target.incarnation)
            || entry.event != PinnedEvent::of(&record.event)?
        {
            return Err(
                ApplyRejection::invalid_arg("dead letter does not match pinned event").into(),
            );
        }
        let mut entry = entry.map_event(|_| record.event.clone());
        // Sequence and creation revision identify a delivery independently
        // of the engine instance. Generation zero also needs the hook id.
        entry.entry_id = format!(
            "outbox-{}-{}-{}",
            target.seq, target.incarnation, target.hook_id
        );
        super::catalog::apply_upsert_hook_dlq(ctx, tx, meta, entry)?
    } else {
        unchanged(meta)?
    };
    HOOK_OUTCOMES.put(tx, &key, &target)?;
    delta.ops.hook_outcomes.push(target);
    Ok((result, delta))
}

pub(super) fn advance(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    seq: u64,
    ctx: ApplyContext<'_>,
) -> ApplyResult {
    if seq <= meta.outbox_dispatch_cursor {
        return unchanged(meta);
    }
    // The first admitted sequence can follow a retention gap. Once pinned,
    // every sequence up to the requested cursor must be present, even if
    // newer outbox writes have since evicted the original payloads.
    let mut pins = ctx.hook_batch.borrow_mut();
    let Some((&start, _)) = pins.first_key_value() else {
        return Err(ApplyRejection::conflict("no admitted hook batch").into());
    };
    if seq > meta.outbox_head_seq
        || seq < start
        || seq - start >= pins.len() as u64
        || !(start..=seq).all(|key| pins.get(&key).is_some())
    {
        return Err(ApplyRejection::conflict("cursor outside admitted hook prefix").into());
    }
    {
        let mut batch = tx.open_table(HOOK_BATCH.def())?;
        for key in start..=seq {
            batch.remove(key.to_be_bytes().as_slice())?;
            pins.pop_first();
        }
    }
    {
        let mut table = tx.open_table(HOOK_OUTCOMES.def())?;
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
