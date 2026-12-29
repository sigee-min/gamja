use super::{ApplyContext, apply_command_in_tx};
use crate::store::{
    CLIENT_DEDUP_RING, CLIENT_DEDUP_TABLE, COMMAND_CODEC,
    commands::{
        ApplyOutcome, ClientDedupRecord, ControllerCommand, DeduplicatedCommand, RaftMeta,
        RejectedKind,
    },
    snapshot::SnapshotDelta,
};
use model::{ChunkId, Result};

pub(super) fn command_digest(command: &ControllerCommand) -> Result<[u8; 32]> {
    let encoded = COMMAND_CODEC.encode(command)?;
    Ok(ChunkId::from_bytes(&encoded).0)
}

pub(super) fn apply_deduplicated_command(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    dedup: DeduplicatedCommand,
    ctx: ApplyContext<'_>,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let request_digest = match dedup.request_digest {
        Some(digest) => digest,
        None => command_digest(&dedup.command)?,
    };

    {
        let dedup_tbl = tx.open_table(CLIENT_DEDUP_TABLE.def())?;
        if let Some(existing) =
            CLIENT_DEDUP_TABLE.get_from(&dedup_tbl, dedup.request_id.as_bytes())?
        {
            if existing.request_digest != request_digest {
                return Ok(ApplyOutcome::rejected(
                    RejectedKind::Conflict,
                    "request_id already used for a different command",
                ));
            }
            return Ok((existing.outcome, SnapshotDelta::default()));
        }
    }

    let (outcome, delta) = apply_command_in_tx(tx, meta, dedup.command, ctx)?;

    meta.dedup_head_seq = meta.dedup_head_seq.saturating_add(1).max(1);
    let seq = meta.dedup_head_seq;
    let record = ClientDedupRecord {
        seq,
        request_digest,
        outcome: outcome.clone(),
        reply_json: dedup.reply_json,
    };

    let mut dedup_tbl = tx.open_table(CLIENT_DEDUP_TABLE.def())?;
    CLIENT_DEDUP_TABLE.put_into(&mut dedup_tbl, dedup.request_id.as_bytes(), &record)?;

    let mut ring_tbl = tx.open_table(CLIENT_DEDUP_RING)?;
    ring_tbl.insert(seq.to_be_bytes().as_slice(), dedup.request_id.as_bytes())?;

    let prune_before = seq.saturating_sub(crate::store::MAX_CLIENT_DEDUP_ENTRIES as u64);
    if prune_before > 0 {
        let mut stale = Vec::new();
        for row in ring_tbl.iter()? {
            let (k, v) = row?;
            if let Ok(bytes) = <[u8; 8]>::try_from(k.value()) {
                let entry_seq = u64::from_be_bytes(bytes);
                if entry_seq <= prune_before {
                    stale.push((bytes, entry_seq, v.value().to_vec()));
                } else {
                    break;
                }
            }
        }
        for (seq_key, entry_seq, req_id) in stale {
            if let Some(saved) = CLIENT_DEDUP_TABLE.get_from(&dedup_tbl, &req_id)?
                && saved.seq == entry_seq
            {
                let _ = dedup_tbl.remove(req_id.as_slice())?;
            }
            let _ = ring_tbl.remove(seq_key.as_slice())?;
        }
    }

    Ok((outcome, delta))
}
