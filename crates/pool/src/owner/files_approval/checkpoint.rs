//! Files approval checkpoint replay against the owning `Store` transaction.

use super::{checkpoint_cost, corrupt, dataset, decode_descriptor};
use crate::owner::{Files, Pool};
use filesystem::{BLOCK_BYTES, WriteSource};
use model::{ChunkId, OperationId, PreparedReceipt, Result};
use std::io::Cursor;
use volume::journal::{
    Record,
    approval::{Decision, Payload},
};
use volume::{Transaction, budget::MemoryLease};

pub fn checkpoint<'store>(
    tx: Transaction<'store>,
    pool: &Pool,
    files: &Files,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<(Transaction<'store>, bool)> {
    let dataset = dataset(&decision)?;
    if dataset != files.dataset_id() || !payload.belongs_to(&pool.store) {
        return Err(corrupt());
    }
    Pool::check_files_move_with(dataset, |key| tx.get_committed(key))?;
    let (edit, mut hashes) = decode_descriptor(record, &decision)?;
    if !(tx.write_cost() + checkpoint_cost(files, edit)?).fits(tx.limits().write_limit()) {
        return Ok((tx, false));
    }
    let writer = files.adopt_journal_checkpoint(tx)?;
    let mut part = 0u8;
    let mut edge_scratch: Option<(Vec<u8>, MemoryLease)> = None;
    files.stage_approved_write(&writer, edit, |fragment, source| {
        let hash = hashes
            .next()
            .ok_or_else(|| filesystem::model::Error::Storage(corrupt()))?;
        let current_part = part;
        part = part.saturating_add(1);
        let scratch = &mut edge_scratch;
        writer
            .with_native(|raw| {
                let (mut block, memory) = match scratch.take() {
                    Some((mut reused, lease)) => {
                        if !fragment.is_full() {
                            reused.fill(0);
                        }
                        (reused, lease)
                    }
                    None => (
                        vec![0; BLOCK_BYTES],
                        pool.store.reserve_memory(BLOCK_BYTES)?,
                    ),
                };
                if let (false, Some(source)) = (fragment.is_full(), source) {
                    match source {
                        WriteSource::Block(old) => {
                            let arr: &mut [u8; BLOCK_BYTES] =
                                block.as_mut_slice().try_into().map_err(|_| corrupt())?;
                            pool.blob.read_files_block_in(raw, &old, arr)?;
                        }
                        WriteSource::Base {
                            receipt,
                            offset,
                            visible,
                        } => {
                            let view = pool.store.snapshot()?;
                            pool.blob.read_range_at(
                                &view,
                                &receipt,
                                offset,
                                visible as u64,
                                &mut Cursor::new(&mut block[..visible]),
                            )?;
                        }
                    }
                }
                let modified =
                    &mut block[fragment.within..fragment.within + fragment.payload.len()];
                payload.read_part(fragment.payload.start as u64, modified)?;
                if ChunkId::from_bytes(modified) != hash {
                    return Err(corrupt());
                }
                let encoded = pool.blob.encode_checkpoint_block(dataset, block, memory)?;
                let receipt = PreparedReceipt {
                    dataset_id: dataset,
                    operation_id: OperationId(payload.operation_id_for(&decision, current_part)),
                    content_hash: encoded.content_hash(),
                    logical_bytes: BLOCK_BYTES as u64,
                };
                let prepared = pool.blob.prepare_files_encoded_in(
                    raw,
                    &[&encoded],
                    &[receipt.operation_id],
                )?;
                *scratch = encoded.reclaim_checkpoint_block();
                if prepared.as_slice() != std::slice::from_ref(&receipt) {
                    return Err(corrupt());
                }
                Ok(receipt)
            })
            .map_err(filesystem::model::Error::from)
    })?;
    writer.into_staged_native().map(|tx| (tx, true))
}
