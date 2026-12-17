#![forbid(unsafe_code)]
//! Main history watermark allocation and preimages for catalog and block writes.

use crate::branch::commit::OwnedKvOp;
use branch::keys::{self, HistoryChangeKind};
use model::Result;
use volume::{Snapshot, Transaction};

pub(crate) fn allocate_main_generation(tx: &mut Transaction<'_>) -> Result<u64> {
    let frontier = tx
        .get(keys::MAIN_LAST_GEN)?
        .map(|bytes| model::binary::read_u64_be(&bytes))
        .transpose()?
        .unwrap_or_default();
    let generation = contracts::branch_cow::next_history_generation(tx.generation(), frontier)?;
    tx.put(keys::MAIN_LAST_GEN, &generation.to_be_bytes())?;
    Ok(generation)
}

pub(crate) fn record_main_preimage(
    tx: &mut Transaction<'_>,
    user_key: &[u8],
    write_gen: u64,
    change: HistoryChangeKind,
) -> Result<()> {
    let old = tx.get(user_key)?;
    let encoded = match old {
        Some(bytes) => keys::encode_live_value(&bytes)?,
        None => keys::encode_tombstone().to_vec(),
    };
    let (hist_key, hist_gen_key) = keys::branch_hist_pair_keys(user_key, write_gen)?;
    tx.put(&hist_key, &encoded)?;
    tx.put(&hist_gen_key, &change.encode())
}

pub(crate) fn record_main_preimage_ops(
    snap: &Snapshot,
    user_key: &[u8],
    write_gen: u64,
    change: HistoryChangeKind,
) -> Result<[OwnedKvOp; 2]> {
    let old = snap.get(user_key)?;
    let encoded = match old {
        Some(bytes) => keys::encode_live_value(&bytes)?,
        None => keys::encode_tombstone().to_vec(),
    };
    let (hist_key, hist_gen_key) = keys::branch_hist_pair_keys(user_key, write_gen)?;
    Ok([
        OwnedKvOp::Put(hist_key, encoded),
        OwnedKvOp::Put(hist_gen_key, change.encode().to_vec()),
    ])
}
