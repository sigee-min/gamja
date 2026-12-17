//! Receipt reachability from one supplied immutable table snapshot. No open/reconcile/write path.
use crate::{format::*, store::export_identity_in};
use ::model::{DatasetId, Error, PreparedReceipt, Result};
use contracts::files::FileKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptReason {
    Live,
    DecisionReplay,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptRoot {
    pub receipt: PreparedReceipt,
    pub reason: ReceiptReason,
}
fn decode_error(error: crate::model::Error) -> Error {
    match error {
        crate::model::Error::Storage(error) => error,
        _ => Error::corruption("invalid filesystem snapshot record"),
    }
}
fn emit_receipt(
    receipt: PreparedReceipt,
    dataset: DatasetId,
    reason: ReceiptReason,
    emit: &mut dyn FnMut(ReceiptRoot) -> Result<()>,
) -> Result<()> {
    if receipt.dataset_id != dataset {
        return Err(Error::corruption(
            "filesystem root receipt belongs to another dataset",
        ));
    }
    emit(ReceiptRoot { receipt, reason })
}

/// All persisted inode bases and dirty blocks remain roots, including private stages and unlinked
/// open/grace-protected inodes. Outstanding finalization notifications are replay-only references.
pub fn visit_snapshot_receipts(
    tx: &volume::kv::ReadTransaction,
    dataset: DatasetId,
    emit: &mut dyn FnMut(ReceiptRoot) -> Result<()>,
) -> Result<()> {
    let system = tx.open_table(SYSTEM)?;
    export_identity_in(&system, dataset).map_err(decode_error)?;
    let nodes = tx.open_table(NODES)?;
    let mut count = 0u64;
    let mut root = false;
    for row in nodes.iter()? {
        let (key, value) = row?;
        let node = decode_node(value.value()).map_err(decode_error)?;
        if key.value() != node.attrs.inode {
            return Err(Error::corruption("inode key/identity mismatch"));
        }
        if node.attrs.inode == 1 {
            if node.attrs.kind != FileKind::Directory || node.parent != 1 {
                return Err(Error::corruption("invalid filesystem root inode"));
            }
            root = true;
        }
        if let Some(receipt) = node.base {
            emit_receipt(receipt, dataset, ReceiptReason::Live, emit)?;
        }
        count = count
            .checked_add(1)
            .ok_or_else(|| Error::corruption("inode row count overflow"))?;
    }
    if !root || count != nodes.len()? {
        return Err(Error::corruption("filesystem inode roots incomplete"));
    }
    let blocks = tx.open_table(BLOCKS)?;
    count = 0;
    // Byte-ordered block keys group rows by their big-endian inode prefix.
    let mut validated_inode = None;
    for row in blocks.iter()? {
        let (key, value) = row?;
        let key = key.value();
        if key.len() != 16 {
            return Err(Error::corruption("invalid dirty block key"));
        }
        let inode = ::model::binary::read_u64_be(&key[..8])?;
        if validated_inode != Some(inode) {
            let owner = nodes
                .get(inode)?
                .ok_or_else(|| Error::corruption("dirty block points to missing inode"))?;
            let node = decode_node(owner.value()).map_err(decode_error)?;
            if node.attrs.inode != inode || node.attrs.kind != FileKind::File {
                return Err(Error::corruption("invalid dirty block owner"));
            }
            validated_inode = Some(inode);
        }
        let receipt = decode_receipt(value.value()).map_err(decode_error)?;
        if receipt.logical_bytes > BLOCK_BYTES as u64 {
            return Err(Error::corruption("oversized dirty block receipt"));
        }
        emit_receipt(receipt, dataset, ReceiptReason::Live, emit)?;
        count = count
            .checked_add(1)
            .ok_or_else(|| Error::corruption("block row count overflow"))?;
    }
    if count != blocks.len()? {
        return Err(Error::corruption("dirty block row count mismatch"));
    }
    let stages = tx.open_table(STAGES)?;
    count = 0;
    for row in stages.iter()? {
        let (key, value) = row?;
        if value.value() != [1] {
            return Err(Error::corruption("invalid private stage marker"));
        }
        let node = nodes
            .get(key.value())?
            .ok_or_else(|| Error::corruption("private stage has no inode"))?;
        let node = decode_node(node.value()).map_err(decode_error)?;
        if node.attrs.inode != key.value()
            || node.attrs.kind != FileKind::File
            || node.attrs.nlink != 0
        {
            return Err(Error::corruption("invalid private stage inode"));
        }
        count = count
            .checked_add(1)
            .ok_or_else(|| Error::corruption("stage row count overflow"))?;
    }
    if count != stages.len()? {
        return Err(Error::corruption("private stage row count mismatch"));
    }
    let decisions = tx.open_table(DECISIONS)?;
    count = 0;
    for row in decisions.iter()? {
        let (key, value) = row?;
        let key = key.value();
        if key.len() != 24 {
            return Err(Error::corruption("invalid decision replay key"));
        }
        let receipt = decode_receipt(value.value()).map_err(decode_error)?;
        if key[..8] != receipt.dataset_id.0.to_be_bytes()
            || key[8..] != receipt.operation_id.0.to_be_bytes()
        {
            return Err(Error::corruption(
                "decision replay receipt identity mismatch",
            ));
        }
        emit_receipt(receipt, dataset, ReceiptReason::DecisionReplay, emit)?;
        count = count
            .checked_add(1)
            .ok_or_else(|| Error::corruption("decision row count overflow"))?;
    }
    if count != decisions.len()? {
        return Err(Error::corruption("decision replay row count mismatch"));
    }
    Ok(())
}
