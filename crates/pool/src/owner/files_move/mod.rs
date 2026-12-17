//! Cold movement of a single COW Files namespace between exclusively opened Pools.
use super::{
    DatasetId, Error, NativeBlob, Pool, Result,
    format::{self, FORMAT_KEY},
};
use crate::filesystem::{REGISTRATION, catalogue_key, namespace};
use contracts::BlobPort;
use model::PreparedReceipt;
use std::{
    io::{self, Read},
    time::Duration,
};
use volume::{Snapshot, Transaction};

const IN: &[u8] = b"\x80pool/files-move/in/";
const OUT: &[u8] = b"\x80pool/files-move/out/";
const READY: &[u8] = b"\x80pool/files-move/ready/";
const WAIT: Duration = Duration::from_secs(2);

impl Pool {
    pub(super) fn check_files_move(&self, dataset: DatasetId) -> Result<()> {
        Self::check_files_move_with(dataset, |key| self.store.get(key))
    }

    pub(super) fn check_files_move_with(
        dataset: DatasetId,
        mut get: impl FnMut(&[u8]) -> Result<Option<volume::Value>>,
    ) -> Result<()> {
        if get(&key(OUT, dataset))?.is_some() {
            return Err(Error::conflict("Files dataset is fenced for transfer"));
        }
        if get(&key(IN, dataset))?.is_some() && get(&key(READY, dataset))?.is_none() {
            return Err(Error::conflict("Files destination has not been verified"));
        }
        Ok(())
    }

    /// Move Files tables and their Blob bodies. Both Pools must be exclusively open
    /// and all protocol sessions stopped. The caller owns durable route publication.
    pub fn move_cow_files_to(&self, target: &Self, dataset: DatasetId) -> Result<()> {
        self.move_files(target, dataset, || Ok(()))
    }

    fn validate_files_move_inner(&self, target: &Self, dataset: DatasetId) -> Result<()> {
        if self.id() == target.id() || dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "Files move requires distinct Pools and a user dataset".into(),
            ));
        }
        format::check(self.store.get(FORMAT_KEY)?.as_deref())?;
        format::check(target.store.get(FORMAT_KEY)?.as_deref())?;
        if !self.contains_filesystem(dataset)? {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    fn move_files(
        &self,
        target: &Self,
        dataset: DatasetId,
        mut boundary: impl FnMut() -> Result<()>,
    ) -> Result<()> {
        self.validate_files_move_inner(target, dataset)?;
        let from = self.id();
        let to = target.id();
        let incoming = key(IN, dataset);
        let outgoing = key(OUT, dataset);
        let ready = key(READY, dataset);
        let catalogue = catalogue_key(dataset);
        let names = namespace(dataset);
        let prefix = volume::kv::Database::native_namespace_prefix(&names)?;
        let fence = self.store.get(&outgoing)?;
        if fence.as_deref().is_some_and(|value| value != to) {
            return Err(Error::conflict(
                "Files source is fenced for a different target",
            ));
        }

        if fence.is_none() {
            let files = self.filesystem(dataset, false)?;
            if files.has_active_references()? {
                return Err(Error::conflict("Files source still has active references"));
            }
            files.reconcile()?;
        }

        let done = target.store.transaction_wait(WAIT, |tx| {
            if tx.get(&outgoing)?.is_some() {
                return Err(Error::conflict("Files destination was already moved out"));
            }
            if let Some(value) = tx.get(&incoming)? {
                if value.as_ref() != from {
                    return Err(Error::conflict(
                        "Files destination belongs to another source",
                    ));
                }
                if let Some(proof) = tx.get(&ready)? {
                    if proof.as_ref() != from || fence.is_none() || tx.get(&catalogue)?.is_none() {
                        return Err(Error::conflict("Files completed transfer proof differs"));
                    }
                    return Ok(true);
                }
                return Ok(false);
            }
            if fence.is_some() {
                return Err(Error::conflict(
                    "original Files staging destination is missing",
                ));
            }
            let rows = tx.scan(Some(&prefix), 1)?;
            if tx.get(&catalogue)?.is_some()
                || rows
                    .entries
                    .first()
                    .is_some_and(|(row, _)| row.starts_with(&prefix))
            {
                return Err(Error::conflict("Files destination namespace is occupied"));
            }
            tx.put(&incoming, &from)?;
            Ok(false)
        })?;
        if done {
            return Ok(());
        }
        self.store.transaction_wait(WAIT, |tx| {
            if let Some(existing) = tx.get(&outgoing)? {
                return if existing.as_ref() == to {
                    Ok(())
                } else {
                    Err(Error::conflict(
                        "Files source is fenced for a different target",
                    ))
                };
            }
            tx.put(&outgoing, &to)
        })?;
        boundary()?;

        let source = self.store.snapshot()?;
        let filesystem = volume::kv::Database::read_from_snapshot(source.try_clone()?, &names)?;
        let mut newest = model::OperationId(0);
        filesystem::roots::visit_snapshot_receipts(&filesystem, dataset, &mut |root| {
            newest = newest.max(root.receipt.operation_id);
            transfer_receipt(
                self.blob.as_ref(),
                &source,
                target.blob.as_ref(),
                &root.receipt,
            )
        })?;

        copy_rows(&source, target, &prefix)?;
        verify_rows(&source, target, &prefix)?;
        boundary()?;
        target.store.transaction_wait(WAIT, |tx| {
            verify_publish(tx, &incoming, &catalogue, from)?;
            NativeBlob::advance_operation_floor(tx, newest)
        })?;
        // Published catalogue rows protect these roots if recovery stops during finalization.
        filesystem::roots::visit_snapshot_receipts(&filesystem, dataset, &mut |root| {
            target
                .store
                .transaction_wait(WAIT, |tx| NativeBlob::commit_receipt_in(tx, &root.receipt))
        })?;
        target
            .store
            .transaction_wait(WAIT, |tx| tx.put(&ready, &from))
    }
}

fn copy_rows(source: &Snapshot, target: &Pool, prefix: &[u8]) -> Result<()> {
    let mut rows = source.try_clone()?.export(Some(prefix))?;
    let mut next = || Ok::<_, Error>(rows.next_row()?.filter(|row| row.key().starts_with(prefix)));
    let mut pending = next()?;
    let limits = target.store.limits();
    while pending.is_some() {
        target.store.transaction_wait(WAIT, |tx| {
            let mut available = limits.max_write_bytes;
            for index in 0..limits.max_write_operations.min(32) {
                let Some(row) = &pending else { break };
                let size = row.key().len() + row.value().len();
                if size > available {
                    if index == 0 {
                        return Err(Error::ResourceExhausted(
                            "Files row exceeds destination write budget".into(),
                        ));
                    }
                    break;
                }
                match tx.get(row.key())?.as_deref() {
                    None => tx.put(row.key(), row.value())?,
                    Some(value) if value == row.value() => {}
                    Some(_) => {
                        return Err(Error::conflict("staged Files metadata differs from source"));
                    }
                }
                available -= size;
                pending = next()?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn verify_publish(
    tx: &mut Transaction<'_>,
    incoming: &[u8],
    catalogue: &[u8],
    from: [u8; 16],
) -> Result<()> {
    if tx.get(incoming)?.as_deref() != Some(&from) {
        return Err(Error::conflict("Files destination proof changed"));
    }
    match crate::filesystem::read_registration(tx.get(catalogue)?.as_deref())? {
        true => Ok(()),
        false => tx.put(catalogue, REGISTRATION),
    }
}

fn verify_rows(source: &Snapshot, target: &Pool, prefix: &[u8]) -> Result<()> {
    let mut left = source.try_clone()?.export(Some(prefix))?;
    let mut right = target.store.snapshot()?.export(Some(prefix))?;
    loop {
        let source = left.next_row()?.filter(|row| row.key().starts_with(prefix));
        let target = right
            .next_row()?
            .filter(|row| row.key().starts_with(prefix));
        match (source, target) {
            (None, None) => return Ok(()),
            (Some(a), Some(b)) if a.key() == b.key() && a.value() == b.value() => {}
            _ => {
                return Err(Error::Corruption(
                    "Files move metadata verification failed".into(),
                ));
            }
        }
    }
}

fn transfer_receipt(
    source: &NativeBlob,
    view: &Snapshot,
    target: &NativeBlob,
    receipt: &PreparedReceipt,
) -> Result<()> {
    let mut reader = ReceiptReader {
        blob: source,
        view,
        receipt,
        offset: 0,
    };
    if target.prepare(receipt.dataset_id, receipt.operation_id, &mut reader)? != *receipt {
        return Err(Error::Corruption(
            "Files move Blob identity verification failed".into(),
        ));
    }
    target.read_range(receipt, 0, receipt.logical_bytes, &mut io::sink())
}

struct ReceiptReader<'a> {
    blob: &'a NativeBlob,
    view: &'a Snapshot,
    receipt: &'a PreparedReceipt,
    offset: u64,
}

impl Read for ReceiptReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let len = (self.receipt.logical_bytes - self.offset)
            .min(out.len().min(filesystem::BLOCK_BYTES) as u64);
        if len != 0 {
            self.blob
                .read_range_at(
                    self.view,
                    self.receipt,
                    self.offset,
                    len,
                    &mut &mut out[..len as usize],
                )
                .map_err(io::Error::other)?;
            self.offset += len;
        }
        Ok(len as usize)
    }
}

fn key(prefix: &[u8], dataset: DatasetId) -> Vec<u8> {
    [prefix, &dataset.0.to_be_bytes()].concat()
}

#[cfg(test)]
mod tests;
