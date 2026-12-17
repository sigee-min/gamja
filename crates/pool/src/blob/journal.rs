//! Bounded journal extent manifest and SlabFabric-backed checkpoint helpers.
use super::{
    NativeBlob,
    batch::write_manifest,
    format::{MAX_BLOCK_CHUNKS, Stage, StageKind},
    keys,
};
use contracts::slab::{ExtentPtr, PTR_DELTA_BYTES};
use model::{DatasetId, Error, PreparedReceipt, Result, cdc};
use std::{io::Write, ops::Range};
use volume::kv::RawKv;
use volume::{Transaction, budget::WriteCost};

pub(crate) const MAX_FRAMES: usize = super::MAX_SMALL_BYTES.div_ceil(cdc::MIN_BYTES);

/// Charge for checking the name of an approval with no surviving Blob receipt.
pub(crate) fn checkpoint_operation_identity_cost(receipt: &PreparedReceipt) -> WriteCost {
    use super::{gc::retired_key, keys};
    let dataset = receipt.dataset_id;
    let operation = receipt.operation_id;
    WriteCost {
        operations: 3,
        bytes: keys::stage(dataset, operation).len()
            + keys::shared_manifest(dataset, operation.into()).len()
            + retired_key(dataset, operation).len(),
    }
}

/// Cost of checkpointing a journal projection into compact Manifest + Stage KV rows.
pub(crate) fn checkpoint_cost(receipt: &PreparedReceipt, ptr_count: usize) -> WriteCost {
    let dataset = receipt.dataset_id;
    let operation = receipt.operation_id;
    let stage = keys::stage(dataset, operation).len();
    let mut cost = checkpoint_operation_identity_cost(receipt)
        + WriteCost {
            operations: 1,
            bytes: stage + Stage::ENCODED_BYTES,
        };
    let mut remaining = ptr_count;
    while remaining > 0 {
        let block_len = remaining.min(MAX_BLOCK_CHUNKS);
        remaining -= block_len;
        cost = cost
            + WriteCost {
                operations: 1,
                bytes: keys::MANIFEST_KEY_BYTES + 10 + block_len * (2 + PTR_DELTA_BYTES),
            };
    }
    cost
}

pub(crate) fn checkpoint_counter_cost(_dataset: DatasetId) -> WriteCost {
    WriteCost::default()
}

impl NativeBlob {
    pub(crate) fn read_journal(
        &self,
        receipt: &PreparedReceipt,
        ptrs: &[ExtentPtr],
        range: Range<u64>,
        output: &mut dyn Write,
    ) -> Result<()> {
        let Range { start: offset, end } = range;
        if end > receipt.logical_bytes {
            return Err(Error::InvalidArgument(
                "range exceeds Native S3 object".into(),
            ));
        }
        if offset == end {
            return Ok(());
        }
        let mut position = 0u64;
        for &ptr in ptrs {
            let logical = u64::from(ptr.raw_len);
            let next = position
                .checked_add(logical)
                .ok_or_else(|| Error::corruption("journal extent offset overflow"))?;
            if next > offset && position < end {
                let start = offset.saturating_sub(position) as usize;
                let stop = (end.min(next) - position) as usize;
                let bytes = self.inner.slab.get(&ptr)?;
                if bytes.len() != ptr.raw_len as usize {
                    return Err(Error::corruption(
                        "slab extent length differs from journal manifest",
                    ));
                }
                output.write_all(&bytes[start..stop])?;
            }
            position = next;
            if position >= end {
                return Ok(());
            }
        }
        Err(Error::corruption(
            "journal extent manifest shorter than requested range",
        ))
    }

    pub(crate) fn checkpoint_extents_in(
        &self,
        tx: &mut Transaction<'_>,
        receipt: &PreparedReceipt,
        ptrs: &[ExtentPtr],
    ) -> Result<Vec<PreparedReceipt>> {
        let _active = self.enter()?;
        if tx.store_id() != self.inner.store.id() {
            return Err(Error::InvalidArgument(
                "journal transaction belongs to another pool".into(),
            ));
        }
        let dataset = receipt.dataset_id;
        let operation = receipt.operation_id;
        if let Some(existing) = tx.get(&keys::stage(dataset, operation))? {
            let stage = Stage::decode(&existing)?;
            if stage.kind == StageKind::Committed
                && stage.logical == receipt.logical_bytes
                && stage.chunks == ptrs.len() as u64
                && stage.hash == receipt.content_hash
                && stage.shared.is_none()
            {
                return Ok(vec![receipt.clone()]);
            }
            return Err(Error::Corruption(
                "journal Blob operation identity is occupied".into(),
            ));
        }
        if tx
            .get(&keys::shared_manifest(dataset, operation.into()))?
            .is_some()
            || tx
                .get(&super::gc::retired_key(dataset, operation))?
                .is_some()
        {
            return Err(Error::Corruption(
                "journal Blob operation identity is occupied".into(),
            ));
        }
        let logical: u64 = ptrs.iter().map(|ptr| u64::from(ptr.raw_len)).sum();
        if logical != receipt.logical_bytes {
            return Err(Error::corruption(
                "journal extent lengths differ from Blob receipt",
            ));
        }
        write_manifest(tx, dataset, operation, 0, ptrs)?;
        let stage = Stage {
            kind: StageKind::Committed,
            merkle_digest: false,
            epoch: 1,
            logical: receipt.logical_bytes,
            chunks: ptrs.len() as u64,
            hash: receipt.content_hash,
            shared: None,
        };
        tx.put(&keys::stage(dataset, operation), &stage.encode())?;
        Ok(vec![stage.receipt(dataset, operation)?])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::BlobPort;
    use model::{ChunkId, cdc::Sketch};
    use std::sync::Arc;
    use volume::{Limits, Store, device::Group};

    #[test]
    fn checkpoint_cost_matches_identity_probe_and_extent_replay_is_idempotent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::new(
            Group::create_image(dir.path().join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let blob = NativeBlob::initialize(store.clone())?;
        let payload = [7u8; 64 * 1024];
        let receipt = PreparedReceipt {
            dataset_id: DatasetId(3),
            operation_id: model::OperationId(1),
            content_hash: ChunkId::from_bytes(&payload),
            logical_bytes: payload.len() as u64,
        };
        let ptrs = blob.slab().put_batch(&[(&payload[..], Sketch::ZERO)])?;

        let mut tx = store.begin_write()?;
        NativeBlob::check_named_operation(&mut tx, receipt.dataset_id, receipt.operation_id)?;
        let probe = checkpoint_operation_identity_cost(&receipt);
        assert_eq!(tx.write_cost(), probe);
        assert_eq!(
            probe,
            WriteCost {
                operations: 3,
                bytes: 124
            }
        );
        let expected =
            checkpoint_cost(&receipt, ptrs.len()) + checkpoint_counter_cost(receipt.dataset_id);
        let receipts = blob.checkpoint_extents_in(&mut tx, &receipt, &ptrs)?;
        assert_eq!(receipts.as_slice(), std::slice::from_ref(&receipt));
        assert!(tx.write_cost().operations <= probe.operations + expected.operations);
        assert!(tx.write_cost().bytes <= probe.bytes + expected.bytes);
        assert_eq!(tx.appended_bytes(), 0);
        tx.commit()?;

        let mut replay_tx = store.begin_write()?;
        let replayed = blob.checkpoint_extents_in(&mut replay_tx, &receipt, &ptrs)?;
        assert_eq!(replayed.as_slice(), std::slice::from_ref(&receipt));
        replay_tx.abort()?;

        let mut journal_out = Vec::new();
        blob.read_journal(&receipt, &ptrs, 0..payload.len() as u64, &mut journal_out)?;
        assert_eq!(journal_out, payload);

        let mut out = Vec::new();
        blob.read_range(&receipt, 0, payload.len() as u64, &mut out)?;
        assert_eq!(out, payload);
        let mut manifest = blob.manifest(&receipt)?;
        assert!(manifest.next_chunk()?.is_some());
        assert!(manifest.next_chunk()?.is_none());
        Ok(())
    }
}
