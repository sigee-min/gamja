mod batch;
mod pair;
mod prepare;
mod replay;
use crate::{
    FileSystem,
    directory::{node_in, save_node},
    format::*,
    model::*,
};
use contracts::{BlobPort, NamespacePort};
use model::PreparedReceipt;
pub use prepare::PreparedBatch;
pub use replay::{
    ApprovedBatch, ApprovedEdit, ApprovedPayload, ApprovedView, ApprovedWrite, WriteFragment,
    WriteSource,
};
use std::{borrow::Cow, sync::Arc};

enum WriteBlock<'a> {
    Input(&'a [u8]),
    Partial(Box<[u8; BLOCK_BYTES]>),
}
impl AsRef<[u8]> for WriteBlock<'_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Input(bytes) => bytes,
            Self::Partial(bytes) => &bytes[..],
        }
    }
}

/// Internal embedded-owner plan. Encoding is complete before the shared volume writer is acquired.
pub trait AtomicBlockPlan: Send {
    /// Read-only refresh before the authoritative writer; never a publication retry.
    fn refresh(&mut self) -> Result<()> {
        Ok(())
    }
    fn publish(
        &self,
        transaction: &volume::kv::WriteTransaction<'_>,
    ) -> Result<Vec<PreparedReceipt>>;
}
/// Embedded storage-owner hook that encodes and streams filesystem data blocks before
/// acquiring the shared volume write transaction.
///
/// Separating CPU/blob preparation ([`AtomicBlockWriter::encode`],
/// [`AtomicBlockWriter::prepare_stream`]) from transactional metadata commit keeps the
/// authoritative volume writer lock-free of heavy encoding work.
pub trait AtomicBlockWriter: Send + Sync {
    /// Return an owned, GC-pinned plan or None before effects for unsupported backends.
    fn prepare_encode(
        &self,
        _dataset: model::DatasetId,
        _blocks: &[&[u8]],
    ) -> Result<Option<Box<dyn AtomicBlockPlan>>> {
        Ok(None)
    }
    fn max_batch_blocks(&self) -> usize {
        2
    }
    fn encode(
        &self,
        dataset: model::DatasetId,
        blocks: &[&[u8]],
    ) -> Result<Box<dyn AtomicBlockPlan>>;
    fn prepare_stream(
        &self,
        dataset: model::DatasetId,
        operation: model::OperationId,
        input: &mut dyn std::io::Read,
    ) -> Result<contracts::PreparedBlob>;
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn with_atomic_writer(mut self, writer: Arc<dyn AtomicBlockWriter>) -> Result<Self> {
        self.adapters.atomic_writer = Some(writer);
        Ok(self)
    }
    pub(crate) fn write_atomic(
        &self,
        inode: u64,
        generation: Option<u64>,
        offset: u64,
        input: &[u8],
        stage: bool,
    ) -> Result<usize> {
        let writer = self.adapters.atomic_writer.as_ref().ok_or(Error::Invalid)?;
        if input.len() > MAX_IO {
            return Err(Error::Invalid);
        }
        let end = offset
            .checked_add(input.len() as u64)
            .ok_or(Error::Invalid)?;
        let _recovery = self.locks.recovery.read().map_err(|_| Error::Resource)?;
        let _inode = self.locks.inodes[inode as usize % 64]
            .write()
            .map_err(|_| Error::Resource)?;
        self.finish_truncate(inode)?;
        let node = if stage {
            self.raw_node(inode)?
        } else {
            self.node(inode)?
        };
        crate::data::write::check_write_target(&node.attrs, generation)?;
        if input.is_empty() {
            return Ok(0);
        }
        let single_number = [offset / BLOCK_BYTES as u64];
        let single_hash;
        let (numbers, hashes, plan) =
            if input.len() == BLOCK_BYTES && offset.is_multiple_of(BLOCK_BYTES as u64) {
                // Normal NFS WRITE: borrow one full block and keep its independently computed
                // expected receipt identity on the stack, without four one-element Vecs.
                single_hash = [model::ChunkId::from_bytes(input)];
                (
                    Cow::Borrowed(single_number.as_slice()),
                    Cow::Borrowed(single_hash.as_slice()),
                    writer.encode(self.dataset, &[input])?,
                )
            } else {
                let encoded =
                    self.encode_multi_block_write(writer.as_ref(), inode, offset, end, input)?;
                (
                    Cow::Owned(encoded.numbers),
                    Cow::Owned(encoded.hashes),
                    encoded.plan,
                )
            };
        self.commit_atomic_write(
            AtomicCommitTarget {
                inode,
                generation,
                offset,
                end,
                input_len: input.len(),
                stage,
            },
            &numbers,
            &hashes,
            plan.as_ref(),
        )?;
        Ok(input.len())
    }

    fn encode_multi_block_write(
        &self,
        writer: &dyn AtomicBlockWriter,
        inode: u64,
        offset: u64,
        end: u64,
        input: &[u8],
    ) -> Result<MultiBlockEncoding> {
        let count = ((offset % BLOCK_BYTES as u64) as usize + input.len()).div_ceil(BLOCK_BYTES);
        let store = self.database.raw_store();
        let partial = (usize::from(!offset.is_multiple_of(BLOCK_BYTES as u64))
            + usize::from(!end.is_multiple_of(BLOCK_BYTES as u64)))
        .min(count);
        let _memory = if partial == 0 {
            None
        } else {
            Some(store.reserve_memory(partial * BLOCK_BYTES)?)
        };
        let mut blocks = Vec::with_capacity(count);
        let mut numbers = Vec::with_capacity(count);
        let mut hashes = Vec::with_capacity(count);
        let mut consumed = 0;
        while consumed < input.len() {
            let position = offset + consumed as u64;
            let number = position / BLOCK_BYTES as u64;
            let within = (position % BLOCK_BYTES as u64) as usize;
            let n = (BLOCK_BYTES - within).min(input.len() - consumed);
            let block = if within == 0 && n == BLOCK_BYTES {
                WriteBlock::Input(&input[consumed..consumed + n])
            } else {
                let mut block = Box::new([0u8; BLOCK_BYTES]);
                self.load_block(inode, number, &mut block)?;
                block[within..within + n].copy_from_slice(&input[consumed..consumed + n]);
                WriteBlock::Partial(block)
            };
            hashes.push(model::ChunkId::from_bytes(block.as_ref()));
            numbers.push(number);
            blocks.push(block);
            consumed += n;
        }
        let views: Vec<&[u8]> = blocks.iter().map(AsRef::as_ref).collect();
        let plan = writer.encode(self.dataset, &views)?;
        Ok(MultiBlockEncoding {
            numbers,
            hashes,
            plan,
        })
    }

    fn commit_atomic_write(
        &self,
        target: AtomicCommitTarget,
        numbers: &[u64],
        hashes: &[model::ChunkId],
        plan: &dyn AtomicBlockPlan,
    ) -> Result<()> {
        use model::io::{self as io_class, Class, trace};
        let ready = (trace::joint_cow_probe_enabled()
            && io_class::current() == Class::Nfs
            && !target.stage
            && target.input_len == BLOCK_BYTES
            && target.offset.is_multiple_of(BLOCK_BYTES as u64))
        .then(trace::monotonic_ns);
        let transaction = self.begin_native_write()?;
        let writer_ns = ready.map(|_| trace::monotonic_ns());
        let receipts = plan.publish(&transaction)?;
        verify_atomic_receipts(self.dataset, numbers.len(), hashes, &receipts)?;
        let (old_size, new_size, live_file) = apply_atomic_blocks(
            &transaction,
            target.inode,
            target.generation,
            target.end,
            numbers,
            &receipts,
        )?;
        if !target.stage && live_file && new_size != old_size {
            self.stage_dataset_bytes_delta(
                &transaction,
                contracts::ops::signed_usage_delta(new_size, old_size),
            )?;
        }
        let budget = ready.and_then(|_| {
            transaction
                .native_commit_budget()
                .ok()
                .map(|(cost, limit)| (cost.operations, cost.bytes, limit.operations, limit.bytes))
        });
        let commit_ns = ready.map(|_| trace::monotonic_ns());
        let result = transaction.commit();
        emit_nfs_cow_probe(ready, writer_ns, commit_ns, budget, result.is_ok());
        result.map_err(uncertain)
    }
}

struct MultiBlockEncoding {
    numbers: Vec<u64>,
    hashes: Vec<model::ChunkId>,
    plan: Box<dyn AtomicBlockPlan>,
}

struct AtomicCommitTarget {
    inode: u64,
    generation: Option<u64>,
    offset: u64,
    end: u64,
    input_len: usize,
    stage: bool,
}

fn verify_atomic_receipts(
    dataset: model::DatasetId,
    expected_len: usize,
    hashes: &[model::ChunkId],
    receipts: &[PreparedReceipt],
) -> Result<()> {
    if receipts.len() != expected_len {
        return Err(corrupt("atomic writer returned an incomplete block plan"));
    }
    for (index, receipt) in receipts.iter().enumerate() {
        if receipt.dataset_id != dataset
            || receipt.logical_bytes != BLOCK_BYTES as u64
            || receipt.content_hash != hashes[index]
            || receipts[..index]
                .iter()
                .any(|old| old.operation_id == receipt.operation_id)
        {
            return Err(corrupt("atomic writer returned mismatched blocks"));
        }
    }
    Ok(())
}

fn apply_atomic_blocks(
    transaction: &volume::kv::WriteTransaction<'_>,
    inode: u64,
    generation: Option<u64>,
    end: u64,
    numbers: &[u64],
    receipts: &[PreparedReceipt],
) -> Result<(u64, u64, bool)> {
    {
        let mut table = transaction.open_table(BLOCKS).map_err(backend)?;
        for (number, receipt) in numbers.iter().zip(receipts) {
            table
                .insert(
                    block_key(inode, *number).as_slice(),
                    encode_receipt(receipt).as_slice(),
                )
                .map_err(backend)?;
        }
    }
    let mut node = node_in(transaction, inode)?;
    crate::data::write::check_write_target(&node.attrs, generation)?;
    let old_size = node.attrs.size;
    node.attrs.size = node.attrs.size.max(end);
    node.touch(true)?;
    save_node(transaction, &node)?;
    let live_file = crate::trees::visible_file_in(transaction, &node)?;
    Ok((old_size, node.attrs.size, live_file))
}

fn emit_nfs_cow_probe(
    ready: Option<u64>,
    writer_ns: Option<u64>,
    commit_ns: Option<u64>,
    budget: Option<(usize, usize, usize, usize)>,
    ok: bool,
) {
    use model::io::trace;
    if let (
        Some(ready),
        Some(writer),
        Some(commit),
        Some((operations, bytes, max_operations, max_bytes)),
    ) = (ready, writer_ns, commit_ns, budget)
    {
        let done = trace::monotonic_ns();
        let trace_id = if trace::enabled() {
            trace::current().map_or(0, |trace| trace.id())
        } else {
            0
        };
        model::log::info(
            "nfs_cow_probe",
            "commit",
            &[
                model::log::Field::u64("pid", u64::from(std::process::id())),
                model::log::Field::u64("ready_ns", ready),
                model::log::Field::u64("writer_ns", writer),
                model::log::Field::u64("commit_ns", commit),
                model::log::Field::u64("done_ns", done),
                model::log::Field::usize("operations", operations),
                model::log::Field::usize("bytes", bytes),
                model::log::Field::usize("max_operations", max_operations),
                model::log::Field::usize("max_bytes", max_bytes),
                model::log::Field::u64("ok", u64::from(ok)),
                model::log::Field::u64("trace_id", trace_id),
            ],
        );
    }
}
