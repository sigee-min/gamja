use crate::{FileSystem, directory::common::save_node, format::*, model::*};
use ::model::{ChunkId, ObjectMutation, validate_meta};
use contracts::files::{EntryCondition, FileAttributes, FileKind, FileTime};
use contracts::{BlobPort, NamespacePort};
use std::{
    io::Read,
    sync::atomic::{AtomicUsize, Ordering},
};

pub(crate) const MAX_ACTIVE_STAGES: usize = 64;

pub(super) enum StagedContent {
    Empty,
    SingleIntent {
        intent: [u8; 24],
        receipt: ::model::PreparedReceipt,
        stored_bytes: u64,
    },
    MultiBlock {
        inode: u64,
        hash: ChunkId,
        stored_bytes: u64,
    },
}

impl StagedContent {
    pub(super) fn stored_bytes(&self) -> u64 {
        match self {
            Self::Empty => 0,
            Self::SingleIntent { stored_bytes, .. } | Self::MultiBlock { stored_bytes, .. } => {
                *stored_bytes
            }
        }
    }
}

pub(super) fn new_file_node(
    inode: u64,
    base: Option<::model::PreparedReceipt>,
    now: FileTime,
) -> Node {
    let size = base.as_ref().map_or(0, |receipt| receipt.logical_bytes);
    Node {
        data_change: 1,
        base,
        base_visible: size,
        attrs: FileAttributes {
            inode,
            generation: 1,
            kind: FileKind::File,
            size,
            mode: 0o644,
            uid: 0,
            gid: 0,
            nlink: 0,
            change: 1,
            atime: now,
            mtime: now,
            ctime: now,
            exclusive_verifier: None,
        },
        parent: 1,
        target: String::new(),
    }
}

fn read_full_chunk(input: &mut dyn Read, buf: &mut [u8]) -> Result<usize> {
    let mut length = 0;
    while length < buf.len() {
        match input.read(&mut buf[length..]) {
            Ok(0) => break,
            Ok(n) => length += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(length)
}

struct Permit<'a>(&'a AtomicUsize);
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub(crate) fn is_stage(&self, inode: u64) -> Result<bool> {
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(STAGES).map_err(backend)?;
        Ok(table.get(inode).map_err(backend)?.is_some())
    }

    pub(super) fn allocate_stage_inode(
        &self,
        tx: &volume::kv::WriteTransaction<'_>,
    ) -> Result<u64> {
        let mut system = tx.open_table(SYSTEM).map_err(backend)?;
        let next = system
            .get("next_inode")
            .map_err(backend)?
            .ok_or_else(|| corrupt("missing inode counter"))?
            .value()
            .checked_add(1)
            .ok_or(Error::Resource)?;
        if next > self.lifecycle.inode_limit.load(Ordering::Acquire) {
            return Err(Error::Resource);
        }
        system.insert("next_inode", next).map_err(backend)?;
        Ok(next)
    }

    fn begin_stage(&self) -> Result<u64> {
        let tx = self.begin_write()?;
        Self::admit_intent(&tx)?;
        if tx
            .open_table(STAGES)
            .map_err(backend)?
            .len()
            .map_err(backend)?
            >= 4096
        {
            return Err(Error::Resource);
        }
        let inode = self.allocate_stage_inode(&tx)?;
        let node = new_file_node(inode, None, FileTime::now());
        save_node(&tx, &node)?;
        tx.open_table(STAGES)
            .map_err(backend)?
            .insert(inode, &[1u8][..])
            .map_err(backend)?;
        tx.commit().map_err(uncertain)?;
        Ok(inode)
    }
    fn abandon_stage(&self, inode: u64) -> Result<()> {
        let _inode = self.locks.inodes[inode as usize % 64]
            .write()
            .map_err(|_| Error::Resource)?;
        let tx = self.begin_write()?;
        let removed = tx
            .open_table(STAGES)
            .map_err(backend)?
            .remove(inode)
            .map_err(backend)?
            .is_some();
        tx.commit().map_err(uncertain)?;
        if removed {
            self.reclaim_unlinked_inner(inode, true)?;
        }
        Ok(())
    }
    pub(crate) fn recover_stages(&self) -> Result<()> {
        loop {
            let stages = {
                let tx = self.database.begin_read().map_err(backend)?;
                let table = tx.open_table(STAGES).map_err(backend)?;
                let mut ids = Vec::new();
                for row in table.iter().map_err(backend)?.take(128) {
                    let (k, _) = row.map_err(backend)?;
                    ids.push(k.value());
                }
                ids
            };
            if stages.is_empty() {
                break;
            }
            for inode in stages {
                self.abandon_stage(inode)?;
            }
        }
        Ok(())
    }

    /// Publish `input` at `parent/name`, reporting whether it created or replaced the entry.
    /// Files protocol callers do not need the stored payload total.
    pub fn replace_object(
        &self,
        parent: u64,
        name: &str,
        input: &mut dyn Read,
        condition: EntryCondition,
        metadata: &[u8],
    ) -> Result<(FileAttributes, ChunkId, ObjectMutation)> {
        self.replace_object_with_size(parent, name, input, condition, metadata)
            .map(|(attrs, hash, mutation, _)| (attrs, hash, mutation))
    }
    pub fn replace_object_with_size(
        &self,
        parent: u64,
        name: &str,
        input: &mut dyn Read,
        condition: EntryCondition,
        metadata: &[u8],
    ) -> Result<(FileAttributes, ChunkId, ObjectMutation, u64)> {
        match self.replace_staged(parent, name, input, condition, metadata, (None, None))? {
            super::StageOutcome::New(attributes, hash, mutation, stored_bytes) => {
                Ok((attributes, hash, mutation, stored_bytes))
            }
            super::StageOutcome::Replay(_) | super::StageOutcome::Published { .. } => {
                Err(corrupt("unexpected ordinary publication replay"))
            }
        }
    }
    pub fn replace_object_properties(
        &self,
        parent: u64,
        name: &str,
        input: &mut dyn Read,
        condition: EntryCondition,
        metadata: &[u8],
        properties: &[contracts::FileProperty],
    ) -> Result<(FileAttributes, ChunkId)> {
        crate::properties::encode(properties)?;
        match self.replace_staged(
            parent,
            name,
            input,
            condition,
            metadata,
            (None, Some(properties)),
        )? {
            super::StageOutcome::New(a, h, _, _) => Ok((a, h)),
            _ => Err(corrupt("unexpected property publication replay")),
        }
    }
    pub fn replace_object_once(
        &self,
        parent: u64,
        name: &str,
        input: &mut dyn Read,
        condition: EntryCondition,
        request: &::model::PublicationRequest,
    ) -> Result<::model::PutOutcome> {
        if let Some(object) = self.reserve_object_publication(request)? {
            return Ok(::model::PutOutcome::Replayed {
                info: object.replayed(),
            });
        }
        match self.replace_staged(
            parent,
            name,
            input,
            condition,
            &request.application_metadata,
            (Some(request), None),
        )? {
            super::StageOutcome::New(..) => Err(corrupt("publication ledger result missing")),
            super::StageOutcome::Replay(info) => Ok(::model::PutOutcome::Replayed { info }),
            super::StageOutcome::Published { info, stored_bytes } => {
                Ok(::model::PutOutcome::Committed { info, stored_bytes })
            }
        }
    }
    fn replace_staged(
        &self,
        parent: u64,
        name: &str,
        input: &mut dyn Read,
        condition: EntryCondition,
        metadata: &[u8],
        extra: (
            Option<&::model::PublicationRequest>,
            Option<&[contracts::FileProperty]>,
        ),
    ) -> Result<super::StageOutcome> {
        let (publication, properties) = extra;
        validate_meta(metadata)?;
        name_key(parent, name)?;
        self.require_approval_healthy()?;
        self.lifecycle
            .stages_active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                if n < MAX_ACTIVE_STAGES {
                    Some(n + 1)
                } else {
                    None
                }
            })
            .map_err(|_| Error::Resource)?;
        let _permit = Permit(&self.lifecycle.stages_active);
        let staged = self.stage_stream_content(input)?;
        match self.publish_stage(
            &staged,
            (parent, name),
            condition,
            metadata,
            (publication, properties),
        ) {
            Ok(outcome) => {
                match &outcome {
                    super::StageOutcome::Replay(_) => {
                        if let Ok(_recovery) = self.locks.recovery.read() {
                            self.cleanup_staged(&staged);
                        }
                    }
                    super::StageOutcome::New(..) | super::StageOutcome::Published { .. } => {
                        if let StagedContent::SingleIntent { receipt, .. } = &staged {
                            let _ = self.finalize(receipt);
                        }
                    }
                }
                Ok(outcome)
            }
            Err(error @ Error::Storage(::model::Error::OutcomeUnknown(_))) => Err(error),
            Err(error) => {
                if let Ok(_recovery) = self.locks.recovery.read() {
                    self.cleanup_staged(&staged);
                }
                Err(error)
            }
        }
    }

    fn cleanup_staged(&self, staged: &StagedContent) {
        match staged {
            StagedContent::Empty => {}
            StagedContent::SingleIntent { intent, .. } => {
                let _ = self.abort_intent(intent);
            }
            StagedContent::MultiBlock { inode, .. } => {
                let _ = self.abandon_stage(*inode);
            }
        }
    }

    fn stage_stream_content(&self, input: &mut dyn Read) -> Result<StagedContent> {
        let _recovery = self.locks.recovery.read().map_err(|_| Error::Resource)?;
        if let Some(writer) = &self.adapters.atomic_writer {
            self.stage_via_atomic_writer(writer.as_ref(), input)
        } else {
            self.stage_via_blocks(input)
        }
    }

    fn stage_via_atomic_writer(
        &self,
        writer: &dyn crate::AtomicBlockWriter,
        input: &mut dyn Read,
    ) -> Result<StagedContent> {
        let (operation, intent) = self.prepare_stage_intent()?;
        let prepared = match writer.prepare_stream(self.dataset, operation, input) {
            Ok(receipt) => receipt,
            Err(error) => {
                let _ = self.abort_intent(&intent);
                return Err(error);
            }
        };
        let receipt = prepared.receipt;
        if receipt.dataset_id != self.dataset || receipt.operation_id != operation {
            let _ = self.abort_intent(&intent);
            return Err(corrupt("Blob returned a mismatched base extent"));
        }
        Ok(StagedContent::SingleIntent {
            intent,
            receipt,
            stored_bytes: prepared.stored_bytes,
        })
    }

    fn prepare_stage_intent(&self) -> Result<(::model::OperationId, [u8; 24])> {
        let operation = self.allocator.allocate_operation(self.dataset)?;
        let intent = operation_key(self.dataset, operation);
        let tx = self.begin_write()?;
        Self::admit_intent(&tx)?;
        if tx
            .open_table(STAGES)
            .map_err(backend)?
            .len()
            .map_err(backend)?
            >= 4096
        {
            return Err(Error::Resource);
        }
        tx.open_table(PREPARING)
            .map_err(backend)?
            .insert(intent.as_slice(), block_key(0, u64::MAX).as_slice())
            .map_err(backend)?;
        tx.commit().map_err(uncertain)?;
        Ok((operation, intent))
    }

    fn stage_single_block(&self, bytes: &[u8]) -> Result<StagedContent> {
        let expected_hash = ChunkId::from_bytes(bytes);
        let (operation, intent) = self.prepare_stage_intent()?;
        let prepared = match self.blob.prepare_with_size(
            self.dataset,
            operation,
            &mut std::io::Cursor::new(bytes),
        ) {
            Ok(receipt) => receipt,
            Err(error) => {
                let _ = self.abort_intent(&intent);
                return Err(error.into());
            }
        };
        let receipt = prepared.receipt;
        if receipt.dataset_id != self.dataset
            || receipt.operation_id != operation
            || receipt.logical_bytes != bytes.len() as u64
            || receipt.content_hash != expected_hash
        {
            let _ = self.abort_intent(&intent);
            return Err(corrupt("Blob prepared a mismatched filesystem block"));
        }
        Ok(StagedContent::SingleIntent {
            intent,
            receipt,
            stored_bytes: prepared.stored_bytes,
        })
    }

    fn stage_via_blocks(&self, input: &mut dyn Read) -> Result<StagedContent> {
        let mut buffer = [0u8; BLOCK_BYTES];
        let first_len = read_full_chunk(input, &mut buffer)?;
        if first_len == 0 {
            return Ok(StagedContent::Empty);
        }
        let mut next_byte = [0u8; 1];
        let has_more = first_len == BLOCK_BYTES && read_full_chunk(input, &mut next_byte)? > 0;
        if !has_more {
            return self.stage_single_block(&buffer[..first_len]);
        }

        let inode = self.begin_stage()?;
        let mut hash = blake3::Hasher::new();
        let mut offset = 0u64;
        let mut stored_bytes = 0u64;
        let staged = (|| -> Result<()> {
            stored_bytes += self.write_stage_block(inode, offset, &buffer[..first_len])?;
            hash.update(&buffer[..first_len]);
            offset = first_len as u64;

            buffer[0] = next_byte[0];
            let rest = read_full_chunk(input, &mut buffer[1..])?;
            let second_len = 1 + rest;
            stored_bytes += self.write_stage_block(inode, offset, &buffer[..second_len])?;
            hash.update(&buffer[..second_len]);
            offset = offset
                .checked_add(second_len as u64)
                .ok_or(Error::Invalid)?;

            loop {
                let length = read_full_chunk(input, &mut buffer)?;
                if length == 0 {
                    break;
                }
                stored_bytes += self.write_stage_block(inode, offset, &buffer[..length])?;
                hash.update(&buffer[..length]);
                offset = offset.checked_add(length as u64).ok_or(Error::Invalid)?;
            }
            Ok(())
        })();
        if let Err(error) = staged {
            let _ = self.abandon_stage(inode);
            return Err(error);
        }
        Ok(StagedContent::MultiBlock {
            inode,
            hash: ChunkId(*hash.finalize().as_bytes()),
            stored_bytes,
        })
    }
}
