use super::{batch::MAX_BATCH_BLOCKS, *};
use contracts::files::{FileAttributes, FileKind, WriteGroupError};
use contracts::storage::Transaction as _;

#[derive(Clone, Copy, Default)]
struct Target {
    inode: u64,
    generation: u64,
    offset: u64,
}

/// Memory-only one-shot preparation. Its native participant owns a Snapshot pin and payload
/// leases. Drop publishes nothing; retaining it may block drain, exactly like retaining a Snapshot.
pub struct PreparedBatch {
    dataset: model::DatasetId,
    export: [u8; 16],
    store: [u8; 16],
    targets: [Target; MAX_BATCH_BLOCKS],
    hashes: [model::ChunkId; MAX_BATCH_BLOCKS],
    counts: Vec<usize>,
    plan: Box<dyn AtomicBlockPlan>,
}

/// The single filesystem-error -> write-group classification authority: an unclassified
/// filesystem error is conservatively [`WriteGroupError::Failed`] (publication may have reached
/// stable storage). Inode-specific rejections are built explicitly before the block plan publishes.
impl From<Error> for WriteGroupError<Error> {
    fn from(error: Error) -> Self {
        Self::Failed { error }
    }
}
impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn prepare_batch(
        &self,
        inode: u64,
        writes: &[(u64, &[u8])],
    ) -> Result<Option<PreparedBatch>> {
        let mut group = [(0, 0, &[][..]); MAX_BATCH_BLOCKS];
        let Some(entries) = group.get_mut(..writes.len()) else {
            return Ok(None);
        };
        for (entry, &(offset, bytes)) in entries.iter_mut().zip(writes) {
            *entry = (inode, offset, bytes);
        }
        self.prepare_write_group(entries)
    }

    /// Prepare full, nonoverlapping blocks under this filesystem's single Dataset authority.
    /// No inode, recovery, or writer guard crosses encoding.
    pub fn prepare_write_group(
        &self,
        writes: &[(u64, u64, &[u8])],
    ) -> Result<Option<PreparedBatch>> {
        if writes.len() < 2
            || !self
                .max_atomic_write_blocks()
                .is_some_and(|n| writes.len() <= n)
        {
            return Ok(None);
        }
        for (index, &(inode, offset, bytes)) in writes.iter().enumerate() {
            if bytes.len() != BLOCK_BYTES
                || !offset.is_multiple_of(BLOCK_BYTES as u64)
                || offset.checked_add(BLOCK_BYTES as u64).is_none()
                || writes[..index]
                    .iter()
                    .any(|old| old.0 == inode && old.1 == offset)
            {
                return Ok(None);
            }
        }
        let mut targets = [Target::default(); MAX_BATCH_BLOCKS];
        let mut hashes = [model::ChunkId([0; 32]); MAX_BATCH_BLOCKS];
        let mut views = [&[][..]; MAX_BATCH_BLOCKS];
        for (index, &(inode, offset, bytes)) in writes.iter().enumerate() {
            let generation = match targets[..index].iter().find(|target| target.inode == inode) {
                Some(target) => target.generation,
                None => {
                    let node = self.node(inode)?;
                    match node.attrs.kind {
                        FileKind::File => node.attrs.generation,
                        FileKind::Directory => return Err(Error::IsDirectory),
                        _ => return Err(Error::Invalid),
                    }
                }
            };
            targets[index] = Target {
                inode,
                generation,
                offset,
            };
            views[index] = bytes;
        }
        let mut counts = Vec::new();
        counts
            .try_reserve_exact(writes.len())
            .map_err(|_| Error::Resource)?;
        counts.resize(writes.len(), BLOCK_BYTES);
        let Some(plan) = self
            .adapters
            .atomic_writer
            .as_ref()
            .ok_or(Error::Invalid)?
            .prepare_encode(self.dataset, &views[..writes.len()])?
        else {
            return Ok(None);
        };
        for (index, &(_, _, bytes)) in writes.iter().enumerate() {
            hashes[index] = model::ChunkId::from_bytes(bytes);
        }
        Ok(Some(PreparedBatch {
            dataset: self.dataset,
            export: self.export_id()?,
            store: self.database.raw_store().id(),
            targets,
            hashes,
            counts,
            plan,
        }))
    }

    pub fn publish_prepared(&self, prepared: PreparedBatch) -> Result<Vec<usize>> {
        self.publish_prepared_checked(prepared, |_| Ok(()))
    }

    pub fn publish_prepared_checked(
        &self,
        prepared: PreparedBatch,
        mut check: impl FnMut(&FileAttributes) -> Result<()>,
    ) -> Result<Vec<usize>> {
        self.publish_prepared_group_checked(prepared, |_, attrs| check(attrs))
            .map_err(WriteGroupError::into_error)
    }

    /// The callback runs for each distinct inode before publishing any payload. It must be
    /// pure: never acquire protocol/state locks or perform I/O.
    pub fn publish_prepared_group_checked(
        &self,
        mut prepared: PreparedBatch,
        mut check: impl FnMut(u64, &FileAttributes) -> Result<()>,
    ) -> std::result::Result<Vec<usize>, WriteGroupError<Error>> {
        if prepared.dataset != self.dataset
            || prepared.export != self.export_id()?
            || self.database.raw_store().id() != prepared.store
        {
            return Err(Error::Invalid.into());
        }
        let count = prepared.counts.len();
        if count == 0 || count > MAX_BATCH_BLOCKS {
            return Err(Error::Invalid.into());
        }
        let first_inode = prepared.targets[0].inode;
        let scope = if prepared.targets[..count]
            .iter()
            .all(|target| target.inode == first_inode)
        {
            crate::CowBarrierScope::Inode(first_inode)
        } else {
            crate::CowBarrierScope::Dataset
        };
        self.with_cow_barrier(scope, || {
            Ok(
                (|| -> std::result::Result<Vec<usize>, WriteGroupError<Error>> {
                    prepared.plan.refresh()?;
                    let _recovery = self.locks.recovery.read().map_err(|_| Error::Resource)?;
                    let targets = &prepared.targets[..count];
                    let mut stripes = targets
                        .iter()
                        .fold(0u64, |mask, t| mask | 1 << (t.inode % 64));
                    let mut guards = [const { None }; MAX_BATCH_BLOCKS];
                    for guard in &mut guards {
                        if stripes == 0 {
                            break;
                        }
                        *guard = Some(
                            self.locks.inodes[stripes.trailing_zeros() as usize]
                                .write()
                                .map_err(|_| Error::Resource)?,
                        );
                        stripes &= stripes - 1;
                    }
                    let first_targets = || {
                        targets.iter().enumerate().filter_map(|(i, t)| {
                            (!targets[..i].iter().any(|old| old.inode == t.inode)).then_some(t)
                        })
                    };
                    for t in first_targets() {
                        self.finish_truncate(t.inode)?;
                    }
                    let transaction = self.begin_write()?;
                    {
                        let stages = transaction.open_table(STAGES).map_err(backend)?;
                        for t in first_targets() {
                            let reject = |error| WriteGroupError::rejected(t.inode, error);
                            let node = super::super::mutation_node(&transaction, t.inode).map_err(
                                |error| match error {
                                    Error::NotFound | Error::Stale => reject(Error::Stale),
                                    error => error.into(),
                                },
                            )?;
                            if node.attrs.generation != t.generation
                                || stages.get(t.inode).map_err(backend)?.is_some()
                                || crate::trees::private_in(&transaction, &node)?
                            {
                                return Err(reject(Error::Stale));
                            }
                            if node.attrs.kind != FileKind::File {
                                return Err(reject(Error::Invalid));
                            }
                            check(t.inode, &node.attrs).map_err(reject)?;
                        }
                    }
                    self.install_atomic_blocks(
                        &transaction,
                        prepared.plan.as_ref(),
                        targets.iter().map(|target| (target.inode, target.offset)),
                        &prepared.hashes[..count],
                    )?;
                    let mut total_growth = 0u64;
                    for t in first_targets() {
                        // Rebase on authoritative attributes and change only the explicit full blocks.
                        let mut node = crate::directory::node_in(&transaction, t.inode)?;
                        let old_size = node.attrs.size;
                        for write in targets.iter().filter(|write| write.inode == t.inode) {
                            node.attrs.size =
                                node.attrs.size.max(write.offset + BLOCK_BYTES as u64);
                            node.touch(true)?;
                        }
                        if crate::trees::visible_file_in(&transaction, &node)? {
                            total_growth = total_growth
                                .checked_add(node.attrs.size - old_size)
                                .ok_or(Error::Resource)?;
                        }
                        save_node(&transaction, &node)?;
                    }
                    if total_growth > 0 {
                        transaction
                            .replace_usage(self.dataset, 0, total_growth)
                            .map_err(backend)?;
                    }
                    transaction.commit().map_err(uncertain)?;
                    Ok(prepared.counts)
                })(),
            )
        })?
    }
}
