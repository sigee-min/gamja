use super::metadata::encode_metadata;
use super::stage::{StagedContent, new_file_node};
use crate::{FileSystem, directory::common::*, format::*, model::*};
use ::model::{ChunkId, ObjectMutation};
use contracts::files::{EntryCondition, FileKind, FileTime};
use contracts::{BlobPort, NamespacePort};

pub(crate) fn check_condition(condition: EntryCondition, current: Option<&Node>) -> Result<()> {
    match condition {
        EntryCondition::Any => Ok(()),
        EntryCondition::Missing => {
            if current.is_none() {
                Ok(())
            } else {
                Err(Error::Conflict)
            }
        }
        EntryCondition::Version {
            inode,
            generation,
            change,
        } => {
            if current.is_some_and(|n| {
                n.attrs.inode == inode
                    && n.attrs.generation == generation
                    && n.attrs.change == change
            }) {
                Ok(())
            } else {
                Err(Error::Conflict)
            }
        }
    }
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    fn materialize_staged(
        &self,
        tx: &volume::kv::WriteTransaction<'_>,
        staged: &StagedContent,
    ) -> Result<(Node, ChunkId)> {
        match staged {
            StagedContent::Empty => {
                let inode = self.allocate_stage_inode(tx)?;
                Ok((
                    new_file_node(inode, None, FileTime::now()),
                    ChunkId::from_bytes(&[]),
                ))
            }
            StagedContent::SingleIntent {
                intent, receipt, ..
            } => {
                if tx
                    .open_table(PREPARING)
                    .map_err(backend)?
                    .remove(intent.as_slice())
                    .map_err(backend)?
                    .is_none()
                {
                    return Err(corrupt("missing staged preparation intent"));
                }
                tx.open_table(DECISIONS)
                    .map_err(backend)?
                    .insert(intent.as_slice(), encode_receipt(receipt).as_slice())
                    .map_err(backend)?;
                let inode = self.allocate_stage_inode(tx)?;
                Ok((
                    new_file_node(inode, Some(receipt.clone()), FileTime::now()),
                    receipt.content_hash,
                ))
            }
            StagedContent::MultiBlock { inode, hash, .. } => {
                tx.open_table(STAGES)
                    .map_err(backend)?
                    .remove(*inode)
                    .map_err(backend)?;
                Ok((node_in(tx, *inode)?, *hash))
            }
        }
    }

    pub(super) fn publish_stage(
        &self,
        staged: &StagedContent,
        target: (u64, &str),
        condition: EntryCondition,
        metadata: &[u8],
        extra: (
            Option<&::model::PublicationRequest>,
            Option<&[contracts::FileProperty]>,
        ),
    ) -> Result<super::StageOutcome> {
        let (publication, properties) = extra;
        let (parent, name) = target;
        self.with_cow_barrier(crate::CowBarrierScope::Dataset, || {
            let _recovery = self.locks.recovery.read().map_err(|_| Error::Resource)?;
            let (old_id, result) = {
                let _dir = self.locks.lock_directory_exclusive(parent)?;
                let tx = self.begin_write()?;
                if let Some(request) = publication
                    && let Some(object) = super::ledger::lookup_in(&tx, request)?
                {
                    return Ok(super::StageOutcome::Replay(object.replayed()));
                }
                if let StagedContent::MultiBlock { inode, .. } = staged
                    && tx
                        .open_table(STAGES)
                        .map_err(backend)?
                        .get(*inode)
                        .map_err(backend)?
                        .is_none()
                {
                    return Err(Error::Stale);
                }
                let mut parent_node = directory(&tx, parent)?;
                let existing = entry(&tx, parent, name)?
                    .map(|(id, cookie)| node_in(&tx, id).map(|node| (id, cookie, node)))
                    .transpose()?;
                check_condition(condition, existing.as_ref().map(|(_, _, n)| n))?;
                if existing
                    .as_ref()
                    .is_some_and(|(_, _, n)| n.attrs.kind != FileKind::File)
                {
                    return Err(Error::IsDirectory);
                }
                let ownership = existing
                    .as_ref()
                    .map(|(_, _, n)| (n.attrs.uid, n.attrs.gid, n.attrs.mode));
                let (mut node, hash) = self.materialize_staged(&tx, staged)?;
                let inode = node.attrs.inode;
                if let Some(properties) = properties {
                    let bytes = crate::properties::encode(properties)?;
                    tx.open_table(PROPERTIES)
                        .map_err(backend)?
                        .insert(inode, bytes.as_slice())
                        .map_err(backend)?;
                } else if let Some((old_id, _, _)) = &existing {
                    crate::properties::copy_in(&tx, *old_id, inode)?;
                }
                let old_id = existing.as_ref().map(|(id, _, _)| *id);
                // Decided under the directory lock inside the publishing transaction.
                let mutation = if old_id.is_some() {
                    ObjectMutation::Replaced
                } else {
                    ObjectMutation::Created
                };
                let mut freed_bytes = 0u64;
                if let Some((_, cookie, mut old_node)) = existing {
                    let was_visible = crate::trees::visible_file_in(&tx, &old_node)?;
                    old_node.attrs.nlink = old_node
                        .attrs
                        .nlink
                        .checked_sub(1)
                        .ok_or_else(|| corrupt("link count underflow"))?;
                    erase_entry(&tx, parent, name, cookie)?;
                    if was_visible && !crate::trees::visible_file_in(&tx, &old_node)? {
                        freed_bytes = old_node.attrs.size;
                    }
                    old_node.touch(false)?;
                    save_node(&tx, &old_node)?;
                }
                node.parent = parent;
                node.attrs.nlink = 1;
                let (uid, gid, mode) = ownership.unwrap_or((
                    parent_node.attrs.uid,
                    parent_node.attrs.gid,
                    node.attrs.mode,
                ));
                node.attrs.uid = uid;
                node.attrs.gid = gid;
                node.attrs.mode = mode & 0o777;
                node.touch(false)?;
                save_node(&tx, &node)?;
                add_entry(&tx, parent, name, inode)?;
                parent_node.touch(true)?;
                save_node(&tx, &parent_node)?;
                let finalized_metadata =
                    contracts::object_meta::finalize_metadata(metadata, node.attrs.size, hash)?;
                let meta_bytes = encode_metadata(node.data_change, hash, &finalized_metadata)?;
                tx.open_table(OBJECT_META)
                    .map_err(backend)?
                    .insert(inode, meta_bytes.as_slice())
                    .map_err(backend)?;
                let added_bytes = if crate::trees::visible_file_in(&tx, &node)? {
                    node.attrs.size
                } else {
                    0
                };
                // Private copy stages become visible (and accounted) only at their root swap.
                self.stage_dataset_bytes_delta(
                    &tx,
                    contracts::ops::signed_usage_delta(added_bytes, freed_bytes),
                )?;
                let attributes = node.attrs;
                let result = if let Some(request) = publication {
                    super::StageOutcome::Published {
                        info: super::ledger::commit_in(
                            &tx,
                            self.export_id()?,
                            request,
                            &attributes,
                            hash,
                            &finalized_metadata,
                        )?
                        .with_mutation(mutation),
                        stored_bytes: staged.stored_bytes(),
                    }
                } else {
                    super::StageOutcome::New(attributes, hash, mutation, staged.stored_bytes())
                };
                tx.commit().map_err(uncertain)?;
                (old_id, result)
            };
            if let Some(id) = old_id {
                let _inode = self.locks.inodes[id as usize % 64]
                    .write()
                    .map_err(|_| Error::Resource)?;
                self.reclaim_unlinked(id)?;
            }
            Ok(result)
        })
    }
}
