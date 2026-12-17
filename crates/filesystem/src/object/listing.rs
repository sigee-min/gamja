use super::metadata::metadata_at;
use crate::{ApprovedView, FileSystem, directory::decode_named_entry, format::*, model::*};
use ::model::ChunkId;
use contracts::files::{DirEntry, FileAttributes, FileKind};
use contracts::{BlobPort, NamespacePort};
use std::ops::Bound;

/// Directory names and object metadata selected from one native root.
pub struct NativeListing<'a, M, B> {
    files: &'a FileSystem<M, B>,
    transaction: volume::kv::ReadTransaction,
    entries: volume::kv::ReadOnlyTable<&'static [u8], &'static [u8]>,
    pending: Option<ApprovedView>,
}

/// An inode selected from a listing view. Its metadata uses that same root.
pub struct NativeListingNode<'a> {
    node: Node,
    transaction: &'a volume::kv::ReadTransaction,
}

impl NativeListingNode<'_> {
    pub fn kind(&self) -> FileKind {
        self.node.attrs.kind
    }

    pub fn subdir_count(&self) -> u64 {
        if self.node.attrs.kind == FileKind::Directory {
            u64::from(self.node.attrs.nlink.saturating_sub(2))
        } else {
            0
        }
    }

    pub fn metadata(self) -> Result<(FileAttributes, Option<ChunkId>, Vec<u8>)> {
        if self.node.attrs.kind != FileKind::File {
            return Err(Error::NotFound);
        }
        let (hash, metadata) = metadata_at(self.transaction, &self.node)?;
        Ok((self.node.attrs, hash, metadata))
    }
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn native_listing(&self) -> Result<Option<NativeListing<'_, M, B>>> {
        self.require_approval_healthy()?;
        if self.adapters.native_reads.is_none() {
            return Ok(None);
        }
        let (transaction, pending) = self.read_transaction_for_dataset()?;
        if self.node_at(&transaction, self.root())?.attrs.kind != FileKind::Directory {
            return Err(Error::NotDirectory);
        }
        let entries = transaction.open_table(ENTRIES).map_err(backend)?;
        Ok(Some(NativeListing {
            files: self,
            transaction,
            entries,
            pending,
        }))
    }
}

impl<M: NamespacePort, B: BlobPort> NativeListing<'_, M, B> {
    pub fn next_entry(&self, parent: u64, name: &str, exclusive: bool) -> Result<Option<DirEntry>> {
        if name.len() > 255 {
            return Err(Error::Invalid);
        }
        let mut key = [0; 263];
        key[..8].copy_from_slice(&parent.to_be_bytes());
        key[8..8 + name.len()].copy_from_slice(name.as_bytes());
        let lower = &key[..8 + name.len()];
        let bound = if exclusive {
            Bound::Excluded(lower)
        } else {
            Bound::Included(lower)
        };
        let mut rows = self
            .entries
            .range::<&[u8]>((bound, Bound::Unbounded))
            .map_err(backend)?;
        let Some((key, value)) = rows.next().transpose().map_err(backend)? else {
            return Ok(None);
        };
        if !key.value().starts_with(&parent.to_be_bytes()) {
            return Ok(None);
        }
        decode_named_entry(key.value(), value.value()).map(Some)
    }

    pub fn probe_entry(&self, parent: u64, name: &str) -> Result<Option<DirEntry>> {
        let key = name_key(parent, name)?;
        self.entries
            .get(key.as_slice())
            .map_err(backend)?
            .map(|value| decode_named_entry(&key, value.value()))
            .transpose()
    }

    pub fn node(&self, inode: u64) -> Result<NativeListingNode<'_>> {
        Ok(NativeListingNode {
            node: self.files.projected_node_ref_at(
                &self.transaction,
                inode,
                self.pending.as_ref(),
            )?,
            transaction: &self.transaction,
        })
    }
}
