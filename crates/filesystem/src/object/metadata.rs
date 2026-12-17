use contracts::{BlobPort, NamespacePort};

use crate::{FileSystem, format::*, model::*};
use ::model::ChunkId;

pub(crate) fn encode_metadata(change: u64, hash: ChunkId, metadata: &[u8]) -> Result<Vec<u8>> {
    let meta_len = u32::try_from(metadata.len()).map_err(|_| Error::Invalid)?;
    let mut bytes = Vec::with_capacity(44 + metadata.len());
    bytes.extend(change.to_be_bytes());
    bytes.extend(hash.0);
    bytes.extend(meta_len.to_be_bytes());
    bytes.extend(metadata);
    Ok(bytes)
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> Result<(Option<ChunkId>, Vec<u8>)> {
        let _inode = self.locks.inodes[inode as usize % 64]
            .write()
            .map_err(|_| Error::Resource)?;
        let (tx, pending) = self.read_transaction_for_inode(inode)?;
        let (node, _) = self.projected_node_at(&tx, inode, pending)?;
        node.check_version(generation, change)?;
        metadata_at(&tx, &node)
    }
}

pub(super) fn metadata_at(
    tx: &volume::kv::ReadTransaction,
    node: &Node,
) -> Result<(Option<ChunkId>, Vec<u8>)> {
    let table = tx.open_table(OBJECT_META).map_err(backend)?;
    let Some(value) = table.get(node.attrs.inode).map_err(backend)? else {
        return Ok((None, Vec::new()));
    };
    let b = value.value();
    if b.len() < 44 || b.len() > 44 + ::model::MAX_META_BYTES {
        return Err(corrupt("invalid object application metadata"));
    }
    let mut cursor = ::model::binary::ByteCursor::new(b);
    let stored = cursor.read_u64_be()?;
    if stored != node.data_change {
        return Ok((None, Vec::new()));
    }
    let hash = ChunkId(cursor.read_bytes()?);
    let len = cursor.read_u32_be()? as usize;
    if len != cursor.len() {
        return Err(corrupt("invalid application metadata length"));
    }
    Ok((Some(hash), cursor.remaining().to_vec()))
}
