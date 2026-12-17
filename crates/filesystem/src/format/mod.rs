use crate::model::*;
use ::model::{ChunkId, DatasetId, OperationId, PreparedReceipt};
use contracts::files::{FileAttributes, FileKind, FileTime};
use volume::kv::TableDefinition;

pub(crate) const TREE_OWNERS: TableDefinition<u64, u64> = TableDefinition::new("tree_owners");
pub(crate) const TREE_STAGES: TableDefinition<u64, u64> = TableDefinition::new("tree_stages");
pub(crate) const RETIRED_TREES: TableDefinition<u64, u64> = TableDefinition::new("retired_trees");
pub(crate) const SYSTEM: TableDefinition<&str, u64> = TableDefinition::new("system");
pub(crate) const NODES: TableDefinition<u64, &[u8]> = TableDefinition::new("nodes");
pub(crate) const ENTRIES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("entries");
pub(crate) const COOKIES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("cookies");
pub(crate) const STAGES: TableDefinition<u64, &[u8]> = TableDefinition::new("stages");
pub(crate) const PROPERTIES: TableDefinition<u64, &[u8]> = TableDefinition::new("file_properties");
pub(crate) const OBJECT_META: TableDefinition<u64, &[u8]> = TableDefinition::new("object_metadata");
pub(crate) const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
pub(crate) const PREPARING: TableDefinition<&[u8], &[u8]> = TableDefinition::new("preparing");
pub(crate) const TRUNCATES: TableDefinition<u64, u64> = TableDefinition::new("truncates");
pub(crate) const DECISIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("decisions");
pub const BLOCK_BYTES: usize = 64 * 1024;
pub(crate) const MAX_IO: usize = 1024 * 1024;
pub(crate) const MAX_NODE_BYTES: usize = 4300;
pub(crate) const RECEIPT_BYTES: usize = 64;

pub(crate) fn backend(e: impl std::error::Error + Send + Sync + 'static) -> Error {
    let e: Box<dyn std::error::Error + Send + Sync> = Box::new(e);
    Error::Storage(match e.downcast::<::model::Error>() {
        Ok(e) => *e,
        Err(e) => ::model::Error::Backend(e),
    })
}
pub(crate) fn corrupt(message: &'static str) -> Error {
    Error::Storage(::model::Error::corruption(message))
}
pub(crate) fn uncertain(e: impl std::error::Error + Send + Sync + 'static) -> Error {
    let e: Box<dyn std::error::Error + Send + Sync> = Box::new(e);
    Error::Storage(match e.downcast::<::model::Error>() {
        Ok(e) => *e,
        Err(e) => ::model::Error::OutcomeUnknown(e.to_string().into()),
    })
}

pub(crate) fn name_key(parent: u64, name: &str) -> Result<Vec<u8>> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\0')
    {
        return Err(Error::Invalid);
    }
    let mut key = parent.to_be_bytes().to_vec();
    key.extend_from_slice(name.as_bytes());
    Ok(key)
}
pub(crate) fn block_key(inode: u64, block: u64) -> [u8; 16] {
    let mut key = [0; 16];
    key[..8].copy_from_slice(&inode.to_be_bytes());
    key[8..].copy_from_slice(&block.to_be_bytes());
    key
}
pub(crate) fn operation_key(dataset: DatasetId, operation: OperationId) -> [u8; 24] {
    let mut key = [0; 24];
    key[..8].copy_from_slice(&dataset.0.to_be_bytes());
    key[8..].copy_from_slice(&operation.0.to_be_bytes());
    key
}
pub(crate) fn encode_receipt(r: &PreparedReceipt) -> [u8; RECEIPT_BYTES] {
    let mut b = [0; RECEIPT_BYTES];
    b[..8].copy_from_slice(&r.dataset_id.0.to_be_bytes());
    b[8..24].copy_from_slice(&r.operation_id.0.to_be_bytes());
    b[24..56].copy_from_slice(&r.content_hash.0);
    b[56..].copy_from_slice(&r.logical_bytes.to_be_bytes());
    b
}
pub(crate) fn decode_receipt(b: &[u8]) -> Result<PreparedReceipt> {
    if b.len() != RECEIPT_BYTES {
        return Err(corrupt("invalid block receipt"));
    }
    let mut cursor = ::model::binary::ByteCursor::new(b);
    Ok(PreparedReceipt {
        dataset_id: DatasetId(cursor.read_u64_be()?),
        operation_id: OperationId(cursor.read_u128_be()?),
        content_hash: ChunkId(cursor.read_bytes()?),
        logical_bytes: cursor.read_u64_be()?,
    })
}

pub(crate) fn overlay_length(receipt: &PreparedReceipt, dataset: DatasetId) -> Result<usize> {
    if receipt.dataset_id != dataset || receipt.logical_bytes > BLOCK_BYTES as u64 {
        return Err(corrupt("invalid filesystem block"));
    }
    Ok(receipt.logical_bytes as usize)
}

pub(crate) fn validate_base_receipt(receipt: &PreparedReceipt, dataset: DatasetId) -> Result<()> {
    if receipt.dataset_id != dataset {
        return Err(corrupt(
            "filesystem base receipt belongs to another dataset",
        ));
    }
    Ok(())
}

pub(crate) fn encode_node(n: &Node) -> Result<Vec<u8>> {
    let target_len = u32::try_from(n.target.len()).map_err(|_| Error::Invalid)?;
    let a = &n.attrs;
    let mut b = Vec::with_capacity(160 + n.target.len());
    b.push(3);
    for v in [a.inode, a.generation, a.size, a.change, n.parent] {
        b.extend(v.to_be_bytes());
    }
    b.push(match a.kind {
        FileKind::File => 0,
        FileKind::Directory => 1,
        FileKind::Symlink => 2,
    });
    for v in [a.mode, a.uid, a.gid, a.nlink] {
        b.extend(v.to_be_bytes());
    }
    for t in [a.atime, a.mtime, a.ctime] {
        b.extend(t.seconds.to_be_bytes());
        b.extend(t.nanos.to_be_bytes());
    }
    b.push(u8::from(a.exclusive_verifier.is_some()));
    b.extend(a.exclusive_verifier.unwrap_or_default());
    b.extend(n.data_change.to_be_bytes());
    b.push(u8::from(n.base.is_some()));
    if let Some(base) = &n.base {
        b.extend(encode_receipt(base));
        b.extend(n.base_visible.to_be_bytes());
    }
    b.extend(target_len.to_be_bytes());
    b.extend(n.target.as_bytes());
    Ok(b)
}

pub(crate) fn decode_node(b: &[u8]) -> Result<Node> {
    if b.len() > MAX_NODE_BYTES {
        return Err(corrupt("oversized inode"));
    }
    let mut cursor = ::model::binary::ByteCursor::new(b);
    let version = cursor.read_u8()?;
    if version != 3 {
        return Err(corrupt("unknown inode format"));
    }
    let inode = cursor.read_u64_be()?;
    let generation = cursor.read_u64_be()?;
    let size = cursor.read_u64_be()?;
    let change = cursor.read_u64_be()?;
    let parent = cursor.read_u64_be()?;
    let kind = match cursor.read_u8()? {
        0 => FileKind::File,
        1 => FileKind::Directory,
        2 => FileKind::Symlink,
        _ => return Err(corrupt("invalid inode kind")),
    };
    let mode = cursor.read_u32_be()?;
    let uid = cursor.read_u32_be()?;
    let gid = cursor.read_u32_be()?;
    let nlink = cursor.read_u32_be()?;
    fn time(cursor: &mut ::model::binary::ByteCursor<'_>) -> Result<FileTime> {
        let seconds = i64::from_be_bytes(cursor.read_bytes()?);
        let nanos = cursor.read_u32_be()?;
        if nanos >= 1_000_000_000 {
            return Err(corrupt("invalid inode time"));
        }
        Ok(FileTime { seconds, nanos })
    }
    let atime = time(&mut cursor)?;
    let mtime = time(&mut cursor)?;
    let ctime = time(&mut cursor)?;
    let present = cursor.read_u8()?;
    let verifier = cursor.read_bytes()?;
    if present > 1 {
        return Err(corrupt("invalid verifier flag"));
    }
    let exclusive_verifier = if present == 1 { Some(verifier) } else { None };
    let data_change = cursor.read_u64_be()?;
    let (base, base_visible) = match cursor.read_u8()? {
        0 => (None, 0),
        1 => {
            let base = decode_receipt(cursor.read_slice(RECEIPT_BYTES)?)?;
            let visible = cursor.read_u64_be()?;
            if kind != FileKind::File || visible > base.logical_bytes {
                return Err(corrupt("invalid base extent"));
            }
            (Some(base), visible)
        }
        _ => return Err(corrupt("invalid base flag")),
    };
    let len = cursor.read_u32_be()? as usize;
    if len > 4096 || len != cursor.len() || inode == 0 || generation == 0 {
        return Err(corrupt("invalid inode length or ID"));
    }
    let target = cursor.read_str(len)?.to_owned();
    Ok(Node {
        data_change,
        base,
        base_visible,
        attrs: FileAttributes {
            inode,
            generation,
            kind,
            size,
            mode,
            uid,
            gid,
            nlink,
            change,
            atime,
            mtime,
            ctime,
            exclusive_verifier,
        },
        parent,
        target,
    })
}
