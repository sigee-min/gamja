use crate::{format::*, model::*};
use contracts::files::FileKind;
use volume::kv::WriteTransaction;

pub(crate) fn node_in(tx: &WriteTransaction, inode: u64) -> Result<Node> {
    let table = tx.open_table(NODES).map_err(backend)?;
    let node = decode_node(
        table
            .get(inode)
            .map_err(backend)?
            .ok_or(Error::Stale)?
            .value(),
    )?;
    if node.attrs.inode != inode {
        return Err(corrupt("inode identity mismatch"));
    }
    Ok(node)
}
pub(crate) fn save_node(tx: &WriteTransaction, node: &Node) -> Result<()> {
    if node.attrs.nlink > 0 && !crate::trees::private_in(tx, node)? {
        return save_live_node(tx, node, 1);
    }
    put_node(tx, node)
}

pub(crate) fn save_live_node(tx: &WriteTransaction, node: &Node, edits: u64) -> Result<()> {
    advance_live_epoch(tx, edits)?;
    put_node(tx, node)
}

pub(crate) fn advance_live_epoch(tx: &WriteTransaction, edits: u64) -> Result<()> {
    let next = crate::trees::epoch_in(tx)?
        .checked_add(edits)
        .ok_or(Error::Resource)?;
    tx.open_table(SYSTEM)
        .map_err(backend)?
        .insert("live_epoch", next)
        .map_err(backend)?;
    Ok(())
}

pub(crate) fn put_node(tx: &WriteTransaction, node: &Node) -> Result<()> {
    let encoded = encode_node(node)?;
    tx.open_table(NODES)
        .map_err(backend)?
        .insert(node.attrs.inode, encoded.as_slice())
        .map_err(backend)?;
    Ok(())
}
pub(crate) fn directory(tx: &WriteTransaction, inode: u64) -> Result<Node> {
    let node = node_in(tx, inode)?;
    if node.attrs.kind != FileKind::Directory {
        return Err(Error::NotDirectory);
    }
    if crate::trees::retired_directory_in(tx, &node)? {
        return Err(Error::Stale);
    }
    Ok(node)
}
pub(crate) fn entry(tx: &WriteTransaction, parent: u64, name: &str) -> Result<Option<(u64, u64)>> {
    let key = name_key(parent, name)?;
    let table = tx.open_table(ENTRIES).map_err(backend)?;
    let value = table.get(key.as_slice()).map_err(backend)?;
    value
        .map(|v| {
            let b = v.value();
            if b.len() != 16 {
                return Err(corrupt("invalid directory entry"));
            }
            let mut cursor = ::model::binary::ByteCursor::new(b);
            Ok((cursor.read_u64_be()?, cursor.read_u64_be()?))
        })
        .transpose()
}
pub(crate) fn add_entry(tx: &WriteTransaction, parent: u64, name: &str, inode: u64) -> Result<()> {
    let key = name_key(parent, name)?;
    let cookie = {
        let mut sys = tx.open_table(SYSTEM).map_err(backend)?;
        let next = sys
            .get("next_cookie")
            .map_err(backend)?
            .ok_or_else(|| corrupt("missing cookie counter"))?
            .value()
            .checked_add(1)
            .ok_or(Error::Resource)?;
        if next >= (1u64 << 63) {
            return Err(Error::Resource);
        }
        sys.insert("next_cookie", next).map_err(backend)?;
        next
    };
    let mut value = inode.to_be_bytes().to_vec();
    value.extend(cookie.to_be_bytes());
    tx.open_table(ENTRIES)
        .map_err(backend)?
        .insert(key.as_slice(), value.as_slice())
        .map_err(backend)?;
    let mut value = inode.to_be_bytes().to_vec();
    value.extend(name.as_bytes());
    tx.open_table(COOKIES)
        .map_err(backend)?
        .insert(block_key(parent, cookie).as_slice(), value.as_slice())
        .map_err(backend)?;
    Ok(())
}
pub(crate) fn erase_entry(
    tx: &WriteTransaction,
    parent: u64,
    name: &str,
    cookie: u64,
) -> Result<()> {
    tx.open_table(ENTRIES)
        .map_err(backend)?
        .remove(name_key(parent, name)?.as_slice())
        .map_err(backend)?;
    tx.open_table(COOKIES)
        .map_err(backend)?
        .remove(block_key(parent, cookie).as_slice())
        .map_err(backend)?;
    Ok(())
}
pub(crate) fn is_empty(tx: &WriteTransaction, inode: u64) -> Result<bool> {
    let table = tx.open_table(COOKIES).map_err(backend)?;
    let start = block_key(inode, 0);
    let row = table
        .range(start.as_slice()..)
        .map_err(backend)?
        .next()
        .transpose()
        .map_err(backend)?;
    Ok(row.is_none_or(|(k, _)| !k.value().starts_with(&inode.to_be_bytes())))
}
