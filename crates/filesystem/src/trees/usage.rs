//! Logical bytes reachable from the live namespace. A physical nlink is an inode
//! lifetime count, not a visibility count: deferred retirement retains directory entries
//! (including hard links) even though their roots have already been detached.
use crate::{directory::common::*, format::*, model::*};
use contracts::{BlobPort, NamespacePort, files::FileKind};
use kv::{ReadTransaction, WriteTransaction};
use std::collections::BTreeMap;

const PAGE: usize = 64;
const MAX_DEPTH: usize = 4096;

type Row = (Vec<u8>, u64);

fn decode_row(key: &[u8], value: &[u8]) -> Result<Row> {
    Ok((
        key.to_vec(),
        crate::directory::decode_named_entry(key, value)?.inode,
    ))
}

fn page_bounds(dir: u64, after: Option<&[u8]>) -> (std::ops::Bound<Vec<u8>>, [u8; 8]) {
    let prefix = dir.to_be_bytes();
    let lower = after.map_or(std::ops::Bound::Included(prefix.to_vec()), |key| {
        std::ops::Bound::Excluded(key.to_vec())
    });
    (lower, prefix)
}

// Keep a cursor per ancestor and one page, instead of retaining every child directory.
fn visit_tree(
    root: u64,
    mut page: impl FnMut(u64, Option<&[u8]>) -> Result<Vec<Row>>,
    mut load: impl FnMut(u64) -> Result<Node>,
    mut visit: impl FnMut(Node) -> Result<()>,
) -> Result<()> {
    let mut stack = vec![(root, None)];
    loop {
        let depth = stack.len();
        let Some((dir, after)) = stack.last_mut() else {
            break;
        };
        let rows = page(*dir, after.as_deref())?;
        let full = rows.len() == PAGE;
        let mut descended = false;
        for (key, inode) in rows {
            *after = Some(key);
            let node = load(inode)?;
            if node.attrs.kind == FileKind::Directory {
                if node.parent != *dir || node.attrs.nlink == 0 {
                    return Err(corrupt("invalid reachable directory"));
                }
                if depth >= MAX_DEPTH {
                    return Err(corrupt("invalid filesystem depth"));
                }
                stack.push((inode, None));
                descended = true;
                break;
            }
            visit(node)?;
        }
        if !descended && !full {
            stack.pop();
        }
    }
    Ok(())
}

fn write_page(tx: &WriteTransaction, dir: u64, after: Option<&[u8]>) -> Result<Vec<Row>> {
    let (lower, prefix) = page_bounds(dir, after);
    let table = tx.open_table(ENTRIES).map_err(backend)?;
    let mut rows = Vec::with_capacity(PAGE);
    for row in table
        .range::<&[u8]>((
            lower.as_ref().map(Vec::as_slice),
            std::ops::Bound::Unbounded,
        ))
        .map_err(backend)?
        .take(PAGE)
    {
        let (key, value) = row.map_err(backend)?;
        if !key.value().starts_with(&prefix) {
            break;
        }
        rows.push(decode_row(key.value(), value.value())?);
    }
    Ok(rows)
}

fn read_page(tx: &ReadTransaction, dir: u64, after: Option<&[u8]>) -> Result<Vec<Row>> {
    let (lower, prefix) = page_bounds(dir, after);
    let table = tx.open_table(ENTRIES).map_err(backend)?;
    let mut rows = Vec::with_capacity(PAGE);
    for row in table
        .range::<&[u8]>((
            lower.as_ref().map(Vec::as_slice),
            std::ops::Bound::Unbounded,
        ))
        .map_err(backend)?
        .take(PAGE)
    {
        let (key, value) = row.map_err(backend)?;
        if !key.value().starts_with(&prefix) {
            break;
        }
        rows.push(decode_row(key.value(), value.value())?);
    }
    Ok(rows)
}

fn read_node(tx: &ReadTransaction, inode: u64) -> Result<Node> {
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

fn file_links(node: &Node, private: bool) -> u32 {
    if node.attrs.kind == FileKind::File && !private {
        node.attrs.nlink
    } else {
        0
    }
}

fn subtract_retired_links(
    inode: u64,
    links: &mut u32,
    root: u64,
    page: impl FnMut(u64, Option<&[u8]>) -> Result<Vec<Row>>,
    load: impl FnMut(u64) -> Result<Node>,
) -> Result<()> {
    visit_tree(root, page, load, |node| {
        if node.attrs.inode == inode {
            *links = links
                .checked_sub(1)
                .ok_or_else(|| corrupt("retired link underflow"))?;
        }
        Ok(())
    })
}

fn live_links_in(tx: &WriteTransaction, node: &Node) -> Result<u32> {
    if node.attrs.kind != FileKind::File || node.attrs.nlink == 0 {
        return Ok(0);
    }
    let mut links = file_links(node, super::private_in(tx, node)?);
    if links != 0 {
        let retired = tx.open_table(RETIRED_TREES).map_err(backend)?;
        for row in retired.iter().map_err(backend)? {
            let (root, _) = row.map_err(backend)?;
            subtract_retired_links(
                node.attrs.inode,
                &mut links,
                root.value(),
                |dir, after| write_page(tx, dir, after),
                |inode| node_in(tx, inode),
            )?;
            if links == 0 {
                break;
            }
        }
    }
    Ok(links)
}

pub(crate) fn visible_file_in(tx: &WriteTransaction, node: &Node) -> Result<bool> {
    Ok(live_links_in(tx, node)? != 0)
}

pub(crate) fn visible_file_at(tx: &ReadTransaction, node: &Node) -> Result<bool> {
    if node.attrs.kind != FileKind::File || node.attrs.nlink == 0 {
        return Ok(false);
    }
    let mut links = file_links(node, super::private_at(tx, node)?);
    if links != 0 {
        let retired = tx.open_table(RETIRED_TREES).map_err(backend)?;
        for row in retired.iter().map_err(backend)? {
            let (root, _) = row.map_err(backend)?;
            subtract_retired_links(
                node.attrs.inode,
                &mut links,
                root.value(),
                |dir, after| read_page(tx, dir, after),
                |inode| read_node(tx, inode),
            )?;
            if links == 0 {
                break;
            }
        }
    }
    Ok(links != 0)
}

fn retired_directory(
    node: &Node,
    has_retired: bool,
    mut load: impl FnMut(u64) -> Result<Node>,
) -> Result<bool> {
    if node.attrs.nlink == 0 {
        return Ok(true);
    }
    if !has_retired {
        return Ok(false);
    }
    let mut cursor = node.clone();
    for _ in 0..MAX_DEPTH {
        if cursor.attrs.nlink == 0 {
            return Ok(true);
        }
        if cursor.attrs.inode == contracts::files::ROOT_INODE {
            return Ok(false);
        }
        cursor = load(cursor.parent)?;
    }
    Err(corrupt("invalid directory ancestry"))
}

/// A detached directory may still have a retained inode, but cannot be used as a
/// destination for new namespace mutations. Private copy stages remain writable.
pub(crate) fn retired_directory_in(tx: &WriteTransaction, node: &Node) -> Result<bool> {
    let has_retired = !tx
        .open_table(RETIRED_TREES)
        .map_err(backend)?
        .is_empty()
        .map_err(backend)?;
    retired_directory(node, has_retired, |inode| node_in(tx, inode))
}

pub(crate) fn retired_directory_at(tx: &ReadTransaction, node: &Node) -> Result<bool> {
    let has_retired = !tx
        .open_table(RETIRED_TREES)
        .map_err(backend)?
        .is_empty()
        .map_err(backend)?;
    retired_directory(node, has_retired, |inode| read_node(tx, inode))
}

/// Stable owner-side precondition for quota-admitted [`crate::FileSystem::link_with_precondition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkBytePrecondition {
    pub generation: u64,
    pub change: u64,
    pub add_bytes: u64,
}

// Accumulate only link multiplicities per inode, not individual names. All
// accounting walks use immutable, admitted read views outside the write budget.
struct MultiLinkUsage {
    size: u64,
    live_links: u32,
    inside: u32,
}

struct TreeUsage {
    single_bytes: u64,
    multi: BTreeMap<u64, MultiLinkUsage>,
    memory: kv::MemoryLease,
}

fn subtree_usage_at(tx: &ReadTransaction, root: u64) -> Result<TreeUsage> {
    let mut usage = TreeUsage {
        single_bytes: 0,
        multi: BTreeMap::new(),
        memory: tx.native_snapshot().reserve_memory(0).map_err(backend)?,
    };
    visit_tree(
        root,
        |dir, after| read_page(tx, dir, after),
        |inode| read_node(tx, inode),
        |node| {
            if node.attrs.kind != FileKind::File {
                return Ok(());
            }
            if node.attrs.nlink == 0 {
                return Err(corrupt("reachable file has no physical links"));
            }
            if node.attrs.nlink == 1 {
                usage.single_bytes = usage.single_bytes.saturating_add(node.attrs.size);
            } else {
                use std::collections::btree_map::Entry;
                let file = match usage.multi.entry(node.attrs.inode) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => {
                        let bytes = usage
                            .memory
                            .bytes()
                            .checked_add(128)
                            .ok_or(Error::Resource)?;
                        usage.memory.resize(bytes).map_err(backend)?;
                        entry.insert(MultiLinkUsage {
                            size: node.attrs.size,
                            live_links: node.attrs.nlink,
                            inside: 0,
                        })
                    }
                };
                file.inside = file.inside.checked_add(1).ok_or(Error::Resource)?;
                if file.inside > file.live_links {
                    return Err(corrupt("subtree link count exceeds inode link count"));
                }
            }
            Ok(())
        },
    )?;
    Ok(usage)
}

/// Visible bytes of a private staged tree that becomes reachable when its root is published.
pub(crate) fn staged_tree_bytes_at(tx: &ReadTransaction, root: u64) -> Result<u64> {
    let usage = subtree_usage_at(tx, root)?;
    Ok(usage
        .multi
        .values()
        .fold(usage.single_bytes, |total, file| {
            total.saturating_add(file.size)
        }))
}

/// Determine the bytes leaving the live namespace at the root swap. Physical
/// links stay intact until deferred reclamation. Scan previous retired roots once
/// for all multi-linked files and discount their non-visible links.
fn retire_visible_tree_at(tx: &ReadTransaction, root: u64) -> Result<u64> {
    let mut usage = subtree_usage_at(tx, root)?;
    if !usage.multi.is_empty() {
        let retired = tx.open_table(RETIRED_TREES).map_err(backend)?;
        for row in retired.iter().map_err(backend)? {
            let (root, _) = row.map_err(backend)?;
            visit_tree(
                root.value(),
                |dir, after| read_page(tx, dir, after),
                |inode| read_node(tx, inode),
                |node| {
                    if let Some(file) = usage.multi.get_mut(&node.attrs.inode) {
                        file.live_links = file
                            .live_links
                            .checked_sub(1)
                            .ok_or_else(|| corrupt("retired link underflow"))?;
                    }
                    Ok(())
                },
            )?;
        }
    }
    let mut bytes = usage.single_bytes;
    for file in usage.multi.values() {
        if file.inside > file.live_links {
            return Err(corrupt("live link count underflow"));
        }
        if file.inside == file.live_links {
            bytes = bytes.saturating_add(file.size);
        }
    }
    Ok(bytes)
}

impl<M: NamespacePort, B: BlobPort> crate::FileSystem<M, B> {
    /// Measure the live logical byte increase that `link(inode, parent, _)` would stage,
    /// using the same authoritative visibility predicate as `link`, together with a stable
    /// precondition that `link_with_precondition` rechecks atomically before committing.
    pub fn link_byte_precondition(&self, inode: u64, parent: u64) -> Result<LinkBytePrecondition> {
        self.with_cow_barrier(crate::CowBarrierScope::Inode(inode), || {
            let tx = self.database.begin_read().map_err(backend)?;
            let parent_node = read_node(&tx, parent)?;
            if parent_node.attrs.kind != FileKind::Directory {
                return Err(Error::NotDirectory);
            }
            if retired_directory_at(&tx, &parent_node)? {
                return Err(Error::Stale);
            }
            let node = read_node(&tx, inode)?;
            if node.attrs.kind == FileKind::Directory {
                return Err(Error::Permission);
            }
            if node.attrs.nlink == 0 {
                return Err(Error::Stale);
            }
            let was_visible = visible_file_at(&tx, &node)?;
            let add_bytes = if node.attrs.kind == FileKind::File
                && !was_visible
                && !super::private_at(&tx, &node)?
            {
                node.attrs.size
            } else {
                0
            };
            Ok(LinkBytePrecondition {
                generation: node.attrs.generation,
                change: node.attrs.change,
                add_bytes,
            })
        })
    }

    /// Exact replacement credit for quota admission, at the caller's live epoch.
    /// Settle outstanding approved writes first so the admitted snapshot includes
    /// their bytes, just as the eventual root swap does. The swap rechecks the epoch.
    pub fn replacement_tree_bytes(&self, parent: u64, name: &str, epoch: u64) -> Result<u64> {
        self.with_cow_barrier(crate::CowBarrierScope::Dataset, || {
            let tx = self.database.begin_read().map_err(backend)?;
            if super::epoch_at(&tx)? != epoch {
                return Err(Error::Conflict);
            }
            self.replacement_tree_bytes_at(&tx, parent, name)
        })
    }

    /// Measure a replacement from an immutable namespace root. The caller owns
    /// the namespace lock, then checks the original live epoch in the swap's
    /// write transaction before applying this delta.
    pub(crate) fn replacement_tree_bytes_at(
        &self,
        tx: &ReadTransaction,
        parent: u64,
        name: &str,
    ) -> Result<u64> {
        match self.lookup_at(tx, parent, name) {
            Ok(inode) if read_node(tx, inode)?.attrs.kind == FileKind::Directory => {
                retire_visible_tree_at(tx, inode)
            }
            Ok(_) | Err(Error::NotFound) => Ok(0),
            Err(error) => Err(error),
        }
    }
}

/// Logical bytes of every distinct regular file reachable from the live root at `tx`.
#[cfg(test)]
pub(crate) fn snapshot_visible_file_bytes(tx: &ReadTransaction) -> ::model::Result<u64> {
    let root = contracts::files::ROOT_INODE;
    (|| {
        let node = read_node(tx, root)?;
        if node.attrs.kind != FileKind::Directory || node.attrs.nlink == 0 {
            return Err(corrupt("invalid filesystem root"));
        }
        staged_tree_bytes_at(tx, root)
    })()
    .map_err(|error| match error {
        Error::Storage(error) => error,
        _ => ::model::Error::corruption("invalid filesystem snapshot record"),
    })
}
