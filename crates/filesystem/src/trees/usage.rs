//! Logical bytes reachable from the live namespace. A physical nlink is an inode
//! lifetime count, not a visibility count: deferred retirement retains directory entries
//! (including hard links) even though their roots have already been detached.
use super::{TreeTx, on_tx};
use crate::{directory::common::*, format::*, model::*};
use contracts::{BlobPort, NamespacePort, files::FileKind};
use std::collections::BTreeMap;
use volume::kv::{ReadTransaction, WriteTransaction};

const PAGE: usize = 64;
const MAX_DEPTH: usize = 4096;

type Row = (Vec<u8>, u64);

fn page_entries(tx: TreeTx<'_, '_>, dir: u64, after: Option<&[u8]>) -> Result<Vec<Row>> {
    let prefix = dir.to_be_bytes();
    let lower = after.map_or(std::ops::Bound::Included(prefix.to_vec()), |key| {
        std::ops::Bound::Excluded(key.to_vec())
    });
    on_tx!(tx, tx => {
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
            rows.push((
                key.value().to_vec(),
                crate::directory::decode_named_entry(key.value(), value.value())?.inode,
            ));
        }
        Ok(rows)
    })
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

fn load_node(tx: TreeTx<'_, '_>, inode: u64) -> Result<Node> {
    match tx {
        TreeTx::Write(tx) => node_in(tx, inode),
        TreeTx::Read(tx) => read_node(tx, inode),
    }
}

// Keep a cursor per ancestor and one page, instead of retaining every child directory.
fn visit_tree(
    tx: TreeTx<'_, '_>,
    root: u64,
    mut visit: impl FnMut(Node) -> Result<()>,
) -> Result<()> {
    let mut stack = vec![(root, None)];
    loop {
        let depth = stack.len();
        let Some((dir, after)) = stack.last_mut() else {
            break;
        };
        let rows = page_entries(tx, *dir, after.as_deref())?;
        let full = rows.len() == PAGE;
        let mut descended = false;
        for (key, inode) in rows {
            *after = Some(key);
            let node = load_node(tx, inode)?;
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

fn for_each_retired(tx: TreeTx<'_, '_>, mut visit: impl FnMut(u64) -> Result<bool>) -> Result<()> {
    on_tx!(tx, tx => {
        let retired = tx.open_table(RETIRED_TREES).map_err(backend)?;
        for row in retired.iter().map_err(backend)? {
            let (root, _) = row.map_err(backend)?;
            if !visit(root.value())? {
                break;
            }
        }
        Ok(())
    })
}

fn live_public_links(tx: TreeTx<'_, '_>, node: &Node) -> Result<u32> {
    let mut links = node.attrs.nlink;
    for_each_retired(tx, |root| {
        visit_tree(tx, root, |entry| {
            if entry.attrs.inode == node.attrs.inode {
                links = links
                    .checked_sub(1)
                    .ok_or_else(|| corrupt("retired link underflow"))?;
            }
            Ok(())
        })?;
        Ok(links != 0)
    })?;
    Ok(links)
}

fn visible_file(tx: TreeTx<'_, '_>, node: &Node) -> Result<bool> {
    if node.attrs.kind != FileKind::File || node.attrs.nlink == 0 || super::is_private(tx, node)? {
        return Ok(false);
    }
    Ok(live_public_links(tx, node)? != 0)
}

pub(crate) fn visible_file_in(tx: &WriteTransaction, node: &Node) -> Result<bool> {
    visible_file(TreeTx::Write(tx), node)
}

pub(crate) fn visible_file_at(tx: &ReadTransaction, node: &Node) -> Result<bool> {
    visible_file(TreeTx::Read(tx), node)
}

fn retired_directory(tx: TreeTx<'_, '_>, node: &Node) -> Result<bool> {
    if node.attrs.nlink == 0 {
        return Ok(true);
    }
    let has_retired = on_tx!(tx, tx => !tx
        .open_table(RETIRED_TREES)
        .map_err(backend)?
        .is_empty()
        .map_err(backend)?);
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
        cursor = load_node(tx, cursor.parent)?;
    }
    Err(corrupt("invalid directory ancestry"))
}

/// A detached directory may still have a retained inode, but cannot be used as a
/// destination for new namespace mutations. Private copy stages remain writable.
pub(crate) fn retired_directory_in(tx: &WriteTransaction, node: &Node) -> Result<bool> {
    retired_directory(TreeTx::Write(tx), node)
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
    memory: volume::kv::MemoryLease,
}

fn subtree_usage_at(tx: &ReadTransaction, root: u64) -> Result<TreeUsage> {
    let mut usage = TreeUsage {
        single_bytes: 0,
        multi: BTreeMap::new(),
        memory: tx.native_snapshot().reserve_memory(0).map_err(backend)?,
    };
    visit_tree(TreeTx::Read(tx), root, |node| {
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
    })?;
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
        for_each_retired(TreeTx::Read(tx), |retired_root| {
            visit_tree(TreeTx::Read(tx), retired_root, |node| {
                if let Some(file) = usage.multi.get_mut(&node.attrs.inode) {
                    file.live_links = file
                        .live_links
                        .checked_sub(1)
                        .ok_or_else(|| corrupt("retired link underflow"))?;
                }
                Ok(())
            })?;
            Ok(true)
        })?;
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
            if retired_directory(TreeTx::Read(&tx), &parent_node)? {
                return Err(Error::Stale);
            }
            let node = read_node(&tx, inode)?;
            if node.attrs.kind == FileKind::Directory {
                return Err(Error::Permission);
            }
            if node.attrs.nlink == 0 {
                return Err(Error::Stale);
            }
            let view = TreeTx::Read(&tx);
            let add_bytes = if node.attrs.kind == FileKind::File
                && !super::is_private(view, &node)?
                && live_public_links(view, &node)? == 0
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

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::files::{FileAttributes, FileTime, ROOT_INODE};
    use std::sync::Arc;
    use volume::kv::Database;

    fn test_db() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let grp =
            volume::device::Group::create_image(dir.path().join("pool.img"), 64 << 20).unwrap();
        let store = Arc::new(volume::Store::new(grp, volume::Limits::default()).unwrap());
        let db = Database::raw(store, b"fs-tree-usage").unwrap();
        let tx = db.begin_write().unwrap();
        tx.open_table(NODES).unwrap();
        tx.open_table(ENTRIES).unwrap();
        tx.open_table(TREE_OWNERS).unwrap();
        tx.open_table(TREE_STAGES).unwrap();
        tx.open_table(RETIRED_TREES).unwrap();
        tx.open_table(SYSTEM).unwrap();
        tx.commit().unwrap();
        (dir, db)
    }

    fn node(inode: u64, parent: u64, kind: FileKind, nlink: u32, size: u64) -> Node {
        Node {
            data_change: 0,
            base: None,
            base_visible: 0,
            parent,
            target: String::new(),
            attrs: FileAttributes {
                inode,
                generation: 1,
                kind,
                size,
                mode: 0,
                uid: 0,
                gid: 0,
                nlink,
                change: 1,
                atime: FileTime::default(),
                mtime: FileTime::default(),
                ctime: FileTime::default(),
                exclusive_verifier: None,
            },
        }
    }

    fn put_node(tx: &WriteTransaction<'_>, n: &Node) {
        tx.open_table(NODES)
            .unwrap()
            .insert(n.attrs.inode, encode_node(n).unwrap().as_slice())
            .unwrap();
    }

    fn put_entry(tx: &WriteTransaction<'_>, parent: u64, name: &str, inode: u64, cookie: u64) {
        let mut val = inode.to_be_bytes().to_vec();
        val.extend_from_slice(&cookie.to_be_bytes());
        tx.open_table(ENTRIES)
            .unwrap()
            .insert(name_key(parent, name).unwrap().as_slice(), val.as_slice())
            .unwrap();
    }

    #[test]
    fn read_write_parity_for_visibility_private_retired_and_epoch() {
        let (_dir, db) = test_db();
        let w = db.begin_write().unwrap();
        let root = node(ROOT_INODE, ROOT_INODE, FileKind::Directory, 2, 0);
        let retired_dir = node(10, ROOT_INODE, FileKind::Directory, 0, 0);
        let retired_child = node(11, 10, FileKind::Directory, 1, 0);
        let replacing_dir = node(20, ROOT_INODE, FileKind::Directory, 2, 0);
        let shared = node(30, ROOT_INODE, FileKind::File, 2, 100);
        let retired_only = node(31, 10, FileKind::File, 1, 200);
        let priv_direct = node(40, ROOT_INODE, FileKind::File, 1, 300);
        let priv_dir = node(41, ROOT_INODE, FileKind::Directory, 1, 0);
        let priv_child = node(42, 41, FileKind::File, 1, 400);
        let unstaged_owner = node(43, ROOT_INODE, FileKind::File, 1, 500);
        let staged_root = node(50, ROOT_INODE, FileKind::Directory, 1, 0);
        let staged_multi = node(51, 50, FileKind::File, 2, 70);
        let replace_shared = node(60, 20, FileKind::File, 3, 90);
        let replace_only = node(61, 20, FileKind::File, 1, 40);
        for n in [
            &root,
            &retired_dir,
            &retired_child,
            &replacing_dir,
            &shared,
            &retired_only,
            &priv_direct,
            &priv_dir,
            &priv_child,
            &unstaged_owner,
            &staged_root,
            &staged_multi,
            &replace_shared,
            &replace_only,
        ] {
            put_node(&w, n);
        }
        put_entry(&w, 10, "shared", 30, 1);
        put_entry(&w, 10, "only", 31, 2);
        put_entry(&w, 10, "sub", 11, 3);
        put_entry(&w, 10, "rep_shared", 60, 4);
        put_entry(&w, 20, "rep_shared_a", 60, 5);
        put_entry(&w, 20, "rep_shared_b", 60, 6);
        put_entry(&w, 20, "rep_only", 61, 7);
        put_entry(&w, 50, "m1", 51, 8);
        put_entry(&w, 50, "m2", 51, 9);
        w.open_table(RETIRED_TREES).unwrap().insert(10, 1).unwrap();
        w.open_table(TREE_OWNERS).unwrap().insert(40, 900).unwrap();
        w.open_table(TREE_OWNERS).unwrap().insert(41, 900).unwrap();
        w.open_table(TREE_OWNERS).unwrap().insert(43, 901).unwrap();
        w.open_table(TREE_STAGES).unwrap().insert(900, 1).unwrap();

        assert_eq!(super::super::epoch_in(&w).unwrap(), 0);
        w.open_table(SYSTEM)
            .unwrap()
            .insert("live_epoch", 7)
            .unwrap();

        // Check parity inside write tx before commit, then in read tx after commit.
        let check_files = [
            (&shared, true, false),
            (&retired_only, false, false),
            (&priv_direct, false, true),
            (&priv_child, false, true),
            (&unstaged_owner, true, false),
            (&replace_shared, true, false),
        ];
        for (n, vis, priv_) in check_files {
            assert_eq!(super::super::private_in(&w, n).unwrap(), priv_);
            assert_eq!(visible_file_in(&w, n).unwrap(), vis);
        }
        assert!(retired_directory_in(&w, &retired_dir).unwrap());
        assert!(retired_directory_in(&w, &retired_child).unwrap());
        assert!(!retired_directory_in(&w, &replacing_dir).unwrap());
        assert_eq!(super::super::epoch_in(&w).unwrap(), 7);
        w.commit().unwrap();

        let r = db.begin_read().unwrap();
        for (n, vis, priv_) in check_files {
            assert_eq!(super::super::private_at(&r, n).unwrap(), priv_);
            assert_eq!(visible_file_at(&r, n).unwrap(), vis);
        }
        assert!(retired_directory(TreeTx::Read(&r), &retired_dir).unwrap());
        assert!(retired_directory(TreeTx::Read(&r), &retired_child).unwrap());
        assert!(!retired_directory(TreeTx::Read(&r), &replacing_dir).unwrap());
        assert_eq!(super::super::epoch_at(&r).unwrap(), 7);
        // staged_tree_bytes_at counts multi-link file once; retire_visible_tree_at discounts retired link.
        assert_eq!(staged_tree_bytes_at(&r, 50).unwrap(), 70);
        assert_eq!(retire_visible_tree_at(&r, 20).unwrap(), 40 + 90);
        // When an extra live link exists outside retired + replacing, its bytes stay live.
        drop(r);
        let w = db.begin_write().unwrap();
        put_node(&w, &node(60, 20, FileKind::File, 4, 90));
        w.commit().unwrap();
        let r = db.begin_read().unwrap();
        assert_eq!(retire_visible_tree_at(&r, 20).unwrap(), 40);
    }

    #[test]
    fn page_boundaries_exclusive_resume_and_prefix_isolation() {
        let (_dir, db) = test_db();
        for (dir, count) in [(100u64, 63usize), (200, 64), (300, 65)] {
            let w = db.begin_write().unwrap();
            put_node(&w, &node(dir, ROOT_INODE, FileKind::Directory, 1, 0));
            put_node(&w, &node(dir + 1, ROOT_INODE, FileKind::Directory, 1, 0));
            put_entry(&w, dir + 1, "neighbor", 9999, 1);
            w.commit().unwrap();
            for chunk in (0..count).collect::<Vec<_>>().chunks(32) {
                let w = db.begin_write().unwrap();
                for &i in chunk {
                    let ino = dir * 10 + i as u64;
                    put_node(&w, &node(ino, dir, FileKind::File, 1, 1));
                    put_entry(&w, dir, &format!("f-{i:03}"), ino, i as u64 + 1);
                }
                w.commit().unwrap();
            }
        }
        let check_dir = |tx: TreeTx<'_, '_>, dir: u64, count: usize| {
            let p1 = page_entries(tx, dir, None).unwrap();
            assert_eq!(p1.len(), count.min(PAGE));
            assert!(p1.iter().all(|(_, ino)| *ino != 9999));
            if count >= PAGE {
                let p2 = page_entries(tx, dir, Some(&p1.last().unwrap().0)).unwrap();
                assert_eq!(p2.len(), count - PAGE);
                if let Some((last_key, last_ino)) = p2.last() {
                    assert_eq!(*last_ino, dir * 10 + (count - 1) as u64);
                    assert!(page_entries(tx, dir, Some(last_key)).unwrap().is_empty());
                    assert_ne!(last_key, &p1.last().unwrap().0);
                }
            }
            let mut seen = 0usize;
            visit_tree(tx, dir, |_| {
                seen += 1;
                Ok(())
            })
            .unwrap();
            assert_eq!(seen, count);
        };
        let w = db.begin_write().unwrap();
        for (dir, count) in [(100, 63), (200, 64), (300, 65)] {
            check_dir(TreeTx::Write(&w), dir, count);
        }
        drop(w);

        let r = db.begin_read().unwrap();
        for (dir, count) in [(100, 63), (200, 64), (300, 65)] {
            check_dir(TreeTx::Read(&r), dir, count);
        }
    }

    #[test]
    fn depth_and_corruption_errors_fail_closed() {
        let (_dir, db) = test_db();
        let w = db.begin_write().unwrap();
        put_node(&w, &node(ROOT_INODE, ROOT_INODE, FileKind::Directory, 2, 0));
        // Bad child directory (wrong parent / zero nlink) and inode mismatch.
        put_node(&w, &node(10, ROOT_INODE, FileKind::Directory, 1, 0));
        put_node(&w, &node(11, 999, FileKind::Directory, 1, 0));
        put_entry(&w, 10, "bad", 11, 1);
        let mismatch = node(12, ROOT_INODE, FileKind::File, 1, 1);
        w.open_table(NODES)
            .unwrap()
            .insert(13, encode_node(&mismatch).unwrap().as_slice())
            .unwrap();
        // Retired link underflow.
        let underflow = node(21, 20, FileKind::File, 1, 10);
        put_node(&w, &node(20, ROOT_INODE, FileKind::Directory, 0, 0));
        put_node(&w, &underflow);
        put_entry(&w, 20, "a", 21, 1);
        put_entry(&w, 20, "b", 21, 2);
        w.open_table(RETIRED_TREES).unwrap().insert(20, 1).unwrap();
        w.commit().unwrap();
        // Directory chain exceeding MAX_DEPTH.
        let base = 10_000u64;
        for chunk in (0..=MAX_DEPTH as u64).collect::<Vec<_>>().chunks(64) {
            let w = db.begin_write().unwrap();
            for &i in chunk {
                let parent = if i == 0 { ROOT_INODE } else { base + i - 1 };
                put_node(&w, &node(base + i, parent, FileKind::Directory, 1, 0));
                if i > 0 {
                    put_entry(&w, parent, "d", base + i, 1);
                }
            }
            w.commit().unwrap();
        }

        let r = db.begin_read().unwrap();
        for err in [
            visit_tree(TreeTx::Read(&r), 10, |_| Ok(())),
            load_node(TreeTx::Read(&r), 13).map(|_| ()),
            visible_file_at(&r, &underflow).map(|_| ()),
            visit_tree(TreeTx::Read(&r), base, |_| Ok(())),
            retired_directory(
                TreeTx::Read(&r),
                &node(
                    base + MAX_DEPTH as u64,
                    base + MAX_DEPTH as u64 - 1,
                    FileKind::Directory,
                    1,
                    0,
                ),
            )
            .map(|_| ()),
        ] {
            assert!(matches!(
                err,
                Err(Error::Storage(model::Error::Corruption(_)))
            ));
        }
    }
}
