//! #1014 P1-2: the per-dataset counter equals the bytes of distinct files reachable from the
//! root after every tree mutation. Private staging, cancellation, restart and deferred reaping
//! never move it; a root swap or tree-replacing rename accounts the replaced tree atomically.
use super::*;
use crate::format::RETIRED_TREES;
use contracts::files::{EntryCondition, FileAttributes, FileKind};
use std::sync::atomic::AtomicBool;

const DATASET: DatasetId = DatasetId(2);
const SOURCE: &[u8] = b"fresh source bytes";
const OLD: &[u8] = b"old target payload, about to be replaced";
const SHARED: &[u8] = b"hard-linked payload kept alive by an outside name";

struct Accounted {
    fs: Fs,
    store: Arc<volume::Store>,
}

fn open_accounted(path: &std::path::Path, create: bool) -> Accounted {
    let image = path.join("pool.img");
    let grp = if create {
        volume::device::Group::create_image(&image, 64 << 20).unwrap()
    } else {
        volume::device::Group::open(&[image]).unwrap()
    };
    let store = Arc::new(volume::Store::new(grp, volume::Limits::default()).unwrap());
    let meta_db = kv::Database::raw(store.clone(), b"metadata").unwrap();
    let fs_db = kv::Database::raw(store.clone(), b"filesystem").unwrap();
    let blob = Arc::new(blob::TestBlob::new(path));
    let fs = if create {
        let meta = Arc::new(MetadataStore::initialize(meta_db).unwrap());
        FileSystem::initialize(fs_db, DATASET, meta, blob).unwrap()
    } else {
        let meta = Arc::new(MetadataStore::open_database(meta_db).unwrap());
        FileSystem::open_database(fs_db, DATASET, meta, blob).unwrap()
    };
    Accounted {
        fs: fs.with_dataset_byte_accounting(true),
        store,
    }
}

impl Accounted {
    fn counter(&self) -> u64 {
        let key = contracts::ops::quota_dataset_bytes_key(DATASET);
        self.store.get(&key).unwrap().map_or(0, |value| {
            u64::from_be_bytes(value.as_slice().try_into().unwrap())
        })
    }

    fn live(&self) -> u64 {
        crate::trees::snapshot_visible_file_bytes(&self.fs.database.begin_read().unwrap()).unwrap()
    }

    fn assert_exact(&self, expected: usize) {
        assert_eq!(
            (self.counter(), self.live()),
            (expected as u64, expected as u64)
        );
    }

    fn retired(&self) -> u64 {
        let tx = self.fs.database.begin_read().unwrap();
        tx.open_table(RETIRED_TREES).unwrap().len().unwrap()
    }

    fn file(&self, parent: u64, name: &str, bytes: &[u8]) -> u64 {
        let (attrs, _) = self
            .fs
            .replace_object_properties(
                parent,
                name,
                &mut &bytes[..],
                EntryCondition::Missing,
                &[],
                &[],
            )
            .unwrap();
        attrs.inode
    }

    fn dir(&self, parent: u64, name: &str) -> u64 {
        mk(&self.fs, parent, name, FileKind::Directory)
    }

    fn reap_all(&self) {
        for _ in 0..8 {
            self.fs.reap_trees(32).unwrap();
            self.fs.reap_orphans(None, 32).unwrap();
        }
        assert_eq!(self.retired(), 0);
    }
}

fn version(fs: &Fs, inode: u64) -> EntryCondition {
    let a: FileAttributes = fs.getattr(inode).unwrap();
    EntryCondition::Version {
        inode: a.inode,
        generation: a.generation,
        change: a.change,
    }
}

fn edit<'a>(fs: &Fs, source: u64, target: Option<u64>, target_name: &'a str) -> TreeEdit<'a> {
    TreeEdit {
        source: TreeEntry {
            parent: 1,
            name: "src",
            condition: version(fs, source),
        },
        target: TreeEntry {
            parent: 1,
            name: target_name,
            condition: target.map_or(EntryCondition::Missing, |t| version(fs, t)),
        },
        epoch: fs.live_epoch().unwrap(),
        recursive: true,
    }
}

/// Source tree `src/{a, nested/b}` plus target tree `dst/{old, keep}` where `keep` is also
/// linked from the root as `outside`.
fn populate(env: &Accounted) -> (u64, u64) {
    let src = env.dir(1, "src");
    env.file(src, "a", SOURCE);
    let nested = env.dir(src, "nested");
    env.file(nested, "b", SOURCE);
    let dst = env.dir(1, "dst");
    env.file(dst, "old", OLD);
    let keep = env.file(dst, "keep", SHARED);
    env.fs.link(keep, 1, "outside").unwrap();
    env.assert_exact(2 * SOURCE.len() + OLD.len() + SHARED.len());
    (src, dst)
}

#[test]
fn cancelled_and_restarted_copies_never_move_the_counter() {
    let dir = tempfile::tempdir().unwrap();
    let env = open_accounted(dir.path(), true);
    env.fs.resume_reclamation();
    let (src, dst) = populate(&env);
    let before = 2 * SOURCE.len() + OLD.len() + SHARED.len();

    assert!(
        env.fs
            .copy_tree(edit(&env.fs, src, Some(dst), "dst"), &AtomicBool::new(true))
            .is_err()
    );
    env.assert_exact(before);

    // A fully populated private stage is invisible and stays uncounted across a restart.
    env.fs
        .stage_and_populate_for_test(&edit(&env.fs, src, None, "copy"))
        .unwrap();
    env.assert_exact(before);
    drop(env);
    let env = open_accounted(dir.path(), false);
    env.assert_exact(before);
    env.fs.resume_reclamation();
    env.reap_all();
    env.assert_exact(before);
}

#[test]
fn replacing_a_tree_accounts_it_before_the_reaper_runs_and_keeps_hard_links() {
    let dir = tempfile::tempdir().unwrap();
    let env = open_accounted(dir.path(), true);
    let (src, dst) = populate(&env);
    let old = env.fs.lookup(dst, "old").unwrap();
    let outside = env.fs.lookup(1, "outside").unwrap();
    // More than 64 internal links must not exhaust the swap transaction or its accounting.
    for n in 0..70 {
        env.fs.link(old, dst, &format!("internal-{n}")).unwrap();
    }
    env.fs.open_inode(old).unwrap();
    env.fs.open_inode(outside).unwrap();

    // Root swap: +staged copy, -exclusive bytes of the replaced tree, in the same commit.
    // `keep` stays reachable through `outside`, so its bytes remain counted.
    env.fs
        .copy_tree(
            edit(&env.fs, src, Some(dst), "dst"),
            &AtomicBool::new(false),
        )
        .unwrap();
    assert_eq!(env.retired(), 1, "the replaced tree is not reaped yet");
    let after_copy = 4 * SOURCE.len() + SHARED.len();
    env.assert_exact(after_copy);
    let outside = env.fs.lookup(1, "outside").unwrap();
    assert_eq!(env.fs.getattr(outside).unwrap().nlink, 2);
    assert!(env.fs.getattr(old).unwrap().nlink > 64);
    env.fs.write(old, 128, b"detached").unwrap();
    env.fs
        .setattr(
            old,
            &FileSetAttributes {
                size: Some(3),
                ..Default::default()
            },
        )
        .unwrap();
    env.assert_exact(after_copy);
    // Retained outside handles still change usage once, even with a retired hard link.
    env.fs.write(outside, SHARED.len() as u64, b"+").unwrap();
    env.assert_exact(after_copy + 1);

    // Tree-replacing rename: the copied `dst` is retired, `src` takes its place.
    let copied = env.fs.lookup(1, "dst").unwrap();
    env.fs
        .rename_tree_condition(edit(&env.fs, src, Some(copied), "dst"))
        .unwrap();
    let after_rename = 2 * SOURCE.len() + SHARED.len() + 1;
    env.assert_exact(after_rename);

    // Restart and deferred reaping only reclaim storage; accounting is already final.
    drop(env);
    let env = open_accounted(dir.path(), false);
    env.assert_exact(after_rename);
    // The reaper is suspended on reopen. Both retained inode IDs still resolve.
    env.fs.open_inode(old).unwrap();
    env.fs.open_inode(outside).unwrap();
    env.fs.write(old, 64, b"unreachable").unwrap();
    env.assert_exact(after_rename);
    // The last live link goes away while its legacy physical retired link still exists.
    env.fs.remove(1, "outside").unwrap();
    env.assert_exact(2 * SOURCE.len());
    env.fs.write(outside, 256, b"unreachable").unwrap();
    env.assert_exact(2 * SOURCE.len());
    env.fs.link(outside, 1, "outside").unwrap();
    let relinked = 2 * SOURCE.len() + 256 + b"unreachable".len();
    env.assert_exact(relinked);
    env.fs.close_inode(old).unwrap();
    env.fs.close_inode(outside).unwrap();
    env.fs.resume_reclamation();
    env.reap_all();
    env.assert_exact(relinked);
    assert!(env.fs.getattr(old).is_err());
    let mut buf = vec![0u8; SHARED.len()];
    let outside = env.fs.lookup(1, "outside").unwrap();
    assert_eq!(env.fs.read(outside, 0, &mut buf).unwrap(), SHARED.len());
    assert_eq!(buf, SHARED);
}
