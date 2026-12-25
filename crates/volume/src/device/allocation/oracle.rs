//! Seeded check that nothing a root slot or a reader can reach is offered again and
//! that pinned bytes never change. `PAGE_ORACLE_{SEEDS,STEPS}` lengthen the run.

use crate::{
    Address, Error, KvOp, Limits, PAGE_BYTES, SegmentRef, Snapshot, Store,
    device::{AlignedPage, FaultAction, FaultInjection, Group, allocation::PageMap, io},
    format,
    page::PageRead,
    tree::Tree,
};
use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    time::Duration,
};

type Model = BTreeMap<Vec<u8>, Vec<u8>>;
type Pages = HashMap<Address, [u8; PAGE_BYTES]>;
type Pin = (Snapshot, Model, Pages);
type Edit = (Vec<u8>, Option<Vec<u8>>);

struct Random(u64, u8);

impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }

    fn entry(&mut self) -> Edit {
        let n = self.below(40);
        let mut key = format!("key-{n:02}").into_bytes();
        key.resize(if n.is_multiple_of(7) { 700 } else { key.len() }, b'k');
        key.push(self.1);
        let lengths = [8, 200, 255, 256, 257, 4096, 5000, 9000];
        let value = (self.below(4) != 0)
            .then(|| vec![self.below(256) as u8; lengths[self.below(8) as usize]]);
        (key, value)
    }
}

fn open(path: &Path) -> Store {
    Store::open(&[path.to_path_buf()], Limits::default()).unwrap()
}

fn create() -> (tempfile::TempDir, PathBuf, Store) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pages.img");
    drop(Group::create_image(&path, 16 << 20).unwrap());
    let store = open(&path);
    (dir, path, store)
}

fn contents(snapshot: &Snapshot) -> Model {
    let mut rows = snapshot.try_clone().unwrap().export(None).unwrap();
    let mut model = Model::new();
    while let Some(row) = rows.next_row().unwrap() {
        model.insert(row.key().to_vec(), row.value().to_vec());
    }
    model
}

/// Every page under `root`, as the device holds it.
fn pages(group: &Group, root: Option<Address>) -> Pages {
    let mut pages = Pages::new();
    Tree::new(root)
        .visit_pages(group, |address| {
            pages.insert(address, group.read_page(address)?);
            Ok(())
        })
        .unwrap();
    pages
}

/// Recovery's choices: a failed commit leaves a newer slot without a witness.
fn slot_roots(group: &Group) -> impl Iterator<Item = Option<Address>> {
    format::ROOT_OFFSETS.iter().filter_map(|&offset| {
        let mut page = AlignedPage::zeroed();
        io::read(&group.devices[0].physical.file, offset, page.as_mut_slice()).unwrap();
        let root = format::Root::decode(&page).ok()?;
        (root.generation <= group.generation()).then_some(root.app_root)
    })
}

/// Returns how many tree pages now sit where a tree once held other bytes.
fn check(store: &Store, model: &Model, pins: &[Pin], held: &mut Pages) -> usize {
    assert_eq!(contents(&store.snapshot().unwrap()), *model);
    for (snapshot, expected, _) in pins {
        assert_eq!(contents(snapshot), *expected);
    }
    let group = store.inner.group.lock().unwrap();
    for root in slot_roots(&group).chain([group.root()]) {
        for address in pages(&group, root).keys() {
            assert!(!group.pages.is_hole(*address), "{address:?} is reachable");
        }
    }
    for (_, _, pinned) in pins {
        for (address, bytes) in pinned {
            assert!(
                !group.pages.is_hole(*address),
                "reusable {address:?} is pinned"
            );
            assert_eq!(group.read_page(*address).unwrap(), *bytes, "{address:?}");
        }
    }
    let current = pages(&group, group.root()).into_iter();
    current
        .filter(|&(address, bytes)| held.insert(address, bytes).is_some_and(|old| old != bytes))
        .count()
}

fn pin(store: &Store, model: &Model) -> Pin {
    let snapshot = store.snapshot().unwrap();
    let group = store.inner.group.lock().unwrap();
    let pages = pages(&group, group.root());
    (snapshot, model.clone(), pages)
}

/// One transaction of up to eight edits. `false` is a definite refusal.
fn write(store: &Store, model: &mut Model, random: &mut Random, abort: bool) -> bool {
    let edits: Vec<_> = (0..=random.below(8)).map(|_| random.entry()).collect();
    let result = store.transaction_wait(Duration::from_secs(30), |tx| {
        for (key, value) in &edits {
            match value {
                Some(value) => tx.put(key, value)?,
                None => tx.delete(key)?,
            }
        }
        match abort {
            true => Err(Error::Conflict("abort".into())),
            false => Ok(()),
        }
    });
    match result {
        Ok(()) => apply(model, edits),
        Err(Error::ResourceExhausted(_) | Error::Conflict(_)) => return false,
        Err(error) => panic!("{error:?}"),
    }
    true
}

fn apply(model: &mut Model, edits: Vec<Edit>) {
    for (key, value) in edits {
        match value {
            Some(value) => model.insert(key, value),
            None => model.remove(&key),
        };
    }
}

/// A fault at some I/O of one commit, then recovery to the old or the new state.
fn fault(store: Store, path: &Path, model: &mut Model, random: &mut Random) -> Store {
    let (key, value) = random.entry();
    let mut next = model.clone();
    apply(&mut next, vec![(key.clone(), value.clone())]);
    let mut tx = store.begin_write().unwrap();
    match &value {
        Some(value) => tx.put(&key, value).unwrap(),
        None => tx.delete(&key).unwrap(),
    }
    tx.inject_fault(Some(FaultInjection {
        event: 1 + random.below(12) as usize,
        action: FaultAction::FailAfter,
    }))
    .unwrap();
    let committed = tx.commit().is_ok();
    drop(store);
    let store = open(path);
    let actual = contents(&store.snapshot().unwrap());
    assert!(actual == next || (!committed && actual == *model));
    *model = actual;
    store
}

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |value| value.parse().unwrap())
}

/// Says where a run stood, only when it fails there.
struct At([u64; 3]);

impl Drop for At {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("failed at seed, step, choice {:?}", self.0);
        }
    }
}

#[test]
fn reusable_pages_are_never_reachable_and_pinned_bytes_never_change() {
    let steps = setting("PAGE_ORACLE_STEPS", 400);
    for seed in 1..=setting("PAGE_ORACLE_SEEDS", 2) {
        let (_dir, path, mut store) = create();
        let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15), 0);
        let (mut model, mut pins) = (Model::new(), Vec::new());
        let (mut held, mut reused) = (Pages::new(), 0);
        for step in 0..steps {
            let choice = random.below(16);
            let _at = At([seed, step, choice]);
            match choice {
                0..=5 => {
                    write(&store, &mut model, &mut random, false);
                }
                6 => assert!(!write(&store, &mut model, &mut random, true)),
                7 | 8 => {
                    let (key, value) = random.entry();
                    let operation = match &value {
                        Some(value) => KvOp::Put(&key, value),
                        None => KvOp::Delete(&key),
                    };
                    match store.commit_kv_ops(&[operation], Duration::from_secs(5)) {
                        Ok(()) => apply(&mut model, vec![(key, value)]),
                        Err(Error::ResourceExhausted(_)) => {}
                        Err(error) => panic!("{error:?}"),
                    }
                }
                9 => match store.flush_delta_overlay() {
                    Ok(_) | Err(Error::ResourceExhausted(_)) => {}
                    Err(error) => panic!("{error:?}"),
                },
                10 | 11 => {
                    if pins.len() == 2 {
                        pins.remove(0);
                    }
                    pins.push(pin(&store, &model));
                }
                12 | 13 => {
                    pins.pop();
                }
                14 => {
                    pins.clear();
                    drop(store);
                    store = open(&path);
                }
                _ => {
                    pins.clear();
                    store = fault(store, &path, &mut model, &mut random);
                }
            }
            reused += check(&store, &model, &pins, &mut held);
        }
        assert!(reused > 100, "seed {seed} reused {reused}");
    }
}

fn churn(store: &Store, model: &mut Model, random: &mut Random, writes: usize) {
    for _ in 0..writes {
        write(store, model, random, false);
    }
}

#[test]
fn walk_that_races_writes_offers_nothing_live_or_pinned() {
    let (_dir, _path, store) = create();
    let (mut random, mut model) = (Random(7, 0), Model::new());
    let (mut held, mut reused) = (Pages::new(), 0);
    for _ in 0..14 {
        let pinned = pin(&store, &model);
        churn(&store, &mut model, &mut random, 12);
        store.inner.delta_overlay.bg_flush.join_walk();
        let (mut walk, reader) = {
            let mut group = store.inner.group.lock().unwrap();
            let walk = group.begin_walk().unwrap();
            (walk, group.snapshot_reader().unwrap())
        };
        churn(&store, &mut model, &mut random, 6);
        let result = walk.run(&reader, &Default::default());
        drop(reader);
        store.inner.group.lock().unwrap().finish_walk(walk, result);
        churn(&store, &mut model, &mut random, 6);
        reused += check(&store, &model, &[pinned], &mut held);
    }
    assert!(reused > 0);
}

#[test]
fn extent_that_is_queued_changing_or_newly_written_is_left_alone() {
    let (_dir, _path, store) = create();
    let (mut random, mut model) = (Random(11, 0), Model::new());
    churn(&store, &mut model, &mut random, 150);
    let proof = store.generation().unwrap();
    churn(&store, &mut model, &mut random, 20);
    store.seal_active_data_segments().unwrap();
    let segment = SegmentRef::from_address(store.root().unwrap().unwrap());
    // An extent proof that is older than a hole write must not queue the extent.
    assert_eq!(store.retire_closed_segments(&[segment], proof).unwrap(), 0);
    store.inner.delta_overlay.bg_flush.join_walk();
    let mut group = store.inner.group.lock().unwrap();
    // The only extent: untouched, rewritten mid-walk, then queued before a walk.
    for (rewritten, queued) in [(false, false), (true, false), (false, true)] {
        group.pages.clear();
        if queued {
            group.pages.retire_extent(segment);
        }
        let mut walk = group.begin_walk().unwrap();
        let result = walk.run(&group.snapshot_reader().unwrap(), &Default::default());
        if rewritten {
            group.pages.forget((segment.device, segment.segment));
        }
        group.finish_walk(walk, result);
        group.release_unshared_pages().unwrap();
        assert_eq!(group.pages.free_pages(|_| true) == 0, rewritten || queued);
    }
    // However many extents hold holes, none is turned away.
    group.pages.clear();
    let proof = group.generation();
    let first = Address {
        offset: PAGE_BYTES as u32,
        ..group.root().unwrap()
    };
    let spread = (1..=600).map(|segment| Address { segment, ..first });
    group.pages.retire(proof, spread.collect());
    // Not before both root slots have passed the proof.
    assert!(group.releasable_pages(|_| true).is_empty());
    group.release_unshared_pages().unwrap();
    assert_eq!(group.pages.free_pages(|_| true), 600);
    let taken = std::iter::from_fn(|| group.pages.take(proof, |_| true));
    assert_eq!(taken.count(), 600);
}

#[test]
fn writable_pages_follow_eligible_members_at_one_generation() -> crate::Result<()> {
    use crate::SEGMENT_BYTES;

    let payload = SEGMENT_BYTES as usize - PAGE_BYTES;
    let capacity = format::DATA_START + SEGMENT_BYTES * 3 / 2;
    for (segments, full) in [(9, 4), (7, 3)] {
        let dir = tempfile::tempdir()?;
        let mut group = Group::create_image(dir.path().join("control"), segments * SEGMENT_BYTES)?;
        let member = group.join_image(dir.path().join("member"), capacity)?;
        let generation = group.generation();
        let both = group.writable_pages()?;
        group.maintenance_mode(true);
        group.exclude_device(member)?;
        assert_eq!(group.empty_segment_capacity(payload)?, full);
        let warm = group.writable_pages()?;
        group.rollback_uncommitted()?;
        let cold = group.writable_pages()?;
        assert_eq!(group.writable_pages()?, cold);
        let aborted = group.finish_remove_device(member, |_| Err(Error::NotFound));
        assert!(matches!(aborted, Err(Error::NotFound)));
        group.maintenance_mode(false);
        assert_eq!(group.generation(), generation);
        assert_eq!((warm, group.writable_pages()?), (cold, both));
    }
    Ok(())
}

#[test]
fn another_walk_waits_for_commits_unless_capacity_changed_without_one() {
    let mut pages = PageMap::default();
    assert!(pages.start_walk() && !pages.start_walk(), "one at a time");
    pages.end_walk();
    pages.walked(10, false);
    assert!(!pages.walk_due(73) && pages.walk_due(74));
    let news: [fn(&mut PageMap); 3] = [
        |pages| pages.forget((0, 1)),
        // A reader held pages back, then let go.
        |pages| {
            pages.note_release(true, false);
            pages.note_release(false, true);
        },
        PageMap::wake,
    ];
    for tell in news {
        assert!(!pages.walk_due(10));
        tell(&mut pages);
        assert!(pages.walk_due(10) && pages.start_walk());
        pages.end_walk();
    }
}

#[test]
fn concurrent_writers_keep_every_acknowledged_value() {
    let (_dir, path, store) = create();
    let written: Vec<Model> = std::thread::scope(|scope| {
        let writers: Vec<_> = (1..=4u8)
            .map(|writer| {
                let store = &store;
                scope.spawn(move || {
                    let (mut random, mut model) = (Random(writer.into(), writer), Model::new());
                    churn(store, &mut model, &mut random, 60);
                    model
                })
            })
            .collect();
        writers.into_iter().map(|w| w.join().unwrap()).collect()
    });
    let expected: Model = written.into_iter().flatten().collect();
    drop(store);
    assert_eq!(contents(&open(&path).snapshot().unwrap()), expected);
}

/// A chunk that needs more pages than are free is applied in smaller parts, live and
/// at the next open.
#[test]
fn both_flushes_apply_a_chunk_in_parts_when_pages_run_short() {
    let (dir, path, _) = create();
    // All the updates fit one flush chunk, live and at the next open.
    let limits = Limits {
        max_write_operations: 4096,
        ..Limits::for_memory_budget(16 << 20).unwrap()
    };
    let store = Store::open(std::slice::from_ref(&path), limits.clone()).unwrap();
    let (wait, key) = (Duration::from_secs(30), |n| {
        format!("row-{n:05}").into_bytes()
    });
    let spare = || {
        let group = store.inner.group.lock().unwrap();
        group.writable_pages().unwrap() - group.page_floors().total()
    };
    let mut rows = 0;
    while spare() > 48 {
        let put = store.transaction_wait(wait, |tx| {
            (rows..rows + 32).try_for_each(|n| tx.put(&key(n), &[1; 200]))
        });
        put.unwrap();
        rows += 32;
    }
    store.set_overlay_flush_threshold_bytes(1 << 20).unwrap();
    let held = store.reserve_pages(1).unwrap();
    let keys: Vec<_> = (0..rows).step_by(40).map(key).collect();
    let updates: Vec<_> = keys.iter().map(|k| KvOp::Put(k, &[2; 200])).collect();
    store.commit_kv_ops(&updates, wait).unwrap();
    let expected = contents(&store.snapshot().unwrap());
    let copy = dir.path().join("abrupt-end.img");
    std::fs::copy(&path, &copy).unwrap();
    let group = Group::open(&[copy]).unwrap();
    let clock = std::sync::Arc::new(model::time::SystemClock);
    let recovered = Store::new_with_overlay_threshold(group, limits.clone(), 64 << 10, clock);
    assert_eq!(contents(&recovered.unwrap().snapshot().unwrap()), expected);
    store.flush_delta_overlay().unwrap();
    assert_eq!(contents(&store.snapshot().unwrap()), expected);

    // A mandatory commit that cannot fit rolls back; nothing is fenced or lost,
    // other claims stay, and claims given up unused are news for the walk.
    let claims = &store.inner.delta_overlay.claims;
    let mut reserve = store.reserve_pages(0).unwrap();
    let mut tx = store.begin_write_reserved(&mut reserve, wait).unwrap();
    let refused = (0..400).try_for_each(|n| tx.put(&key(n), &[3; 5000]));
    let refused = refused.and_then(|()| tx.commit());
    assert!(matches!(refused, Err(Error::ResourceExhausted(_))));
    assert!(!store.is_fenced() && claims.claimed() == 1);
    assert_eq!(contents(&store.snapshot().unwrap()), expected);
    drop(held);
    assert!(claims.take_abandoned());
    drop(reserve);

    // A writer only asks for a walk, which finds again what a dropped map held.
    let writable = || store.inner.group.lock().unwrap().writable_pages().unwrap();
    let forget = || {
        store.inner.delta_overlay.bg_flush.join_walk();
        store.inner.group.lock().unwrap().pages.clear();
        writable()
    };
    let before = forget();
    store.delete_kv(&key(0)).unwrap();
    store.inner.delta_overlay.bg_flush.join_walk();
    assert!(writable() > before);
    // Closing the store joins a walk that may still run.
    forget();
    store.delete_kv(&key(1)).unwrap();
    let inner = std::sync::Arc::downgrade(&store.inner);
    drop(store);
    assert_eq!(inner.strong_count(), 0);
}

#[test]
fn small_stores_fill_to_their_floors_then_remove_write_and_reopen() {
    // What an agent derives in the chart's 256 MiB pod: 65 % of it.
    let limits = Limits::for_memory_budget(166 << 20).unwrap();
    let row = |n: usize| (format!("row-{n:06}").into_bytes(), vec![n as u8; 1024]);
    let put = |store: &Store, from: usize, count: usize| {
        let rows: Vec<_> = (from..from + count).map(row).collect();
        let ops: Vec<_> = rows.iter().map(|(k, v)| KvOp::Put(k, v)).collect();
        store.commit_kv_ops(&ops, Duration::from_secs(30))
    };
    // Replaced pages return once a flush and the page walk are done.
    let settle = |store: &Store| {
        store.flush_delta_overlay().unwrap();
        store.inner.delta_overlay.bg_flush.join_walk();
    };
    for mib in [16, 32, 64] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("small.img");
        drop(Group::create_image(&path, mib << 20).unwrap());
        let open = || Store::open(std::slice::from_ref(&path), limits.clone()).unwrap();
        let (store, mut rows, mut step) = (open(), 0, 256);
        while step > 0 {
            match put(&store, rows, step) {
                Ok(()) => rows += step,
                Err(Error::ResourceExhausted(_)) => step /= 2,
                Err(error) => panic!("{error:?}"),
            }
            settle(&store);
        }
        let group = store.inner.group.lock().unwrap();
        // The layout's pages less the floors are usable. Three of them may stay free
        // (extent header, one refused row) besides those awaiting release.
        let usable = group.page_capacity() - group.page_floors().total();
        let live = pages(&group, group.root()).len() as u64;
        assert!(
            live + 3 + group.pages.pending_pages() >= usable,
            "{mib} MiB: {live}"
        );
        drop(group);
        let pinned = store.snapshot().unwrap();
        (0..rows / 4).for_each(|n| store.delete_kv(&row(n).0).unwrap());
        assert_eq!(contents(&pinned), (0..rows).map(row).collect());
        drop(pinned);
        settle(&store);
        put(&store, rows, 32).unwrap();
        drop(store);
        let kept = (rows / 4..rows + 32).map(row).collect();
        assert_eq!(contents(&open().snapshot().unwrap()), kept, "{mib} MiB");
    }
}
