//! Deterministic output and allocation regressions for training and LIRE.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    collections::BTreeMap,
    mem::size_of,
};

use vector::{
    DistanceMetric, DistanceMetricExt, Error, KmeansConfig, QuantizerKind, RawEncoding, Result,
    spfresh::{
        CentroidDirectory, DirEntry, InMemoryPostingStorage, PostingList, PostingListAppendScratch,
        PostingListId, PostingStorage, SpfreshConfig, VectorDelete, VectorUpsert, apply_mutations,
        lire::{LirePhase, apply_mutations_checked},
    },
    train_kmeans,
};

const METRICS: [DistanceMetric; 3] = [
    DistanceMetric::L2,
    DistanceMetric::Dot,
    DistanceMetric::Cosine,
];

#[derive(Clone, Copy, Default, Debug)]
struct AllocStats {
    allocated: usize,
    live: isize,
    peak: usize,
}

thread_local! {
    static ACTIVE: Cell<Option<AllocStats>> = const { Cell::new(None) };
}

fn record_change(allocated: usize, released: usize) {
    let _ = ACTIVE.try_with(|cell| {
        if let Some(mut stats) = cell.get() {
            stats.allocated += allocated;
            stats.live += allocated as isize - released as isize;
            stats.peak = stats.peak.max(stats.live.max(0) as usize);
            cell.set(Some(stats));
        }
    });
}

struct CountingAlloc;

// Only this test binary uses the allocator. Thread-local accounting excludes
// test-harness allocations and measures requested bytes, not allocator/RSS noise.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the caller's valid layout unchanged.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_change(layout.size(), 0);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the caller's valid layout unchanged.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record_change(layout.size(), 0);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record_change(0, layout.size());
        // SAFETY: Forward the original pointer and layout unchanged.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Forward the original pointer, layout and requested size unchanged.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            record_change(
                new_size.saturating_sub(layout.size()),
                layout.size().saturating_sub(new_size),
            );
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOCATOR: CountingAlloc = CountingAlloc;

fn measure<T>(run: impl FnOnce() -> T) -> (T, AllocStats) {
    assert!(ACTIVE.get().is_none());
    ACTIVE.set(Some(AllocStats::default()));
    let result = run();
    let Some(stats) = ACTIVE.take() else {
        panic!("allocation measurement must remain active");
    };
    (result, stats)
}

#[test]
fn deterministic_training_preserves_baseline() -> Result<()> {
    // Axis-aligned, exactly representable inputs keep golden values portable
    // across scalar/SIMD kernels, including normalization and duplicate rows.
    let vectors = [
        2., 0., 4., 0., 8., 0., 2., 0., -2., 0., -4., 0., -8., 0., -2., 0.,
    ];
    // Captured from the original flattening trainer, with the full Dot run's
    // iteration count corrected for worst-sample reseeding. Cap 0 is unbounded;
    // cap 5 exercises reservoir order; cap 1 forces empty-cluster recovery.
    for (metric, full, subset, single) in [
        (
            DistanceMetric::L2,
            ([-4., 0., 2.6666667, 0., 8., 0.], 2, 26.666666626930237),
            ([-2., 0., 2., 0., -4., 0.], 1, 0.),
            ([2., 0., 2., 0., 2., 0.], 1, 0.),
        ),
        (
            DistanceMetric::Dot,
            ([-4., 0., 2., 0., 4., 0.], 3, -128.),
            ([2., 0., 2., 0., -2.6666667, 0.], 2, -29.33333396911621),
            ([2., 0., 2., 0., 2., 0.], 1, -4.),
        ),
        (
            DistanceMetric::Cosine,
            ([-1., 0., 1., 0., 1., 0.], 1, 0.),
            ([-1., 0., 1., 0., 1., 0.], 2, 0.),
            ([1., 0., 1., 0., 1., 0.], 1, 0.),
        ),
    ] {
        for (cap, (centroids, iters, inertia)) in [(8, full), (5, subset), (0, full), (1, single)] {
            let cfg = KmeansConfig {
                nlist: 3,
                max_iters: 12,
                seed: 42,
                max_train_samples: cap,
                metric,
                ..KmeansConfig::new(3)
            };
            let model = train_kmeans(&vectors, 2, &cfg)?;
            assert_eq!(model.centroids, centroids, "{metric:?} cap={cap}");
            assert_eq!(model.iters, iters, "{metric:?} cap={cap}");
            assert_eq!(model.inertia, inertia, "{metric:?} cap={cap}");
        }
    }
    Ok(())
}

#[test]
fn dot_empty_cluster_reseeds_first_maximum_assignment_distance() -> Result<()> {
    struct Case {
        vectors: &'static [f32],
        nlist: usize,
        seed: u64,
        distances: &'static [f32],
        worst_idx: usize,
    }

    // Each seed produces exactly one empty cluster on the first Lloyd pass.
    // The first sample is never the worst one, including the distinct tied rows.
    for case in [
        Case {
            vectors: &[4., 0., 2., 0.],
            nlist: 2,
            seed: 2,
            distances: &[-16., -8.],
            worst_idx: 1,
        },
        Case {
            vectors: &[4., 0., 0.25, 0.],
            nlist: 2,
            seed: 2,
            distances: &[-16., -1.],
            worst_idx: 1,
        },
        Case {
            vectors: &[0.5, 0., 0.25, 0.],
            nlist: 2,
            seed: 2,
            distances: &[-0.25, -0.125],
            worst_idx: 1,
        },
        Case {
            vectors: &[4., 0., 2., 1., 2., -1.],
            nlist: 2,
            seed: 3,
            distances: &[-16., -8., -8.],
            worst_idx: 1,
        },
        Case {
            vectors: &[4., 0., 0., 0., 2., 0.],
            nlist: 2,
            seed: 3,
            distances: &[-16., 0., -8.],
            worst_idx: 1,
        },
        Case {
            vectors: &[4., 0., 3., 0., 2., 0., -0.125, 0.],
            nlist: 3,
            seed: 14,
            distances: &[-16., -12., -8., 0.25],
            worst_idx: 3,
        },
    ] {
        let mut cfg = KmeansConfig {
            max_iters: 0,
            seed: case.seed,
            metric: DistanceMetric::Dot,
            ..KmeansConfig::new(case.nlist)
        };
        let initial = train_kmeans(case.vectors, 2, &cfg)?;
        let (rows, remainder) = case.vectors.as_chunks::<2>();
        assert!(remainder.is_empty());
        let mut counts = vec![0; case.nlist];
        let distances: Vec<_> = rows
            .iter()
            .map(|row| {
                let nearest = initial.assign_nearest(row);
                counts[nearest] += 1;
                cfg.metric.distance(row, initial.centroid(nearest))
            })
            .collect();
        assert_eq!(distances, case.distances);
        let worst_distance = distances.iter().copied().reduce(f32::max).unwrap();
        let worst_idx = distances.iter().position(|&d| d == worst_distance).unwrap();
        assert_eq!(worst_idx, case.worst_idx);
        let mut empty = (0..case.nlist).filter(|&c| counts[c] == 0);
        let empty_idx = empty.next().expect("fixture must produce an empty cluster");
        assert!(empty.next().is_none());

        cfg.max_iters = 1;
        let trained = train_kmeans(case.vectors, 2, &cfg)?;
        assert_eq!(
            trained.centroid(empty_idx),
            &rows[worst_idx],
            "worst assignment distance {worst_distance}"
        );
        assert_eq!(
            trained.inertia,
            distances.iter().map(|&d| f64::from(d)).sum::<f64>()
        );
        assert_eq!(trained.iters, 1);
        let repeated = train_kmeans(case.vectors, 2, &cfg)?;
        assert_eq!(trained.centroids, repeated.centroids);
        assert_eq!(trained.inertia, repeated.inertia);
    }
    Ok(())
}

#[test]
fn l2_and_cosine_empty_cluster_recovery_preserves_centroid_invariants() -> Result<()> {
    // Duplicated rows force the third centroid to receive no assignments;
    // all assignment distances tie at zero, so recovery uses the first row.
    let vectors = [2., 0., 2., 0., 0., 4.];
    for (metric, expected_initial, expected_trained) in [
        (
            DistanceMetric::L2,
            [2., 0., 0., 4., 0., 4.],
            [2., 0., 0., 4., 2., 0.],
        ),
        (
            DistanceMetric::Cosine,
            [1., 0., 0., 1., 0., 1.],
            [1., 0., 0., 1., 1., 0.],
        ),
    ] {
        let mut cfg = KmeansConfig {
            max_iters: 0,
            seed: 3,
            metric,
            ..KmeansConfig::new(3)
        };
        let initial = train_kmeans(&vectors, 2, &cfg)?;
        assert_eq!(initial.centroids, expected_initial);
        let assignments: Vec<_> = vectors
            .as_chunks::<2>()
            .0
            .iter()
            .map(|row| initial.assign_nearest(row))
            .collect();
        assert_eq!(assignments, [0, 0, 1]);

        cfg.max_iters = 1;
        let trained = train_kmeans(&vectors, 2, &cfg)?;
        assert_eq!(trained.centroids, expected_trained);
        assert_eq!((trained.iters, trained.inertia), (1, 0.0));
        let repeated = train_kmeans(&vectors, 2, &cfg)?;
        assert_eq!(trained.centroids, repeated.centroids);
        assert_eq!(trained.inertia, repeated.inertia);
    }
    Ok(())
}

#[test]
fn training_shape_and_iteration_boundaries() -> Result<()> {
    for metric in METRICS {
        let mut cfg = KmeansConfig {
            metric,
            ..KmeansConfig::new(2)
        };
        assert!(train_kmeans(&[1., 2.], 0, &cfg).is_err());
        assert!(train_kmeans(&[1., 2., 3.], 2, &cfg).is_err());
        assert!(train_kmeans(&[], 2, &cfg).is_err());
        assert!(train_kmeans(&[1., 2.], 2, &cfg).is_err());
        cfg.nlist = 0;
        assert!(train_kmeans(&[1., 2.], 2, &cfg).is_err());

        cfg.nlist = 1;
        cfg.max_iters = 0;
        let model = train_kmeans(&[0., 8.], 2, &cfg)?;
        assert_eq!(
            model.centroids,
            if metric == DistanceMetric::Cosine {
                vec![0., 1.]
            } else {
                vec![0., 8.]
            }
        );
        assert_eq!((model.iters, model.inertia), (0, 0.0));

        cfg.max_iters = 2;
        let model = train_kmeans(&[0., 0.], 2, &cfg)?;
        assert_eq!(model.centroids, [0., 0.]);
        assert_eq!(model.iters, 1);
        // Degenerate cosine vectors are left unchanged; their distance is 1,
        // not 0, even when the centroid is zero.
        assert_eq!(
            model.inertia,
            if metric == DistanceMetric::Cosine {
                1.0
            } else {
                0.0
            }
        );
    }
    Ok(())
}

const DIM: usize = 64;
const ROWS: usize = 256;

fn split_vectors() -> Vec<f32> {
    let mut vectors = vec![0.; ROWS * DIM];
    for (i, row) in vectors.as_chunks_mut::<DIM>().0.iter_mut().enumerate() {
        row[0] = if i % 2 == 0 { 2. } else { -2. };
    }
    vectors
}

#[test]
fn bounded_training_allocations() -> Result<()> {
    let vectors = split_vectors();
    for metric in METRICS {
        for cap in [ROWS, 129] {
            let cfg = KmeansConfig {
                nlist: 2,
                max_train_samples: cap,
                metric,
                ..KmeansConfig::new(2)
            };
            // Warm up CPU dispatch before accounting for scratch.
            train_kmeans(&vectors, DIM, &cfg)?;
            let (model, stats) = measure(|| train_kmeans(&vectors, DIM, &cfg));
            assert_eq!(model?.centroids.len(), 2 * DIM);
            let index_bytes = cap * size_of::<usize>();
            let init_dist_bytes = cap * size_of::<f32>();
            let centroid_bytes = 2 * DIM * size_of::<f32>();
            let lloyd_bytes = centroid_bytes + 2 * DIM * size_of::<f64>() + 2 * size_of::<usize>();
            let normalized_bytes = if metric == DistanceMetric::Cosine {
                cap * DIM * size_of::<f32>()
            } else {
                0
            };
            // Only the index, optional normalized rows, codebook, initialization
            // distances, accumulator, counts and previous centroids may allocate.
            let allocated_budget =
                index_bytes + normalized_bytes + centroid_bytes + init_dist_bytes + lloyd_bytes;
            let trainer_bytes = centroid_bytes + init_dist_bytes.max(lloyd_bytes);
            let peak_budget = if normalized_bytes == 0 {
                index_bytes + trainer_bytes
            } else {
                // Cosine releases the sample indices after normalization.
                normalized_bytes + index_bytes.max(trainer_bytes)
            };
            assert!(
                stats.allocated <= allocated_budget,
                "{metric:?} cap={cap}: {stats:?}, allowed {allocated_budget} B total"
            );
            assert!(
                stats.peak <= peak_budget,
                "{metric:?} cap={cap}: {stats:?}, allowed {peak_budget} B peak"
            );
            assert_eq!(stats.live, centroid_bytes as isize, "{metric:?} cap={cap}");
            println!("{metric:?} cap={cap}: {stats:?}");
        }
    }
    Ok(())
}

#[test]
fn bounded_lire_split_allocations() -> Result<()> {
    let vectors = split_vectors();
    let upserts: Vec<_> = vectors
        .as_chunks::<DIM>()
        .0
        .iter()
        .enumerate()
        .map(|(i, vector)| VectorUpsert {
            id: i as u64 + 1,
            version: 1,
            pk_hash: 0,
            old_list_id: None,
            vector,
        })
        .collect();
    for metric in METRICS {
        let mut cfg = SpfreshConfig::new(DIM, metric, QuantizerKind::RaBitQ4);
        cfg.raw_encoding = RawEncoding::Float16;
        cfg.max_list_size = ROWS - 1;
        cfg.min_list_size = 1;
        cfg.k_neighbors = 0;
        let dir = CentroidDirectory::new(cfg)?;
        let mut storage = InMemoryPostingStorage::new();
        let initial = apply_mutations(&dir, &mut storage, &upserts[..ROWS - 1], &[])?;
        assert_eq!(initial.directory.entries.len(), 1);
        storage.apply(&initial);
        let (split, stats) = measure(|| {
            apply_mutations(&initial.directory, &mut storage, &upserts[ROWS - 1..], &[])
        });
        let split = split?;
        assert_eq!(split.splits, 1);
        assert_eq!(split.directory.entries.len(), 2);
        assert_eq!(
            split
                .updated_lists
                .iter()
                .map(|list| list.len())
                .sum::<usize>(),
            ROWS
        );
        // Parent removal and exact record preservation (no missing, duplicated
        // or orphaned postings after applying the split).
        let parent_id = initial.directory.entries[0].list_id;
        assert_eq!(split.deleted_list_ids, [parent_id]);
        storage.apply(&split);
        assert!(storage.get(parent_id).is_none());
        assert_eq!(storage.len(), 2);
        let mut ids: Vec<_> = split
            .updated_lists
            .iter()
            .flat_map(|list| list.record_ids.iter().copied())
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, (1..=ROWS as u64).collect::<Vec<_>>());

        // 64-bit, pinned-toolchain baseline for this RaBitQ4/Float16 split:
        // 382,240 B cumulative and 241,344 B peak across all three metrics.
        // Account for the full training-copy removal (L2/Dot) plus the dead
        // Lloyd scratch arrays (all metrics). A small headroom of 512 B leaves
        // the ceiling below baseline even for Cosine's smaller improvement.
        let saved_sample_bytes = if metric == DistanceMetric::Cosine {
            0
        } else {
            ROWS * DIM * size_of::<f32>()
        };
        let dead_lloyd_bytes = ROWS * (size_of::<usize>() + size_of::<f32>());
        let allocated_budget = 382_240 - saved_sample_bytes - dead_lloyd_bytes + 512;
        assert!(
            stats.allocated <= allocated_budget,
            "{metric:?} split: {stats:?}, allowed {allocated_budget} B total"
        );
        assert!(
            stats.peak <= 240_000,
            "{metric:?} split: {stats:?}, allowed 240000 B peak"
        );
        println!("{metric:?} split: {stats:?}");
    }
    Ok(())
}

struct OwnedPostingStorage(BTreeMap<PostingListId, PostingList>);

impl PostingStorage for OwnedPostingStorage {
    fn load_list(&mut self, list_id: PostingListId) -> Result<PostingList> {
        self.0.remove(&list_id).ok_or(Error::NotFound)
    }
}

/// List `list_id` of the fixture holding exactly the rows at `offsets`, in that order.
fn lire_list(
    cfg: &SpfreshConfig,
    list_id: u32,
    rows: u32,
    offsets: impl IntoIterator<Item = u32>,
) -> Result<PostingList> {
    let mut centroid = vec![0.; cfg.dim];
    centroid[0] = list_id as f32;
    let mut row = centroid.clone();
    let mut list = PostingList::new(cfg, list_id, u64::from(list_id), centroid);
    let mut scratch = PostingListAppendScratch::default();
    for offset in offsets {
        let id = u64::from(list_id * rows + offset);
        (row[1], row[2]) = (offset as f32, (offset % 7) as f32);
        list.append_vector_with_scratch(id, id + 1, id + 2, &row, &mut scratch)?;
    }
    Ok(list)
}

fn lire_finish_fixture(dim: usize, rows: u32) -> Result<(CentroidDirectory, OwnedPostingStorage)> {
    let cfg = SpfreshConfig::new(dim, DistanceMetric::L2, QuantizerKind::RaBitQ4);
    let mut dir = CentroidDirectory::new(cfg)?;
    dir.global_version = 17;
    dir.next_list_id = 10;

    let mut lists = BTreeMap::new();
    for list_id in [9, 5, 2] {
        let list = lire_list(&dir.config, list_id, rows, 0..rows)?;
        dir.entries.push(DirEntry {
            list_id,
            version: list.version,
            count: rows,
            centroid: list.centroid.clone(),
        });
        lists.insert(list_id, list);
    }
    Ok((dir, OwnedPostingStorage(lists)))
}

#[test]
fn lire_finish_moves_dirty_lists_without_allocating_duplicate_buffers() -> Result<()> {
    // Deleted offsets, (slot, offset) moves and survivor count of a 34-row list.
    // Offset 20 repeats the ID of offset 3; slots 32 and 33 open a second block.
    type Case = (&'static [u64], &'static [(usize, u32)], usize);
    const DELETES: [Case; 9] = [
        (&[], &[], 34),
        (&[99], &[], 34),
        (&[98, 99], &[], 34),
        (&[5], &[(5, 33)], 33),
        (&[33], &[], 33),
        (&[5, 5], &[(5, 33)], 33),
        (&[3], &[(3, 33)], 33),
        (&[3, 99], &[(3, 33), (20, 32)], 32),
        (&[1, 30, 31, 32, 33], &[(1, 29)], 29),
    ];
    for (kind, version) in [
        (QuantizerKind::RaBitQ4, 7),
        (QuantizerKind::Int8Scalar, u64::MAX),
    ] {
        let cfg = SpfreshConfig::new(8, DistanceMetric::L2, kind);
        let build = |offsets: Vec<u32>, version| -> Result<PostingList> {
            let mut list = lire_list(&cfg, 2, 34, offsets)?;
            for id in list.record_ids.iter_mut().filter(|id| **id == 68 + 20) {
                *id = 68 + 3;
            }
            list.version = version;
            Ok(list)
        };
        for (deleted, moves, len) in DELETES {
            let mut survivors: Vec<_> = (0..34).collect();
            for &(slot, offset) in moves {
                survivors[slot] = offset;
            }
            survivors.truncate(len);
            let expected = build(survivors, version.saturating_add(u64::from(len < 34)))?;
            let mut actual = build((0..34).collect(), version)?;
            let ids: Vec<_> = deleted.iter().map(|offset| 68 + offset).collect();
            assert_eq!(actual.remove_records_batch(&ids), 34 - len, "{deleted:?}");
            // The frame holds IDs, versions, hashes, codes, packed lanes and raw digests.
            assert_eq!(actual.encode()?, expected.encode()?, "{kind:?} {deleted:?}");
            assert_eq!(actual.raw_vecs, expected.raw_vecs);
            assert_eq!(actual.rabitq1_codes, expected.rabitq1_codes);
        }
    }

    let (dir, mut storage) = lire_finish_fixture(768, 128)?;
    let delete_from = |list_id| VectorDelete {
        id: *storage.0[&list_id].record_ids.last().unwrap(),
        list_id,
    };
    let deletes = [
        delete_from(9),
        VectorDelete { id: 0, list_id: 5 },
        delete_from(2),
    ];

    let mut expected_dir = dir.clone();
    expected_dir.entries.sort_by_key(|entry| entry.list_id);
    expected_dir.global_version += 1;
    let mut expected = Vec::new();
    for delete in [deletes[2], deletes[0]] {
        let before = &storage.0[&delete.list_id];
        // Deleting the tail leaves the other original rows in place.
        let mut after = lire_list(&dir.config, delete.list_id, 128, 0..127)?;
        after.version = before.version + 1;
        let entry = expected_dir
            .entries
            .iter_mut()
            .find(|e| e.list_id == delete.list_id)
            .unwrap();
        entry.count -= 1;
        entry.version += 1;
        expected.push((before.raw_vecs.as_ptr(), after));
    }

    // The final Split -> Prepare checkpoint starts outcome assembly after all
    // posting mutations. Measure finish and its surrounding Prepare checks only.
    let mut previous_phase = None;
    let mut finish_start = None;
    let (outcome, stats) = measure(|| {
        apply_mutations_checked(&dir, &mut storage, &[], &deletes, |phase| {
            if previous_phase == Some(LirePhase::Split) && phase == LirePhase::Prepare {
                assert!(finish_start.is_none());
                finish_start = ACTIVE.get().map(|stats| stats.allocated);
            }
            previous_phase = Some(phase);
            Ok::<_, Error>(())
        })
    });
    let outcome = outcome?;
    assert!(
        storage.0.is_empty(),
        "both dirty lists and the clean list must load"
    );
    assert_eq!(outcome.directory.encode()?, expected_dir.encode()?);
    assert!(outcome.deleted_list_ids.is_empty());
    assert!(outcome.moved_records.is_empty());
    assert_eq!(
        (outcome.splits, outcome.merges, outcome.reassigned_vectors),
        (0, 0, 0)
    );
    assert_eq!(outcome.updated_lists.len(), expected.len());

    // The finish bookkeeping must fit below even one cloned raw vector column.
    let allocated = stats.allocated - finish_start.expect("finish checkpoint");
    let raw_bytes = expected[0].1.raw_vecs.len();
    println!("finish allocated {allocated} B for two dirty lists ({raw_bytes} B raw per list)");
    assert!(
        allocated < raw_bytes,
        "finish allocated {allocated} B, enough to duplicate a {raw_bytes} B raw column"
    );
    for (actual, (original_raw, expected)) in outcome.updated_lists.iter().zip(expected) {
        assert_eq!(
            (actual.list_id, actual.version),
            (expected.list_id, expected.version)
        );
        assert_eq!(actual.raw_vecs.as_ptr(), original_raw);
        assert_eq!(actual.encode()?, expected.encode()?);
    }
    Ok(())
}

#[test]
fn lire_finish_rejects_duplicate_ids_across_dirty_and_clean_lists() -> Result<()> {
    let (dir, mut storage) = lire_finish_fixture(8, 17)?;
    let dirty = &storage.0[&2];
    let duplicate = dirty.record_ids[0];
    let removed = *dirty.record_ids.last().unwrap();
    storage.0.get_mut(&5).unwrap().record_ids[0] = duplicate;

    let deletes = [
        VectorDelete {
            id: removed,
            list_id: 2,
        },
        VectorDelete { id: 0, list_id: 5 },
    ];
    let error = apply_mutations(&dir, &mut storage, &[], &deletes).unwrap_err();
    assert!(matches!(error, Error::Corruption(message)
        if message.as_ref() == format!("duplicate live VectorRecordId {duplicate} across SPFresh posting lists")));
    Ok(())
}

#[test]
fn lire_append_tracks_sparse_original_entry_position_and_ties() -> Result<()> {
    let (mut dir, mut storage) = lire_finish_fixture(4, 2)?;
    dir.config.min_list_size = 0;
    dir.entries.insert(
        0,
        DirEntry {
            list_id: 999,
            version: 1,
            count: 0,
            centroid: vec![1.0],
        },
    );
    dir.entries[2].centroid = dir.entries[3].centroid.clone(); // id 5 ties id 2 at index 3
    let (v_tie, v_nine) = ([2.0, 0.0, 0.0, 0.0], [9.0, 0.0, 0.0, 0.0]);
    let up = |id, version, vector| VectorUpsert {
        id,
        version,
        pk_hash: id,
        old_list_id: None,
        vector,
    };
    let upserts = [up(100, 7, &v_tie), up(101, 8, &v_nine)];
    let abort = apply_mutations_checked(&dir, &mut storage, &upserts, &[], |phase| {
        (phase != LirePhase::Prepare)
            .then_some(())
            .ok_or(Error::NotFound)
    });
    assert!(matches!(abort, Err(Error::NotFound)));
    let before: Vec<_> = dir.entries.iter().map(|e| e.version).collect();
    let out = apply_mutations(&dir, &mut storage, &upserts, &[])?;
    assert_eq!(
        (dir.assign_nearest(&v_tie), dir.assign_nearest(&v_nine)),
        (Some(2), Some(9))
    );
    assert_eq!(out.moved_records, [(100, 2, 7), (101, 9, 8)]);
    assert_eq!(
        (out.splits, out.merges, out.directory.global_version),
        (0, 0, 18)
    );
    let meta: Vec<_> = out
        .directory
        .entries
        .iter()
        .map(|e| (e.list_id, e.count, e.version))
        .collect();
    assert_eq!(
        meta,
        [
            (2, 3, before[3] + 1),
            (5, 2, before[2]),
            (9, 3, before[1] + 1),
            (999, 0, 1)
        ]
    );
    Ok(())
}
