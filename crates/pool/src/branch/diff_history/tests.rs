use super::super::{
    BranchStore, DecodedTableRow, MergeApplierRegistry, TableBranchDecoder,
    diff_scan::scan_typed_page,
};
use super::*;
use contracts::{
    branch::{
        BranchDiffKind, BranchId, BranchScope, CreateBranchReq, DiffBranchReq, DiffKey,
        TypedChangePayload,
    },
    table::{AttributeValue, Item, KeyScalar, TABLE_KEY_PREFIX, TableId, TableKey},
};
use model::Error;
use volume::{
    Limits, Store,
    budget::{Class, MemoryBudget},
    device::Group,
};

#[test]
fn expired_window_releases_full_budget_before_cold_collection() -> Result<()> {
    let bytes = Limits::min_memory_bytes();
    let budget = MemoryBudget::new(Limits::for_memory_budget(bytes)?)?;
    let owner = Weak::new();
    let full = || -> Result<RunStorage> {
        Ok(RunStorage::Small {
            keys: vec![vec![1]],
            _memory: budget.reserve(bytes, Class::General)?,
        })
    };
    let make_run = || -> Result<SharedRun> {
        Ok(Arc::new(Mutex::new(HistoryRun {
            owner: owner.clone(),
            storage: full()?,
        })))
    };
    let old = Window {
        store: [1; 16],
        binding: [2; 32],
        lower: 1,
        upper: 2,
    };
    let new = Window { upper: 3, ..old };
    // Zero TTL places the deadline exactly at insertion, without sleeps.
    let cache: ShardedTtlClockCache<Window, SharedRun> =
        ShardedTtlClockCache::new(64, Duration::ZERO);
    cache.insert(old, make_run()?);
    assert_eq!(budget.stats().used_bytes, bytes);
    let (reader, cached) = get_or_collect_run(&cache, new, &owner, full)?;
    assert!(!cached);
    assert!(cache.is_empty());
    assert_eq!(budget.stats().used_bytes, bytes);

    cache.insert(new, Arc::clone(&reader));
    assert!(matches!(
        get_or_collect_run(&cache, old, &owner, full),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(cache.is_empty());
    {
        let guard = reader.lock();
        let RunStorage::Small { keys, .. } = &guard.storage else {
            panic!("expected small run");
        };
        assert_eq!(keys, &[vec![1]]);
    }
    assert_eq!(budget.stats().used_bytes, bytes);
    drop(reader);
    assert_eq!(budget.stats().used_bytes, 0);

    let cache: ShardedTtlClockCache<Window, SharedRun> =
        ShardedTtlClockCache::new(64, Duration::from_secs(300));
    cache.insert(old, make_run()?);
    let (first, cached_first) = get_or_collect_run(&cache, old, &owner, || {
        panic!("live first page recollected")
    })?;
    assert!(cached_first);
    let (second, cached_second) = get_or_collect_run(&cache, old, &owner, full)?;
    assert!(cached_second);
    assert!(Arc::ptr_eq(&first, &second));
    cache.remove(&old);
    drop(first);
    assert_eq!(budget.stats().used_bytes, bytes);
    drop(second);
    assert_eq!(budget.stats().used_bytes, 0);
    Ok(())
}

use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct Rows {
    payloads: AtomicUsize,
}
impl TableBranchDecoder for Rows {
    fn row_prefix(&self, _: &volume::Snapshot, _: &str) -> Result<Vec<u8>> {
        Ok(TABLE_KEY_PREFIX.to_vec())
    }

    fn decode_row(
        &self,
        _: &volume::Snapshot,
        key: &[u8],
        value: Option<&[u8]>,
    ) -> Result<Option<DecodedTableRow>> {
        if let Some(bytes) = value {
            self.payloads.fetch_add(1, Ordering::Relaxed);
            assert_eq!(bytes.len(), 32 * 1024);
            assert!(bytes.iter().all(|b| *b == b'x'));
        }
        Ok(Some(DecodedTableRow {
            table_id: TableId(1),
            table_name: "rows".into(),
            key: TableKey {
                pk: KeyScalar::String(model::hex::encode(key)),
                sk: None,
            },
            pk: Item::from([("id".into(), AttributeValue::S(model::hex::encode(key)))]),
            item: value.map(|_| Item::new()),
        }))
    }
}

#[test]
fn wide_row_preflight_and_apply_agree_across_tombstone_boundary() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("rows.img"), 64 << 20)?,
        Limits::default(),
    )?);
    let branches = BranchStore::new(store.clone());
    let key = |id: u8| [TABLE_KEY_PREFIX, &[id]].concat();
    let wide = vec![b'x'; 32 * 1024];
    for id in 1..=3 {
        branches.put_main(&key(id), b"base")?;
    }
    let fork = |branches: &BranchStore, name: &str| {
        branches.create_branch(&CreateBranchReq {
            branch_id: BranchId::parse(name)?,
            parent_branch: None,
            scope: BranchScope::Table("rows".into()),
            as_of: None,
            owner: None,
        })
    };
    let source = fork(&branches, "wide")?;
    let view = branches.open_view(&source.branch_id, None)?;
    view.put(&key(1), &wide)?;
    view.delete(&key(2))?;
    view.put(&key(3), &wide)?;
    branches.put_main(&key(1), &wide)?;
    let rows = Arc::new(Rows::default());
    let registry = MergeApplierRegistry::new().with_table_decoder(rows.clone());
    let branches = branches.with_merge_registry(Arc::new(registry.clone()));
    let req = DiffBranchReq {
        source_branch: BranchId::main(),
        target_branch: source.branch_id.clone(),
        cursor: None,
        limit: Some(1),
    };
    let (cold, cold_stats) = branches.diff_branches_with_stats(&req)?;
    assert!(cold_stats.history_index_visits > 0);
    assert!(cold.next_cursor.is_some());
    assert_eq!(cold.entries[0].change, BranchDiffKind::Added);
    let (warm, warm_stats) = branches.diff_branches_with_stats(&req)?;
    assert_eq!(warm_stats.history_index_visits, 0);
    assert_eq!(warm.entries, cold.entries);
    assert_eq!(warm.next_cursor, cold.next_cursor);
    let tail = branches.diff_branches(&DiffBranchReq {
        cursor: warm.next_cursor,
        ..req.clone()
    })?;
    assert_eq!(tail.entries[0].change, BranchDiffKind::Modified);
    assert!(tail.next_cursor.is_none());
    assert!(RUNS.is_empty());

    let snap = store.snapshot()?;
    let scan = |decode_payload, merge_candidates, after: Option<&[u8]>| {
        scan_typed_page(
            &mut ScanCtx {
                history_index_visits: 0,
                peak_history_keys: 0,
                catalog: &branches,
                snap: &snap,
                registry: &registry,
                source_ref: &source,
                detail: false,
                read_only: true,
                decode_payload,
                restore_cut: None,
                merge_candidates,
            },
            &BranchId::main(),
            after,
            1,
        )
    };
    let display = scan(false, false, None)?;
    assert_eq!(display.changes[0].raw_key, key(2));
    assert!(display.has_more);
    let tail = scan(false, false, display.last_raw_key.as_deref())?;
    assert_eq!(tail.changes[0].raw_key, key(3));
    assert!(!tail.has_more);

    let mut cursor = None;
    for id in 1..=3 {
        let pre = scan(false, true, cursor.as_deref())?;
        assert_eq!(rows.payloads.load(Ordering::Relaxed), 0);
        let apply = scan(true, true, cursor.as_deref())?;
        // No payload decoding for a tombstone or the next page’s lookahead.
        assert_eq!(
            rows.payloads.swap(0, Ordering::Relaxed),
            usize::from(id != 2)
        );
        assert_eq!(pre.last_raw_key, Some(key(id)));
        assert_eq!(pre.last_raw_key, apply.last_raw_key);
        assert_eq!(pre.has_more, id < 3);
        let change = &pre.changes[0];
        assert_eq!(change.main_changed, id == 1);
        let entry = &change.typed.entry;
        assert_eq!(entry, &apply.changes[0].typed.entry);
        assert_eq!(entry.base_etag, Some(branch::codec::row_etag(b"base")));
        assert_eq!(
            entry.main_etag,
            Some(branch::codec::row_etag(if id == 1 {
                &wide
            } else {
                b"base"
            }))
        );
        assert_eq!(
            entry.branch_etag,
            (id != 2).then(|| branch::codec::row_etag(&wide))
        );
        assert_eq!(
            entry.change,
            if id == 2 {
                BranchDiffKind::Deleted
            } else {
                BranchDiffKind::Modified
            }
        );
        assert!(matches!(
            change.typed.payload,
            TypedChangePayload::TableItem { item: None, .. }
        ));
        let TypedChangePayload::TableItem { item, .. } = &apply.changes[0].typed.payload else {
            panic!("expected table row")
        };
        assert_eq!(item.is_some(), id != 2);
        cursor = pre.last_raw_key;
    }
    drop(snap);

    // Force both small-to-spill transitions (probe-limit and page-cap) without re-walking.
    let key16 = |id: u16| [TABLE_KEY_PREFIX, &id.to_be_bytes()].concat();
    let hex16 = |id: u16| AttributeValue::S(model::hex::encode(&key16(id)));
    let put_batch = |keys: Vec<Vec<u8>>| -> Result<()> {
        store.transaction(|tx| {
            let gen_id = crate::branch::allocate_main_generation(tx)?;
            let put = branch::keys::HistoryChangeKind::Put;
            for k in &keys {
                crate::branch::record_main_preimage(tx, k, gen_id, put)?;
                let val = if k[0] == TABLE_KEY_PREFIX[0] {
                    &wide[..]
                } else {
                    b"x"
                };
                tx.put(k, val)?;
            }
            Ok(())
        })
    };
    let diff_all = |target: BranchId| -> Result<(Vec<AttributeValue>, Vec<u64>)> {
        let (mut cursor, mut out, mut visits) = (None, Vec::new(), Vec::new());
        loop {
            let (page, stats) = branches.diff_branches_with_stats(&DiffBranchReq {
                target_branch: target.clone(),
                cursor,
                limit: Some(50),
                ..req.clone()
            })?;
            visits.push(stats.history_index_visits);
            out.extend(page.entries.into_iter().filter_map(|e| match e.key {
                DiffKey::Table { pk, .. } => pk.get("id").cloned(),
                _ => None,
            }));
            cursor = page.next_cursor;
            if cursor.is_none() {
                return Ok((out, visits));
            }
        }
    };

    let probe = fork(&branches, "spill-probe")?;
    put_batch((70u16..150).map(key16).collect())?;
    put_batch((0u16..80).map(key16).collect())?;
    let want_probe: Vec<_> = (0u16..150).map(hex16).collect();
    assert_eq!(diff_all(probe.branch_id)?, (want_probe, vec![160, 0, 0]));

    let cap = fork(&branches, "spill-page-cap")?;
    for b in 0u16..3 {
        let k = |i: u16| {
            if !(5..205).contains(&i) {
                key16(200 + i)
            } else {
                [b"o/", &i.to_be_bytes()[..]].concat()
            }
        };
        put_batch((b * 70..(b + 1) * 70).map(k).collect())?;
    }
    let want_cap: Vec<_> = (200u16..205).chain(405u16..410).map(hex16).collect();
    assert_eq!(diff_all(cap.branch_id)?, (want_cap, vec![210]));
    assert!(RUNS.is_empty());
    Ok(())
}
