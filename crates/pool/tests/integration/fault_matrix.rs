use crate::support::{create_image, pattern_bytes, raw_store, read_object, run_online_gc};
use contracts::DecisionOutbox;
use model::{DatasetId, Error, ObjectCondition, Result};
use pool::{Pool, QuotaDecision, QuotaEnforcer, QuotaRule, QuotaScope};
use std::{
    collections::BTreeMap,
    io::{Cursor, ErrorKind},
    time::Duration,
};
use volume::{
    Limits, PAGE_BYTES,
    device::{FaultAction, FaultInjection, Group},
};

const BUCKET: DatasetId = DatasetId(41);

fn is_space_exhausted(err: &Error) -> bool {
    err.is_reserve_exhausted()
        || matches!(err, Error::ResourceExhausted(m) if m.contains("capacity limit exceeded") || m.contains("no free slots"))
        || matches!(err, Error::Io(e) if e.kind() == ErrorKind::StorageFull)
}

#[test]
fn enospc_storage_full_fails_closed_preserves_data_and_recovers_after_grow() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("enospc.img");
    let limits = Limits::default();
    let pool = Pool::create_image(&path, 16 << 20, limits.clone())?;
    let objects = pool.offline_user_objects();

    let mut expected: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (idx, key) in ["anchor/a", "anchor/b"].into_iter().enumerate() {
        let payload = pattern_bytes(32 * 1024, (idx + 1) as u64);
        objects.put_object_bytes(BUCKET, key, &payload, ObjectCondition::Missing, b"anchor")?;
        expected.insert(key.to_owned(), payload);
    }

    const FILL_BUCKET: DatasetId = DatasetId(42);
    let (mut rejected_key, mut rejected_payload) = (None, Vec::new());
    let mut gen_before = raw_store(&pool).generation()?;
    for seq in 0u64..512 {
        let (key, payload) = (
            format!("fill/{seq:03}"),
            pattern_bytes(64 * 1024, 1000 + seq),
        );
        gen_before = raw_store(&pool).generation()?;
        match objects.put_object_bytes(
            FILL_BUCKET,
            &key,
            &payload,
            ObjectCondition::Missing,
            b"fill",
        ) {
            Ok(_) => {}
            Err(err) if is_space_exhausted(&err) => {
                rejected_key = Some(key);
                rejected_payload = payload;
                break;
            }
            Err(other) => return Err(other),
        }
    }
    let rejected_key = rejected_key.expect("bounded image must hit ENOSPC");

    assert!(matches!(
        objects.head_object(FILL_BUCKET, &rejected_key),
        Err(Error::NotFound)
    ));
    assert_eq!(raw_store(&pool).generation()?, gen_before);
    assert!(!raw_store(&pool).is_fenced());

    let listed = objects.list_objects(BUCKET, "", None, 128)?;
    assert_eq!(
        listed
            .objects
            .iter()
            .map(|o| o.key.as_str())
            .collect::<Vec<_>>(),
        expected.keys().map(String::as_str).collect::<Vec<_>>()
    );
    for (k, p) in &expected {
        assert_eq!(
            read_object(objects.as_ref(), &objects.head_object(BUCKET, k)?),
            *p
        );
    }

    // Reopen while disk-full and verify consistency, then free space + grow + retry.
    drop((objects, pool));
    let pool = Pool::open(std::slice::from_ref(&path), limits.clone())?;
    let objects = pool.offline_user_objects();
    assert!(matches!(
        objects.head_object(FILL_BUCKET, &rejected_key),
        Err(Error::NotFound)
    ));
    for (k, p) in &expected {
        assert_eq!(
            read_object(objects.as_ref(), &objects.head_object(BUCKET, k)?),
            *p
        );
    }

    let mut cursor = None;
    loop {
        let page = objects.list_objects(FILL_BUCKET, "", cursor.as_deref(), 128)?;
        for obj in &page.objects {
            objects.delete_object(FILL_BUCKET, &obj.key, ObjectCondition::Any)?;
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    drop(objects);
    let extra = dir.path().join("enospc-grow.img");
    raw_store(&pool).join_online_image(&extra, 256 << 20)?;
    assert!(run_online_gc(&pool)?.ran);
    let _ = pool.blob().slab().compact()?;
    drop(pool);

    let pool = Pool::open(&[path.clone(), extra.clone()], limits.clone())?;
    let objects = pool.offline_user_objects();
    objects.put_object_bytes(
        BUCKET,
        &rejected_key,
        &rejected_payload,
        ObjectCondition::Missing,
        b"recovered",
    )?;
    expected.insert(rejected_key, rejected_payload);
    let extra_payload = pattern_bytes(96 * 1024, 9999);
    objects.put_object(
        BUCKET,
        "post-grow/ok",
        &mut Cursor::new(&extra_payload),
        ObjectCondition::Missing,
        b"after-grow",
    )?;
    expected.insert("post-grow/ok".into(), extra_payload);
    drop((objects, pool));

    let pool = Pool::open(&[path, extra], limits)?;
    let objects = pool.offline_user_objects();
    for (k, p) in &expected {
        assert_eq!(
            read_object(objects.as_ref(), &objects.head_object(BUCKET, k)?),
            *p
        );
    }
    assert!(pool.metadata().scan_outbox(None, 128)?.is_empty());
    Ok(())
}

#[test]
fn segment_reserve_exhaustion_fails_closed_and_recovers_after_gc_reclaim() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("reserve.img");
    let limits = Limits::default();
    let (live_a, live_b) = (pattern_bytes(64 * 1024, 11), pattern_bytes(64 * 1024, 22));
    {
        let pool = Pool::create_image(&path, 768 << 20, limits.clone())?;
        let objects = pool.offline_user_objects();
        objects.put_object_bytes(BUCKET, "live/a", &live_a, ObjectCondition::Missing, b"a")?;
        objects.put_object_bytes(BUCKET, "live/b", &live_b, ObjectCondition::Missing, b"b")?;
        drop(objects);
        pool.drain(Duration::from_secs(2))?;
    }
    {
        let mut group = Group::open(std::slice::from_ref(&path))?;
        let root = group.root();
        loop {
            match group.append_page(&[0; PAGE_BYTES]) {
                Ok(_) => {}
                Err(err) if err.is_reserve_exhausted() => break,
                Err(err) => return Err(err),
            }
        }
        assert_eq!(group.empty_segment_capacity(PAGE_BYTES)?, 2);
        group.commit(root)?;
    }

    let pool = Pool::open(std::slice::from_ref(&path), limits.clone())?;
    let objects = pool.offline_user_objects();
    let gen_before = raw_store(&pool).generation()?;
    let blocked = pattern_bytes(48 * 1024, 33);
    assert!(
        objects
            .put_object_bytes(
                BUCKET,
                "blocked/by-reserve",
                &blocked,
                ObjectCondition::Missing,
                b"blocked"
            )
            .unwrap_err()
            .is_reserve_exhausted()
    );
    assert_eq!(raw_store(&pool).generation()?, gen_before);
    assert!(matches!(
        objects.head_object(BUCKET, "blocked/by-reserve"),
        Err(Error::NotFound)
    ));
    assert_eq!(
        read_object(objects.as_ref(), &objects.head_object(BUCKET, "live/a")?),
        live_a
    );
    assert_eq!(
        read_object(objects.as_ref(), &objects.head_object(BUCKET, "live/b")?),
        live_b
    );

    drop(objects);
    pool.drain(Duration::from_secs(2))?;
    assert!(pool::gc::sweep_indexed(&pool)?.free_segments >= 1);
    drop(pool);

    let pool = Pool::open(std::slice::from_ref(&path), limits)?;
    let objects = pool.offline_user_objects();
    let rec = objects
        .put_object_bytes(
            BUCKET,
            "blocked/by-reserve",
            &blocked,
            ObjectCondition::Missing,
            b"rec",
        )?
        .into_info();
    assert_eq!(read_object(objects.as_ref(), &rec), blocked);
    assert_eq!(
        read_object(objects.as_ref(), &objects.head_object(BUCKET, "live/a")?),
        live_a
    );
    assert_eq!(
        read_object(objects.as_ref(), &objects.head_object(BUCKET, "live/b")?),
        live_b
    );
    Ok(())
}

#[test]
fn memory_budget_and_write_limit_exhaustion_fails_closed_and_recovers_on_release() -> Result<()> {
    let dir = tempfile::tempdir()?;

    // 1. Live memory budget saturation -> fail-closed -> recovery on drop.
    let tight_limits = Limits::for_memory_budget(8 * 1024 * 1024)?;
    let mem_path = create_image(dir.path(), "mem-cap.img", 16 << 20, tight_limits.clone())?;
    {
        let pool = Pool::open(&[mem_path], tight_limits.clone())?;
        let objects = pool.offline_user_objects();
        let store = raw_store(&pool);
        let seed = pattern_bytes(16 * 1024, 51);
        objects.put_object_bytes(BUCKET, "seed/1", &seed, ObjectCondition::Missing, b"s1")?;
        let gen_before = store.generation()?;

        let mut leases = Vec::new();
        for chunk in [128 * 1024, 32 * 1024, 8 * 1024, 4 * 1024] {
            while let Ok(lease) = store.reserve_memory(chunk) {
                leases.push(lease);
            }
        }
        assert!(!leases.is_empty());

        let blocked = pattern_bytes(32 * 1024, 52);
        assert!(matches!(
            objects.put_object_bytes(
                BUCKET,
                "budget/denied",
                &blocked,
                ObjectCondition::Missing,
                b"denied"
            ),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            store.transaction(|tx| tx.put(b"budget/raw-denied", b"value")),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(!store.is_fenced() && store.budget_stats().peak_bytes <= tight_limits.memory_bytes);

        drop(leases);
        assert_eq!(store.generation()?, gen_before);
        assert!(matches!(
            objects.head_object(BUCKET, "budget/denied"),
            Err(Error::NotFound)
        ));
        assert!(store.get(b"budget/raw-denied")?.is_none());
        let ok = objects
            .put_object_bytes(
                BUCKET,
                "budget/denied",
                &blocked,
                ObjectCondition::Missing,
                b"ok",
            )?
            .into_info();
        assert_eq!(read_object(objects.as_ref(), &ok), blocked);
        assert_eq!(
            read_object(objects.as_ref(), &objects.head_object(BUCKET, "seed/1")?),
            seed
        );
    }

    // 2. Strict max_write_operations / max_write_bytes caps fail closed.
    let batch_limits = Limits {
        max_write_operations: 4,
        max_write_bytes: 32 * 1024,
        ..Limits::default()
    };
    let batch_path = create_image(dir.path(), "batch-cap.img", 16 << 20, Limits::default())?;
    {
        let pool = Pool::open(&[batch_path], batch_limits)?;
        let store = raw_store(&pool);
        store.transaction(|tx| tx.put(b"cap/base", b"baseline"))?;
        let gen_before = store.generation()?;

        assert!(matches!(
            store.transaction(|tx| {
                for i in 0..5u8 {
                    tx.put(&[b'k', i], b"v")?;
                }
                Ok(())
            }),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            store.transaction(|tx| tx.put(b"cap/oversized", &vec![0xAB; 40 * 1024])),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(!store.is_fenced() && store.generation()? == gen_before);
        assert_eq!(
            store.get(b"cap/base")?.as_deref(),
            Some(b"baseline".as_slice())
        );
        assert!(store.get(b"cap/oversized")?.is_none() && store.get(&[b'k', 0])?.is_none());
        store.transaction(|tx| tx.put(b"cap/ok", &vec![0xCD; 8 * 1024]))?;
        assert_eq!(store.get(b"cap/ok")?.unwrap().len(), 8 * 1024);
    }

    // 3. Hard QuotaEnforcer cap fails closed and recovers after deletion.
    let quota_path = create_image(dir.path(), "quota-cap.img", 16 << 20, Limits::default())?;
    {
        let pool = Pool::open(&[quota_path], Limits::default())?;
        let objects = pool.offline_user_objects();
        let enforcer = QuotaEnforcer::new();
        let scope = QuotaScope::bucket("strict-cap");
        enforcer.set_rule(
            scope.clone(),
            QuotaRule {
                soft_bytes: Some(192 * 1024),
                hard_bytes: Some(256 * 1024),
                max_iops: None,
                max_bandwidth_bps: None,
                warn_at_pct: 75,
            },
            1_000,
        )?;

        let chunk_sz = 128 * 1024u64;
        for (i, key) in ["q/1", "q/2"].into_iter().enumerate() {
            assert!(
                enforcer
                    .admit_write(&scope, chunk_sz, chunk_sz, chunk_sz, 1_000)?
                    .is_allowed()
            );
            objects.put_object_bytes(
                BUCKET,
                key,
                &pattern_bytes(chunk_sz as usize, 70 + i as u64),
                ObjectCondition::Missing,
                b"q",
            )?;
            enforcer.apply_usage_delta(&scope, chunk_sz as i64, chunk_sz as i64)?;
        }
        let denied = enforcer.admit_write(&scope, chunk_sz, chunk_sz, chunk_sz, 1_000)?;
        assert_eq!(denied.capacity, QuotaDecision::RejectHardLimit);
        assert!(matches!(
            objects.head_object(BUCKET, "q/3"),
            Err(Error::NotFound)
        ));

        objects.delete_object(BUCKET, "q/1", ObjectCondition::Any)?;
        enforcer.apply_usage_delta(&scope, -(chunk_sz as i64), -(chunk_sz as i64))?;
        assert!(
            enforcer
                .admit_write(&scope, chunk_sz, chunk_sz, chunk_sz, 1_000)?
                .is_allowed()
        );
        let data3 = pattern_bytes(chunk_sz as usize, 73);
        let obj3 = objects
            .put_object_bytes(BUCKET, "q/3", &data3, ObjectCondition::Missing, b"q3")?
            .into_info();
        enforcer.apply_usage_delta(&scope, chunk_sz as i64, chunk_sz as i64)?;
        assert_eq!(read_object(objects.as_ref(), &obj3), data3);
        assert_eq!(enforcer.usage(&scope)?.logical_bytes, 2 * chunk_sz);
    }
    Ok(())
}

#[test]
fn injected_io_faults_during_object_publication_fence_and_recover_atomically() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let (v1, v2, v3) = (
        pattern_bytes(48 * 1024, 301),
        pattern_bytes(48 * 1024, 302),
        pattern_bytes(32 * 1024, 303),
    );

    for (label, event, action) in [
        ("fail-before-1", 1, FaultAction::FailBefore),
        ("fail-after-1", 1, FaultAction::FailAfter),
        ("tear-1", 1, FaultAction::Tear { bytes: 17 }),
    ] {
        let path = dir.path().join(format!("io-fault-{label}.img"));
        {
            let pool = Pool::create_image(&path, 16 << 20, limits.clone())?;
            let objects = pool.offline_user_objects();
            objects.put_object_bytes(BUCKET, "alpha", &v1, ObjectCondition::Missing, b"v1")?;
            {
                let raw = raw_store(&pool);
                let mut tx = raw.begin_write()?;
                tx.inject_fault(Some(FaultInjection { event, action }))?;
                tx.abort()?;
            }
            let res = objects
                .put_object_bytes(BUCKET, "alpha", &v2, ObjectCondition::Any, b"v2")
                .and_then(|_| raw_store(&pool).flush_delta_overlay());
            assert!(res.is_err() && raw_store(&pool).is_fenced(), "{label}");
            assert!(
                objects
                    .put_object_bytes(BUCKET, "beta", &v3, ObjectCondition::Missing, b"beta")
                    .is_err()
            );
        }
        let pool = Pool::open(std::slice::from_ref(&path), limits.clone())?;
        let objects = pool.offline_user_objects();
        let actual = read_object(objects.as_ref(), &objects.head_object(BUCKET, "alpha")?);
        assert!(actual == v1 || actual == v2, "{label}");
        assert!(matches!(
            objects.head_object(BUCKET, "beta"),
            Err(Error::NotFound)
        ));
        let beta = objects
            .put_object_bytes(BUCKET, "beta", &v3, ObjectCondition::Missing, b"post")?
            .into_info();
        assert_eq!(read_object(objects.as_ref(), &beta), v3);
        assert!(pool.metadata().scan_outbox(None, 128)?.is_empty());
    }
    Ok(())
}
