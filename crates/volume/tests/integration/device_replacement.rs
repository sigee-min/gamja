use crate::support::{create_store, open_store};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    os::unix::fs::FileExt,
    path::Path,
    time::Duration,
};
use volume::{
    Error, Limits, PAGE_BYTES, Store,
    device::{FaultAction, FaultInjection, Group},
    format::{
        self, DeviceHeader, Root,
        transition::{INTENT_OFFSET, Phase, Record, TARGET_OFFSET},
    },
};

fn btree_base(path: &Path) -> u64 {
    volume::block_container::BlockContainer::probe_superblock(path)
        .ok()
        .flatten()
        .map_or(0, |sb| sb.btree_region.offset)
}

fn page(path: &Path, at: u64) -> [u8; 4096] {
    let base = btree_base(path);
    let mut file = File::open(path).unwrap();
    file.seek(SeekFrom::Start(base + at)).unwrap();
    let mut b = [0; 4096];
    file.read_exact(&mut b).unwrap();
    b
}

fn root(path: &Path) -> Root {
    let header = DeviceHeader::decode(&page(path, 0)).unwrap_or_else(|_| {
        let retired = Record::decode(&page(path, INTENT_OFFSET)).unwrap();
        assert_eq!(retired.phase, Phase::RetiredSource);
        retired.header
    });
    Group::inspect_authoritative_root(path, &header).unwrap()
}

#[test]
fn interrupted_data_member_recovery_and_active_target_protection() -> volume::Result<()> {
    {
        let dir = tempfile::tempdir()?;
        let (control, source, target) = (
            dir.path().join("control"),
            dir.path().join("source"),
            dir.path().join("target"),
        );
        let mut group = Group::create_image(&control, 16 << 20)?;
        let cap0 = group.stats().devices[0].capacity;
        let fill = (cap0 - format::DATA_START - PAGE_BYTES as u64) as usize;
        for _ in 0..fill / PAGE_BYTES {
            group.append_page(&[1; PAGE_BYTES])?;
        }
        group.commit(None)?;
        // Room enough that the open does not look for reusable pages on the full control.
        assert_eq!(group.join_image(&source, 256 << 20)?, 1);
        let store = Store::new(group, Limits::default())?;
        store.transaction(|tx| tx.put(b"key", b"acknowledged on the data member"))?;
        store.drain(Duration::from_secs(1))?;
        assert!(
            store
                .maintenance(|m| {
                    m.group().inject_fault(Some(FaultInjection {
                        event: 12,
                        action: FaultAction::FailBefore,
                    }))?;
                    m.group()
                        .replace_device(1, &target, Some(256 << 20), |_, _| Ok(()))
                })
                .is_err()
        );
        drop(store);
        assert!(
            DeviceHeader::decode(&page(&source, 0)).is_err()
                && DeviceHeader::decode(&page(&target, 0)).is_err()
        );
        let (retired, pending) = (
            Record::decode(&page(&source, INTENT_OFFSET))?,
            Record::decode(&page(&target, TARGET_OFFSET))?,
        );
        assert!(
            retired.phase == Phase::RetiredSource
                && pending.phase == Phase::PendingTarget
                && retired.same_transfer(&pending)
        );
        let authoritative = root(&control);
        assert!(
            authoritative.app_root.unwrap().device == 1
                && Group::recover_replacement(&source, &target, &authoritative)?
        );
        let store = Store::new(Group::open(&[control, target])?, Limits::default())?;
        assert_eq!(
            store.get(b"key")?.unwrap().as_slice(),
            b"acknowledged on the data member"
        );
    }

    let dir = tempfile::tempdir()?;
    let (source, pending, other, nonblank) = (
        dir.path().join("source"),
        dir.path().join("pending"),
        dir.path().join("active"),
        dir.path().join("nonblank"),
    );
    let capacity = 16 << 20;
    let store = create_store(&source, capacity, Limits::default());
    store.transaction(|tx| tx.put(b"key", b"acknowledged in the source"))?;
    store.drain(Duration::from_secs(1))?;
    let file = File::create_new(&nonblank)?;
    file.set_len(capacity)?;
    file.write_all_at(b"old data", capacity - 8)?;
    file.sync_all()?;
    drop(file);
    assert!(matches!(
        store.maintenance(|m| m.group().replace_device(
            0,
            &nonblank,
            Some(capacity),
            |_, _| panic!("nonblank media cannot reach copy")
        )),
        Err(Error::Conflict(_))
    ));
    let stopped = store.maintenance(|m| {
        m.group()
            .replace_device(0, &pending, Some(capacity), |_, _| {
                Err(Error::Conflict("pause before copying".into()))
            })
    });
    assert!(matches!(stopped, Err(Error::Conflict(msg)) if msg == "pause before copying"));
    let proof = page(&pending, TARGET_OFFSET);
    assert_eq!(Record::decode(&proof)?.phase, Phase::PendingTarget);

    let active = create_store(&other, capacity, Limits::default());
    active.transaction(|tx| tx.put(b"key", b"acknowledged on the active target"))?;
    drop(active);
    let active_header = page(&other, 0);
    let other_base = btree_base(&other);
    let f = OpenOptions::new().write(true).open(&other)?;
    f.write_all_at(&proof, other_base + TARGET_OFFSET)?;
    f.sync_all()?;
    drop(f);
    assert!(
        matches!(store.maintenance(|m| m.group().replace_device(0, &other, Some(capacity), |_, _| panic!("an active target cannot reach copy"))), Err(Error::Conflict(msg)) if msg == "replacement target is an active device")
    );
    assert_eq!(page(&other, 0), active_header);

    store.maintenance(|m| {
        m.group()
            .replace_device(0, &pending, Some(capacity), |_, _| Ok(()))
    })?;
    drop(store);
    assert_eq!(
        open_store(&pending, Limits::default())
            .get(b"key")?
            .unwrap()
            .as_slice(),
        b"acknowledged in the source"
    );
    Ok(())
}

fn execute(fault: Option<FaultInjection>) -> usize {
    let d = tempfile::tempdir().unwrap();
    let (a, b) = (d.path().join("source"), d.path().join("target"));
    let store = create_store(&a, 16 << 20, Limits::default());
    let packed_value = [9; PAGE_BYTES];
    store
        .transaction(|tx| {
            tx.put(b"key", b"acknowledged")?;
            tx.put(b"packed", &packed_value)
        })
        .unwrap();
    store.drain(Duration::from_secs(1)).unwrap();
    let events = store
        .maintenance(|m| {
            let _memory = m.reserve_memory(3 << 20)?;
            m.group().inject_fault(fault)?;
            let r = m
                .group()
                .replace_device(0, &b, Some(16 << 20), |_, _| Ok(()));
            let n = m.group().io_events();
            r.map(|_| n)
        })
        .unwrap_or(0);
    drop(store);
    let active = if DeviceHeader::decode(&page(&a, 0)).is_ok() {
        &a
    } else {
        if DeviceHeader::decode(&page(&b, 0)).is_err() {
            Group::recover_replacement(&a, &b, &root(&a)).unwrap();
        }
        &b
    };
    let _ = DeviceHeader::decode(&page(active, 0)).unwrap();
    let reopened = open_store(active, Limits::default());
    assert_eq!(
        (
            reopened.get(b"key").unwrap().unwrap().as_slice(),
            reopened.get(b"packed").unwrap().unwrap().as_slice()
        ),
        (b"acknowledged".as_slice(), &packed_value[..])
    );
    if active == &b {
        assert!(Group::open(&[a]).is_err());
    }
    events
}

#[test]
fn control_replacement_fences_source_skips_free_extents_and_rejects_target_revival() {
    let d = tempfile::tempdir().unwrap();
    let (a, b) = (d.path().join("a"), d.path().join("b"));
    // One closed extent nothing references, ahead of everything written next.
    let store = create_store(&a, 1024 << 20, Limits::default());
    store.drain(Duration::from_secs(2)).unwrap();
    store
        .maintenance(|m| {
            m.group().append_page(&[1; PAGE_BYTES])?;
            m.group().seal_active_segments()?;
            let root = m.group().root();
            m.group().commit(root)
        })
        .unwrap();
    drop(store);
    let store = open_store(&a, Limits::default());
    let payload = vec![7u8; 64 * 1024];
    store
        .transaction(|tx| (0u8..8).try_for_each(|key| tx.put(&[key], &payload)))
        .unwrap();
    store.drain(Duration::from_secs(2)).unwrap();
    store.collect_segments(|_, _| Ok(())).unwrap();
    let tail = store.stats().unwrap().devices[0].committed_tail;
    let (mut planned, mut verified) = (None, 0);
    let copied = store
        .maintenance(|m| {
            m.group()
                .replace_device(0, &b, Some(1024 << 20), |done, total| {
                    if let Some(p) = planned {
                        assert!(total == p && done > verified && done <= total);
                    } else {
                        assert_eq!(done, 0);
                        planned = Some(total);
                    }
                    verified = done;
                    Ok(())
                })
        })
        .unwrap();
    assert!(
        planned == Some(copied.copied_bytes)
            && verified == copied.copied_bytes
            && copied.copied_bytes < tail / 2
    );
    drop(store);

    let store = open_store(&b, Limits::default());
    for key in 0u8..8 {
        assert_eq!(store.get(&[key]).unwrap().unwrap().as_slice(), payload);
    }
    store
        .transaction(|tx| tx.put(b"key", b"new acknowledged"))
        .unwrap();
    drop(store);
    let f = OpenOptions::new().write(true).open(&b).unwrap();
    f.write_at(b"X", 0).unwrap();
    f.sync_all().unwrap();
    assert!(
        Group::recover_replacement(&a, &b, &root(&a)).is_err()
            && Group::open(&[a]).is_err()
            && Group::open(&[b]).is_err()
    );
}

#[test]
fn every_replacement_write_flush_and_torn_header_recovers_an_acknowledged_root() {
    let count = execute(None);
    for action in [
        FaultAction::FailBefore,
        FaultAction::FailAfter,
        FaultAction::Tear { bytes: 17 },
    ] {
        for event in 1..=count {
            execute(Some(FaultInjection { event, action }));
        }
    }
}
