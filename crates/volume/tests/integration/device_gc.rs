use crate::support::{create_store, open_store};
use std::{
    fs::OpenOptions,
    io::{Seek, SeekFrom, Write},
    sync::Arc,
    time::{Duration, Instant},
};
use volume::{
    Error, Limits, PAGE_BYTES, SEGMENT_BYTES, SegmentRef, SnapshotPinPolicy,
    device::{FaultAction, FaultInjection, Group},
    format,
    page::PageRead,
};

fn image() -> (tempfile::TempDir, std::path::PathBuf, Group) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gc.img");
    let group = Group::create_image(&path, 10 * (format::DATA_START + 4 * SEGMENT_BYTES)).unwrap();
    (dir, path, group)
}

#[test]
fn dead_segments_are_reused_with_new_identity_and_inventory_tracks_reopen() {
    let (_dir, path, mut group) = image();
    let old = group
        .append_bytes(&vec![7; (SEGMENT_BYTES - PAGE_BYTES as u64) as usize])
        .unwrap();
    group.commit(None).unwrap();
    let live = group.append_page(&[3; PAGE_BYTES]).unwrap();
    group.commit(Some(live)).unwrap();
    group.commit(None).unwrap();
    assert!(
        group
            .collect_segments(|_, mark| mark(live, PAGE_BYTES))
            .unwrap()
            .free_segments
            >= 1
    );
    let new = group.append_bytes(&[8; 100]).unwrap();
    assert!(new.segment == old.segment && new.generation > old.generation);
    group.commit(None).unwrap();
    assert_eq!(group.read_page(live).unwrap(), [3; PAGE_BYTES]);
    assert!(group.read_at(old, &mut [0; 1]).is_err());

    for _ in 0..2 {
        drop(group);
        group = Group::open(std::slice::from_ref(&path)).unwrap();
        assert!(group.read_at(old, &mut [0; 1]).is_err());
        assert_eq!(group.read_page(live).unwrap(), [3; PAGE_BYTES]);
        let mut bytes = [0; 100];
        group.read_at(new, &mut bytes).unwrap();
        assert_eq!(bytes, [8; 100]);
        group
            .collect_segments(|_, mark| {
                mark(live, PAGE_BYTES)?;
                mark(new, 100)
            })
            .unwrap();
    }
}

#[test]
fn collection_and_reuse_commit_faults_preserve_live_payload_and_reject_bank_corruption() {
    let (_d, _p, mut dry) = image();
    let address = dry.append_bytes(b"acknowledged").unwrap();
    dry.commit(None).unwrap();
    dry.inject_fault(None).unwrap();
    dry.collect_segments(|_, m| m(address, 12)).unwrap();
    let events = dry.io_events();
    drop(dry);
    for event in 1..=events {
        let (_dir, path, mut group) = image();
        let address = group.append_bytes(b"acknowledged").unwrap();
        group.commit(None).unwrap();
        group
            .inject_fault(Some(FaultInjection {
                event,
                action: if event % 2 == 0 {
                    FaultAction::Tear { bytes: 211 }
                } else {
                    FaultAction::FailAfter
                },
            }))
            .unwrap();
        assert!(group.collect_segments(|_, m| m(address, 12)).is_err());
        drop(group);
        let mut group = Group::open(&[path]).unwrap();
        let mut b = [0; 12];
        group.read_at(address, &mut b).unwrap();
        assert_eq!(&b, b"acknowledged");
        group.collect_segments(|_, m| m(address, 12)).unwrap();
    }
    for event in 1..=5 {
        let (_dir, path, mut group) = image();
        let dead = group
            .append_bytes(&vec![4; (SEGMENT_BYTES - PAGE_BYTES as u64) as usize])
            .unwrap();
        group.commit(None).unwrap();
        let live = group.append_page(&[6; PAGE_BYTES]).unwrap();
        group.commit(None).unwrap();
        group.collect_segments(|_, m| m(live, PAGE_BYTES)).unwrap();
        let payload = group.append_bytes(b"new payload").unwrap();
        assert_eq!(payload.segment, dead.segment);
        let root = group.append_page(&[8; PAGE_BYTES]).unwrap();
        group
            .inject_fault(Some(FaultInjection {
                event,
                action: FaultAction::FailAfter,
            }))
            .unwrap();
        assert!(group.commit(Some(root)).is_err());
        drop(group);
        let mut group = Group::open(&[path]).unwrap();
        assert_eq!(group.read_page(live).unwrap(), [6; PAGE_BYTES]);
        if group.root() == Some(root) {
            let mut b = [0; 11];
            group.read_at(payload, &mut b).unwrap();
            assert_eq!(&b, b"new payload");
        } else {
            assert_eq!(
                group.append_bytes(b"retry bytes").unwrap().segment,
                dead.segment
            );
            group.commit(None).unwrap();
            assert_eq!(group.read_page(live).unwrap(), [6; PAGE_BYTES]);
        }
    }
    let (_dir, path, group) = image();
    let btree_base = group.block_container().btree_window().0;
    drop(group);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.seek(SeekFrom::Start(btree_base + format::BANK_START + 91))
        .unwrap();
    file.write_all(&[9]).unwrap();
    file.sync_all().unwrap();
    assert!(Group::open(&[path]).is_err());
}

#[test]
fn epoch_deferred_pending_free_and_snapshot_pin_starvation_guard() {
    let cap = 8 * (format::DATA_START + 6 * SEGMENT_BYTES);
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("epoch-reclaim.img");
        let store = create_store(&path, cap, Limits::default());
        let mut old_addr = None;
        store
            .transaction(|tx| {
                old_addr = Some(tx.append_bytes(b"old-payload-in-seg0")?);
                tx.put(b"live", b"v1")
            })
            .unwrap();
        let (old_addr, old_seg) = (
            old_addr.unwrap(),
            SegmentRef::from_address(old_addr.unwrap()),
        );
        let old_snap = store.snapshot().unwrap();
        let g_old = old_snap.generation();
        assert_eq!(store.min_active_reader_gen(), Some(g_old));

        store.seal_active_data_segments().unwrap();
        let mut live_addr = None;
        store
            .transaction(|tx| {
                live_addr = Some(tx.append_bytes(b"surviving-payload")?);
                tx.put(b"live", b"v2")
            })
            .unwrap();
        let live_addr = live_addr.unwrap();
        assert_ne!(live_addr.segment, old_addr.segment);

        let g_retire = store.generation().unwrap();
        assert!(g_retire > g_old);
        assert_eq!(
            store.retire_closed_segments(&[old_seg], g_retire).unwrap(),
            1
        );
        assert_eq!(
            store
                .retire_closed_segments(&[old_seg], g_retire + 5)
                .unwrap(),
            0
        );
        assert_eq!(
            (
                store.queued_pending_free_segments(),
                store.pending_free_segments()
            ),
            (1, 1)
        );
        assert_eq!(
            store
                .reclaim_eligible_segments()
                .unwrap()
                .reclaimed_segments,
            0
        );
        assert_eq!(store.queued_pending_free_segments(), 1);
        let mut buf = [0u8; 19];
        old_snap.read_bytes(old_addr, &mut buf).unwrap();
        assert_eq!(&buf, b"old-payload-in-seg0");

        store.transaction(|tx| tx.put(b"k2", b"val2")).unwrap();
        let new_snap = store.snapshot().unwrap();
        assert!(new_snap.generation() > g_retire);
        assert_eq!(
            store
                .reclaim_eligible_segments()
                .unwrap()
                .reclaimed_segments,
            0
        );
        drop(old_snap);
        assert_eq!(store.min_active_reader_gen(), Some(new_snap.generation()));

        let stats = store.reclaim_eligible_segments().unwrap();
        assert_eq!(
            (
                stats.reclaimed_segments,
                stats.reclaimed_bytes,
                store.queued_pending_free_segments(),
                store.reusable_free_segments(),
                store.pending_free_segments()
            ),
            (1, SEGMENT_BYTES, 0, 1, 1)
        );
        assert!(stats.generation > g_retire);
        assert_eq!(new_snap.get(b"live").unwrap().unwrap().as_ref(), b"v2");
        let mut live_buf = [0u8; 17];
        new_snap.read_bytes(live_addr, &mut live_buf).unwrap();
        assert_eq!(&live_buf, b"surviving-payload");
        drop(new_snap);

        store.seal_active_data_segments().unwrap();
        let reused = store
            .transaction(|tx| tx.append_bytes(b"reused-after-epoch-gc"))
            .unwrap();
        assert!(reused.segment == old_seg.segment && reused.generation > old_seg.generation);
        drop(store);
        let reopened = open_store(&path, Limits::default());
        assert_eq!(reopened.get(b"live").unwrap().unwrap().as_ref(), b"v2");
        let (mut check, mut live_check) = ([0u8; 21], [0u8; 17]);
        reopened.read_bytes(reused, &mut check).unwrap();
        reopened.read_bytes(live_addr, &mut live_check).unwrap();
        assert_eq!(
            (&check[..], &live_check[..]),
            (
                b"reused-after-epoch-gc".as_slice(),
                b"surviving-payload".as_slice()
            )
        );
    }
    {
        let dir = tempfile::tempdir().unwrap();
        let store = create_store(
            &dir.path().join("pin-starvation.img"),
            cap,
            Limits::default(),
        );
        store
            .set_snapshot_pin_policy(SnapshotPinPolicy {
                snapshot_pin_ttl: Duration::from_secs(1800),
                high_pressure_pin_ttl: Duration::from_secs(300),
                high_pressure_disk_usage_pct: 90,
            })
            .unwrap();
        let mut victim_addr = None;
        store
            .transaction(|tx| {
                victim_addr = Some(tx.append_bytes(b"victim-segment-bytes")?);
                tx.put(b"doc", b"v1")
            })
            .unwrap();
        let (victim_addr, victim_seg) = (
            victim_addr.unwrap(),
            SegmentRef::from_address(victim_addr.unwrap()),
        );
        let zombie = store.snapshot().unwrap();
        store.seal_active_data_segments().unwrap();
        store.transaction(|tx| tx.put(b"doc", b"v2")).unwrap();
        let g_retire = store.generation().unwrap();
        store
            .retire_closed_segments(&[victim_seg], g_retire)
            .unwrap();
        assert_eq!(
            store
                .reclaim_eligible_segments()
                .unwrap()
                .reclaimed_segments,
            0
        );

        let future = Instant::now() + Duration::from_secs(400);
        assert_eq!(
            (
                store.snapshot_pin_pressure_expired(future, 80),
                store.snapshot_pin_pressure_expired(future, 90),
                store.expire_stale_snapshot_pins_at(future, 80)
            ),
            (0, 1, 0)
        );
        assert!(!zombie.is_pin_revoked());
        assert_eq!(store.expire_stale_snapshot_pins_at(future, 90), 1);
        assert!(
            zombie.is_pin_revoked()
                && store.min_active_reader_gen().is_none()
                && store.oldest_pinned_snapshot_age_secs() == 0
        );
        assert_eq!(
            store
                .reclaim_eligible_segments()
                .unwrap()
                .reclaimed_segments,
            1
        );
        let overwritten = store
            .transaction(|tx| tx.append_bytes(b"FRESH-OVERWRITTEN!!!"))
            .unwrap();
        assert_eq!(overwritten.segment, victim_seg.segment);

        let mut out = [0u8; 20];
        assert!(matches!(
            zombie.read_bytes(victim_addr, &mut out),
            Err(Error::Conflict(_))
        ));
        assert!(
            matches!(zombie.get(b"doc"), Err(Error::Conflict(_)))
                && matches!(zombie.scan(None, 8), Err(Error::Conflict(_)))
                && matches!(zombie.try_clone(), Err(Error::Conflict(_)))
                && matches!(zombie.space_stats(), Err(Error::Conflict(_)))
                && matches!(zombie.export(None), Err(Error::Conflict(_)))
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(create_store(
        &dir.path().join("concurrent-pin-revoke.img"),
        cap,
        Limits::default(),
    ));
    let original = vec![0x5Au8; 8192];
    let mut addr = None;
    store
        .transaction(|tx| {
            addr = Some(tx.append_bytes(&original)?);
            tx.put(b"k", b"v1")
        })
        .unwrap();
    let (addr, seg) = (addr.unwrap(), SegmentRef::from_address(addr.unwrap()));
    let reader_snap = store.snapshot().unwrap();
    store.seal_active_data_segments().unwrap();
    store.transaction(|tx| tx.put(b"k", b"v2")).unwrap();
    let g_retire = store.generation().unwrap();
    store.retire_closed_segments(&[seg], g_retire).unwrap();

    let reader_original = original.clone();
    let reader_thread = std::thread::spawn(move || {
        let mut buf = vec![0u8; reader_original.len()];
        let (mut ok, mut revoked, deadline) =
            (0usize, 0usize, Instant::now() + Duration::from_secs(5));
        while Instant::now() < deadline {
            match reader_snap.read_bytes(addr, &mut buf) {
                Ok(()) => {
                    assert_eq!(
                        buf, reader_original,
                        "use-after-reclaim data race detected!"
                    );
                    ok += 1;
                }
                Err(Error::Conflict(_)) => {
                    revoked += 1;
                    break;
                }
                Err(other) => panic!("unexpected error during concurrent pin revocation: {other}"),
            }
        }
        (ok, revoked)
    });
    std::thread::sleep(Duration::from_millis(10));
    assert_eq!(
        store.expire_stale_snapshot_pins_at(Instant::now() + Duration::from_secs(400), 95),
        1
    );
    assert_eq!(
        store
            .reclaim_eligible_segments()
            .unwrap()
            .reclaimed_segments,
        1
    );
    assert_eq!(
        store
            .transaction(|tx| tx.append_bytes(&vec![0xA5u8; 8192]))
            .unwrap()
            .segment,
        seg.segment
    );
    let (_ok, revoked) = reader_thread.join().unwrap();
    assert!(
        revoked >= 1,
        "reader must fail closed with Conflict after pin expiration"
    );
}
