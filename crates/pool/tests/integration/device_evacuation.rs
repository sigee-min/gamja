#![allow(clippy::disallowed_methods)]
use crate::support::{pattern_bytes, read_object};
use contracts::ObjectService;
use model::{DatasetId, ObjectCondition};
use std::{
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};
use volume::Limits;

const RECOVERY_CHILD: &str = "GAMJA_TEST_EVACUATION_DIRECTORY";

#[test]
fn interrupted_member_evacuation_reopens_original_members_and_can_safely_retry() {
    if let Some(path) = std::env::var_os(RECOVERY_CHILD) {
        let directory = PathBuf::from(path);
        let members = ["a", "b", "c"].map(|n| directory.join(n));
        let pool = pool::Pool::open(&members, Limits::default()).unwrap();
        pool.drain(Duration::from_secs(3)).unwrap();
        pool::evacuation::remove(&pool, 1, |copied, _| {
            if copied > 0 {
                std::fs::write(directory.join("copied"), [])?;
                loop {
                    std::thread::park();
                }
            }
            Ok(())
        })
        .unwrap();
        panic!("evacuation did not move any payload");
    }
    let directory = tempfile::tempdir().unwrap();
    let [a, b, c] = ["a", "b", "c"].map(|n| directory.path().join(n));
    let pool = pool::Pool::create_image(&a, 16 << 20, Limits::default()).unwrap();
    pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .join_online_image(&b, 512 << 20)
        .unwrap();
    let object_body = pattern_bytes(512 * 1024, 0x123456789abcdef);
    let source = pattern_bytes(6 << 20, 0x123456789abcdef);
    let object = pool
        .objects()
        .put_object(
            DatasetId(1),
            "body",
            &mut std::io::Cursor::new(&object_body),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap()
        .into_info();
    // Seed out-of-line B+Tree rows spilling onto member 1 so device evacuation relocates them.
    let mut seeded_rows = Vec::new();
    for (idx, chunk) in source.chunks(64 * 1024).enumerate() {
        let k = format!("evac/{idx:02}").into_bytes();
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .transaction(|tx| tx.put(&k, chunk))
            .unwrap();
        seeded_rows.push((k, chunk.to_vec()));
    }
    pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .join_online_image(&c, 512 << 20)
        .unwrap();
    let before = pool.blob().stats().unwrap();
    drop(pool);

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "device_evacuation::interrupted_member_evacuation_reopens_original_members_and_can_safely_retry"])
        .env(RECOVERY_CHILD, directory.path())
        .spawn().unwrap();
    let copied = directory.path().join("copied");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !copied.exists() && Instant::now() < deadline && child.try_wait().unwrap().is_none() {
        std::thread::sleep(Duration::from_millis(10));
    }
    let killed_during_copy = copied.exists() && child.kill().is_ok();
    if !killed_during_copy {
        let _ = child.kill();
    }
    assert!(!child.wait().unwrap().success() && killed_during_copy);

    let pool = pool::Pool::open(&[a.clone(), b.clone(), c.clone()], Limits::default()).unwrap();
    assert_eq!(read_object(pool.objects().as_ref(), &object), object_body);
    pool.drain(Duration::from_secs(3)).unwrap();
    assert!(
        pool::evacuation::remove(&pool, 1, |_, _| Ok(()))
            .unwrap()
            .copied_chunks
            > 0
    );
    drop(pool);
    assert!(volume::device::Group::open(&[b]).is_err());

    let reopened = pool::Pool::open(&[a, c], Limits::default()).unwrap();
    let after = reopened.blob().stats().unwrap();
    assert_eq!(
        (before.unique_chunks, before.stored_chunk_bytes),
        (after.unique_chunks, after.stored_chunk_bytes)
    );
    assert_eq!(
        read_object(reopened.objects().as_ref(), &object),
        object_body
    );
    for (k, expected_chunk) in &seeded_rows {
        assert_eq!(
            reopened
                .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                .get(k)
                .unwrap()
                .unwrap()
                .as_ref(),
            expected_chunk.as_slice()
        );
    }
}
