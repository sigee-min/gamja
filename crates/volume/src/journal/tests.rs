#![allow(clippy::disallowed_types, clippy::disallowed_methods)]
use super::*;
use crate::{
    Limits,
    test_support::{create_approved_store, open_approved_store},
};
use std::{path::Path, thread};

pub(super) fn create_pool(root: &Path) -> Arc<Store> {
    create_approved_store(root, "pool", 64 << 20, Limits::default())
}

fn record<'a>(encoded: &'a mut [u8], payload: &'a [u8]) -> approval::BatchRecord<'a> {
    approval::BatchRecord {
        encoded,
        payload,
        ..Default::default()
    }
}

pub(super) fn reopen_pool(root: &Path) -> Arc<Store> {
    open_approved_store(root, "pool", Limits::default())
}

#[test]
fn torn_tail_batch_truncates_cleanly_while_mid_gap_fails_closed() -> Result<()> {
    for missing_seq in [2u64, 3, 4, SLOTS + 2] {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let shard = Shard::create_embedded(store.block_container(), store.clone(), 0)?;
        let wrap = missing_seq > SLOTS;
        let (store, shard, floor) = if wrap {
            let start = shard.state()?.checkpointed;
            shard.append(b"")?.publish(b"one")?;
            let cut = shard.append(b"")?.publish(b"two")?.cut;
            let mut tx = store.begin_write()?;
            shard.stage_checkpoint_cursor_only(&mut tx, start, cut)?;
            tx.commit()?;
            drop((shard, store));
            let store = reopen_pool(dir.path());
            let shard = Shard::open_embedded(store.block_container(), store.clone(), 0, true)?;
            for _ in 3..SLOTS {
                shard.append(b"")?.publish(b"stable")?;
            }
            (store, shard, 2)
        } else {
            shard.append(b"committed-1")?.publish(b"c1")?;
            (store, shard, 0)
        };
        let prior = shard.state()?.committed;
        let (mut m2, mut m3, mut m4) = (*b"m2", *b"m3", *b"m4");
        let mut batch = [
            record(&mut m2, b"pay2"),
            record(&mut m3, b"pay3"),
            record(&mut m4, b"pay4"),
        ];
        shard.publish_batch(store.admit_certified_journal()?, &mut batch, || Ok(()))?;
        if wrap {
            assert!(matches!(
                shard.append(b"refused"),
                Err(Error::ResourceExhausted(_))
            ));
            assert_eq!(shard.record(3, floor)?.unwrap().mutation(), b"stable");
        }
        for off in offsets(missing_seq) {
            shard.io.log.write_all_at(&[0; PAGE_BYTES], off)?;
        }
        shard.io.log.sync_data()?;
        drop((shard, store));

        for pass in 0..2 {
            let store = reopen_pool(dir.path());
            let shard = Shard::open_embedded(store.block_container(), store.clone(), 0, true)?;
            let cut = shard.state()?.committed;
            assert_eq!((cut.sequence, cut.tail), (prior.sequence, prior.tail));
            if wrap {
                for seq in 3..SLOTS {
                    assert_eq!(shard.record(seq, floor)?.unwrap().mutation(), b"stable");
                }
            }
            if pass == 1 {
                assert_eq!(
                    shard.append(b"fresh-2")?.publish(b"f2")?.sequence(),
                    prior.sequence + 1
                );
            }
        }
        let store = reopen_pool(dir.path());
        let shard = Shard::open_embedded(store.block_container(), store.clone(), 0, true)?;
        let seq = shard.state()?.committed.sequence;
        assert_eq!(seq, prior.sequence + 1);
        assert_eq!(shard.record(seq, floor)?.unwrap().mutation(), b"f2");
    }

    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let shard = Shard::create_embedded(store.block_container(), store.clone(), 0)?;
    let (mut m1, mut m2) = (*b"m1", *b"m2");
    shard.publish_batch(
        store.admit_certified_journal()?,
        &mut [record(&mut m1, b"p1"), record(&mut m2, b"p2")],
        || Ok(()),
    )?;
    shard.append(b"p3")?.publish(b"m3")?;
    for off in offsets(2) {
        shard.io.log.write_all_at(&[0; PAGE_BYTES], off)?;
    }
    shard.io.log.sync_data()?;
    drop((shard, store));
    let reopened = reopen_pool(dir.path());
    assert!(matches!(
        Shard::open_embedded(reopened.block_container(), reopened.clone(), 0, true),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn shard_state_and_writer_poison_fail_closed_with_fencing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store1 = create_pool(dir.path());
    let shard1 = Arc::new(Shard::create_embedded(
        store1.block_container(),
        store1.clone(),
        0,
    )?);
    assert!(
        thread::spawn({
            let s = Arc::clone(&shard1);
            move || {
                let _g = s.sync.state.lock().unwrap();
                panic!("poison");
            }
        })
        .join()
        .is_err()
    );
    assert!(
        shard1.sync.state.is_poisoned()
            && matches!(shard1.has_pending(), Err(Error::OutcomeUnknown(_)))
            && shard1.sync.fenced.load(Ordering::Acquire)
    );
    assert!(
        matches!(shard1.healthy(), Err(Error::OutcomeUnknown(_)))
            && matches!(shard1.free_slots(), Err(Error::OutcomeUnknown(_)))
    );
    assert!(
        matches!(shard1.operation_id_at(0, 0), Err(Error::OutcomeUnknown(_)))
            && matches!(
                shard1.append(b"after").map(|_| ()),
                Err(Error::OutcomeUnknown(_))
            )
    );

    let dir2 = tempfile::tempdir()?;
    let store2 = create_pool(dir2.path());
    let shard2 = Arc::new(Shard::create_embedded(
        store2.block_container(),
        store2.clone(),
        0,
    )?);
    assert!(
        thread::spawn({
            let s = Arc::clone(&shard2);
            move || {
                let _g = s.sync.writer.lock().unwrap();
                panic!("poison");
            }
        })
        .join()
        .is_err()
    );
    assert!(
        shard2.sync.writer.is_poisoned()
            && matches!(
                shard2.append(b"after").map(|_| ()),
                Err(Error::OutcomeUnknown(_))
            )
            && shard2.sync.fenced.load(Ordering::Acquire)
    );
    assert!(matches!(shard2.healthy(), Err(Error::OutcomeUnknown(_))));
    Ok(())
}
