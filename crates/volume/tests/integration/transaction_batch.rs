use crate::support::{create_store, open_store};
use std::collections::BTreeMap;
use volume::{
    Limits, PAGE_BYTES, Result,
    device::{FaultAction, FaultInjection},
};

fn values(tx: &mut volume::Transaction<'_>, reverse: bool) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let (mut cursor, mut result) = (None, Vec::new());
    loop {
        let page = if reverse {
            tx.scan_reverse(cursor.as_deref(), 17)?
        } else {
            tx.scan(cursor.as_deref(), 17)?
        };
        result.extend(page.entries.iter().cloned());
        match &page.next_cursor {
            Some(key) => cursor = Some(key.clone()),
            None => break,
        }
    }
    Ok(result)
}

#[test]
fn native_batch_overlay_packing_leases_minimal_pages_and_commit_fault_atomicity() -> Result<()> {
    {
        let directory = tempfile::tempdir()?;
        let store = create_store(
            &directory.path().join("pool"),
            128 * 1024 * 1024,
            Limits::default(),
        );
        store.transaction(|tx| {
            for n in 0u16..80 {
                tx.put(&n.to_be_bytes(), &[n as u8; 7])?;
            }
            Ok(())
        })?;
        let old = store.snapshot()?;
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = (0u16..80)
            .map(|n| (n.to_be_bytes().to_vec(), vec![n as u8; 7]))
            .collect();
        let mut tx = store.begin_write()?;
        for n in 0u16..120 {
            if n.is_multiple_of(3) {
                tx.delete(&n.to_be_bytes())?;
                model.remove(n.to_be_bytes().as_slice());
            } else {
                let value = vec![n as u8; 11];
                tx.put(&n.to_be_bytes(), &value)?;
                model.insert(n.to_be_bytes().to_vec(), value);
            }
        }
        tx.put(b"repeat", b"one")?;
        tx.put(b"repeat", b"two")?;
        tx.delete(b"repeat")?;
        tx.put(b"repeat", b"last")?;
        model.insert(b"repeat".to_vec(), b"last".to_vec());
        assert!(
            tx.get(b"repeat")?.unwrap().as_slice() == b"last"
                && tx.get(&0u16.to_be_bytes())?.is_none()
        );
        let expected: Vec<_> = model.into_iter().collect();
        assert_eq!(values(&mut tx, false)?, expected);
        let mut reversed = expected;
        reversed.reverse();
        assert_eq!(values(&mut tx, true)?, reversed);
        assert_eq!(old.get(&0u16.to_be_bytes())?.unwrap().as_slice(), &[0; 7]);
        tx.commit()?;
        assert!(
            store.get(b"repeat")?.unwrap().as_slice() == b"last"
                && old.get(&0u16.to_be_bytes())?.unwrap().as_slice() == [0; 7]
        );
    }
    {
        let directory = tempfile::tempdir()?;
        let store = create_store(
            &directory.path().join("leases"),
            128 * 1024 * 1024,
            Limits {
                memory_bytes: 4 * 1024 * 1024,
                cache_bytes: 0,
                max_result_bytes: 1024 * 1024,
                max_write_operations: 2048,
                max_write_bytes: 128 * 1024 * 1024,
                ..Limits::default()
            },
        );
        let baseline = store.budget_stats().used_bytes;
        let retained = {
            let mut tx = store.begin_write()?;
            for n in 0..1000u32 {
                tx.put(b"same", &vec![n as u8; 65536])?;
            }
            assert!(store.budget_stats().used_bytes < 3 * 1024 * 1024);
            let value = tx.get(b"same")?.unwrap();
            tx.abort()?;
            value
        };
        assert!(
            retained[0] == 999u32 as u8
                && store.get(b"same")?.is_none()
                && store.budget_stats().used_bytes > baseline
        );
        drop(retained);
        assert_eq!(store.budget_stats().used_bytes, baseline);
        // A consumed scan keeps its lease until the iterator goes, read to the end or not.
        store.transaction(|tx| (0..4u8).try_for_each(|n| tx.put(&[n], &[n; 1000])))?;
        let baseline = store.budget_stats().used_bytes;
        for read in [1, 4] {
            let mut rows = store.scan(None, 4)?.into_entries();
            assert!(
                rows.by_ref().take(read).count() == read && (read < 4 || rows.next().is_none())
            );
            assert!(store.budget_stats().used_bytes > baseline);
            drop(rows);
            assert_eq!(store.budget_stats().used_bytes, baseline);
        }
    }
    {
        let directory = tempfile::tempdir()?;
        let store = create_store(
            &directory.path().join("minimal"),
            128 * 1024 * 1024,
            Limits::default(),
        );
        for start in (0u32..5000).step_by(500) {
            store.transaction(|tx| {
                for n in start..(start + 500).min(5000) {
                    tx.put(&n.to_be_bytes(), &[n as u8; 16])?;
                }
                Ok(())
            })?;
        }
        let (before, generation) = (store.stats()?, store.generation()?);
        let mut tx = store.begin_write()?;
        for n in 10u32..138 {
            tx.put(&n.to_be_bytes(), &[5; 20])?;
        }
        assert_eq!(tx.appended_bytes(), 0);
        tx.commit()?;
        let bytes = store.stats()?.devices[0].committed_tail - before.devices[0].committed_tail;
        assert!(
            bytes <= 5 * PAGE_BYTES as u64 && store.generation()? == generation + 1,
            "appended bytes={bytes}"
        );
    }
    for event in 1..=8 {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("fault");
        let store = create_store(&path, 128 * 1024 * 1024, Limits::default());
        store.transaction(|tx| {
            tx.put(b"a", b"old")?;
            tx.put(b"b", b"old")
        })?;
        let old = store.snapshot()?;
        let mut tx = store.begin_write()?;
        tx.put(b"a", b"new")?;
        tx.put(b"b", b"new")?;
        tx.inject_fault(Some(FaultInjection {
            event,
            action: FaultAction::FailAfter,
        }))?;
        let result = tx.commit();
        assert_eq!(old.get(b"a")?.unwrap().as_slice(), b"old");
        drop(old);
        if result.is_err() {
            assert!(store.is_fenced());
        }
        drop(store);
        let reopened = open_store(&path, Limits::default());
        let (a, b) = (reopened.get(b"a")?.unwrap(), reopened.get(b"b")?.unwrap());
        assert!(a.as_slice() == b.as_slice() && (a.as_slice() == b"old" || a.as_slice() == b"new"));
    }
    Ok(())
}
