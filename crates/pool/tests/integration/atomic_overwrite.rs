use contracts::files::{FileKind, FileSetAttributes};

use model::*;
use pool::Pool;

const BLOCK: usize = 65536;

fn read(fs: &pool::Files, inode: u64) -> Vec<u8> {
    let mut bytes = vec![0; fs.getattr(inode).unwrap().size as usize];
    assert_eq!(fs.read(inode, 0, &mut bytes).unwrap(), bytes.len());
    bytes
}

#[test]
fn four_block_root_failures_fence_and_reopen_all_blocks_together() {
    use volume::device::{FaultAction, FaultInjection};
    fn fixture(path: &std::path::Path) -> (Pool, std::sync::Arc<pool::Files>, [u64; 2]) {
        let pool = Pool::create_image(path, 32 << 20, volume::Limits::default()).unwrap();
        let fs = pool.filesystem(DatasetId(7), true).unwrap();
        let inodes = ["first", "second"].map(|n| {
            let i = fs
                .create_node(1, n, FileKind::File, &FileSetAttributes::default(), None)
                .unwrap();
            fs.write(i, 0, &vec![7; 2 * BLOCK]).unwrap();
            i
        });
        let raw = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
        let mut tx = raw.begin_write().unwrap();
        tx.inject_fault(None).unwrap();
        tx.abort().unwrap();
        (pool, fs, inodes)
    }
    let dir = tempfile::tempdir().unwrap();
    let (pool, fs, inodes) = fixture(&dir.path().join("measure.img"));
    let buffers: Vec<_> = (8..12).map(|b| vec![b; BLOCK]).collect();
    let writes: Vec<_> = buffers
        .iter()
        .enumerate()
        .map(|(i, b)| (inodes[i / 2], ((i % 2) * BLOCK) as u64, b.as_slice()))
        .collect();
    fs.publish_prepared(fs.prepare_write_group(&writes).unwrap().unwrap())
        .unwrap();
    drop(fs);
    pool.drain(std::time::Duration::from_secs(1)).unwrap();
    let events = pool
        .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .maintenance(|s| Ok(s.group().io_events()))
        .unwrap()
        - 5;
    drop(pool);

    let new: Vec<u8> = (8..12).flat_map(|b| vec![b; BLOCK]).collect();
    let old = vec![7; 4 * BLOCK];
    for (event, action, witness) in [
        (events - 4, FaultAction::FailBefore, false),
        (events - 3, FaultAction::FailAfter, false),
        (events - 2, FaultAction::FailAfter, true),
        (events, FaultAction::FailAfter, true),
    ] {
        let path = dir.path().join(format!("fault-{event}.img"));
        let (pool, fs, reopened) = fixture(&path);
        assert_eq!(reopened, inodes);
        let before = inodes.map(|i| fs.getattr(i).unwrap());
        {
            let raw = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
            let mut tx = raw.begin_write().unwrap();
            tx.inject_fault(Some(FaultInjection { event, action }))
                .unwrap();
            tx.abort().unwrap();
        }
        let res = fs.publish_prepared(fs.prepare_write_group(&writes).unwrap().unwrap());
        assert!(
            res.is_err()
                && pool
                    .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                    .is_fenced()
        );
        if witness {
            assert!(matches!(
                res,
                Err(filesystem::model::Error::Storage(Error::OutcomeUnknown(_)))
            ));
        }
        drop((fs, pool));

        let fs = Pool::open(&[path], volume::Limits::default())
            .unwrap()
            .filesystem(DatasetId(7), false)
            .unwrap();
        let bytes: Vec<_> = inodes.into_iter().flat_map(|i| read(&fs, i)).collect();
        if !witness {
            assert_eq!(bytes, old);
        }
        assert!(bytes == old || bytes == new, "never expose only one block");
        for (i, prev) in inodes.into_iter().zip(before) {
            assert_eq!(
                fs.getattr(i).unwrap().change,
                prev.change + if bytes == new { 2 } else { 0 }
            );
        }
    }
}
