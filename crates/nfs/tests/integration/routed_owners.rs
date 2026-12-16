//! A persistent NFS handle is qualified by the mounted namespace, not the endpoint.
use crate::support::{Client, MemoryTableStore, RealNfsFs, op_write, open_existing, start_srv};
use contracts::files::FileKind;
use contracts::routing::ShardId;
use nfs::{
    Config, FileSystem, NfsError,
    filesystem::routing::{EXPORT_ROOT, InodeAddress, Mount, MountedOwners},
    wire::{BAD_COOKIE, NOENT, ROFS, STALE, XDEV},
};
use nfs_v4::{ArgOp, ResOpData};
use std::sync::{Arc, atomic::Ordering};

fn mounted(epoch: u64, east: Arc<RealNfsFs>, west: Arc<RealNfsFs>, ro_west: bool) -> MountedOwners {
    MountedOwners::new(
        [1; 16],
        epoch,
        [
            (ShardId(82), Mount::new("west".into(), west, ro_west)),
            (ShardId(3), Mount::new("east".into(), east, false)),
        ],
    )
    .unwrap()
}

#[test]
fn routed_owners_isolate_handles_pagination_batches_and_tcp_dispatch_across_restart() {
    let (east, west) = (
        Arc::new(RealNfsFs::new().with_export_id([2; 16])),
        Arc::new(RealNfsFs::new().with_export_id([3; 16])),
    );
    east.batch_limit.store(4, Ordering::Release);
    east.prepare_enabled.store(true, Ordering::Release);
    let fs = mounted(9, east.clone(), west.clone(), true);

    let (ei, wi) = (
        fs.lookup(fs.root(), "east").unwrap(),
        fs.lookup(fs.root(), "west").unwrap(),
    );
    assert!(
        ei != wi
            && fs.parent(ei).unwrap() == EXPORT_ROOT
            && fs.getattr(fs.root()).unwrap().change == 9
    );
    assert_eq!(
        (fs.fsid(ei).unwrap(), fs.fsid(wi).unwrap()),
        ([2; 16], [3; 16])
    );

    let p1 = fs.readdir(fs.root(), 0, 1).unwrap();
    let p2 = fs.readdir(fs.root(), p1.entries[0].cookie, 1).unwrap();
    assert!(!p1.eof && p1.entries[0].inode == ei && p2.eof && p2.entries[0].inode == wi);
    assert_eq!(
        (
            fs.readdir(fs.root(), 7, 1).unwrap_err(),
            fs.lookup(fs.root(), "missing").unwrap_err()
        ),
        (NfsError(BAD_COOKIE), NfsError(NOENT))
    );

    let file = fs
        .create(ei, "file", FileKind::File, &Default::default(), None)
        .unwrap();
    let prep = fs
        .prepare_write_batch(file, &[(0, b"part"), (4, b"ition")])
        .unwrap()
        .unwrap();
    assert!(east.buffers.used.load(Ordering::Acquire) > 0);
    assert_eq!(
        prep.publish(&|a| {
            assert_eq!(a.inode, file);
            Ok(())
        })
        .unwrap(),
        vec![4, 5]
    );
    assert_eq!(east.buffers.used.load(Ordering::Acquire), 0);
    let mut buf = [0; 9];
    assert!(fs.read(file, 0, &mut buf).unwrap() == 9 && &buf == b"partition");
    assert_eq!(
        (
            fs.rename(ei, "file", wi, "file"),
            fs.link(file, wi, "alias")
        ),
        (Err(NfsError(XDEV)), Err(NfsError(XDEV)))
    );
    assert_eq!(
        fs.create(wi, "file", FileKind::File, &Default::default(), None),
        Err(NfsError(ROFS))
    );
    assert_eq!(
        fs.write_batch_limit(InodeAddress::encode(ShardId(7), 1).unwrap()),
        Some(Err(NfsError(STALE)))
    );
    assert_eq!(west.write_calls.load(Ordering::Relaxed), 0);

    // TCP dispatch isolates identical local inode numbers across owners and survives restart.
    let (east, west) = (
        Arc::new(RealNfsFs::new().with_export_id([2; 16])),
        Arc::new(RealNfsFs::new().with_export_id([3; 16])),
    );
    for b in [&east, &west] {
        assert_eq!(
            b.create(1, "same", FileKind::File, &Default::default(), None)
                .unwrap(),
            2
        );
    }
    let store = Arc::new(MemoryTableStore::default());
    let srv = start_srv(
        Arc::new(mounted(1, east.clone(), west.clone(), false)),
        Config::with_tables(store.client()),
    );
    let mut c = Client::connect(srv.local_addr());
    let (cid, root) = (c.identity(b"routed-client"), c.root());
    let mut handles = Vec::new();
    for m in ["east", "west"] {
        let lk = c.call(vec![
            ArgOp::Putfh(root.clone()),
            ArgOp::Lookup(m.into()),
            ArgOp::Getfh,
        ]);
        let ResOpData::Fh(parent) = &lk.results[2].data else {
            panic!()
        };
        let (fh, st) = open_existing(&mut c, parent, cid, "same", m.as_bytes());
        assert_eq!(c.fh(&fh, op_write(st, 0, 2, m.as_bytes())).status, 0);
        handles.push(fh);
    }
    assert!(
        handles[0] != handles[1] && east.read_bytes(2) == b"east" && west.read_bytes(2) == b"west"
    );
    drop(c);
    srv.shutdown().unwrap();

    let srv = start_srv(
        Arc::new(mounted(2, east, west, false)),
        Config::with_tables(store.client()),
    );
    let mut c = Client::connect(srv.local_addr());
    for fh in handles {
        let r = c.fh(&fh, ArgOp::Getfh);
        assert!(r.status == 0 && matches!(&r.results[1].data, ResOpData::Fh(cur) if cur == &fh));
    }
    drop(c);
    srv.shutdown().unwrap();
}
