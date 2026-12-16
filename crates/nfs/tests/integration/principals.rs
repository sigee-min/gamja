//! Linux-style machine clientids with independently authenticated AUTH_SYS users.
use crate::support::*;
use contracts::files::{FileKind, FileSetAttributes};
use nfs::{Config, Server, filesystem::*, wire};
use nfs_v4::{
    ArgOp, AttrRequest, Fattr4, LockOwner4, LockType4, OpenClaim4, OpenFlag4, OpenOwner4, ResOpData,
};
use std::{sync::Arc, time::Duration};

fn fs_mode_666() -> Arc<RealNfsFs> {
    let fs = Arc::new(RealNfsFs::new());
    let sa = FileSetAttributes {
        uid: Some(501),
        gid: Some(501),
        mode: Some(0o666),
        ..Default::default()
    };
    fs.create(1, "file", FileKind::File, &sa, None).unwrap();
    fs
}

#[test]
fn machine_clientid_isolates_cross_uid_state_locks_share_deny_and_handoff() {
    let (fs, cfg) = (
        fs_mode_666(),
        Config::with_tables(Arc::new(MemoryTableStore::default()).client()),
    );
    let old = start_srv(fs.clone(), cfg.clone());
    let mut c = Client::connect(old.local_addr());
    c.uid = 0;
    let (id, root) = (c.identity(b"machine"), c.root());

    c.uid = 501;
    let (file, open) = open_existing(&mut c, &root, id, "file", b"same-owner");
    assert_eq!(c.fh(&file, op_write(open, 0, 2, b"uid501")).status, 0);
    assert_eq!(c.fh(&file, op_read(open, 0, 32)).status, 0);
    assert_eq!(c.call(vec![ArgOp::Renew { clientid: id }]).status, 0);
    let lk = c.fh(&file, op_lock_new(id, b"lock", 2, open, 0, 6));
    assert_eq!(lk.status, 0, "{lk:?}");
    let ResOpData::Stateid(lock_st) = lk.results[1].data else {
        panic!()
    };

    // Another UID under the same machine clientid cannot use UID501's open/lock stateids or renew.
    c.uid = 502;
    let mut sz0 = wire::Encoder::default();
    sz0.u64(0);
    for op in [
        op_read(open, 0, 32),
        op_write(open, 0, 2, b"x"),
        op_read(lock_st, 0, 32),
        op_lock_new(id, b"lock", 2, open, 0, 6),
        op_locku(1, lock_st, 0, 6),
        op_close(3, open),
        ArgOp::Setattr {
            stateid: open,
            obj_attributes: Fattr4 {
                bitmap: AttrRequest {
                    words: vec![1 << 4],
                },
                attrvals: sz0.bytes,
            },
        },
    ] {
        assert_eq!(c.fh(&file, op).status, wire::BAD_STATEID);
    }
    assert_eq!(
        c.call(vec![ArgOp::Renew { clientid: id }]).status,
        wire::ACCESS
    );
    let (_, other) = open_existing(&mut c, &root, id, "file", b"same-owner");
    assert_ne!(other, open);
    assert_eq!(
        c.call(vec![ArgOp::ReleaseLockowner {
            lock_owner: LockOwner4 {
                clientid: id,
                owner: b"lock".to_vec()
            }
        }])
        .status,
        0
    );
    assert_eq!(
        c.fh(&file, op_lockt(id, b"lock", LockType4::WriteLt, 0, 6))
            .status,
        wire::DENIED
    );

    // Planned handoff preserves user principal binding (GAMJAH02).
    let tok = old.freeze(Duration::from_secs(2)).unwrap();
    assert!(old.export_handoff(&tok).unwrap().starts_with(b"GAMJAH02"));
    drop(c);
    old.shutdown().unwrap();

    let new = Server::bind_handoff("127.0.0.1:0", fs, cfg, tok)
        .unwrap()
        .start()
        .unwrap();
    let mut c = Client::connect(new.local_addr());
    c.uid = 502;
    assert_eq!(c.fh(&file, op_read(open, 0, 32)).status, wire::BAD_STATEID);
    c.uid = 501;
    assert_eq!(c.fh(&file, op_read(open, 0, 32)).status, 0);
    assert_eq!(c.fh(&file, op_locku(1, lock_st, 0, 6)).status, 0);
    assert_eq!(
        c.call(vec![
            ArgOp::Putfh(root.clone()),
            ArgOp::Lookup("file".into()),
            op_close(3, open)
        ])
        .status,
        0
    );
    c.uid = 502;
    assert_eq!(
        c.call(vec![
            ArgOp::Putfh(root),
            ArgOp::Lookup("file".into()),
            op_close(3, open)
        ])
        .status,
        wire::BAD_STATEID
    );
    new.shutdown().unwrap();

    // Same machine owner name under another UID cannot bypass share_deny.
    let srv = start_srv(
        fs_mode_666(),
        Config::with_tables(Arc::new(MemoryTableStore::default()).client()),
    );
    let mut c = Client::connect(srv.local_addr());
    c.uid = 0;
    let (id, root) = (c.identity(b"machine"), c.root());
    let deny = ArgOp::Open {
        seqid: 0,
        share_access: 3,
        share_deny: 2,
        owner: OpenOwner4 {
            clientid: id,
            owner: b"owner".to_vec(),
        },
        openhow: OpenFlag4::NoCreate,
        claim: OpenClaim4::Null("file".into()),
    };
    c.uid = 501;
    assert_eq!(c.fh(&root, deny.clone()).status, 0);
    c.uid = 502;
    assert_eq!(c.fh(&root, deny).status, wire::SHARE_DENIED);
    srv.shutdown().unwrap();
}
