use crate::support::*;
use contracts::files::FileKind;
use nfs::state::persistence::MAX_STATE_BYTES;
use nfs::{Config, HandoffToken, Server, filesystem::FileSystem, wire};
use nfs_v4::{ArgOp, CompoundArgs, CreateType4, Fattr4, LockType4, ResOpData};
use onc_xdr::Pack;
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

fn fs_with_file() -> Arc<RealNfsFs> {
    let fs = Arc::new(RealNfsFs::new());
    fs.create(1, "file", FileKind::File, &Default::default(), None)
        .unwrap();
    fs
}
fn bind_handoff(fs: Arc<RealNfsFs>, cfg: Config, tok: HandoffToken) -> nfs::RunningServer {
    Server::bind_handoff("127.0.0.1:0", fs, cfg, tok)
        .unwrap()
        .start()
        .unwrap()
}

#[test]
fn native_planned_handoff_preserves_identity_locks_verifier_and_exactly_once_reply() {
    let store = Arc::new(MemoryTableStore::default());
    let fs = fs_with_file();
    fs.create(1, "victim", FileKind::File, &Default::default(), None)
        .unwrap();
    let cfg = Config::with_tables(store.client());
    let old = start_srv(fs.clone(), cfg.clone());
    let mut a = Client::connect(old.local_addr());
    let (rh, aid) = (a.root(), a.identity(b"persistent-a"));
    let (file, open) = open_existing(&mut a, &rh, aid, "file", b"open-owner");
    let ResOpData::WriteRes {
        writeverf: verf, ..
    } = a.fh(&file, op_write(open, 0, 2, b"persistent")).results[1].data
    else {
        panic!()
    };
    let ResOpData::Stateid(lock) = a
        .fh(&file, op_lock_new(aid, b"lock-owner", 2, open, 0, 10))
        .results[1]
        .data
    else {
        panic!()
    };
    let bid = a.identity(b"persistent-b");

    let mut rm = Vec::new();
    CompoundArgs {
        tag: "replay-after-handoff".into(),
        minorversion: 0,
        ops: vec![
            ArgOp::Putfh(rh.clone()),
            ArgOp::Remove {
                target: "victim".into(),
            },
        ],
    }
    .pack(&mut rm)
    .unwrap();
    let removed = a.raw(&rm, Some(700));
    let tok = old.freeze(Duration::from_secs(2)).unwrap();
    assert!(old.is_paused() && old.freeze(Duration::from_secs(2)).unwrap() == tok);
    assert_eq!(HandoffToken::decode(&tok.encode()).unwrap(), tok);
    assert!(old.export_handoff(&tok).unwrap().len() < MAX_STATE_BYTES);
    assert_eq!(a.fh(&file, op_read(open, 0, 10)).status, wire::DELAY);
    drop(a);
    old.shutdown().unwrap();
    assert_eq!(fs.opens(2), 0);

    let new = bind_handoff(fs.clone(), cfg.clone(), tok.clone());
    assert_eq!(fs.opens(2), 1);
    let mut a = Client::connect(new.local_addr());
    assert_eq!(a.root(), rh);
    let rd = a.call(vec![
        ArgOp::Putfh(file.clone()),
        op_read(open, 0, 10),
        ArgOp::Commit {
            offset: 0,
            count: 0,
        },
    ]);
    assert!(
        rd.status == 0
            && matches!(&rd.results[1].data, ResOpData::Read { data, .. } if data == b"persistent")
    );
    assert!(matches!(rd.results[2].data, ResOpData::CommitVerf(f) if f == verf));
    let mut b = Client::connect(new.local_addr());
    assert_eq!(
        b.fh(
            &file,
            op_lockt(bid, b"other-owner", LockType4::ReadLt, 0, 1)
        )
        .status,
        wire::DENIED
    );
    let mk_v = ArgOp::Create {
        objtype: CreateType4::Dir,
        objname: "victim".into(),
        createattrs: Fattr4::default(),
    };
    assert_eq!(b.fh(&rh, mk_v).status, 0);
    assert!(a.raw(&rm, Some(700)) == removed && fs.lookup(1, "victim").is_ok());
    assert!(Server::bind_handoff("127.0.0.1:0", fs.clone(), cfg, tok).is_err());
    assert_eq!(a.fh(&file, op_locku(1, lock, 0, u64::MAX)).status, 0);
    assert_eq!(a.fh(&file, op_close(3, open)).status, 0);
    drop((a, b));
    new.shutdown().unwrap();
    assert_eq!(fs.opens(2), 0);
}

#[test]
fn successor_cas_consumption_prevents_old_owner_from_resuming() {
    let fs = fs_with_file();
    let cfg = Config::with_tables(Arc::new(MemoryTableStore::default()).client());
    let old = start_srv(fs.clone(), cfg.clone());
    let mut c = Client::connect(old.local_addr());
    let (root, id) = (c.root(), c.identity(b"same-process-control-test"));
    let (_, st) = open_existing(&mut c, &root, id, "file", b"owner");
    let tok = old.freeze(Duration::from_secs(2)).unwrap();
    let new = bind_handoff(fs.clone(), cfg, tok);
    assert!(old.resume().is_err() && old.is_paused());
    assert_eq!(c.call(vec![ArgOp::Putrootfh]).status, wire::DELAY);
    drop(c);
    old.shutdown().unwrap();
    assert_eq!(fs.opens(2), 1);
    let mut c = Client::connect(new.local_addr());
    assert_eq!(
        c.call(vec![
            ArgOp::Putrootfh,
            ArgOp::Lookup("file".into()),
            op_read(st, 0, 1)
        ])
        .status,
        0
    );
    drop(c);
    new.shutdown().unwrap();
}

#[test]
fn crash_restart_invalidates_stateids_and_handoff_respects_expired_leases() {
    let fs = fs_with_file();
    let cfg = Config::with_tables(Arc::new(MemoryTableStore::default()).client());
    let old = start_srv(fs.clone(), cfg.clone());
    let mut c = Client::connect(old.local_addr());
    let (root, id) = (c.root(), c.identity(b"crash-client"));
    let (file, st) = open_existing(&mut c, &root, id, "file", b"owner");
    let commit = ArgOp::Commit {
        offset: 0,
        count: 0,
    };
    let ResOpData::CommitVerf(old_v) = c.fh(&file, commit.clone()).results[1].data else {
        panic!()
    };
    let stale_tok = old.freeze(Duration::from_secs(2)).unwrap();
    drop(c);
    old.shutdown().unwrap();

    let new = start_srv(fs.clone(), cfg.clone());
    let mut c = Client::connect(new.local_addr());
    assert_eq!(c.root(), root);
    assert_eq!(c.fh(&file, op_read(st, 0, 1)).status, wire::STALE_STATEID);
    assert!(matches!(c.fh(&file, commit).results[1].data, ResOpData::CommitVerf(v) if v != old_v));
    assert!(Server::bind_handoff("127.0.0.1:0", fs, cfg, stale_tok).is_err());
    drop(c);
    new.shutdown().unwrap();

    // Planned restore does not extend an already expired lease.
    let fs = fs_with_file();
    let mut cfg = Config::with_tables(Arc::new(MemoryTableStore::default()).client());
    cfg.lease = Duration::from_millis(80);
    let old = start_srv(fs.clone(), cfg.clone());
    let mut c = Client::connect(old.local_addr());
    let (root, id) = (c.root(), c.identity(b"expires-during-transfer"));
    let (file, st) = open_existing(&mut c, &root, id, "file", b"owner");
    let tok = old.freeze(Duration::from_secs(2)).unwrap();
    drop(c);
    old.shutdown().unwrap();
    std::thread::sleep(Duration::from_millis(120));
    let new = bind_handoff(fs.clone(), cfg, tok);
    assert_eq!(fs.opens(2), 0);
    let mut c = Client::connect(new.local_addr());
    assert_eq!(
        c.call(vec![ArgOp::Renew { clientid: id }]).status,
        wire::EXPIRED
    );
    assert_ne!(c.fh(&file, op_read(st, 0, 1)).status, 0);
    drop(c);
    new.shutdown().unwrap();
}

#[test]
fn freeze_drain_rollback_and_corrupt_snapshot_fail_closed() {
    let store = Arc::new(MemoryTableStore::default());
    let fs = fs_with_file();
    let srv = Arc::new(start_srv(fs.clone(), Config::with_tables(store.client())));
    let mut c = Client::connect(srv.local_addr());
    let (root, id) = (c.root(), c.identity(b"client"));
    let (file, st) = open_existing(&mut c, &root, id, "file", b"owner-one");
    open_existing(&mut c, &root, id, "file", b"owner-two");

    store.fail_after_apply.store(true, Ordering::SeqCst);
    assert!(srv.freeze(Duration::from_secs(2)).is_err() && srv.is_paused());
    assert_eq!(c.call(vec![ArgOp::Putrootfh]).status, wire::DELAY);
    let tok = srv.freeze(Duration::from_secs(2)).unwrap();
    assert_eq!(srv.freeze(Duration::from_secs(2)).unwrap(), tok);
    srv.resume().unwrap();
    assert!(!srv.is_paused());

    // In-flight compound blocks freeze until released.
    let gate = Arc::new(WriteGate::default());
    *fs.write_gate.lock().unwrap() = Some(gate.clone());
    let (addr, wf) = (srv.local_addr(), file.clone());
    let writer =
        std::thread::spawn(move || Client::connect(addr).fh(&wf, op_write(st, 0, 2, b"drained")));
    assert!(gate.wait_entered());
    assert_eq!(
        srv.freeze(Duration::from_millis(10)).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert!(srv.is_paused());
    let (tx, rx) = std::sync::mpsc::channel();
    let s2 = srv.clone();
    let freezer = std::thread::spawn(move || tx.send(s2.freeze(Duration::from_secs(3))).unwrap());
    gate.release();
    let tok = rx.recv_timeout(Duration::from_secs(1)).unwrap().unwrap();
    assert_eq!(writer.join().unwrap().status, 0);
    freezer.join().unwrap();
    let snap = srv.export_handoff(&tok).unwrap();

    // Corrupt persisted snapshot fails closed; resume recovers serving.
    store.corrupt_handoff();
    assert!(
        srv.freeze(Duration::from_secs(2)).is_err()
            && srv.is_paused()
            && srv.export_handoff(&tok).is_err()
    );
    drop(c);
    let srv = Arc::try_unwrap(srv).ok().unwrap();
    srv.resume().unwrap();
    srv.shutdown().unwrap();
    assert_eq!(fs.opens(2), 0);

    // Import rejects corrupt digest, malformed count, truncated snapshot, and incompatible config.
    let target = Arc::new(MemoryTableStore::default());
    let cfg = Config::with_tables(target.client());
    let mut bad = snap.to_vec();
    *bad.last_mut().unwrap() ^= 1;
    assert!(Server::import_handoff(&cfg, &tok, &bad).is_err());

    let mut d = wire::Decoder::new(&snap[..snap.len() - 32]);
    d.fixed(80).unwrap();
    d.opaque(128 + 2048 * 32 + 256).unwrap();
    d.fixed(36).unwrap();
    for _ in 0..2 {
        let n = d.u32().unwrap() as usize;
        d.fixed(n * 32).unwrap();
    }
    let mut mal = snap.to_vec();
    mal[d.position()..d.position() + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    let at = mal.len() - 32;
    let sum = blake3::hash(&mal[..at]);
    mal[at..].copy_from_slice(sum.as_bytes());
    let mut bt = tok.clone();
    bt.digest = *blake3::hash(&mal).as_bytes();
    assert!(Server::import_handoff(&cfg, &bt, &mal).is_err());

    let mut part = snap[..100].to_vec();
    part.extend_from_slice(blake3::hash(&part).as_bytes());
    let mut pt = tok.clone();
    pt.digest = *blake3::hash(&part).as_bytes();
    assert!(Server::import_handoff(&cfg, &pt, &part).is_err() && target.is_empty());

    Server::import_handoff(&cfg, &tok, &snap).unwrap();
    Server::import_handoff(&cfg, &tok, &snap).unwrap();
    let mut inc = cfg.clone();
    inc.read_only = true;
    assert!(Server::bind_handoff("127.0.0.1:0", fs.clone(), inc, tok.clone()).is_err());

    // Failed open restore rolls back opens to 0 and allows retry.
    fs.fail_open_at
        .store(fs.open_calls.load(Ordering::SeqCst) + 2, Ordering::SeqCst);
    assert!(Server::bind_handoff("127.0.0.1:0", fs.clone(), cfg.clone(), tok.clone()).is_err());
    assert_eq!(fs.opens(2), 0);
    fs.fail_open_at.store(0, Ordering::SeqCst);
    let new = bind_handoff(fs.clone(), cfg, tok);
    assert_eq!(fs.opens(2), 2);
    let mut c = Client::connect(new.local_addr());
    assert_eq!(c.fh(&file, op_read(st, 0, 7)).status, 0);
    drop(c);
    new.shutdown().unwrap();
    assert_eq!(fs.opens(2), 0);
}
