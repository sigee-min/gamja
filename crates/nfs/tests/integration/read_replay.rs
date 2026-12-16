//! Exact pure READs are revalidated; compound mutations retain complete RPC replay semantics.
use crate::support::*;
use contracts::files::{FileKind, FileSetAttributes};
use nfs::{Config, filesystem::*, wire};
use nfs_v4::{ArgOp, CompoundArgs, CompoundRes, OpenClaim4, OpenFlag4, OpenOwner4, ResOpData};
use onc_xdr::{Pack, Unpack};
use std::{
    io::Write,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

fn body(ops: Vec<ArgOp>) -> Vec<u8> {
    let mut b = Vec::new();
    CompoundArgs {
        tag: "read-replay".into(),
        minorversion: 0,
        ops,
    }
    .pack(&mut b)
    .unwrap();
    b
}
fn res(bytes: &[u8]) -> CompoundRes {
    CompoundRes::unpack(&mut &bytes[24..]).unwrap().0
}
fn read_data(bytes: &[u8]) -> Vec<u8> {
    let r = res(bytes);
    assert_eq!(r.status, 0, "{r:?}");
    r.results
        .into_iter()
        .find_map(|o| match o.data {
            ResOpData::Read { data, .. } => Some(data),
            _ => None,
        })
        .unwrap()
}

struct Fix {
    fs: Arc<RealNfsFs>,
    inode: u64,
    srv: nfs::RunningServer,
    c: Client,
    root: Vec<u8>,
    file: Vec<u8>,
    open: nfs_v4::Stateid4,
}
fn fixture() -> Fix {
    let fs = Arc::new(RealNfsFs::new());
    let sa = FileSetAttributes {
        mode: Some(0o666),
        ..Default::default()
    };
    let inode = fs.create(1, "file", FileKind::File, &sa, None).unwrap();
    fs.write(inode, 0, b"first!!").unwrap();
    let mut cfg = Config::with_tables(Arc::new(MemoryTableStore::default()).client());
    cfg.max_reply_bytes = cfg.max_io_bytes as usize + 4096;
    cfg.max_record_bytes = cfg.max_reply_bytes;
    let srv = start_srv(fs.clone(), cfg);
    let mut c = Client::connect(srv.local_addr());
    let (root, id) = (c.root(), c.identity(b"client"));
    let (file, open) = open_existing(&mut c, &root, id, "file", b"owner");
    Fix {
        fs,
        inode,
        srv,
        c,
        root,
        file,
        open,
    }
}

#[test]
fn pure_read_reexecutes_without_replay_cache_while_mutations_replay_exactly() {
    let Fix {
        fs,
        inode,
        srv,
        mut c,
        root,
        file,
        open,
    } = fixture();
    let read = body(vec![ArgOp::Putfh(file.clone()), op_read(open, 0, 7)]);
    assert_eq!(read_data(&c.raw(&read, Some(101))), b"first!!");
    fs.write(inode, 0, b"changed").unwrap();
    drop(c);
    let mut c = Client::connect(srv.local_addr());
    assert_eq!(read_data(&c.raw(&read, Some(101))), b"changed");
    fs.setattr(
        inode,
        &FileSetAttributes {
            mode: Some(0),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(res(&c.raw(&read, Some(101))).status, wire::ACCESS);
    fs.setattr(
        inode,
        &FileSetAttributes {
            mode: Some(0o666),
            ..Default::default()
        },
    )
    .unwrap();

    // Pure READ stays inside admission guard for freeze and never enters handoff replay cache.
    let large: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
    fs.write(inode, 0, &large).unwrap();
    let gate = Arc::new(WriteGate::default());
    *fs.read_gate.lock().unwrap() = Some(gate.clone());
    let (rf, addr) = (file.clone(), srv.local_addr());
    let w = std::thread::spawn(move || Client::connect(addr).fh(&rf, op_read(open, 0, 65536)));
    assert!(gate.wait_entered());
    assert!(srv.freeze(Duration::from_millis(10)).is_err() && srv.is_paused());
    gate.release();
    assert_eq!(w.join().unwrap().status, 0);
    *fs.read_gate.lock().unwrap() = None;
    let tok = srv.freeze(Duration::from_secs(2)).unwrap();
    assert!(srv.export_handoff(&tok).unwrap().len() < large.len());
    srv.resume().unwrap();

    // Duplicate WRITE and mixed OPEN+READ / CLOSE+READ replay exact mutation replies.
    let wr = body(vec![
        ArgOp::Putfh(file.clone()),
        op_write(open, 0, 2, b"network"),
    ]);
    let f1 = c.raw(&wr, Some(201));
    assert_eq!(res(&f1).status, 0);
    fs.write(inode, 0, b"outside").unwrap();
    assert_eq!(c.raw(&wr, Some(201)), f1);
    assert_eq!(&fs.read_bytes(inode)[..7], b"outside");

    let id = c.identity(b"client");
    let anon_read = ArgOp::Read {
        stateid: [0; 16],
        offset: 0,
        count: 7,
    };
    let mixed = body(vec![
        ArgOp::Putfh(root),
        ArgOp::Open {
            seqid: 0,
            share_access: 3,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: id,
                owner: b"mixed-owner".to_vec(),
            },
            openhow: OpenFlag4::NoCreate,
            claim: OpenClaim4::Null("file".into()),
        },
        anon_read.clone(),
    ]);
    let f2 = c.raw(&mixed, Some(202));
    assert_eq!(read_data(&f2), b"outside");
    let opens = fs.opens(inode);
    fs.write(inode, 0, b"changed").unwrap();
    assert!(c.raw(&mixed, Some(202)) == f2 && fs.opens(inode) == opens);

    let cl = body(vec![ArgOp::Putfh(file), op_close(2, open), anon_read]);
    let f3 = c.raw(&cl, Some(203));
    assert_eq!(read_data(&f3), b"changed");
    let opens = fs.opens(inode);
    fs.write(inode, 0, b"mutated").unwrap();
    assert!(c.raw(&cl, Some(203)) == f3 && fs.opens(inode) == opens);
    assert_eq!(res(&c.raw(&read, Some(101))).status, wire::BAD_STATEID);
    drop(c);
    srv.shutdown().unwrap();
}

#[test]
fn pinned_read_survives_close_and_file_sync_orders_write_and_overlapped_reads() {
    // 1. Pinned read releases state lock and survives unlink + last close.
    let Fix {
        fs,
        inode,
        srv,
        mut c,
        file,
        open,
        ..
    } = fixture();
    fs.pinned_reads.store(true, Ordering::Release);
    fs.remove(1, "file").unwrap();
    let gate = Arc::new(WriteGate::default());
    *fs.read_gate.lock().unwrap() = Some(gate.clone());
    let rf = file.clone();
    let rd = std::thread::spawn(move || c.fh(&rf, op_read(open, 0, 7)));
    let started = gate.wait_entered();
    let (tx, rx) = std::sync::mpsc::channel();
    let addr = srv.local_addr();
    let cl = std::thread::spawn(move || {
        let _ = tx.send(Client::connect(addr).fh(&file, op_close(2, open)).status);
    });
    let closed_before = rx.recv_timeout(Duration::from_secs(1));
    gate.release();
    cl.join().unwrap();
    let reply = rd.join().unwrap();
    assert!(started && closed_before.unwrap() == wire::OK && !fs.exists(inode));
    assert!(
        reply.status == wire::OK
            && matches!(&reply.results[1].data, ResOpData::Read { data, .. } if data == b"first!!")
    );
    srv.shutdown().unwrap();

    // 2. File sync keeps CLOSE ordered until its WRITE is stable.
    let Fix {
        fs,
        inode,
        srv,
        mut c,
        file,
        open,
        ..
    } = fixture();
    let gate = Arc::new(WriteGate::default());
    *fs.write_gate.lock().unwrap() = Some(gate.clone());
    let (addr, wf) = (srv.local_addr(), file.clone());
    let wr = std::thread::spawn(move || c.fh(&wf, op_write(open, 0, 2, &vec![0x19; 65536])));
    let entered = gate.wait_entered();
    let (tx, rx) = std::sync::mpsc::channel();
    let cl = std::thread::spawn(move || {
        tx.send(Client::connect(addr).fh(&file, op_close(2, open)).status)
            .unwrap()
    });
    let during = rx.recv_timeout(Duration::from_millis(100));
    let opens_during = fs.opens(inode);
    gate.release();
    let written = wr.join().unwrap();
    cl.join().unwrap();
    assert!(
        entered
            && during.is_err()
            && opens_during == 1
            && written.status == wire::OK
            && rx.try_recv().unwrap() == wire::OK
    );
    let mut rb = vec![0; 65536];
    assert!(
        fs.read(inode, 0, &mut rb).unwrap() == 65536
            && rb.iter().all(|&b| b == 0x19)
            && fs.opens(inode) == 0
    );
    srv.shutdown().unwrap();

    // 3. Ready reads overlap while keeping the following WRITE and subsequent READ in order.
    let Fix {
        fs,
        inode,
        srv,
        mut c,
        file,
        open,
        ..
    } = fixture();
    let (mut frames, mut auth) = (Vec::new(), wire::Encoder::default());
    auth.u32(1);
    auth.string("test");
    for w in [c.uid, c.uid, 0] {
        auth.u32(w);
    }
    for (i, op) in [
        op_read(open, 0, 3),
        op_read(open, 4, 8),
        op_write(open, 0, 2, b"new"),
        op_read(open, 0, 3),
    ]
    .into_iter()
    .enumerate()
    {
        let mut call = wire::Encoder::default();
        for w in [101 + i as u32, 0, 2, 100003, 4, 1, 1] {
            call.u32(w);
        }
        call.opaque(&auth.bytes);
        call.u32(0);
        call.opaque(&[]);
        call.fixed(&body(vec![ArgOp::Putfh(file.clone()), op]));
        nfs::rpc::write_record(&mut frames, &call.bytes).unwrap();
    }
    let gate = Arc::new(WriteGate::default());
    *fs.read_gate.lock().unwrap() = Some(gate.clone());
    fs.read_pressure_at.store(2, Ordering::Release);
    c.socket.write_all(&frames).unwrap();
    let dl = Instant::now() + Duration::from_secs(1);
    while fs.read_calls.load(Ordering::Acquire) < 2 && Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(1));
    }
    let (ov, ew) = (
        fs.read_calls.load(Ordering::Acquire),
        fs.write_calls.load(Ordering::Acquire),
    );
    gate.release();
    assert_eq!((ov, ew), (2, 1));
    let replies: Vec<_> = (101u32..=104)
        .map(|xid| {
            let r = nfs::rpc::read_record(&mut c.socket, 1024 * 1024)
                .unwrap()
                .unwrap();
            assert_eq!(&r[..4], &xid.to_be_bytes());
            r
        })
        .collect();
    assert_eq!(
        (
            read_data(&replies[0]),
            read_data(&replies[1]),
            res(&replies[2]).status,
            read_data(&replies[3])
        ),
        (b"fir".to_vec(), b"t!!".to_vec(), wire::OK, b"new".to_vec())
    );
    assert_eq!(
        (
            fs.read_calls.load(Ordering::Acquire),
            fs.read_bytes(inode).as_slice()
        ),
        (4, b"newst!!".as_slice())
    );
    srv.shutdown().unwrap();
}
