//! Exact pure READs are revalidated; compound mutations retain complete RPC replay semantics.
use crate::support::*;
use contracts::files::{FileKind, FileSetAttributes};
use nfs::{Config, filesystem::*, wire};
use nfs_v4::{ArgOp, CompoundArgs, CompoundRes, OpenClaim4, OpenFlag4, OpenOwner4, ResOpData};
use onc_xdr::{Pack, Unpack};
use std::{sync::Arc, time::Duration};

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
    last_put_bytes: Arc<std::sync::atomic::AtomicUsize>,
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
    let last_put_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let recorded = Arc::clone(&last_put_bytes);
    let mem = Arc::new(contracts_test_support::MemTable::new());
    let client = contracts_test_support::HookedTable::new(mem.clone())
        .on_put(move |port, req| {
            if let Some(contracts::table::AttributeValue::B(val)) = req.item.get("val") {
                recorded.store(val.len(), std::sync::atomic::Ordering::Release);
            }
            port.put_item(req)
        })
        .platform_client(mem);
    let mut cfg = Config::with_tables(client);
    cfg.max_reply_bytes = cfg.max_io_bytes as usize + 4096;
    cfg.max_record_bytes = cfg.max_reply_bytes;
    let srv = start_srv(fs.clone(), cfg);
    let mut c = Client::connect(srv.local_addr());
    let (root, id) = (c.root(), c.identity(b"client"));
    let (file, open) = open_existing(&mut c, &root, id, "file", b"owner");
    Fix {
        fs,
        last_put_bytes,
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
        last_put_bytes,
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
    let _tok = srv.freeze(Duration::from_secs(2)).unwrap();
    assert!(last_put_bytes.load(std::sync::atomic::Ordering::Acquire) < large.len());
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
