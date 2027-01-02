//! Independent NFSWolf v4 client codecs exercise the TCP server, not its own request parser.
use crate::support::*;
use contracts::files::FileKind;
use nfs::{
    Config,
    filesystem::*,
    wire::{self, ATTRNOTSUPP, Encoder, INVAL, NOT_SAME},
};
use nfs_v4::{
    ArgOp, AttrRequest, CompoundArgs, CompoundRes, CreateMode4, CreateType4, DirEntry4, Fattr4,
    LockType4, OpenClaim4, OpenDelegationType4, OpenFlag4, OpenOwner4, ResOpData, Stateid4,
};
use onc_xdr::{Pack, Unpack};
use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::Arc,
    time::Duration,
};

fn rdir(c: &mut Client, fh: &[u8], ck: u64, cv: u64, max: u32) -> ([u8; 8], Vec<DirEntry4>, bool) {
    let op = ArgOp::Readdir {
        cookie: ck,
        cookieverf: cv,
        dircount: 4096,
        maxcount: max,
        attr_request: AttrRequest { words: vec![16] },
    };
    match c.fh(fh, op).results.pop().unwrap().data {
        ResOpData::Readdir {
            cookieverf: v,
            entries: e,
            eof,
        } => (v, e, eof),
        _ => panic!(),
    }
}
fn open_op(cid: u64, owner: &[u8], seqid: u32, openhow: OpenFlag4, claim: OpenClaim4) -> ArgOp {
    ArgOp::Open {
        seqid,
        share_access: 3,
        share_deny: 0,
        owner: OpenOwner4 {
            clientid: cid,
            owner: owner.to_vec(),
        },
        openhow,
        claim,
    }
}

#[test]
fn independent_client_opens_confirms_writes_renames_reads_and_closes() {
    let fs = Arc::new(RealNfsFs::new());
    let mut cfg = Config::with_tables(mem_tables());
    (cfg.max_io_bytes, cfg.max_record_bytes, cfg.max_replay_bytes) = (4096, 5120, 16 * 1024);
    let srv = start_srv(fs.clone(), cfg);
    let mut c = Client::connect(srv.local_addr());
    let (root, id) = (c.root(), c.identity(b"client-a"));
    let mut empty = Encoder::default();
    empty.bitmap(0);
    empty.opaque(&[]);
    let how = OpenFlag4::Create {
        mode: CreateMode4::Guarded,
        attrs: empty.bytes,
    };
    let (file, sid) = open_confirm(&mut c, &root, id, b"owner", 0, how, "file");
    let wr = c.fh(&file, op_write(sid, 0, 0, b"hello filesystem"));
    assert!(
        wr.status == 0
            && matches!(
                wr.results[1].data,
                ResOpData::WriteRes {
                    count: 16,
                    committed: 2,
                    ..
                }
            )
    );
    let ren = ArgOp::Rename {
        oldname: "file".into(),
        newname: "renamed".into(),
    };
    assert_eq!(
        c.call(vec![ArgOp::Putfh(root.clone()), ArgOp::Savefh, ren])
            .status,
        0
    );

    let rd = c.call(vec![
        ArgOp::Putfh(file.clone()),
        op_read(sid, 6, 10),
        ArgOp::Getattr(AttrRequest {
            words: vec![(1 << 1) | (1 << 3) | (1 << 4) | (1 << 20), 2],
        }),
    ]);
    assert!(
        rd.status == 0
            && matches!(&rd.results[1].data, ResOpData::Read { data, eof: true } if data == b"filesystem")
    );
    let (_, entries, eof) = rdir(&mut c, &root, 0, 0, 8192);
    assert!(eof && entries.len() == 1 && entries[0].name == "renamed");
    let (b0, b1) = (vec![b'a'; 4096], vec![b'b'; 4096]);
    let raw_w0 = packed(vec![ArgOp::Putfh(file.clone()), op_write(sid, 0, 0, &b0)]);
    let r0 = c.raw(&raw_w0, Some(901));
    for r in [
        CompoundRes::unpack(&mut &r0[24..]).unwrap().0,
        c.fh(&file, op_write(sid, 4096, 0, &b1)),
        c.fh(&file, op_write(sid, 4096, 0, b"tail-override!!!")),
    ] {
        assert!(
            r.status == 0 && matches!(r.results[1].data, ResOpData::WriteRes { committed: 2, .. })
        );
    }
    assert!(c.raw(&raw_w0, Some(901)) == r0 && fs.write_checked_calls() == 4);
    assert!(c.fh(&file, op_write(sid, u64::MAX, 2, b"x")).status == wire::FBIG);
    let d = fs.read_bytes(2);
    assert!(d[..4096] == b0 && &d[4096..4112] == b"tail-override!!!" && d[4112..] == b1[16..]);
    let mut big = TcpStream::connect(srv.local_addr()).unwrap();
    let _ = big.write_all(&(0x8000_0000u32 | 5200u32).to_be_bytes());
    assert!(matches!(big.read(&mut [0; 1]), Ok(0) | Err(_)));
    for _ in 0..2 {
        assert_eq!(c.fh(&file, op_close(2, sid)).status, 0);
    }
    drop(c);
    srv.shutdown().unwrap();
    assert_eq!(fs.opens(2), 0);
}

#[test]
fn locks_conflict_split_unlock_and_restart_reclaim_eligibility() {
    let tables = mem_tables();
    let fs = Arc::new(RealNfsFs::new());
    fs.create(1, "file", FileKind::File, &Default::default(), None)
        .unwrap();
    let srv = start_srv(fs.clone(), Config::with_tables(tables.clone()));
    let mut a = Client::connect(srv.local_addr());
    let (root, aid) = (a.root(), a.identity(b"recovering-client"));
    let (file, open) = open_existing(&mut a, &root, aid, "file", b"a-owner");
    let wr = a.fh(&file, op_write(open, 0, 2, b"survives"));
    assert_eq!(wr.status, 0);
    let ResOpData::WriteRes {
        writeverf: old_verf,
        ..
    } = wr.results[1].data
    else {
        panic!()
    };

    let lop = op_lock_new(aid, b"lock-owner", 2, open, 0, 100);
    let locked = a.fh(&file, lop.clone());
    assert_eq!(locked.status, 0, "{locked:?}");
    let ResOpData::Stateid(lock) = locked.results[1].data else {
        panic!()
    };
    let rep = a.fh(&file, lop);
    assert!(rep.status == 0 && matches!(rep.results[1].data, ResOpData::Stateid(id) if id == lock));

    let mut b = Client::connect(srv.local_addr());
    let bid = b.identity(b"b");
    assert_eq!(
        b.fh(&file, op_lockt(bid, b"b-lock", LockType4::ReadLt, 20, 10))
            .status,
        wire::DENIED
    );
    let unl = a.fh(&file, op_locku(1, lock, 25, 50));
    assert_eq!(unl.status, 0);
    let ResOpData::Stateid(lock) = unl.results[1].data else {
        panic!()
    };
    let (_, bo) = open_existing(&mut b, &root, bid, "file", b"b-open");
    let refused = b.fh(&file, op_lock_new(bid, b"b-lock", 2, bo, 70, 20));
    assert!(refused.status == wire::DENIED && b.fh(&file, op_close(3, bo)).status == 0);
    assert_eq!(
        b.fh(&file, op_lockt(bid, b"b-lock", LockType4::WriteLt, 30, 10))
            .status,
        0
    );
    assert_eq!(
        b.fh(&file, op_lockt(bid, b"b-lock", LockType4::WriteLt, 80, 10))
            .status,
        wire::DENIED
    );
    assert_eq!(a.fh(&file, op_close(3, open)).status, wire::LOCKS_HELD);
    assert_eq!(a.fh(&file, op_locku(2, lock, 0, u64::MAX)).status, 0);
    drop((a, b));
    srv.shutdown().unwrap();
    assert_eq!(fs.opens(2), 0);

    // Restart preserves filehandles, rotates verifier, enforces GRACE and reclaim eligibility.
    let srv = start_srv(fs.clone(), Config::with_tables(tables));
    let mut c = Client::connect(srv.local_addr());
    assert_eq!(c.root(), root);
    let id = c.identity(b"recovering-client");
    assert_eq!(c.fh(&file, op_read(open, 0, 8)).status, wire::STALE_STATEID);
    let prev = OpenClaim4::Previous(OpenDelegationType4::None);
    assert_eq!(
        c.fh(
            &root,
            open_op(
                id,
                b"recovered",
                0,
                OpenFlag4::NoCreate,
                OpenClaim4::Null("file".into())
            )
        )
        .status,
        wire::GRACE
    );
    let sid = opened(&c.fh(
        &file,
        open_op(id, b"recovered", 1, OpenFlag4::NoCreate, prev.clone()),
    ));
    let rd = c.call(vec![
        ArgOp::Putfh(file.clone()),
        op_read(sid, 0, 8),
        ArgOp::Commit {
            offset: 0,
            count: 0,
        },
    ]);
    assert!(
        rd.status == 0
            && matches!(&rd.results[1].data, ResOpData::Read { data, .. } if data == b"survives")
    );
    assert!(matches!(rd.results[2].data, ResOpData::CommitVerf(v) if v != old_verf));
    let stranger = c.identity(b"stranger");
    assert_eq!(
        c.fh(
            &file,
            open_op(stranger, b"stranger-owner", 0, OpenFlag4::NoCreate, prev)
        )
        .status,
        wire::RECLAIM_BAD
    );
    assert_eq!(fs.opens(2), 1);
    assert_eq!(c.fh(&file, op_close(2, sid)).status, 0);
    drop(c);
    srv.shutdown().unwrap();
}

#[test]
fn directory_symlink_hardlink_setattr_unlink_while_open_and_share_replay() {
    let fs = Arc::new(RealNfsFs::new());
    let inode = fs
        .create(1, "file", FileKind::File, &Default::default(), None)
        .unwrap();
    fs.write(inode, 0, b"abcdefghij").unwrap();
    fs.create(1, "remove-me", FileKind::File, &Default::default(), None)
        .unwrap();
    let srv = start_srv(fs.clone(), Config::with_tables(mem_tables()));
    let mut c = Client::connect(srv.local_addr());
    let (root, id) = (c.root(), c.identity(b"attributes"));
    let (file, sid) = open_confirm(
        &mut c,
        &root,
        id,
        b"exclusive",
        2,
        OpenFlag4::NoCreate,
        "file",
    );

    // Denied share open with truncate attrs must not truncate existing file data.
    let other = c.identity(b"b");
    let (mut trunc, mut zero) = (Encoder::default(), Encoder::default());
    trunc.bitmap(1 << 4);
    zero.u64(0);
    trunc.opaque(&zero.bytes);
    let how = OpenFlag4::Create {
        mode: CreateMode4::Unchecked,
        attrs: trunc.bytes,
    };
    assert_eq!(
        c.fh(
            &root,
            open_op(other, b"writer", 0, how, OpenClaim4::Null("file".into()))
        )
        .status,
        wire::SHARE_DENIED
    );
    assert_eq!(fs.read_bytes(inode), b"abcdefghij");

    // Duplicate REMOVE RPC replays exact cached response.
    let rm_body = packed(vec![
        ArgOp::Putfh(root.clone()),
        ArgOp::Remove {
            target: "remove-me".into(),
        },
    ]);
    let first = c.raw(&rm_body, Some(700));
    assert_eq!(c.raw(&rm_body, Some(700)), first);
    assert_eq!(CompoundRes::unpack(&mut &first[24..]).unwrap().0.status, 0);

    // Dir, symlink, hardlink, setattr, sparse write, unlink-while-open, and attr/name errors.
    let mk_dir = |name: &str| ArgOp::Create {
        objtype: CreateType4::Dir,
        objname: name.into(),
        createattrs: Fattr4::default(),
    };
    let cr = c.call(vec![
        ArgOp::Putfh(root.clone()),
        mk_dir("directory"),
        ArgOp::Getfh,
    ]);
    let ResOpData::Fh(d) = &cr.results[2].data else {
        panic!()
    };
    let sym = c.call(vec![
        ArgOp::Putfh(d.clone()),
        ArgOp::Create {
            objtype: CreateType4::Lnk("../file".into()),
            objname: "link".into(),
            createattrs: Fattr4::default(),
        },
        ArgOp::Readlink,
    ]);
    assert!(
        sym.status == 0 && matches!(&sym.results[2].data, ResOpData::Readlink(t) if t == "../file")
    );
    assert_eq!(
        c.call(vec![
            ArgOp::Putfh(file.clone()),
            ArgOp::Savefh,
            ArgOp::Putfh(root.clone()),
            ArgOp::Link {
                newname: "alias".into()
            }
        ])
        .status,
        0
    );

    let mut vals = Encoder::default();
    vals.u64(5);
    vals.u32(0o640);
    let f4 = |w, v| Fattr4 {
        bitmap: AttrRequest { words: w },
        attrvals: v,
    };
    let set = |stateid, w, v| ArgOp::Setattr {
        stateid,
        obj_attributes: f4(w, v),
    };
    let mut vfy = |w, n: Option<u64>| {
        let obj_attributes = f4(vec![w], n.map_or(vec![], |x| x.to_be_bytes().into()));
        c.fh(&file, ArgOp::Verify { obj_attributes }).status
    };
    assert!([vfy(16, Some(10)), vfy(16, Some(9)), vfy(4096, None)] == [0, NOT_SAME, ATTRNOTSUPP]);
    let (cv, al, f) = rdir(&mut c, &root, 0, 0, 4096);
    let fit = 88 + ((al[0].name.len() + 3) & !3) as u32 + ((al[1].name.len() + 3) & !3) as u32;
    let (_, p, e1) = rdir(&mut c, &root, 0, 0, fit);
    let (_, q, k) = rdir(&mut c, &root, al[1].cookie, u64::from_be_bytes(cv), 4096);
    let (_, s, e3) = rdir(&mut c, &root, 0, 0, fit - 1);
    assert!(f && !e1 && k && !e3 && p.len() == 2 && s.len() == 1 && q[0].name == al[2].name);
    assert_eq!(c.fh(&file, set(sid, vec![1 << 4, 2], vals.bytes)).status, 0);
    let mut a = fs.getattr(inode).unwrap();
    assert_eq!((a.size, a.mode), (5, 0o640));
    (a.change, a.atime.seconds, a.atime.nanos) = (3, 1, 2);
    (a.mtime, a.ctime) = (a.atime, a.atime);
    let e = |m, a: &_| wire::attributes::encode(m, a, &[0xab], [0x11; 16], 90, 4096);
    let h = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let d = "00000002fc1f8fff00b8a03e000000ec00000002fc1f8fff00f9a03e00000001000000000000000000000003000000000000000500000001000000010000000011111111111111111111111111111111000000010000005a000000000000000100000000000000010000000100000001ab0000000000000000000002000000017fffffffffffffffffffffff000000ff00000000000010000000000000001000000001a000000001000000020000000431303030000000043130303000000000000000050000000000000001000000020000000000000000000000010000000000000001000000020000000000000001000000020000000000000002";
    assert!(e(0, &a).unwrap().bytes == [0; 8] && h(&e(0xb8a03efc1f8fff, &a).unwrap().bytes) == d);
    assert!(h(&e(4114, &a).unwrap().bytes) == "00000001000000120000000c000000010000000000000005");
    assert!([1 << 48, 1 << 54, 1 << 48 | 4096].map(|m| e(m, &a).unwrap_err().0) == [INVAL; 3]);
    let p = "0000000200080000000000100000001000000001ab0000000000000";
    for (i, s) in ["137", "23432", "3313233", "431303030"].iter().enumerate() {
        a.uid = [7, 42, 123, 1000][i];
        assert!(h(&e((1 << 19) | (1 << 36), &a).unwrap().bytes) == format!("{p}{s:0<9}"));
    }
    assert_eq!(c.fh(&file, op_write(sid, 8, 2, b"Z")).status, 0);
    assert_eq!(
        c.call(vec![
            ArgOp::Putfh(root.clone()),
            ArgOp::Remove {
                target: "alias".into()
            },
            ArgOp::Remove {
                target: "file".into()
            },
        ])
        .status,
        0
    );
    let rd = c.fh(&file, op_read(sid, 0, 20));
    assert!(
        rd.status == 0
            && matches!(&rd.results[1].data, ResOpData::Read { data, .. } if data == b"abcde\0\0\0Z")
    );
    assert_eq!(c.fh(&file, op_close(2, sid)).status, 0);
    assert_eq!(
        c.fh(&file, ArgOp::Getattr(AttrRequest::empty())).status,
        wire::STALE
    );
    assert_eq!(
        c.fh(&root, set(Stateid4::ANONYMOUS, vec![1 << 12], vec![]))
            .status,
        wire::ATTRNOTSUPP
    );
    assert_eq!(c.fh(&root, mk_dir("../escape")).status, wire::BADNAME);
    drop(c);
    srv.shutdown().unwrap();
}

#[test]
fn auth_export_readonly_minor_version_huge_fragment_and_limits_enforced() {
    let fs = Arc::new(RealNfsFs::new());
    let inode = fs
        .create(1, "private", FileKind::File, &Default::default(), None)
        .unwrap();
    fs.write(inode, 0, b"secret").unwrap();
    let mut cfg = Config::with_tables(mem_tables());
    cfg.max_clients = 1;
    let srv = start_srv(fs.clone(), cfg);
    let mut c = Client::connect(srv.local_addr());

    // Minor version mismatch, sent as two RPC fragments whose markers and bodies arrive in pieces.
    let mut mv = Vec::new();
    CompoundArgs {
        tag: String::new(),
        minorversion: 1,
        ops: vec![ArgOp::Putrootfh],
    }
    .pack(&mut mv)
    .unwrap();
    let message = c.message(&mv, None);
    let (head, tail) = message.split_at(message.len() / 2);
    let (first, last) = (head.len() as u32, tail.len() as u32 | 0x8000_0000);
    let wire = [&first.to_be_bytes()[..], head, &last.to_be_bytes(), tail].concat();
    c.socket.set_nodelay(true).unwrap();
    for cut in [0, 2, 20, head.len() + 6, wire.len()].windows(2) {
        c.socket.write_all(&wire[cut[0]..cut[1]]).unwrap();
        // Lets the server read this piece alone; a late server only joins two pieces.
        std::thread::sleep(Duration::from_millis(10));
    }
    let rep = c.reply();
    assert_eq!(
        CompoundRes::unpack(&mut &rep[24..]).unwrap().0.status,
        wire::MINOR_VERS_MISMATCH
    );
    let mut sock = TcpStream::connect(srv.local_addr()).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    sock.write_all(&0xffffffffu32.to_be_bytes()).unwrap();
    assert!(matches!(sock.read(&mut [0; 1]), Ok(0) | Err(_)));
    drop(sock);

    // Client limit, root squash ACCESS, and forged BADHANDLE.
    let root = c.root();
    c.identity(b"one-client");
    let extra = ArgOp::Setclientid {
        client_verifier: [1; 8],
        client_id: b"second-client".to_vec(),
        cb_program: 0,
        cb_netid: String::new(),
        cb_addr: String::new(),
        callback_ident: 0,
    };
    assert_eq!(c.call(vec![extra]).status, wire::RESOURCE);
    let found = c.call(vec![
        ArgOp::Putfh(root),
        ArgOp::Lookup("private".into()),
        ArgOp::Getfh,
    ]);
    let ResOpData::Fh(mut priv_fh) = found.results[2].data.clone() else {
        panic!()
    };
    c.uid = 0;
    assert_eq!(
        c.fh(
            &priv_fh,
            ArgOp::Read {
                stateid: [0; 16],
                offset: 0,
                count: 6
            }
        )
        .status,
        wire::ACCESS
    );
    *priv_fh.last_mut().unwrap() ^= 1;
    assert_eq!(c.call(vec![ArgOp::Putfh(priv_fh)]).status, wire::BADHANDLE);
    drop(c);
    srv.shutdown().unwrap();

    // Read-only export rejects WRITE with ROFS.
    let mut ro = Config::with_tables(mem_tables());
    ro.read_only = true;
    let srv = start_srv(fs.clone(), ro);
    let mut c = Client::connect(srv.local_addr());
    let root = c.root();
    let wr = ArgOp::Write {
        stateid: [0; 16],
        offset: 0,
        stable: 2,
        data: b"alter".to_vec(),
    };
    assert_eq!(
        c.call(vec![
            ArgOp::Putfh(root),
            ArgOp::Lookup("private".into()),
            wr
        ])
        .status,
        wire::ROFS
    );
    assert_eq!(fs.read_bytes(inode), b"secret");
    drop(c);
    srv.shutdown().unwrap();

    // Denied peer CIDR closes socket immediately.
    let mut rest = Config::with_tables(mem_tables());
    rest.allowed_peers = vec!["192.0.2.123".parse().unwrap()];
    let srv = start_srv(fs, rest);
    let mut sock = TcpStream::connect(srv.local_addr()).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert!(matches!(sock.read(&mut [0; 1]), Ok(0) | Err(_)));
    drop(sock);
    srv.shutdown().unwrap();
}
