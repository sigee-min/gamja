use super::super::{self as server, Config, Server, operations};
use super::*;
use crate::filesystem::FileSystem;
use contracts::files::{FileKind, FileSetAttributes};
use nfs_v4::{ArgOp, AttrRequest, CompoundArgs, CompoundRes, ResOpData};
use onc_xdr::{Pack, Unpack};
use std::{
    collections::VecDeque,
    io::Write,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
#[allow(dead_code)]
#[path = "../../../tests/integration/support/mod.rs"]
mod support;
use support::{MemoryTableStore, RealNfsFs};

const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

struct Fixture {
    server: Server,
    fs: Arc<RealNfsFs>,
    inode: u64,
    handle: Vec<u8>,
}
impl Fixture {
    fn new() -> Self {
        let fs = Arc::new(RealNfsFs::new());
        fs.batch_limit.store(4, Ordering::Relaxed);
        fs.prepare_enabled.store(true, Ordering::Relaxed);
        fs.buffers.limit.store(32 << 20, Ordering::Relaxed);
        let inode = fs
            .create(
                1,
                "file",
                FileKind::File,
                &FileSetAttributes::default(),
                None,
            )
            .unwrap();
        let mut cfg = Config::with_tables(Arc::new(MemoryTableStore::default()).client());
        (cfg.max_io_bytes, cfg.max_record_bytes) = (WRITE_BYTES as u32, WRITE_BYTES + 4096);
        let server = Server::bind("127.0.0.1:0", fs.clone(), cfg).unwrap();
        let handle = operations::handle((inode, 1), &server.shared.state.lock(), fs.export_id());
        Self {
            server,
            fs,
            inode,
            handle,
        }
    }
    fn request(
        &self,
        xid: u32,
        offset: u64,
        uid: u32,
        stateid: [u8; 16],
        attrs: Option<u64>,
    ) -> Vec<u8> {
        let data = vec![xid as u8; self.server.shared.config.max_io_bytes as usize];
        let mut ops = vec![
            ArgOp::Putfh(self.handle.clone()),
            ArgOp::Write {
                stateid,
                offset,
                stable: 0,
                data,
            },
        ];
        if let Some(b) = attrs {
            ops.push(ArgOp::Getattr(AttrRequest {
                words: vec![b as u32, (b >> 32) as u32],
            }));
        }
        let mut body = Vec::new();
        CompoundArgs {
            tag: format!("batch-{xid}"),
            minorversion: 0,
            ops,
        }
        .pack(&mut body)
        .unwrap();
        let mut auth = Encoder::default();
        auth.u32(1);
        auth.string("test");
        for w in [uid, uid, 0] {
            auth.u32(w);
        }
        let mut call = Encoder::default();
        for w in [xid, 0, 2, 100003, 4, 1, 1] {
            call.u32(w);
        }
        call.opaque(&auth.bytes);
        call.u32(0);
        call.opaque(&[]);
        call.fixed(&body);
        call.bytes
    }
}

fn cnt(a: &AtomicUsize) -> usize {
    a.load(Ordering::Relaxed)
}
fn frame(c: &[u8]) -> Vec<u8> {
    [&(0x8000_0000 | c.len() as u32).to_be_bytes()[..], c].concat()
}
fn first(c: &[u8], f: &Fixture) -> Vec<u8> {
    let max = f.server.shared.config.max_record_bytes;
    rpc::read_record(&mut frame(c).as_slice(), max)
        .unwrap()
        .unwrap()
}
fn call(f: &Fixture, i: u32) -> Vec<u8> {
    f.request(
        10 + i,
        u64::from(i) * WRITE_BYTES as u64,
        1000,
        [0; 16],
        Some(1 << 4),
    )
}
fn decode(reply: &[u8]) -> CompoundRes {
    let mut b = &reply[24..];
    let r = CompoundRes::unpack(&mut b).unwrap().0;
    assert!(b.is_empty());
    r
}

#[derive(Default)]
struct Incoming {
    frames: VecDeque<Vec<u8>>,
    previews: usize,
    consumed: usize,
}
impl Incoming {
    fn new(calls: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            frames: calls.into_iter().map(|c| frame(&c)).collect(),
            ..Default::default()
        }
    }
}
impl receive::Input for Incoming {
    fn preview(&mut self, inode: u64, sh: &Shared) -> io::Result<Option<receive::Frame>> {
        self.previews += 1;
        let Some(bytes) = self.frames.front() else {
            return Ok(None);
        };
        let Some(credit) = sh.extra_record_credits(1) else {
            return Ok(None);
        };
        let Some(Ok(lease)) = sh
            .fs
            .reserve_write_buffer(inode, bytes.len() + receive::RECORD_OVERHEAD)
        else {
            return Ok(None);
        };
        Ok(Some(receive::Frame {
            bytes: bytes.clone(),
            _lease: lease,
            credit,
        }))
    }
    fn consume(&mut self, v: &mut receive::Frame) -> io::Result<()> {
        assert_eq!(v.bytes, self.frames.pop_front().unwrap());
        self.consumed += 1;
        Ok(())
    }
}

#[allow(clippy::ptr_arg)]
fn coord(f: &Fixture, bytes: &Vec<u8>, inc: &mut Incoming) -> Completed {
    let d = *blake3::hash(bytes).as_bytes();
    prepare::coordinate(inc, bytes, d, bytes.capacity(), PEER, &f.server.shared)
        .unwrap()
        .unwrap()
}
fn run(f: &Fixture, bytes: Vec<u8>, inc: &mut Incoming) -> Vec<bytes::Bytes> {
    let sh = &f.server.shared;
    let req = sh.enter().unwrap().unwrap();
    let done = coord(f, &bytes, inc);
    assert_eq!(
        f.fs.buffers.used.load(Ordering::Acquire),
        bytes.capacity() + receive::RECORD_OVERHEAD
    );
    assert_eq!(sh.admission.active.load(Ordering::SeqCst), 1);
    let replies = done.finish(bytes, req).unwrap();
    assert_eq!(
        (
            f.fs.buffers.used.load(Ordering::Acquire),
            sh.admission.active.load(Ordering::SeqCst),
        ),
        (0, 0)
    );
    replies
}

#[test]
fn four_complete_records_publish_once_stop_at_cap_and_release_raw_before_sender() {
    let f = Fixture::new();
    let calls: Vec<_> = [1 << 4, 1 << 8, 1 << 19, 1 << 63]
        .into_iter()
        .enumerate()
        .map(|(i, b)| {
            f.request(
                10 + i as u32,
                i as u64 * WRITE_BYTES as u64,
                1000,
                [0; 16],
                Some(b),
            )
        })
        .collect();
    let mut inc = Incoming::new(calls[1..].iter().cloned().chain([call(&f, 4)]));
    let replies = run(&f, first(&calls[0], &f), &mut inc);
    assert_eq!(replies.len(), 4);
    assert_eq!((inc.consumed, inc.previews, inc.frames.len()), (3, 3, 1));
    assert_eq!(
        (cnt(&f.fs.prepared_publications), cnt(&f.fs.write_calls)),
        (1, 0)
    );
    for r in &replies {
        let r = decode(r);
        assert!(r.status == OK && r.results[2].op_code == 9);
        assert!(matches!(
            r.results[1].data,
            ResOpData::WriteRes {
                count: 65536,
                committed: 2,
                ..
            }
        ));
    }
    struct Sender<'a>(&'a RealNfsFs);
    impl Write for Sender<'_> {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            assert_eq!(self.0.buffers.used.load(Ordering::Acquire), 0);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut sender = Sender(&f.fs);
    for r in replies {
        rpc::write_record(&mut sender, &r).unwrap();
    }
    let bytes = f.fs.read_bytes(f.inode);
    assert_eq!(bytes.len(), 4 * WRITE_BYTES);
    for i in 0..4 {
        assert!(
            bytes[i * WRITE_BYTES..(i + 1) * WRITE_BYTES]
                .iter()
                .all(|&b| b == 10 + i as u8)
        );
    }

    // Post-commit snapshot failure only fails that RPC while later suffixes retry cleanly.
    let f = Fixture::new();
    f.fs.post_getattr_failures.store(1, Ordering::Relaxed);
    let mut inc = Incoming::new((1..4).map(|i| call(&f, i)));
    let replies = run(&f, first(&call(&f, 0), &f), &mut inc);
    assert!(
        decode(&replies[0]).status == IO && replies[1..].iter().all(|r| decode(r).status == OK)
    );
    assert_eq!(
        (cnt(&f.fs.prepared_publications), cnt(&f.fs.write_calls)),
        (1, 0)
    );
}

#[test]
fn cross_inode_group_returns_member_results_and_never_splits_an_uncertain_commit() {
    for (reject, lost, exp) in [
        (false, false, [OK, OK]),
        (true, false, [DELAY, ACCESS]),
        (false, true, [IO, IO]),
    ] {
        let mut f = Fixture::new();
        Arc::get_mut(&mut f.server.shared)
            .unwrap()
            .config
            .cross_inode_write_groups = true;
        let other =
            f.fs.create(
                1,
                "other",
                contracts::files::FileKind::File,
                &Default::default(),
                None,
            )
            .unwrap();
        let ofh =
            server::operations::handle((other, 1), &f.server.shared.state.lock(), f.fs.export_id());
        f.fs.late_group_denial
            .store(if reject { other as usize } else { 0 }, Ordering::Relaxed);
        f.fs.batch_lost_result.store(lost, Ordering::Relaxed);
        let a = call(&f, 0);
        let mut b = f.request(11, 0, 1000, [0; 16], Some(1 << 4));
        let pos = b
            .windows(f.handle.len())
            .position(|w| w == f.handle)
            .unwrap();
        b[pos..pos + ofh.len()].copy_from_slice(&ofh);
        let mut inc = Incoming::new([b.clone()]);
        let replies = run(&f, first(&a, &f), &mut inc);
        assert_eq!((inc.consumed, cnt(&f.fs.write_calls)), (1, 0));
        assert_eq!(
            replies.iter().map(|r| decode(r).status).collect::<Vec<_>>(),
            exp
        );
        for (i, raw) in [a, b].into_iter().enumerate() {
            assert_eq!(
                server::process(&raw, PEER, &f.server.shared, None).unwrap(),
                replies[i]
            );
        }
        assert_eq!(
            (cnt(&f.fs.prepared_publications), cnt(&f.fs.write_calls)),
            (usize::from(!reject), 0)
        );
        for (inode, val) in [(f.inode, 10), (other, 11)] {
            let bytes = f.fs.read_bytes(inode);
            if reject {
                assert!(bytes.is_empty());
            } else {
                assert_eq!(bytes.len(), WRITE_BYTES);
                assert!(bytes.iter().all(|&b| b == val));
            }
        }
    }

    // Invalid batch counts replay SERVERFAULT without retry.
    let f = Fixture::new();
    f.fs.batch_invalid_counts.store(true, Ordering::Relaxed);
    let calls: Vec<_> = (0..4).map(|i| call(&f, i)).collect();
    let mut inc = Incoming::new(calls[1..].iter().cloned());
    let replies = run(&f, first(&calls[0], &f), &mut inc);
    assert_eq!(replies.len(), 4);
    for (c, r) in calls.iter().zip(&replies) {
        assert_eq!(decode(r).status, SERVERFAULT);
        assert_eq!(
            server::process(c, PEER, &f.server.shared, None).unwrap(),
            *r
        );
    }
    assert_eq!(
        (cnt(&f.fs.prepared_publications), cnt(&f.fs.write_calls)),
        (1, 0)
    );
}
