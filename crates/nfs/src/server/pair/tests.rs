use super::*;
use crate::{
    filesystem::FileSystem,
    rpc,
    server::{self, Config, Server},
    state::{Lock, LockRange, Open, OwnerKey},
};
use contracts::files::{FileKind, FileSetAttributes};
use nfs_v4::{ArgOp, AttrRequest, CompoundArgs, CompoundRes, ResOpData};
use onc_xdr::{Pack, Unpack};
use std::{
    io::Write,
    net::{Shutdown, TcpListener, TcpStream},
    sync::{Arc, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};
#[allow(dead_code)]
#[path = "../../../tests/integration/support/mod.rs"]
pub(crate) mod support;
use support::{MemoryTableStore, RealNfsFs};

const IO_BYTES: usize = 4096;
pub(in crate::server) struct Fixture {
    pub(in crate::server) server: Server,
    pub(in crate::server) fs: Arc<RealNfsFs>,
    pub(in crate::server) inode: u64,
    pub(in crate::server) handle: Vec<u8>,
}
impl Fixture {
    pub(in crate::server) fn new(supported: bool) -> Self {
        Self::with_io_bytes(supported, IO_BYTES)
    }
    pub(in crate::server) fn with_io_bytes(supported: bool, bytes: usize) -> Self {
        let fs = Arc::new(RealNfsFs::new());
        fs.pair_supported.store(supported, Ordering::Relaxed);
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
        (cfg.max_io_bytes, cfg.max_record_bytes) = (bytes as u32, bytes + 4096);
        let server = Server::bind("127.0.0.1:0", fs.clone(), cfg).unwrap();
        let handle = operations::handle((inode, 1), &server.shared.state.lock(), fs.export_id());
        Self {
            server,
            fs,
            inode,
            handle,
        }
    }
    pub(in crate::server) fn request(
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
            tag: format!("pair-{xid}"),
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
    pub(in crate::server) fn frames(
        &self,
        calls: &[Vec<u8>],
    ) -> (TcpStream, thread::JoinHandle<std::io::Result<()>>) {
        let mut frames = Vec::new();
        for c in calls {
            frames.extend_from_slice(&(0x8000_0000 | c.len() as u32).to_be_bytes());
            frames.extend_from_slice(c);
        }
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        rustix::net::sockopt::set_socket_recv_buffer_size(&ln, frames.len() * 2).unwrap();
        let mut client = TcpStream::connect(ln.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (stream, peer) = ln.accept().unwrap();
        client.write_all(&frames).unwrap();
        let (mut peek, dl) = (
            vec![0; frames.len()],
            Instant::now() + Duration::from_secs(1),
        );
        while stream.peek(&mut peek).unwrap() < frames.len() {
            assert!(Instant::now() < dl);
            thread::yield_now();
        }
        let sh = self.server.shared.clone();
        (
            client,
            thread::spawn(move || server::connection(stream, peer, &sh)),
        )
    }
}

fn resp(c: &mut TcpStream) -> CompoundRes {
    let bytes = rpc::read_record(c, 1024 * 1024).unwrap().unwrap();
    let mut s = &bytes[24..];
    let r = CompoundRes::unpack(&mut s).unwrap().0;
    assert!(s.is_empty());
    r
}
fn finish(c: TcpStream, w: thread::JoinHandle<std::io::Result<()>>) {
    c.shutdown(Shutdown::Both).unwrap();
    w.join().unwrap().unwrap();
}
fn writes(fs: &RealNfsFs) -> (usize, usize) {
    (
        fs.pair_calls.load(Ordering::Relaxed),
        fs.write_calls.load(Ordering::Relaxed),
    )
}

#[test]
fn complete_pair_is_atomic_file_sync_and_each_reply_is_replayed_exactly_once() {
    let f = Fixture::new(true);
    let calls = [
        f.request(10, 0, 1000, [0; 16], Some(1 << 4)),
        f.request(11, IO_BYTES as u64, 1000, [0; 16], Some(1 << 4)),
    ];
    let (mut c, w) = f.frames(&calls);
    for _ in 0..2 {
        let r = resp(&mut c);
        assert!(r.status == OK && r.results[2].op_code == 9);
        assert!(matches!(
            r.results[1].data,
            ResOpData::WriteRes {
                count: 4096,
                committed: 2,
                ..
            }
        ));
    }
    assert_eq!(
        (
            writes(&f.fs),
            f.server.shared.pairs.snapshot().committed_pairs
        ),
        ((1, 0), 1)
    );
    finish(c, w);
    let (mut c, w) = f.frames(&calls);
    assert_eq!(
        (resp(&mut c).status, resp(&mut c).status, writes(&f.fs)),
        (OK, OK, (1, 0))
    );
    finish(c, w);
    let bytes = f.fs.read_bytes(f.inode);
    assert!(bytes[..IO_BYTES] == vec![10; IO_BYTES] && bytes[IO_BYTES..] == vec![11; IO_BYTES]);
}

#[test]
fn lost_pair_result_never_retries_and_fallback_preserves_individual_semantics() {
    let f = Fixture::new(true);
    f.fs.pair_lost_result.store(true, Ordering::Relaxed);
    let calls = [
        f.request(10, 0, 1000, [0; 16], None),
        f.request(11, IO_BYTES as u64, 1000, [0; 16], None),
    ];
    for _ in 0..2 {
        let (mut c, w) = f.frames(&calls);
        assert_eq!((resp(&mut c).status, resp(&mut c).status), (IO, IO));
        finish(c, w);
    }
    let failed = f.server.shared.pairs.snapshot().failed_pairs;
    assert_eq!(
        (writes(&f.fs), f.fs.getattr(f.inode).unwrap().size, failed),
        ((1, 0), 2 * IO_BYTES as u64, 1)
    );

    for mode in 0..4 {
        let f = Fixture::new(mode != 0);
        let first = f.request(10, 0, 1000, [0; 16], None);
        let mut second = f.request(11, IO_BYTES as u64, 1000, [0; 16], None);
        match mode {
            1 => second = first.clone(),
            2 => second.push(7),
            3 => second = vec![9; 8],
            _ => {}
        }
        let (mut c, w) = f.frames(&[first, second]);
        assert_eq!(resp(&mut c).status, OK);
        if mode == 3 {
            let raw = rpc::read_record(&mut c, 1024).unwrap().unwrap();
            assert_eq!(u32::from_be_bytes(raw[20..24].try_into().unwrap()), 4);
        } else {
            assert_eq!(resp(&mut c).status, if mode == 2 { BADXDR } else { OK });
        }
        assert_eq!(
            writes(&f.fs),
            (0, if mode == 1 || mode == 3 { 1 } else { 2 })
        );
        finish(c, w);
    }
}

#[test]
fn permissions_state_share_locks_read_only_paused_and_fh_gen_cannot_be_batched_away() {
    for mode in 0..8 {
        let mut f = Fixture::new(true);
        let (mut uid, mut sid, mut attrs, mut exp_w) = (1000, [0; 16], None, (0, 0));
        let owner = OwnerKey {
            kind: 0,
            client: 0,
            uid: 1000,
            name: b"other".to_vec(),
        };
        let exp = match mode {
            0 => {
                uid = 2000;
                ACCESS
            }
            1 => {
                sid[15] = 1;
                STALE_STATEID
            }
            2 => {
                f.fs.open(f.inode).unwrap();
                let open = Open {
                    inode: f.inode,
                    generation: 1,
                    owner,
                    access: 3,
                    deny: 2,
                    sequence: 0,
                    confirmed: true,
                };
                f.server.shared.state.lock().opens.insert(1, open);
                SHARE_DENIED
            }
            3 => {
                let ranges = vec![LockRange {
                    offset: 0,
                    end: u64::MAX,
                    kind: 2,
                }];
                let lock = Lock {
                    inode: f.inode,
                    owner,
                    open_token: 0,
                    sequence: 0,
                    ranges,
                };
                f.server.shared.state.lock().locks.insert(1, lock);
                LOCKED
            }
            4 => {
                Arc::get_mut(&mut f.server.shared).unwrap().config.read_only = true;
                ROFS
            }
            5 => {
                f.fs.set_generation(f.inode, 2);
                STALE
            }
            6 => {
                f.server.shared.admission.lock().unwrap().paused = true;
                DELAY
            }
            _ => {
                attrs = Some(1 << 48);
                exp_w = (1, 0);
                INVAL
            }
        };
        let calls = [
            f.request(10, 0, uid, sid, attrs),
            f.request(11, IO_BYTES as u64, uid, sid, attrs),
        ];
        let (mut c, w) = f.frames(&calls);
        assert_eq!(
            (resp(&mut c).status, resp(&mut c).status, writes(&f.fs)),
            (exp, exp, exp_w)
        );
        finish(c, w);
    }
}
