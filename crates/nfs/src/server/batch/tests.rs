use super::super::{
    self as server,
    pair::tests::{Fixture, support::RealNfsFs},
};
use super::*;
use crate::{
    filesystem::FileSystem,
    state::{Open, OwnerKey},
    wire::*,
};
use nfs_v4::{CompoundRes, ResOpData};
use onc_xdr::Unpack;
use std::{
    collections::VecDeque,
    io::{Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    sync::{Arc, atomic::AtomicUsize},
    thread,
    time::{Duration, Instant},
};

const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

fn fx() -> Fixture {
    let f = Fixture::with_io_bytes(true, WRITE_BYTES);
    f.fs.batch_limit.store(4, Ordering::Relaxed);
    f.fs.buffers.limit.store(32 << 20, Ordering::Relaxed);
    f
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
    fail_consume: bool,
    pause: bool,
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
    fn preview(&mut self, inode: u64, sh: &Shared) -> io::Result<receive::Available> {
        if self.previews == 0 {
            assert!(sh.replays.execution_idle() && sh.state.try_lock().is_some());
        }
        self.previews += 1;
        let Some(bytes) = self.frames.front() else {
            return Ok(receive::Available::MarkerMissing);
        };
        let Some(credit) = sh.extra_record_credits(1) else {
            return Ok(receive::Available::CreditRefused);
        };
        let Some(Ok(lease)) = sh
            .fs
            .reserve_write_buffer(inode, bytes.len() + receive::RECORD_OVERHEAD)
        else {
            return Ok(receive::Available::Refused);
        };
        if self.pause {
            sh.admission.lock().unwrap().paused = true;
        }
        Ok(receive::Available::Frame(receive::Frame {
            bytes: bytes.clone(),
            _lease: lease,
            credit,
        }))
    }
    fn consume(&mut self, v: &mut receive::Frame) -> io::Result<()> {
        if self.fail_consume {
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        assert_eq!(v.bytes, self.frames.pop_front().unwrap());
        self.consumed += 1;
        Ok(())
    }
}

#[allow(clippy::ptr_arg)]
fn coord(f: &Fixture, bytes: &Vec<u8>, inc: &mut Incoming) -> Completed {
    let d = *blake3::hash(bytes).as_bytes();
    coordinate(inc, bytes, d, bytes.capacity(), PEER, &f.server.shared)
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
    assert_eq!(sh.admission.lock().unwrap().active, 1);
    let replies = done.finish(bytes, req).unwrap();
    assert_eq!(
        (
            f.fs.buffers.used.load(Ordering::Acquire),
            sh.admission.lock().unwrap().active
        ),
        (0, 0)
    );
    replies
}

fn stateful_writer(f: &Fixture) -> [u8; 16] {
    let mut s = f.server.shared.state.lock();
    let (client, conf) = s.set_client(b"stateful-writer", [7; 8], 1000).unwrap();
    s.confirm(client, conf, 1000, f.fs.as_ref()).unwrap();
    f.fs.open(f.inode).unwrap();
    let tok = s.token().unwrap();
    let owner = OwnerKey {
        kind: 0,
        client,
        uid: 1000,
        name: b"writer".to_vec(),
    };
    s.opens.insert(
        tok,
        Open {
            inode: f.inode,
            generation: 1,
            owner,
            access: 3,
            deny: 0,
            sequence: 0,
            confirmed: true,
        },
    );
    let mut out = Encoder::default();
    s.stateid(tok, 0).encode(&mut out);
    out.bytes.try_into().unwrap()
}

#[test]
fn four_complete_records_publish_once_stop_at_cap_and_release_raw_before_sender() {
    let f = fx();
    for c in [&f.fs.getattr_calls, &f.fs.fsid_calls, &f.fs.export_calls] {
        c.store(0, Ordering::Relaxed);
    }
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
    assert_eq!((inc.consumed, inc.previews, inc.frames.len()), (3, 3, 1));
    assert_eq!(
        (
            cnt(&f.fs.batch_calls),
            cnt(&f.fs.write_calls),
            cnt(&f.fs.pair_calls)
        ),
        (1, 0, 0)
    );
    assert_eq!(
        (
            cnt(&f.fs.getattr_calls),
            cnt(&f.fs.fsid_calls),
            cnt(&f.fs.export_calls)
        ),
        (5, 1, 5)
    );
    let st = f.server.shared.batches.snapshot();
    assert_eq!(
        (
            st.preflight_ready,
            st.groups_committed,
            st.write_requests_committed,
            st.max_records
        ),
        (1, 1, 4, 4)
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
    for i in 0..4 {
        assert!(
            bytes[i * WRITE_BYTES..(i + 1) * WRITE_BYTES]
                .iter()
                .all(|&b| b == 10 + i as u8)
        );
    }

    // Post-commit snapshot failure only fails that RPC while later suffixes retry cleanly.
    let f = fx();
    f.fs.getattr_calls.store(0, Ordering::Relaxed);
    f.fs.post_getattr_failures.store(1, Ordering::Relaxed);
    let mut inc = Incoming::new((1..4).map(|i| call(&f, i)));
    let replies = run(&f, first(&call(&f, 0), &f), &mut inc);
    assert!(
        decode(&replies[0]).status == IO && replies[1..].iter().all(|r| decode(r).status == OK)
    );
    assert_eq!(
        (
            cnt(&f.fs.getattr_calls),
            cnt(&f.fs.batch_calls),
            cnt(&f.fs.write_calls)
        ),
        (6, 1, 0)
    );
}

#[test]
fn cross_inode_group_returns_member_results_and_never_splits_an_uncertain_commit() {
    for (reject, lost, exp) in [
        (false, false, [OK, OK]),
        (true, false, [DELAY, ACCESS]),
        (false, true, [IO, IO]),
    ] {
        let mut f = fx();
        Arc::get_mut(&mut f.server.shared)
            .unwrap()
            .config
            .cross_inode_write_groups = true;
        f.fs.prepare_enabled.store(true, Ordering::Relaxed);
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
        let cross = f
            .server
            .shared
            .batches
            .snapshot()
            .cross_inode_groups_committed;
        assert_eq!(
            (cross, cnt(&f.fs.prepared_publications)),
            (u64::from(!reject && !lost), usize::from(!reject))
        );
        for (inode, val) in [(f.inode, 10), (other, 11)] {
            let mut out = [0];
            assert_eq!(f.fs.read(inode, 0, &mut out).unwrap(), usize::from(!reject));
            if !reject {
                assert_eq!(out, [val]);
            }
        }
    }

    // Invalid batch counts replay SERVERFAULT without retry.
    let f = fx();
    f.fs.batch_invalid_counts.store(true, Ordering::Relaxed);
    let calls: Vec<_> = (0..4).map(|i| call(&f, i)).collect();
    let mut inc = Incoming::new(calls[1..].iter().cloned());
    let replies = run(&f, first(&calls[0], &f), &mut inc);
    for (c, r) in calls.iter().zip(&replies) {
        assert_eq!(decode(r).status, SERVERFAULT);
        assert_eq!(
            server::process(c, PEER, &f.server.shared, None).unwrap(),
            *r
        );
    }
    let failed = f.server.shared.batches.snapshot().groups_failed;
    assert_eq!(
        (cnt(&f.fs.batch_calls), cnt(&f.fs.write_calls), failed),
        (1, 0, 1)
    );
}

#[test]
fn reservation_credit_and_socket_preview_denials_stop_before_consumption() {
    use contracts::admission::Credits;
    use model::io::Class;

    // Buffer reservation cap commits only prefix and keeps peak within budget.
    let f = fx();
    let raw = first(&call(&f, 0), &f);
    let budget = raw.capacity() + frame(&call(&f, 1)).len() + 2 * receive::RECORD_OVERHEAD;
    f.fs.buffers.limit.store(budget, Ordering::Relaxed);
    let mut inc = Incoming::new((1..4).map(|i| call(&f, i)));
    assert_eq!(run(&f, raw, &mut inc).len(), 2);
    assert_eq!(
        (inc.consumed, inc.frames.len(), cnt(&f.fs.buffers.peak)),
        (1, 2, budget)
    );
    let rem = inc.frames.pop_front().unwrap();
    let max = f.server.shared.config.max_record_bytes;
    assert_eq!(
        run(
            &f,
            rpc::read_record(&mut rem.as_slice(), max).unwrap().unwrap(),
            &mut inc
        )
        .len(),
        2
    );
    let st = f.server.shared.batches.snapshot();
    assert_eq!(
        (
            st.groups_committed,
            st.write_requests_committed,
            st.buffer_refusals,
            st.preview_buffer_refusals
        ),
        (2, 4, 1, 1)
    );

    // Admitted follower holds credit until send(); consume failure releases first charge & guard.
    let mut f = fx();
    let credits = Credits::new(2, 16 << 20, WRITE_BYTES, [false, false, true]).unwrap();
    Arc::get_mut(&mut f.server.shared)
        .unwrap()
        .config
        .node_credits = Some(credits.clone());
    let _c1 = credits.acquire(Class::Nfs, 1, WRITE_BYTES).unwrap();
    let r0 = first(&call(&f, 0), &f);
    let mut inc = Incoming::new([call(&f, 1)]);
    let req = f.server.shared.enter().unwrap().unwrap();
    let done = coord(&f, &r0, &mut inc);
    assert_eq!(
        (
            inc.consumed,
            credits.stats().classes[Class::Nfs as usize].requests
        ),
        (1, 2)
    );
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let _cl = TcpStream::connect(ln.local_addr().unwrap()).unwrap();
    done.send(r0, req, &mut ln.accept().unwrap().0).unwrap();
    assert_eq!(credits.stats().classes[Class::Nfs as usize].requests, 1);

    let f = fx();
    let (r0, req) = (
        first(&call(&f, 0), &f),
        f.server.shared.enter().unwrap().unwrap(),
    );
    let mut inc = Incoming::new([call(&f, 1)]);
    inc.fail_consume = true;
    let done = coord(&f, &r0, &mut inc);
    assert_eq!(
        done.finish(r0, req).unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(
        (
            f.fs.buffers.used.load(Ordering::Acquire),
            f.server.shared.admission.lock().unwrap().active
        ),
        (0, 0)
    );

    // Real TCP socket preview: partial frame, buffer refusal, and credit refusal never consume.
    for stop in [0u8, 1, 2] {
        let mut f = fx();
        let r0 = first(&call(&f, 0), &f);
        let charge = r0.capacity() + receive::RECORD_OVERHEAD;
        if stop == 1 {
            f.fs.buffers.limit.store(charge, Ordering::Relaxed);
        }
        let _cred = (stop == 2).then(|| {
            let c = Credits::new(1, 16 << 20, WRITE_BYTES, [false, false, true]).unwrap();
            Arc::get_mut(&mut f.server.shared)
                .unwrap()
                .config
                .node_credits = Some(c.clone());
            c.acquire(Class::Nfs, 1, WRITE_BYTES).unwrap()
        });
        let wire = frame(&call(&f, 1));
        let offered = if stop == 0 { &wire[..12] } else { &wire };
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cl = TcpStream::connect(ln.local_addr().unwrap()).unwrap();
        let mut sock = ln.accept().unwrap().0;
        sock.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        cl.write_all(offered).unwrap();
        let (mut seen, dl) = (
            vec![0; offered.len()],
            Instant::now() + Duration::from_secs(1),
        );
        while sock.peek(&mut seen).unwrap() < offered.len() {
            assert!(Instant::now() < dl);
            thread::yield_now();
        }
        let (t0, sh, d) = (
            Instant::now(),
            &f.server.shared,
            *blake3::hash(&r0).as_bytes(),
        );
        let done = dispatch(&mut sock, &r0, d, r0.capacity(), PEER, sh)
            .unwrap()
            .unwrap();
        assert_eq!(
            done.finish(r0, sh.enter().unwrap().unwrap()).unwrap().len(),
            1
        );
        let st = sh.batches.snapshot();
        assert_eq!(
            (
                st.preview_body_short,
                st.preview_buffer_refusals,
                st.follower_credit_refusals
            ),
            (
                u64::from(stop == 0),
                u64::from(stop == 1),
                u64::from(stop == 2)
            )
        );
        if cfg!(any(target_os = "linux", target_os = "macos")) || stop != 0 {
            assert_eq!(cnt(&f.fs.buffers.peak), charge);
        }
        assert!(
            t0.elapsed() < Duration::from_millis(500)
                && f.fs.buffers.used.load(Ordering::Acquire) == 0
        );
        sock.read_exact(&mut seen).unwrap();
        assert_eq!(seen, offered);
    }
}

#[test]
fn malformed_duplicate_paused_or_cached_next_record_is_never_consumed() {
    for mode in 0..6 {
        let f = fx();
        let mut bad = match mode {
            0 => call(&f, 0),
            1 => f.request(11, 0, 1000, [0; 16], None),
            2 => f.request(11, WRITE_BYTES as u64, 2000, [0; 16], None),
            3 => {
                let mut id = [0; 16];
                id[15] = 1;
                f.request(11, WRITE_BYTES as u64, 1000, id, None)
            }
            _ => call(&f, 1),
        };
        if mode == 4 {
            bad.push(7);
        }
        let mut inc = Incoming::new([bad.clone(), call(&f, 2)]);
        inc.pause = mode == 5;
        let replies = run(&f, first(&call(&f, 0), &f), &mut inc);
        assert!(replies.len() == 1 && decode(&replies[0]).status == OK);
        assert_eq!((inc.previews, inc.consumed, inc.frames.len()), (1, 0, 2));
        assert_eq!(inc.frames.front().unwrap(), &frame(&bad));
        assert_eq!((cnt(&f.fs.write_calls), cnt(&f.fs.batch_calls)), (1, 0));
        let st = f.server.shared.batches.snapshot();
        assert_eq!(
            (st.follower_shape_rejections, st.follower_state_rejections),
            (
                u64::from(matches!(mode, 0 | 1 | 2 | 4)),
                u64::from(mode == 3)
            )
        );
        f.server.shared.admission.lock().unwrap().paused = false;
    }

    let f = fx();
    let next = call(&f, 1);
    let cached = server::process(&next, PEER, &f.server.shared, None).unwrap();
    let mut inc = Incoming::new([next.clone(), call(&f, 2)]);
    assert_eq!(run(&f, first(&call(&f, 0), &f), &mut inc).len(), 1);
    assert_eq!((inc.previews, inc.consumed, inc.frames.len()), (1, 0, 2));
    assert_eq!(
        server::process(&next, PEER, &f.server.shared, None).unwrap(),
        cached
    );
    assert_eq!((cnt(&f.fs.write_calls), cnt(&f.fs.batch_calls)), (2, 0));
}

#[test]
fn stateful_backend_error_fence_and_prepared_hook_single_publish() {
    let f = fx();
    let sid = stateful_writer(&f);
    f.fs.batch_lost_result.store(true, Ordering::Relaxed);
    let calls: Vec<_> = (0..4)
        .map(|i| f.request(10 + i, u64::from(i) * WRITE_BYTES as u64, 1000, sid, None))
        .collect();
    let mut inc = Incoming::new(calls[1..].iter().cloned());
    let replies = run(&f, first(&calls[0], &f), &mut inc);
    assert!(replies.iter().all(|r| decode(r).status == IO) && cnt(&f.fs.batch_calls) == 1);
    {
        let s = f.server.shared.state.lock();
        assert!(s.io_pin_count() == 0 && s.ensure_serving().is_ok());
    }

    let sh = f.server.shared.clone();
    assert!(
        thread::spawn(move || {
            let mut s = sh.state.lock();
            let id = StateId::decode(&mut Decoder::new(&sid)).unwrap();
            let _pin =
                super::super::state_io::Pin::begin(&sh, &mut s, std::iter::once(id)).unwrap();
            drop(s);
            panic!("backend unwind");
        })
        .join()
        .is_err()
    );
    {
        let s = f.server.shared.state.lock();
        assert!(s.io_pin_count() == 0 && s.ensure_serving() == Err(NfsError(IO)));
    }

    for fail in [false, true] {
        let f = fx();
        f.fs.prepare_enabled.store(true, Ordering::Relaxed);
        f.fs.prepare_failure.store(fail, Ordering::Relaxed);
        f.fs.batch_decline.store(true, Ordering::Relaxed);
        let mut inc = Incoming::new((1..4).map(|i| call(&f, i)));
        let replies = run(&f, first(&call(&f, 0), &f), &mut inc);
        let exp = if fail { IO } else { OK };
        assert!(replies.len() == 4 && replies.iter().all(|r| decode(r).status == exp));
        assert_eq!(
            (
                cnt(&f.fs.prepare_calls),
                cnt(&f.fs.prepared_publications),
                cnt(&f.fs.batch_calls),
                cnt(&f.fs.write_calls),
                cnt(&f.fs.buffers.used)
            ),
            (1, usize::from(!fail), 0, 0, 0)
        );
    }
    let f = fx();
    f.fs.batch_decline.store(true, Ordering::Relaxed);
    let mut inc = Incoming::new((1..4).map(|i| call(&f, i)));
    let replies = run(&f, first(&call(&f, 0), &f), &mut inc);
    assert!(replies.len() == 4 && replies.iter().all(|r| decode(r).status == OK));
    assert_eq!(
        (
            cnt(&f.fs.write_calls),
            f.server.shared.batches.snapshot().fallbacks
        ),
        (4, 1)
    );
}
