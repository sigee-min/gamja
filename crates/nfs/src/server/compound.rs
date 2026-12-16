use super::{
    Config, Shared,
    operations::{self, StateAccess},
};
use crate::{
    filesystem::FileSystem,
    rpc::{self, Principal},
    state::State,
    wire::*,
};
use model::io::trace::{Stage, Trace};
use std::{io, sync::atomic::Ordering};

/// Execution access strategy for the unified NFSv4 compound engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::server) enum AccessStrategy {
    /// Full stateful read-write compound execution under `State` lock.
    ReadWrite,
    /// Lock-free stateless read-only metadata execution without `State` or replay-log locks.
    ReadOnlyFast,
}

/// Single canonical NFSv4.0 compound decoder and executor parameterized by [`AccessStrategy`].
pub(in crate::server) struct CompoundExecutor<'a> {
    principal: &'a Principal,
    fs: &'a dyn FileSystem,
    config: &'a Config,
    strategy: AccessStrategy,
    state: StateAccess<'a>,
    trace: Option<&'a Trace>,
}

impl<'a> CompoundExecutor<'a> {
    pub(in crate::server) fn read_write(
        principal: &'a Principal,
        state: &'a mut State,
        fs: &'a dyn FileSystem,
        config: &'a Config,
        trace: Option<&'a Trace>,
    ) -> Self {
        Self {
            principal,
            fs,
            config,
            strategy: AccessStrategy::ReadWrite,
            state: StateAccess::ReadWrite(state),
            trace,
        }
    }

    pub(in crate::server) fn read_only_fast(
        principal: &'a Principal,
        shared: &'a Shared,
        trace: Option<&'a Trace>,
    ) -> Self {
        Self {
            principal,
            fs: shared.fs.as_ref(),
            config: &shared.config,
            strategy: AccessStrategy::ReadOnlyFast,
            state: StateAccess::ReadOnlyFast {
                secret: &shared.handle_secret,
                lease_secs: shared.config.lease.as_secs().max(1) as u32,
            },
            trace,
        }
    }

    pub(in crate::server) fn execute(self, bytes: &[u8]) -> Vec<u8> {
        self.execute_with_expiry(bytes).0
    }

    pub(in crate::server) fn execute_with_expiry(
        mut self,
        bytes: &[u8],
    ) -> (Vec<u8>, Option<crate::state::PendingExpiryPersist>) {
        let mut d = Decoder::new(bytes);
        let tag = match d.opaque(1024) {
            Ok(tag) => tag,
            Err(_) => return (response(BADXDR, b"", 0, &[]), None),
        };
        let minor = match d.u32() {
            Ok(n) => n,
            Err(_) => return (response(BADXDR, tag, 0, &[]), None),
        };
        if minor != 0 {
            return (response(MINOR_VERS_MISMATCH, tag, 0, &[]), None);
        }
        let count = match d.u32() {
            Ok(n) if n <= 64 => n,
            _ => return (response(BADXDR, tag, 0, &[]), None),
        };
        let mut pending_expiry = None;
        if self.strategy == AccessStrategy::ReadWrite
            && let Ok(state) = self.state.state_mut()
        {
            match state
                .ensure_serving()
                .and_then(|_| state.reap_expired_in_memory(self.fs))
            {
                Ok(pending) => pending_expiry = pending,
                Err(error) => return (response(error.0, tag, 0, &[]), None),
            }
        }

        let mut current = None;
        let mut saved = None;
        let mut results = Encoder::default();
        let mut status = OK;
        let mut completed = 0;

        for _ in 0..count {
            let opcode = match d.u32() {
                Ok(n) => n,
                Err(_) => {
                    status = BADXDR;
                    break;
                }
            };
            let op_trace = if self.strategy == AccessStrategy::ReadWrite
                && matches!(opcode, 5 | 25 | 38)
                && super::request_trace::enabled()
            {
                super::request_trace::current()
            } else {
                None
            };
            if let Some(op_trace) = &op_trace {
                op_trace.set_operation(match opcode {
                    5 => super::Operation::Flush,
                    25 => super::Operation::Read,
                    _ => super::Operation::Write,
                });
            }
            let reserve = if opcode == 25 || opcode == 26 {
                self.config.max_io_bytes as usize + 32
            } else {
                2048
            };
            if results.bytes.len() + reserve + tag.len() + 64 > self.config.max_reply_bytes {
                results.u32(opcode);
                results.u32(RESOURCE);
                if opcode == 34 {
                    results.bitmap(0);
                }
                completed += 1;
                status = RESOURCE;
                break;
            }
            let result = operations::execute(
                opcode,
                &mut d,
                &mut current,
                &mut saved,
                &mut operations::Context {
                    principal: self.principal,
                    state: match &mut self.state {
                        StateAccess::ReadWrite(state) => StateAccess::ReadWrite(state),
                        StateAccess::ReadOnlyFast { secret, lease_secs } => {
                            StateAccess::ReadOnlyFast {
                                secret,
                                lease_secs: *lease_secs,
                            }
                        }
                    },
                    fs: self.fs,
                    config: self.config,
                    trace: op_trace.as_deref(),
                },
            );
            let (opstatus, mut body) = match result {
                Ok(out) => (OK, out.bytes),
                Err(error) => (error.status, error.body),
            };
            // SETATTR4res contains attrsset even on an error (it is not a union).
            if opcode == 34 && opstatus != OK && body.is_empty() {
                let mut attrs = Encoder::default();
                attrs.bitmap(0);
                body = attrs.bytes;
            }
            let opcode = if opstatus == OP_ILLEGAL {
                OP_ILLEGAL
            } else {
                opcode
            };
            let opstatus = if results.bytes.len() + body.len() + 8 + tag.len() + 64
                > self.config.max_reply_bytes
            {
                RESOURCE
            } else {
                opstatus
            };
            results.u32(opcode);
            results.u32(opstatus);
            if opstatus != RESOURCE || opcode == 34 {
                results.fixed(&body);
            }
            completed += 1;
            status = opstatus;
            if status != OK {
                break;
            }
        }
        if status == OK && d.finish().is_err() {
            status = BADXDR;
        }
        if let Some(trace) = self.trace {
            trace.set_status(status);
        } else if self.strategy == AccessStrategy::ReadWrite
            && super::request_trace::enabled()
            && let Some(trace) = super::request_trace::current()
        {
            trace.set_status(status);
        }
        (
            response(status, tag, completed, &results.bytes),
            pending_expiry,
        )
    }
}

impl CompoundExecutor<'_> {
    /// Execute eligible read-only stateless metadata compounds without acquiring
    /// `replays.exclusive()` or holding `state.lock()` across filesystem I/O.
    /// Returns `Ok(None)` to fall back safely to the full stateful path.
    pub(in crate::server) fn try_serve_readonly(
        bytes: &[u8],
        shared: &Shared,
        trace: Option<&Trace>,
    ) -> io::Result<Option<Vec<u8>>> {
        if shared.admission.is_paused()
            || shared.fenced.load(Ordering::Acquire)
            || !shared.grace_cleared.load(Ordering::Acquire)
        {
            return Ok(None);
        }
        let Ok(call) = rpc::decode_borrowed(bytes) else {
            return Ok(None);
        };
        if call.procedure != 1 || !is_eligible_readonly_compound(call.body) {
            return Ok(None);
        }
        let principal = call.principal(shared.config.root_squash);
        let storage_trace = super::request_trace::enabled()
            .then(super::request_trace::current)
            .flatten();
        let _storage = storage_trace
            .as_ref()
            .map(|span_trace| span_trace.span(Stage::Storage));
        let reply = CompoundExecutor::read_only_fast(&principal, shared, trace).execute(call.body);
        Ok(Some(rpc::accepted(call.xid, 0, &reply)))
    }
}

pub(super) fn run_with_expiry(
    bytes: &[u8],
    principal: &Principal,
    state: &mut State,
    fs: &dyn FileSystem,
    config: &Config,
) -> (Vec<u8>, Option<crate::state::PendingExpiryPersist>) {
    CompoundExecutor::read_write(principal, state, fs, config, None).execute_with_expiry(bytes)
}

pub fn run(
    bytes: &[u8],
    principal: &Principal,
    state: &mut State,
    fs: &dyn FileSystem,
    config: &Config,
) -> Vec<u8> {
    let (reply, pending) = run_with_expiry(bytes, principal, state, fs, config);
    if let Some(pending) = pending
        && pending.persist().is_err()
    {
        state.mark_fenced();
    }
    reply
}

pub(super) fn paused(bytes: &[u8]) -> Vec<u8> {
    let mut input = Decoder::new(bytes);
    let tag = match input.opaque(1024) {
        Ok(tag) => tag,
        Err(_) => return response(BADXDR, b"", 0, &[]),
    };
    if input.u32() != Ok(0) {
        return response(MINOR_VERS_MISMATCH, tag, 0, &[]);
    }
    let count = match input.u32() {
        Ok(n) if n <= 64 => n,
        _ => return response(BADXDR, tag, 0, &[]),
    };
    if count == 0 {
        return response(DELAY, tag, 0, &[]);
    }
    let op = match input.u32() {
        Ok(n) => n,
        Err(_) => return response(BADXDR, tag, 0, &[]),
    };
    let mut out = Encoder::default();
    out.u32(op);
    out.u32(DELAY);
    if op == 34 {
        out.bitmap(0);
    }
    response(DELAY, tag, 1, &out.bytes)
}

pub(super) fn response(status: u32, tag: &[u8], count: u32, results: &[u8]) -> Vec<u8> {
    let mut out = Encoder::default();
    out.u32(status);
    out.opaque(tag);
    out.u32(count);
    out.fixed(results);
    out.bytes
}

fn is_eligible_readonly_compound(body: &[u8]) -> bool {
    let mut d = Decoder::new(body);
    if d.opaque(1024).is_err() || d.u32() != Ok(0) {
        return false;
    }
    let Ok(count) = d.u32() else {
        return false;
    };
    if count == 0 || count > 64 {
        return false;
    }
    for _ in 0..count {
        let Ok(opcode) = d.u32() else {
            return false;
        };
        if !operations::is_read_only_metadata_op(opcode) || !skip_readonly_op(opcode, &mut d) {
            return false;
        }
    }
    d.finish().is_ok()
}

fn skip_readonly_op(opcode: u32, d: &mut Decoder<'_>) -> bool {
    match opcode {
        3 => d.u32().is_ok(),
        9 => d.bitmap().is_ok(),
        10 | 16 | 23 | 24 | 27 | 31 | 32 => true,
        15 => d
            .opaque(255)
            .ok()
            .is_some_and(|name| std::str::from_utf8(name).is_ok()),
        22 => d.opaque(128).is_ok(),
        26 => {
            d.u64().is_ok()
                && d.array::<8>().is_ok()
                && d.u32().is_ok()
                && d.u32().is_ok()
                && d.bitmap().is_ok()
        }
        _ => false,
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_types)]
mod tests {
    use super::*;
    use crate::server::{
        Config, Server, operations,
        pair::tests::{
            Fixture,
            support::{RealNfsFs, WriteGate},
        },
        worker,
    };
    use contracts::files::{FileKind, FileSetAttributes};
    use nfs_v4::{
        ArgOp, AttrRequest, CompoundArgs, CompoundRes, OpenClaim4, OpenFlag4, OpenOwner4, ResOpData,
    };
    use onc_xdr::{Pack, Unpack};
    use std::{
        net::{IpAddr, Ipv4Addr, TcpStream},
        sync::{
            Arc, Condvar, Mutex,
            atomic::{AtomicBool, AtomicUsize},
        },
        thread,
        time::{Duration, Instant},
    };

    fn pack_compound(ops: Vec<ArgOp>) -> Vec<u8> {
        let mut body = Vec::new();
        CompoundArgs {
            tag: "compound-test".into(),
            minorversion: 0,
            ops,
        }
        .pack(&mut body)
        .unwrap();
        body
    }

    fn auth_call(xid: u32, uid: u32, ops: Vec<ArgOp>) -> Vec<u8> {
        let mut auth = Encoder::default();
        auth.u32(1);
        auth.opaque(b"client");
        auth.u32(uid);
        auth.u32(1000);
        auth.u32(1);
        auth.u32(1000);
        let body = pack_compound(ops);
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

    fn send_tcp(stream: &mut TcpStream, call: &[u8]) -> CompoundRes {
        crate::rpc::write_record(stream, call).unwrap();
        let rep = crate::rpc::read_record(stream, 1024 * 1024)
            .unwrap()
            .unwrap();
        let mut s = &rep[24..];
        let res = CompoundRes::unpack(&mut s).unwrap().0;
        assert!(s.is_empty());
        res
    }

    fn full_attrs() -> AttrRequest {
        AttrRequest {
            words: vec![
                (1 << 0)
                    | (1 << 1)
                    | (1 << 3)
                    | (1 << 4)
                    | (1 << 8)
                    | (1 << 10)
                    | (1 << 19)
                    | (1 << 20),
                (1 << (33 - 32))
                    | (1 << (35 - 32))
                    | (1 << (36 - 32))
                    | (1 << (37 - 32))
                    | (1 << (52 - 32))
                    | (1 << (53 - 32)),
            ],
        }
    }

    #[test]
    fn readonly_strategy_rejects_mutating_and_stateful_ops() {
        let fx = Fixture::new(true);
        let principal = Principal {
            uid: 0,
            gid: 0,
            groups: vec![],
        };
        let mut cfg = Config::with_tables(
            Arc::new(crate::server::pair::tests::support::MemoryTableStore::default()).client(),
        );
        cfg.read_only = false;

        for ops in [
            vec![
                ArgOp::Putrootfh,
                ArgOp::Remove {
                    target: "anything".into(),
                },
            ],
            vec![
                ArgOp::Putfh(fx.handle.clone()),
                ArgOp::Write {
                    stateid: [0; 16],
                    offset: 0,
                    stable: 2,
                    data: b"x".to_vec(),
                },
            ],
            vec![
                ArgOp::Putrootfh,
                ArgOp::Open {
                    seqid: 1,
                    share_access: 1,
                    share_deny: 0,
                    owner: OpenOwner4 {
                        clientid: 1,
                        owner: b"o".to_vec(),
                    },
                    openhow: OpenFlag4::NoCreate,
                    claim: OpenClaim4::Null("file".into()),
                },
            ],
            vec![ArgOp::Renew { clientid: 1 }],
        ] {
            let body = pack_compound(ops);
            let reply = CompoundExecutor::read_only_fast(&principal, &fx.server.shared, None)
                .execute(&body);
            let mut slice = reply.as_slice();
            let res = CompoundRes::unpack(&mut slice).unwrap().0;
            assert_eq!(res.status, ROFS);
        }
    }

    #[test]
    fn wire_equivalence_and_fallbacks_across_metadata_ops_and_guards() {
        let fx = Fixture::new(true);
        let dir = fx
            .fs
            .create(
                1,
                "sub",
                FileKind::Directory,
                &FileSetAttributes {
                    mode: Some(0o755),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let child = fx
            .fs
            .create(
                dir,
                "nested",
                FileKind::File,
                &FileSetAttributes {
                    mode: Some(0o644),
                    size: Some(42),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        fx.fs
            .create(
                dir,
                "link",
                FileKind::Symlink,
                &FileSetAttributes {
                    symlink_target: Some("nested".into()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let (root_fh, dir_fh, link_fh) = {
            let st = fx.server.shared.state.lock();
            let ex = fx.fs.export_id();
            (
                operations::handle((1, 1), &st, ex),
                operations::handle((dir, 1), &st, ex),
                operations::handle((child + 1, 1), &st, ex),
            )
        };
        let rd = |cookie, cookieverf, attr_request| ArgOp::Readdir {
            cookie,
            cookieverf,
            dircount: 4096,
            maxcount: 8192,
            attr_request,
        };
        for (i, (uid, ops)) in [
            (
                0,
                vec![ArgOp::Putrootfh, ArgOp::Getfh, ArgOp::Getattr(full_attrs())],
            ),
            (
                1000,
                vec![
                    ArgOp::Putfh(dir_fh.clone()),
                    ArgOp::Lookup("nested".into()),
                    ArgOp::Getfh,
                    ArgOp::Getattr(full_attrs()),
                ],
            ),
            (
                1000,
                vec![
                    ArgOp::Putfh(dir_fh.clone()),
                    ArgOp::Access { access: 0x3f },
                    ArgOp::Lookupp,
                    ArgOp::Getfh,
                ],
            ),
            (
                1000,
                vec![ArgOp::Putfh(dir_fh.clone()), rd(0, 0, full_attrs())],
            ),
            (1000, vec![ArgOp::Putfh(link_fh), ArgOp::Readlink]),
            (
                1000,
                vec![
                    ArgOp::Putfh(dir_fh.clone()),
                    ArgOp::Savefh,
                    ArgOp::Putrootfh,
                    ArgOp::Restorefh,
                    ArgOp::Getfh,
                ],
            ),
            (1000, vec![ArgOp::Putfh(vec![0; 32]), ArgOp::Getfh]),
            (
                1000,
                vec![
                    ArgOp::Putfh(dir_fh.clone()),
                    ArgOp::Lookup("missing".into()),
                ],
            ),
            (1000, vec![ArgOp::Putfh(root_fh), ArgOp::Lookupp]),
            (1000, vec![ArgOp::Putfh(fx.handle.clone()), ArgOp::Readlink]),
            (1000, vec![ArgOp::Restorefh]),
            (1000, vec![ArgOp::Getfh]),
            (
                1000,
                vec![ArgOp::Putfh(dir_fh), rd(1, 9, AttrRequest::empty())],
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let call = auth_call(i as u32 + 1, uid, ops);
            let fast = CompoundExecutor::try_serve_readonly(&call, &fx.server.shared, None)
                .unwrap()
                .expect("read-only metadata path");
            assert_eq!(fast, worker::dispatch(&call, &fx.server.shared, true));
        }

        let open = ArgOp::Open {
            seqid: 1,
            share_access: 1,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: 1,
                owner: b"o".to_vec(),
            },
            openhow: OpenFlag4::NoCreate,
            claim: OpenClaim4::Null("file".into()),
        };
        let sh = &fx.server.shared;
        for (i, ops) in [
            vec![],
            vec![ArgOp::Putrootfh, open],
            vec![
                ArgOp::Putfh(fx.handle.clone()),
                ArgOp::Getattr(AttrRequest::empty()),
                ArgOp::Read {
                    stateid: [0; 16],
                    offset: 0,
                    count: 16,
                },
            ],
            vec![
                ArgOp::Putfh(fx.handle.clone()),
                ArgOp::Write {
                    stateid: [0; 16],
                    offset: 0,
                    stable: 2,
                    data: b"x".to_vec(),
                },
            ],
            vec![ArgOp::Renew { clientid: 1 }],
            vec![ArgOp::Illegal],
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                CompoundExecutor::try_serve_readonly(&auth_call(i as u32 + 20, 0, ops), sh, None)
                    .unwrap()
                    .is_none()
            );
        }
        let valid = auth_call(30, 0, vec![ArgOp::Putrootfh, ArgOp::Getfh]);
        let mut trailing = valid.clone();
        trailing.extend_from_slice(&0u32.to_be_bytes());
        assert!(
            CompoundExecutor::try_serve_readonly(&trailing, sh, None)
                .unwrap()
                .is_none()
                && CompoundExecutor::try_serve_readonly(&valid, sh, None)
                    .unwrap()
                    .is_some()
        );

        sh.admission.lock().unwrap().paused = true;
        assert!(
            CompoundExecutor::try_serve_readonly(&valid, sh, None)
                .unwrap()
                .is_none()
        );
        sh.admission.lock().unwrap().paused = false;

        sh.fenced.store(true, Ordering::Release);
        assert!(
            CompoundExecutor::try_serve_readonly(&valid, sh, None)
                .unwrap()
                .is_none()
        );
        sh.fenced.store(false, Ordering::Release);

        sh.grace_cleared.store(false, Ordering::Release);
        assert!(
            CompoundExecutor::try_serve_readonly(&valid, sh, None)
                .unwrap()
                .is_none()
        );
        let _ = worker::dispatch(&valid, sh, true);
        assert!(
            CompoundExecutor::try_serve_readonly(&valid, sh, None)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn concurrent_metadata_executes_without_replays_or_state_locks_and_respects_pause() {
        let fs = Arc::new(RealNfsFs::new());
        let file = fs
            .create(
                1,
                "alpha",
                FileKind::File,
                &FileSetAttributes {
                    mode: Some(0o644),
                    size: Some(123),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let mut cfg = Config::with_tables(
            Arc::new(crate::server::pair::tests::support::MemoryTableStore::default()).client(),
        );
        cfg.allowed_peers = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let srv = Server::bind("127.0.0.1:0", fs.clone(), cfg)
            .unwrap()
            .start()
            .unwrap();
        let addr = srv.local_addr();

        let (inflight, peak, rv) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            Arc::new((Mutex::new(0usize), Condvar::new())),
        );
        let (i2, p2, r2) = (inflight.clone(), peak.clone(), rv.clone());
        *fs.getattr_hook.lock().unwrap() = Some(Arc::new(move |_| {
            let cur = i2.fetch_add(1, Ordering::AcqRel) + 1;
            p2.fetch_max(cur, Ordering::AcqRel);
            let mut cnt = r2.0.lock().unwrap();
            *cnt += 1;
            if *cnt >= 4 {
                r2.1.notify_all();
            } else {
                let dl = Instant::now() + Duration::from_secs(2);
                while *cnt < 4 {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    cnt = r2.1.wait_timeout(cnt, rem).unwrap().0;
                }
            }
            i2.fetch_sub(1, Ordering::AcqRel);
        }));
        let _rg = srv.shared.replays.exclusive().unwrap();
        let _sg = srv.shared.state.lock();
        let hs: Vec<_> = (0..4u32)
            .map(|i| {
                thread::spawn(move || {
                    let mut s = TcpStream::connect(addr).unwrap();
                    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    let res = send_tcp(
                        &mut s,
                        &auth_call(
                            100 + i,
                            0,
                            vec![
                                ArgOp::Putrootfh,
                                ArgOp::Lookup("alpha".into()),
                                ArgOp::Getfh,
                                ArgOp::Access { access: 0x2f },
                                ArgOp::Getattr(AttrRequest {
                                    words: vec![1 << 4],
                                }),
                            ],
                        ),
                    );
                    assert!(
                        res.status == OK
                            && matches!(
                                res.results[4].data,
                                ResOpData::Getattr(ref a) if a.size == Some(123)
                            )
                    );
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert!(peak.load(Ordering::Acquire) >= 4);
        drop((_sg, _rg));

        let fh = operations::handle((file, 1), &srv.shared.state.lock(), fs.export_id());
        let gate = Arc::new(WriteGate::default());
        let active = Arc::new(AtomicBool::new(true));
        let (g2, a2) = (gate.clone(), active.clone());
        *fs.getattr_hook.lock().unwrap() = Some(Arc::new(move |inode| {
            if a2.load(Ordering::Acquire) && inode != 1 {
                g2.wait();
            }
        }));
        let slow_call = auth_call(
            200,
            0,
            vec![
                ArgOp::Putfh(fh.clone()),
                ArgOp::Getattr(AttrRequest::empty()),
            ],
        );
        let slow = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            send_tcp(&mut s, &slow_call)
        });
        assert!(gate.wait_entered());
        assert_eq!(
            srv.freeze(Duration::from_millis(15)).unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(srv.is_paused());

        let mut pc = TcpStream::connect(addr).unwrap();
        assert_eq!(
            send_tcp(
                &mut pc,
                &auth_call(
                    201,
                    0,
                    vec![
                        ArgOp::Putfh(fh.clone()),
                        ArgOp::Getattr(AttrRequest::empty())
                    ]
                )
            )
            .status,
            DELAY
        );
        gate.release();
        assert_eq!(slow.join().unwrap().status, OK);
        active.store(false, Ordering::Release);

        let tok = srv.freeze(Duration::from_secs(2)).unwrap();
        srv.shared
            .replays
            .snapshot(|r| {
                assert!(r.entries().is_empty());
                Ok(())
            })
            .unwrap();
        assert!(srv.export_handoff(&tok).is_ok());
        srv.resume().unwrap();
        assert_eq!(
            send_tcp(
                &mut pc,
                &auth_call(
                    202,
                    0,
                    vec![ArgOp::Putfh(fh), ArgOp::Getattr(AttrRequest::empty())]
                )
            )
            .status,
            OK
        );
        srv.shutdown().unwrap();
    }
}
