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

