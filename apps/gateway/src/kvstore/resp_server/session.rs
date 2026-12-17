//! Per-connection RESP2/RESP3 state machine: lease-accounted pre-auth buffers with an
//! end-to-end auth deadline, immutable tenant binding, ordered and output-bounded
//! pipelining, and multiplexed Pub/Sub delivery with deadline-bounded socket writes.
//!
//! `(P)UNSUBSCRIBE` acknowledgements wait behind a [`PushBarrier`]: exactly the frames
//! queued when the broker applied the unsubscribe are moved to the socket first, through
//! the same output high-water mark and flush backpressure as every other push.

use super::{
    RespServer,
    pipeline::{PipelineEntry, run_step},
    preauth::{PREAUTH_MAX_FRAME_NODES, PreAuthBuffers, PreAuthDenied},
};
use bytes::BytesMut;
use kvstore::resp::encoder::FrameEncoder;
use kvstore::{RespDecoder, RespValue, SessionState, SubscriberHandle, encode_frame, encoded_len};
use std::{collections::VecDeque, net::IpAddr, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
    time::{Instant, sleep_until},
};

const READ_CHUNK_BYTES: usize = 8 * 1024;
const MAX_PUSH_DRAIN_BATCH: usize = 64;

pub(super) enum SessionAction {
    Continue,
    Close,
}

enum Wake {
    Stop,
    Timeout,
    Push(Option<RespValue>),
    Read(std::io::Result<usize>),
}

/// Replies held back until the `remaining` Pub/Sub frames queued before them are buffered.
pub(super) struct PushBarrier {
    remaining: usize,
    frames: VecDeque<RespValue>,
}

pub(super) struct ConnState {
    pub(super) server: Arc<RespServer>,
    pub(super) session: SessionState,
    pub(super) engine: Arc<kvstore::KvEngine>,
    pub(super) access: Option<crate::kvstore::auth::BranchAccess>,
    pub(super) peer_ip: Option<IpAddr>,
    pub(super) is_tls: bool,
    preauth: Option<PreAuthBuffers>,
    preauth_deadline: Instant,
    preauth_denied: Option<PreAuthDenied>,
    pub(super) sub_handle: Option<SubscriberHandle>,
    barrier: Option<PushBarrier>,
    pub(super) pending: VecDeque<PipelineEntry>,
    pub(super) write_buf: BytesMut,
    streaming: Vec<RespValue>,
    read_buf: BytesMut,
    decoder: RespDecoder,
}

impl ConnState {
    fn new(
        server: Arc<RespServer>,
        client_id: u64,
        peer_ip: Option<IpAddr>,
        is_tls: bool,
    ) -> Result<Self, PreAuthDenied> {
        let (preauth, read_buf, write_buf) = PreAuthBuffers::open(server.preauth_budget())?;
        let preauth_deadline = Instant::now() + server.limits.handshake_timeout;
        let session = SessionState::new(client_id, "", "", true);
        let mut decoder = RespDecoder::new();
        decoder.set_max_frame_nodes(PREAUTH_MAX_FRAME_NODES);
        Ok(Self {
            engine: server.engine.clone(),
            access: None,
            server,
            session,
            peer_ip,
            is_tls,
            preauth: Some(preauth),
            preauth_deadline,
            preauth_denied: None,
            sub_handle: None,
            barrier: None,
            pending: VecDeque::new(),
            streaming: Vec::new(),
            write_buf,
            read_buf,
            decoder,
        })
    }

    pub(super) fn finish_binding(&mut self, access: Option<crate::kvstore::auth::BranchAccess>) {
        if let Some(access) = access {
            if self.access.is_none() {
                self.engine = Arc::new(
                    self.server
                        .engine
                        .for_branch(access.port.clone(), access.binding.clone()),
                );
            }
            self.access = Some(access);
        }
        self.end_preauth();
    }

    async fn authorized(&self) -> bool {
        match &self.access {
            Some(access) => self
                .server
                .auth
                .recheck(access, self.peer_ip, self.is_tls)
                .await
                .is_ok(),
            None => self.session.branch.is_none(),
        }
    }

    /// Auth deadline that bounds every read, dispatch, and write until authentication.
    pub(super) fn preauth_deadline(&self) -> Option<Instant> {
        self.preauth.as_ref().map(|_| self.preauth_deadline)
    }

    /// Release every pre-auth charge once the connection is bound to a tenant.
    pub(super) fn end_preauth(&mut self) {
        self.preauth = None;
        self.decoder.set_max_frame_nodes(usize::MAX);
    }

    /// Encode a reply/push frame; pre-auth growth is charged to the lease before allocating.
    pub(super) fn push_frame(&mut self, value: &RespValue) {
        if self.preauth_denied.is_some() {
            return;
        }
        debug_assert!(self.write_buf.len() < self.server.limits.max_output_buffer_bytes);
        let version = self.session.resp_version;
        if let Some(pre) = self.preauth.as_mut()
            && let Err(denied) = pre.reserve_write(&mut self.write_buf, encoded_len(value, version))
        {
            self.preauth_denied = Some(denied);
            return;
        }
        encode_frame(value, version, &mut self.write_buf);
    }

    /// Keep large engine replies in their original storage until the next
    /// flush. No pushes or later commands can pass the owned batch.
    pub(super) fn push_replies(&mut self, replies: Vec<RespValue>) {
        if replies
            .iter()
            .any(|reply| encoded_len(reply, self.session.resp_version) >= READ_CHUNK_BYTES)
        {
            self.streaming = replies;
        } else {
            for reply in replies {
                self.push_frame(&reply);
            }
        }
    }

    /// Move already-queued Pub/Sub frames into the outbound buffer, stopping at
    /// `max_frames`, the outbound high-water mark, or a pending [`PushBarrier`] boundary.
    pub(super) fn drain_pushes(&mut self, max_frames: usize) {
        if !self.streaming.is_empty() {
            return;
        }
        let high_water = self.server.limits.max_output_buffer_bytes;
        for _ in 0..max_frames {
            if self.write_buf.len() >= high_water
                || self.barrier.as_ref().is_some_and(|b| b.remaining == 0)
            {
                return;
            }
            let Some(Ok(frame)) = self.sub_handle.as_mut().map(SubscriberHandle::try_recv) else {
                // Nothing queued before the boundary is left (the session is the only consumer).
                if let Some(barrier) = self.barrier.as_mut() {
                    barrier.remaining = 0;
                }
                return;
            };
            if let Some(barrier) = self.barrier.as_mut() {
                barrier.remaining -= 1;
            }
            self.push_frame(&frame);
        }
    }

    /// Subscribe replies precede new pushes. Unsubscribe replies follow exactly
    /// the pushes already queued at the boundary. Neither may be interleaved.
    pub(super) fn queue_acks(&mut self, frames: Vec<RespValue>, after_queued: bool) {
        let remaining = if after_queued {
            self.sub_handle
                .as_ref()
                .map_or(0, SubscriberHandle::queued_frames)
        } else {
            0
        };
        self.barrier = Some(PushBarrier {
            remaining,
            frames: frames.into(),
        });
    }

    async fn settle_barrier(&mut self) {
        while !self.output_full() {
            let Some(barrier) = self.barrier.as_mut().filter(|b| b.remaining == 0) else {
                return;
            };
            let Some(frame) = barrier.frames.pop_front() else {
                self.barrier = None;
                self.release_idle_subscriber().await;
                return;
            };
            self.push_frame(&frame);
        }
    }

    /// Refresh the subscription count from the broker. A registration the broker already
    /// removed was evicted; its handle is kept so the session observes it and closes.
    pub(super) async fn sync_subscriptions(&mut self, sub_id: u64) {
        if let Some(count) = self.server.pubsub.subscription_count(sub_id).await {
            self.session.sub_count = count;
        }
    }

    /// `true` once the broker evicted this connection's subscriber registration.
    fn evicted(&self) -> bool {
        self.sub_handle
            .as_ref()
            .is_some_and(SubscriberHandle::is_disconnected)
    }

    /// Drop the subscriber registration once the last subscription is gone. An eviction
    /// that raced the release stays observable: the handle is kept and the session closes.
    async fn release_idle_subscriber(&mut self) {
        if self.session.sub_count != 0 || self.evicted() || self.barrier.is_some() {
            return;
        }
        let Some(sub) = self.sub_handle.take() else {
            return;
        };
        self.server.pubsub.disconnect(sub.id()).await;
        if sub.is_disconnected() {
            self.sub_handle = Some(sub);
        }
    }

    fn write_deadline(&self) -> Instant {
        self.preauth_deadline()
            .unwrap_or_else(|| Instant::now() + self.server.limits.idle_timeout)
    }

    fn output_full(&self) -> bool {
        self.preauth.is_some()
            || !self.streaming.is_empty()
            || self.write_buf.len() >= self.server.limits.max_output_buffer_bytes
    }

    /// Write buffered output under a deadline that applies whether or not the connection
    /// is subscribed; eviction of a subscribed slow consumer aborts the write early.
    async fn flush_out<S: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        stopping: &mut watch::Receiver<bool>,
    ) -> bool {
        if self.write_buf.is_empty() && self.streaming.is_empty() {
            return true;
        }
        let deadline = self.write_deadline();
        let replies = std::mem::take(&mut self.streaming);
        let version = self.session.resp_version;
        let Self {
            write_buf,
            sub_handle,
            ..
        } = self;
        let evicted = async {
            match sub_handle.as_mut() {
                Some(sub) => sub.wait_disconnected().await,
                None => std::future::pending().await,
            }
        };
        let ok = tokio::select! {
            biased;
            _ = stopping.changed() => false,
            () = evicted => false,
            () = sleep_until(deadline) => false,
            res = async {
                for reply in &replies {
                    let mut encoder = FrameEncoder::new(reply, version);
                    while let Some(data) = encoder.append(write_buf, READ_CHUNK_BYTES) {
                        stream.write_all(write_buf).await?;
                        write_buf.clear();
                        stream.write_all(data).await?;
                    }
                }
                stream.write_all(write_buf).await?;
                stream.flush().await
            } => res.is_ok(),
        };
        self.write_buf.clear();
        if self.preauth.is_none()
            && self.write_buf.capacity() > self.server.limits.max_output_buffer_bytes * 2
        {
            self.write_buf = BytesMut::with_capacity(READ_CHUNK_BYTES);
        }
        ok
    }

    /// Decode buffered request bytes into ordered entries (one frame at a time pre-auth).
    fn fill_pending(&mut self) {
        let max_entries = if self.preauth.is_some() {
            1
        } else {
            self.server.limits.max_pipeline_commands
        };
        while self.pending.len() < max_entries && !self.read_buf.is_empty() {
            match self.decoder.decode(&mut self.read_buf) {
                Ok(Some(frame)) => self.pending.push_back(match frame.into_command_args() {
                    Some(args) => PipelineEntry::command(args),
                    None => PipelineEntry::Invalid,
                }),
                Ok(None) => return,
                Err(err) => {
                    self.pending
                        .push_back(PipelineEntry::Fatal(RespValue::error(format!(
                            "ERR protocol error: {err}"
                        ))));
                    return;
                }
            }
        }
    }

    /// Provision read capacity: exact lease-charged growth pre-auth, bounded by the
    /// pipeline byte cap afterwards. Returns the maximum bytes the next read may append.
    fn prepare_read(&mut self) -> Result<usize, &'static [u8]> {
        if let Some(pre) = self.preauth.as_mut() {
            pre.prepare_read(&mut self.read_buf)
                .map_err(PreAuthDenied::wire_error)?;
            return Ok(self.read_buf.capacity() - self.read_buf.len());
        }
        let room = self
            .server
            .limits
            .max_pipeline_bytes
            .saturating_sub(self.read_buf.len());
        if room == 0 {
            return Err(b"-ERR pipeline byte limit exceeded\r\n");
        }
        let want = room.min(READ_CHUNK_BYTES);
        self.read_buf.reserve(want);
        Ok(want)
    }

    async fn wait_input<S: AsyncRead + Unpin>(
        &mut self,
        stream: &mut S,
        want: usize,
        stopping: &mut watch::Receiver<bool>,
    ) -> SessionAction {
        let idle_deadline = self.write_deadline();
        let read_timeout = self.preauth.is_some() || self.session.sub_count == 0;
        let Self {
            sub_handle,
            read_buf,
            ..
        } = self;
        let pushed = async {
            match sub_handle.as_mut() {
                Some(sub) => sub.recv_or_disconnected().await,
                None => std::future::pending().await,
            }
        };
        let mut limited = (&mut *stream).take(want as u64);
        let wake = tokio::select! {
            biased;
            _ = stopping.changed() => Wake::Stop,
            frame = pushed => Wake::Push(frame),
            () = sleep_until(idle_deadline), if read_timeout => Wake::Timeout,
            res = limited.read_buf(read_buf) => Wake::Read(res),
        };
        match wake {
            Wake::Stop | Wake::Timeout | Wake::Push(None) | Wake::Read(Err(_) | Ok(0)) => {
                SessionAction::Close
            }
            Wake::Push(Some(frame)) => {
                if !self.authorized().await {
                    return SessionAction::Close;
                }
                self.push_frame(&frame);
                self.drain_pushes(MAX_PUSH_DRAIN_BATCH - 1);
                SessionAction::Continue
            }
            Wake::Read(Ok(_)) => SessionAction::Continue,
        }
    }

    async fn write_static<S: AsyncWrite + Unpin>(&mut self, stream: &mut S, wire: &[u8]) {
        let deadline = self.write_deadline();
        let _ = tokio::time::timeout_at(deadline, async {
            stream.write_all(wire).await?;
            stream.flush().await
        })
        .await;
    }

    async fn disconnect_subscriber(&mut self) {
        if let Some(sub) = self.sub_handle.take() {
            self.server.pubsub.disconnect(sub.id()).await;
        }
    }

    /// Drop every connection-owned buffer (decoded arguments, decoder, request/response
    /// buffers, deferred replies, session) strictly before the pre-auth lease charging them.
    fn teardown(self) {
        let Self {
            server,
            session,
            engine: _,
            access: _,
            peer_ip: _,
            is_tls: _,
            preauth,
            preauth_deadline: _,
            preauth_denied: _,
            sub_handle,
            barrier,
            streaming,
            pending,
            write_buf,
            read_buf,
            decoder,
        } = self;
        PreAuthBuffers::release_after(
            preauth,
            (
                pending, decoder, read_buf, write_buf, streaming, barrier, sub_handle, session,
                server,
            ),
        );
    }
}

pub(super) async fn run_session<S>(
    mut stream: S,
    server: Arc<RespServer>,
    client_id: u64,
    peer_ip: Option<IpAddr>,
    is_tls: bool,
    mut stopping: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let handshake_timeout = server.limits.handshake_timeout;
    let mut conn = match ConnState::new(server, client_id, peer_ip, is_tls) {
        Ok(conn) => conn,
        Err(denied) => {
            let _ = tokio::time::timeout(handshake_timeout, async {
                stream.write_all(denied.wire_error()).await?;
                stream.flush().await
            })
            .await;
            let _ = stream.shutdown().await;
            return;
        }
    };

    let mut fatal_wire: Option<&'static [u8]> = None;
    loop {
        if *stopping.borrow() || conn.session.quit_requested || conn.evicted() {
            break;
        }
        if conn.barrier.is_some() {
            conn.drain_pushes(MAX_PUSH_DRAIN_BATCH);
            conn.settle_barrier().await;
            if conn.output_full() && !conn.flush_out(&mut stream, &mut stopping).await {
                break;
            }
            continue;
        }
        if conn.pending.is_empty() {
            conn.fill_pending();
        }
        if !conn.pending.is_empty() {
            if !conn.authorized().await {
                fatal_wire = Some(b"-NOPERM branch unavailable\r\n");
                break;
            }
            let action = run_step(&mut conn).await;
            if let Some(denied) = conn.preauth_denied {
                fatal_wire = Some(denied.wire_error());
                break;
            }
            if matches!(action, SessionAction::Close) {
                break;
            }
            conn.drain_pushes(MAX_PUSH_DRAIN_BATCH);
            if conn.output_full() && !conn.flush_out(&mut stream, &mut stopping).await {
                break;
            }
            continue;
        }
        if !conn.flush_out(&mut stream, &mut stopping).await {
            break;
        }
        let want = match conn.prepare_read() {
            Ok(want) => want,
            Err(wire) => {
                fatal_wire = Some(wire);
                break;
            }
        };
        if matches!(
            conn.wait_input(&mut stream, want, &mut stopping).await,
            SessionAction::Close
        ) {
            break;
        }
        if let Some(denied) = conn.preauth_denied {
            fatal_wire = Some(denied.wire_error());
            break;
        }
    }

    if !*stopping.borrow()
        && conn.flush_out(&mut stream, &mut stopping).await
        && let Some(wire) = fatal_wire
    {
        conn.write_static(&mut stream, wire).await;
    }
    conn.disconnect_subscriber().await;
    conn.teardown();
    let _ = stream.shutdown().await;
}
