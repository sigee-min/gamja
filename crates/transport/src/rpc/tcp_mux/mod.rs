//! Multiplexed full-duplex TCP mTLS fallback (and loopback plaintext) transport for `GJRPC01`.
//!
//! Uses a single persistent TCP connection per peer with a 3-tier [`QosScheduler`] writer task
//! (`P0 > P1 > P2`) so critical quorum/fencing/heartbeat frames preempt queued `P2` frames on
//! the wire, vectored I/O (`write_vectored`) to avoid payload concatenation, plus [`CreditGate`]
//! backpressure integrating [`crate::server::MemoryReserve`].

pub mod client;
mod ingress;
mod server;
mod writer;

pub(crate) use client::TcpMuxClient;
pub(crate) use server::serve_connection;
use writer::{FrameParts, FrameSink, read_frame, run_writer};

use std::time::Duration;

pub(crate) const MAX_CONCURRENT_STREAMS: usize = 1024;
pub(crate) const MAX_DISCARDING_STREAMS: usize = 2048;
/// Isolation bound for buffered request and response consumers; admitted uploads use UploadControl.
pub(crate) const READER_BACKPRESSURE_TIMEOUT: Duration = Duration::from_millis(50);
