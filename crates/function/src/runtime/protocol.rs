//! Messages between the gateway and a sandbox worker.
//!
//! A frame is `head_len(u32 LE) || blob_len(u32 LE) || head(JSON) || blob`. Bodies and bundles
//! travel in the blob so they are never re-encoded.

use bytes::Bytes;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    io::{self, BufRead, Read, Write},
};

/// Written by the worker once it owns stdout; anything printed earlier is skipped.
const READY: &[u8] = b"\0gamja-sandbox-worker/1\n";
const MAX_PREAMBLE_BYTES: usize = 64 << 10;
const MAX_HEAD_BYTES: usize = 4 << 20;

/// Everything the engine may know about an invocation. Deliberately not `Debug`: `env` carries
/// the function's secrets and execution credentials.
#[derive(Serialize, Deserialize)]
pub(super) struct Invocation {
    pub(super) request_id: String,
    pub(super) function_arn: String,
    pub(super) function_name: String,
    pub(super) executed_version: String,
    pub(super) handler: String,
    pub(super) memory_mb: u32,
    /// Complete `process.env`.
    pub(super) env: BTreeMap<String, String>,
    pub(super) egress_enabled: bool,
    pub(super) max_body_bytes: usize,
    pub(super) max_response_bytes: usize,
}

/// First frame to the worker. The blob is the ZIP bundle followed by the payload.
#[derive(Serialize, Deserialize)]
pub(super) struct SandboxRequest<I> {
    pub(super) invocation: I,
    pub(super) bundle_len: usize,
    pub(super) remaining_ms: u64,
    pub(super) capture_logs: bool,
}

/// One `fetch` or `gamja.fetchInternal` call, before the trusted side has validated it.
#[derive(Serialize, Deserialize)]
pub(super) struct HostCall {
    /// `None` is public egress; `Some` names an internal gateway.
    pub(super) service: Option<String>,
    pub(super) target: String,
    pub(super) method: String,
    pub(super) headers: Vec<(String, String)>,
    #[serde(skip)]
    pub(super) body: Bytes,
}

#[derive(Serialize, Deserialize)]
pub(super) struct HostResponse {
    pub(super) status: u16,
    pub(super) headers: Vec<(String, String)>,
    #[serde(skip)]
    pub(super) body: Bytes,
}

/// The blob is the call body or the result payload.
#[derive(Serialize, Deserialize)]
pub(super) enum WorkerMessage {
    Call(HostCall),
    Log(String),
    Finished(Option<ExecutionError>),
}

#[derive(Serialize, Deserialize)]
pub(super) struct ExecutionError {
    pub(super) kind: String,
    pub(super) message: String,
}

impl ExecutionError {
    pub(super) fn new(kind: &str, message: &str) -> Self {
        Self {
            kind: model::text::truncate_utf8(kind, 128).to_owned(),
            message: model::text::truncate_utf8(message, 4096).to_owned(),
        }
    }

    pub(super) fn timeout() -> Self {
        Self::new("Sandbox.Timedout", "Function execution timed out")
    }
}

pub(super) fn write_ready(out: &mut impl Write) -> io::Result<()> {
    out.write_all(READY)?;
    out.flush()
}

pub(super) fn read_ready(input: &mut impl BufRead) -> io::Result<()> {
    let mut seen = Vec::new();
    for byte in input.bytes().take(MAX_PREAMBLE_BYTES) {
        seen.push(byte?);
        if seen.ends_with(READY) {
            return Ok(());
        }
    }
    Err(invalid("sandbox worker did not become ready"))
}

pub(super) fn write_frame(
    out: &mut impl Write,
    head: &impl Serialize,
    blob: &[&[u8]],
) -> io::Result<()> {
    let head = serde_json::to_vec(head)?;
    for len in [head.len(), blob.iter().map(|part| part.len()).sum()] {
        let len = u32::try_from(len).map_err(|_| invalid("sandbox frame is too large"))?;
        out.write_all(&len.to_le_bytes())?;
    }
    out.write_all(&head)?;
    for part in blob {
        out.write_all(part)?;
    }
    out.flush()
}

pub(super) fn read_frame<T: DeserializeOwned>(
    input: &mut impl Read,
    max_blob_bytes: usize,
) -> io::Result<(T, Bytes)> {
    let mut lengths = [[0; 4]; 2];
    for len in &mut lengths {
        input.read_exact(len)?;
    }
    let [head_len, blob_len] = lengths.map(|len| u32::from_le_bytes(len) as usize);
    if head_len > MAX_HEAD_BYTES || blob_len > max_blob_bytes {
        return Err(invalid("sandbox frame exceeds byte limit"));
    }
    let mut head = vec![0; head_len];
    input.read_exact(&mut head)?;
    let mut blob = vec![0; blob_len];
    input.read_exact(&mut blob)?;
    Ok((serde_json::from_slice(&head)?, blob.into()))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
