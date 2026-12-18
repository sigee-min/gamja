//! Gateway side of a sandboxed invocation: one child process per invocation, supervised until it
//! finishes, dies, or is killed. Nothing the child does or sends can outlive or crash this side.

use super::{
    engine::{MIB, Watchdog},
    protocol::{
        ExecutionError, Invocation, SandboxRequest, WorkerMessage, read_frame, read_ready,
        write_frame,
    },
    services::{HostServices, append_log},
};
use crate::ports::InvocationRequest;
use bytes::Bytes;
use parking_lot::Mutex;
use std::{
    io::{self, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Stdio},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    process::{ChildStderr, ChildStdin, ChildStdout},
    runtime::Handle,
    task::JoinHandle,
};

/// Room for the worker's own code, the unpacked bundle, and V8 bookkeeping above `memory_mb`.
pub const SANDBOX_RSS_OVERHEAD_MIB: usize = 128;
const RSS_POLL: Duration = Duration::from_millis(20);
const MAX_PROC_STATUS_BYTES: usize = 64 << 10;
const MAX_STARTUP_STDERR_BYTES: usize = 4096;
const STARTUP_DIAGNOSTIC_GRACE: Duration = Duration::from_millis(50);

/// Command that starts a sandbox worker, i.e. a process that calls
/// [`super::run_sandbox_worker_stdio`]. It receives `extra_env` and nothing else from the
/// caller's environment, so `program` must be a path rather than a name to look up in `PATH`.
#[derive(Clone, Debug)]
pub struct SandboxWorkerSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub extra_env: Vec<(String, String)>,
    pub denied_read_paths: Vec<PathBuf>,
}

#[derive(Clone, Copy)]
enum Killed {
    Timeout,
    Memory,
}

/// Kills and reaps the child on every exit path, including unwinding.
struct Sandbox(Arc<Mutex<Child>>);

impl Drop for Sandbox {
    fn drop(&mut self) {
        let mut child = self.0.lock();
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Run one invocation in a new worker, returning its result and log tail. `Err` means that no
/// worker could be started. Blocks, so it must run on a blocking thread.
pub(super) fn run(
    spec: &SandboxWorkerSpec,
    invocation: &Invocation,
    req: &InvocationRequest,
    services: HostServices,
    capture_logs: bool,
) -> io::Result<(Result<Bytes, ExecutionError>, String)> {
    let mut child = spec
        .command()?
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let pipes = child.stdin.take().zip(child.stdout.take());
    let stderr = child.stderr.take();
    let sandbox = Sandbox(Arc::new(Mutex::new(child)));
    let (stdin, stdout) = pipes.ok_or_else(|| io::Error::other("worker pipes are missing"))?;
    let stderr = stderr.ok_or_else(|| io::Error::other("worker stderr pipe is missing"))?;
    // Drain on the I/O reactor so diagnostics don't consume a blocking worker.
    let diagnostics = services
        .executor
        .spawn(capture_stderr(ChildStderr::from_std(stderr)?));
    let deadline = req.deadline;
    let executor = &services.executor;
    let mut stdin = BufWriter::new(DeadlinePipe(
        executor,
        deadline,
        ChildStdin::from_std(stdin)?,
    ));
    let mut stdout = BufReader::new(DeadlinePipe(
        executor,
        deadline,
        ChildStdout::from_std(stdout)?,
    ));

    let killed = Arc::new(OnceLock::new());
    let max_rss = req.memory_mb as usize * MIB + SANDBOX_RSS_OVERHEAD_MIB * MIB;
    let _watchdog = Watchdog(services.executor.spawn({
        let (child, killed) = (sandbox.0.clone(), killed.clone());
        async move {
            let cause = tokio::select! {
                () = tokio::time::sleep_until(deadline.into()) => Killed::Timeout,
                () = rss_exceeds(pid, max_rss) => Killed::Memory,
            };
            let _ = killed.set(cause);
            // Closes the pipes, which unblocks the conversation below.
            let _ = child.lock().kill();
        }
    }));

    let mut logs = String::new();
    let ready = read_ready(&mut stdout);
    if let (Err(err), None) = (&ready, killed.get())
        && err.kind() != io::ErrorKind::TimedOut
        && Instant::now() < deadline
    {
        drop(stdin.into_parts());
        drop(stdout);
        drop(sandbox);
        let diagnostics = startup_detail(executor, diagnostics);
        let detail = if diagnostics.is_empty() {
            err.to_string()
        } else {
            format!("{err}: {diagnostics}")
        };
        return Err(io::Error::new(err.kind(), detail));
    }
    let request = SandboxRequest {
        invocation,
        bundle_len: req.code_bytes.len(),
        remaining_ms: u64::try_from(
            deadline
                .saturating_duration_since(Instant::now())
                .as_millis(),
        )
        .unwrap_or(u64::MAX),
        capture_logs,
    };
    let finished = ready
        .and_then(|()| write_frame(&mut stdin, &request, &[&req.code_bytes, &req.payload]))
        .and_then(|()| converse(&mut stdin, &mut stdout, &services, &mut logs));
    let result = match (killed.get(), finished) {
        (Some(Killed::Timeout), _) => Err(ExecutionError::timeout()),
        (_, Err(ref error)) if error.kind() == io::ErrorKind::TimedOut => {
            Err(ExecutionError::timeout())
        }
        _ if Instant::now() >= deadline => Err(ExecutionError::timeout()),
        (None, Ok(result)) => result,
        (Some(Killed::Memory), _) | (None, Err(_)) => Err(ExecutionError::new(
            "Sandbox.OutOfMemory",
            "Function exceeded memory limit and sandbox exited",
        )),
    };
    drop(stdin.into_parts());
    drop(stdout);
    drop(sandbox);
    diagnostics.abort();
    Ok((result, logs))
}

// Keep the existing framed protocol synchronous on the blocking worker while
// bounding each pipe operation by the invocation's absolute deadline.
struct DeadlinePipe<'a, T>(&'a Handle, Instant, T);

impl<T: AsyncRead + Unpin> Read for DeadlinePipe<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0
            .block_on(async { tokio::time::timeout_at(self.1.into(), self.2.read(buf)).await? })
    }
}

impl<T: AsyncWrite + Unpin> Write for DeadlinePipe<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .block_on(async { tokio::time::timeout_at(self.1.into(), self.2.write(buf)).await? })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0
            .block_on(async { tokio::time::timeout_at(self.1.into(), self.2.flush()).await? })
    }
}

fn startup_detail(executor: &Handle, mut diagnostics: JoinHandle<String>) -> String {
    match executor
        .block_on(async { tokio::time::timeout(STARTUP_DIAGNOSTIC_GRACE, &mut diagnostics).await })
    {
        Ok(result) => result.unwrap_or_default(),
        Err(_) => {
            diagnostics.abort();
            String::new()
        }
    }
}

async fn capture_stderr(mut stderr: ChildStderr) -> String {
    let mut prefix = Vec::new();
    let _ = (&mut stderr)
        .take(MAX_STARTUP_STDERR_BYTES as u64)
        .read_to_end(&mut prefix)
        .await;
    // Keep draining so the launcher or worker cannot stall by filling its pipe.
    let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
    let mut detail: String = String::from_utf8_lossy(&prefix)
        .trim()
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    model::text::truncate_utf8_in_place(&mut detail, MAX_STARTUP_STDERR_BYTES);
    detail
}

/// Serve the worker until it finishes. `Err` means it died or broke the protocol.
fn converse(
    stdin: &mut impl Write,
    stdout: &mut impl Read,
    services: &HostServices,
    logs: &mut String,
) -> io::Result<Result<Bytes, ExecutionError>> {
    let max_blob = services.max_body_bytes.max(services.max_response_bytes);
    loop {
        let (message, blob) = read_frame(stdout, max_blob)?;
        match message {
            WorkerMessage::Log(line) => append_log(logs, &line),
            WorkerMessage::Call(mut call) => {
                call.body = blob;
                let reply = services.call(call);
                let body = reply.as_ref().map_or(&[][..], |response| &response.body);
                write_frame(stdin, &reply, &[body])?;
            }
            WorkerMessage::Finished(None) if blob.len() > services.max_response_bytes => {
                return Err(io::ErrorKind::InvalidData.into());
            }
            WorkerMessage::Finished(None) => return Ok(Ok(blob)),
            WorkerMessage::Finished(Some(error)) => {
                return Ok(Err(ExecutionError::new(&error.kind, &error.message)));
            }
        }
    }
}

/// Resolve once the process holds more than `limit` bytes. Backstop for native memory that neither
/// the V8 heap limit nor the array buffer budget covers. Never resolves without Linux procfs.
async fn rss_exceeds(pid: u32, limit: usize) {
    loop {
        if process_tree_rss(pid, 4).is_some_and(|rss| rss > limit) {
            return;
        }
        tokio::time::sleep(RSS_POLL).await;
    }
}

fn process_tree_rss(pid: u32, depth: usize) -> Option<usize> {
    let status = model::fs::read_text(
        Path::new(&format!("/proc/{pid}/status")),
        MAX_PROC_STATUS_BYTES,
    )
    .ok()?;
    let mut rss = anonymous_rss(&status)?;
    if depth > 0
        && let Ok(children) = model::fs::read_text(
            Path::new(&format!("/proc/{pid}/task/{pid}/children")),
            MAX_PROC_STATUS_BYTES,
        )
    {
        for child in children
            .split_whitespace()
            .filter_map(|pid| pid.parse().ok())
            .take(16)
        {
            rss = rss.saturating_add(process_tree_rss(child, depth - 1).unwrap_or(0));
        }
    }
    Some(rss)
}

/// Anonymous resident bytes; file-backed pages are the worker binary shared by every sandbox.
fn anonymous_rss(status: &str) -> Option<usize> {
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"))?;
    let kib: usize = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kib.checked_mul(1024)
}
