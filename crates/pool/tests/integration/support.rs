use bytes::Bytes;
use contracts::{
    ObjectService,
    frames::{FrameCredit, FrameSink},
};
use model::{Error, ObjectInfo, Result};
use pool::{Pool, approval::Runtime};
use std::{
    io::Read,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};
use volume::Limits;

pub fn pattern_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.max(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

pub fn create_pool(name: &str, bytes: u64) -> (tempfile::TempDir, PathBuf, Pool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    let pool = Pool::create_image(&path, bytes, Limits::default()).unwrap();
    (dir, path, pool)
}

pub fn create_image(dir: &Path, name: &str, bytes: u64, limits: Limits) -> Result<PathBuf> {
    let path = dir.join(name);
    drop(Pool::create_image(&path, bytes, limits)?);
    Ok(path)
}

/// Run one bounded cycle of the sole online GC authority against an embedded `Pool`.
pub fn run_online_gc(pool: &Pool) -> Result<contracts::agent::OnlineGcReport> {
    pool::gc::OnlineGcEngine::for_pool(pool, pool::gc::OnlineGcConfig::default())?
        .run_once(contracts::agent::OnlineGcRequest::default())
}

/// Read one `name=<u64>` counter from an online GC report's telemetry detail.
pub fn report_counter(report: &contracts::agent::OnlineGcReport, name: &str) -> u64 {
    report
        .detail
        .split_whitespace()
        .find_map(|token| token.strip_prefix(name)?.strip_prefix('=')?.parse().ok())
        .unwrap_or_else(|| panic!("online GC report lacks {name}: {}", report.detail))
}

pub fn raw_store(pool: &Pool) -> std::sync::Arc<volume::Store> {
    pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
}

pub fn read_object(service: &dyn ObjectService, object: &ObjectInfo) -> Vec<u8> {
    let mut bytes = Vec::new();
    service
        .get_range(object, 0, object.size, &mut bytes)
        .unwrap();
    bytes
}

pub struct Unreadable;
impl Read for Unreadable {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("must not consume body")
    }
}

#[derive(Default)]
pub struct CountingSink {
    pub data: Vec<u8>,
    pub copied: usize,
}
impl FrameSink for CountingSink {
    fn frame_bytes(&self) -> usize {
        65536
    }
    fn reserve_credit(&mut self) -> Result<FrameCredit> {
        Ok(Box::new(()))
    }
    fn push(&mut self, _: FrameCredit, bytes: Bytes) -> Result<()> {
        self.data.extend_from_slice(&bytes);
        Ok(())
    }
    fn push_copy(&mut self, c: FrameCredit, bytes: &[u8]) -> Result<()> {
        self.copied += bytes.len();
        self.push(c, Bytes::copy_from_slice(bytes))
    }
}

pub struct Workers {
    pub runtime: std::sync::Arc<Runtime>,
    handles: Vec<thread::JoinHandle<Result<()>>>,
}
impl Workers {
    pub fn start(runtime: &std::sync::Arc<Runtime>, dispatchers: usize, checkpoint: bool) -> Self {
        let mut handles = Vec::with_capacity(dispatchers + usize::from(checkpoint));
        for _ in 0..dispatchers {
            let rt = runtime.clone();
            handles.push(thread::spawn(move || -> Result<()> {
                while !rt.is_closed_and_idle()? {
                    rt.dispatch_batch(Duration::from_millis(10))?;
                }
                Ok(())
            }));
        }
        if checkpoint {
            let rt = runtime.clone();
            handles.push(thread::spawn(move || -> Result<()> {
                let batch = rt.checkpoint_batch_limit();
                while !rt.is_closed_and_idle()? {
                    if !rt.pending_status()?.is_empty() {
                        match rt.checkpoint(batch) {
                            Ok(_) | Err(Error::ResourceExhausted(_)) => {}
                            Err(e) => return Err(e),
                        }
                    } else {
                        rt.wait_checkpoint(Duration::from_millis(20));
                    }
                }
                Ok(())
            }));
        }
        Self {
            runtime: runtime.clone(),
            handles,
        }
    }
    pub fn shutdown(self) -> Result<()> {
        self.runtime.close_admission()?;
        for h in self.handles {
            h.join().expect("approval worker panicked")?;
        }
        Ok(())
    }
}
