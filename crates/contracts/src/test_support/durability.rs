use crate::storage::KvDurabilityPort;
use model::Result;
use parking_lot::Mutex;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[derive(Default)]
pub struct Spy(AtomicUsize);
impl Spy {
    pub fn record(&self) -> usize {
        self.0.fetch_add(1, Ordering::SeqCst) + 1
    }
    pub fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
    pub fn reset(&self) {
        self.take();
    }
    pub fn take(&self) -> usize {
        self.0.swap(0, Ordering::SeqCst)
    }
    pub fn add(&self, n: usize) {
        self.0.fetch_add(n, Ordering::SeqCst);
    }
}

type Hook = Arc<dyn Fn(usize) -> Result<()> + Send + Sync>;
#[derive(Default)]
pub struct Fault {
    hook: Mutex<Option<Hook>>,
    pub calls: Spy,
}
impl Fault {
    pub fn arm(&self, f: impl Fn() -> Result<()> + Send + Sync + 'static) {
        self.arm_at(move |_| f());
    }
    pub fn arm_at(&self, f: impl Fn(usize) -> Result<()> + Send + Sync + 'static) {
        let mut hook = self.hook.lock();
        assert!(hook.is_none());
        self.calls.reset();
        *hook = Some(Arc::new(f));
    }
    pub fn fail_io_after(&self, successes: usize, message: &'static str) {
        self.arm_at(move |n| {
            if n > successes {
                Err(std::io::Error::other(message).into())
            } else {
                Ok(())
            }
        });
    }
    pub fn clear(&self) {
        self.hook.lock().take();
    }
    pub fn check(&self) -> Result<()> {
        let hook = self.hook.lock().clone();
        if let Some(hook) = hook {
            hook(self.calls.record())?;
        }
        Ok(())
    }
}

/// Standalone tests commit locally after before_write and commit_kv_ops.
/// Take one-shot callbacks out of the lock before running reentrant work.
#[derive(Default)]
pub struct LocalDurability {
    pub reads: Spy,
    pub writes: Spy,
    pub commits: Spy,
    pub approvals: Spy,
    pub before: Fault,
    pub commit: Fault,
    pub after: Fault,
    on_before_once: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    on_after_once: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}
impl LocalDurability {
    pub fn counts(&self) -> (usize, usize, usize) {
        (
            self.writes.count(),
            self.commits.count(),
            self.approvals.count(),
        )
    }
    pub fn reset(&self) {
        self.writes.reset();
        self.commits.reset();
        self.approvals.reset();
        self.reads.reset();
    }
    pub fn set_before_once(&self, f: impl FnOnce() + Send + 'static) {
        assert!(self.on_before_once.lock().replace(Box::new(f)).is_none());
    }
    pub fn set_after_once(&self, f: impl FnOnce() + Send + 'static) {
        assert!(self.on_after_once.lock().replace(Box::new(f)).is_none());
    }
}
impl KvDurabilityPort for LocalDurability {
    fn read_fence(&self, _: u64, _: Option<&[u8]>) -> Result<()> {
        self.reads.record();
        Ok(())
    }
    fn before_write(&self, _: u64) -> Result<()> {
        self.writes.record();
        self.before.check()?;
        let hook = self.on_before_once.lock().take();
        if let Some(f) = hook {
            f();
        }
        Ok(())
    }
    fn commit_kv_ops(&self, _: u64, _: &[u8]) -> Result<bool> {
        self.commits.record();
        self.commit.check()?;
        Ok(false)
    }
    fn after_commit(&self, _: u64, _: u64) -> Result<()> {
        self.approvals.record();
        self.after.check()?;
        let hook = self.on_after_once.lock().take();
        if let Some(f) = hook {
            f();
        }
        Ok(())
    }
}
