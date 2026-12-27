//! Bounded per-`Store` background CoW B+Tree flush coordinator for `DeltaOverlayManager`.
//!
//! Spawns lazily on the first soft-watermark hit (`75%` of `flush_threshold_bytes`), never inside
//! `Drop`, and joins cleanly on `Store::drain` or last `Store` handle drop.

use std::{
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Instant,
};

use parking_lot::{Condvar, Mutex};

use super::DEFAULT_FLUSH_WAIT;
use crate::{
    Error, Result,
    fault::{WritePhase, must_fence},
    transaction::{Inner, Store, fenced},
};

struct BgFlushState {
    worker: Option<JoinHandle<()>>,
    /// The page walk, apart from `worker` so that neither waits for the other.
    walker: Option<JoinHandle<()>>,
    walks_started: u64,
    walks_ended: u64,
    pending_work: bool,
    flushing_active: bool,
    pause_count: usize,
    shutdown: bool,
}

pub(crate) struct BgFlusher {
    state: Mutex<BgFlushState>,
    work_cv: Condvar,
    done_cv: Condvar,
    walk_cv: Condvar,
    /// Set for good at shutdown, so that a long walk ends early.
    closing: AtomicBool,
}

pub(crate) struct BgFlushOwner {
    flusher: Arc<BgFlusher>,
}

impl BgFlushOwner {
    pub(crate) fn new(flusher: Arc<BgFlusher>) -> Self {
        Self { flusher }
    }
}

impl Drop for BgFlushOwner {
    fn drop(&mut self) {
        self.flusher.shutdown_and_join();
    }
}

pub(super) struct BgFlushPauseGuard<'a> {
    flusher: &'a BgFlusher,
}

impl Drop for BgFlushPauseGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.flusher.state.lock();
        guard.pause_count -= 1;
        if guard.pause_count == 0 && guard.pending_work && !guard.shutdown {
            self.flusher.work_cv.notify_one();
        }
    }
}

struct WalkEnded<'a>(&'a BgFlusher);

impl Drop for WalkEnded<'_> {
    fn drop(&mut self) {
        self.0.state.lock().walks_ended += 1;
        self.0.walk_cv.notify_all();
    }
}

struct ActiveFlushGuard<'a> {
    flusher: &'a BgFlusher,
    more_work: bool,
}

impl Drop for ActiveFlushGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.flusher.state.lock();
        if self.more_work && !guard.shutdown {
            guard.pending_work = true;
        }
        guard.flushing_active = false;
        self.flusher.done_cv.notify_all();
    }
}

impl BgFlusher {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(BgFlushState {
                worker: None,
                walker: None,
                walks_started: 0,
                walks_ended: 0,
                pending_work: false,
                flushing_active: false,
                pause_count: 0,
                shutdown: false,
            }),
            work_cv: Condvar::new(),
            done_cv: Condvar::new(),
            walk_cv: Condvar::new(),
            closing: AtomicBool::new(false),
        }
    }

    /// Wake the background flush worker, lazily spawning the single per-`Store` worker thread
    /// on first soft-watermark hit.
    pub(super) fn notify(&self, inner: &Arc<Inner>) {
        let mut guard = self.state.lock();
        if guard.shutdown || inner.fenced.load(Ordering::Acquire) {
            return;
        }
        guard.pending_work = true;
        if guard.worker.is_none() {
            let weak_inner = Arc::downgrade(inner);
            let flusher = Arc::clone(&inner.delta_overlay.bg_flush);
            if let Ok(handle) = thread::Builder::new()
                .name("gamja-vol-bgflush".into())
                .spawn(move || bg_flush_loop(&weak_inner, &flusher))
            {
                guard.worker = Some(handle);
            }
        }
        self.work_cv.notify_one();
    }

    /// Start a walk of the tree for dead pages, unless one is running. No client
    /// waits for it.
    pub(crate) fn walk(&self, inner: &Arc<Inner>) {
        let mut guard = self.state.lock();
        if guard.shutdown || guard.walker.as_ref().is_some_and(|w| !w.is_finished()) {
            return;
        }
        let weak_inner = Arc::downgrade(inner);
        let flusher = Arc::clone(&inner.delta_overlay.bg_flush);
        guard.walker = thread::Builder::new()
            .name("gamja-vol-walk".into())
            .spawn(move || {
                let _ended = WalkEnded(&flusher);
                let Some(inner) = weak_inner.upgrade() else {
                    return;
                };
                let store = Store {
                    _bg_owner: None,
                    inner,
                };
                if let Err(error) = store.walk_pages(&flusher.closing) {
                    model::log::warn(
                        "volume.pages",
                        "the walk for dead metadata pages failed",
                        &[model::log::Field::display("error", &error)],
                    );
                }
            })
            .ok();
        // The walk cannot end before this: it needs the lock held here.
        if guard.walker.is_some() {
            guard.walks_started += 1;
        }
    }

    /// The walk that runs now.
    pub(super) fn running_walk(&self) -> Option<u64> {
        let guard = self.state.lock();
        (guard.walks_ended < guard.walks_started).then_some(guard.walks_started)
    }

    /// Wait for the end of walk `walk`, for shutdown or for `deadline`. Call it holding
    /// no Store lock.
    pub(super) fn wait_walk(&self, walk: u64, deadline: Instant) {
        let mut guard = self.state.lock();
        while guard.walks_ended < walk && !guard.shutdown {
            if self.walk_cv.wait_until(&mut guard, deadline).timed_out() {
                return;
            }
        }
    }

    /// Wait once for the walk that runs now, holding no Store lock and until
    /// `deadline` at the latest. False if shutdown or a pause ended the wait.
    fn yield_to_walk(&self, deadline: Instant) -> bool {
        let mut guard = self.state.lock();
        let walk = guard.walks_started;
        while guard.walks_ended < walk {
            if guard.shutdown || guard.pause_count > 0 {
                return false;
            }
            if self.walk_cv.wait_until(&mut guard, deadline).timed_out() {
                break;
            }
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn join_walk(&self) {
        let walker = self.state.lock().walker.take();
        if let Some(walker) = walker {
            walker.join().unwrap();
        }
    }

    pub(super) fn pause_and_wait(&self, inner: &Inner) -> Result<BgFlushPauseGuard<'_>> {
        let mut guard = self.state.lock();
        guard.pause_count += 1;
        self.walk_cv.notify_all();
        let pause_guard = BgFlushPauseGuard { flusher: self };
        while guard.flushing_active {
            if inner.fenced.load(Ordering::Acquire) {
                // The pause guard's drop takes this lock.
                drop(guard);
                return Err(fenced());
            }
            self.done_cv.wait(&mut guard);
        }
        Ok(pause_guard)
    }

    pub(crate) fn shutdown_and_join(&self) {
        self.closing.store(true, Ordering::Relaxed);
        let handles = {
            let mut guard = self.state.lock();
            guard.shutdown = true;
            self.work_cv.notify_all();
            self.done_cv.notify_all();
            self.walk_cv.notify_all();
            [guard.worker.take(), guard.walker.take()]
        };
        for handle in handles.into_iter().flatten() {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }
}

fn bg_flush_loop(weak_inner: &Weak<Inner>, flusher: &BgFlusher) {
    loop {
        {
            let mut guard = flusher.state.lock();
            while !guard.shutdown && (!guard.pending_work || guard.pause_count > 0) {
                flusher.work_cv.wait(&mut guard);
            }
            if guard.shutdown {
                return;
            }
            guard.pending_work = false;
            guard.flushing_active = true;
        }

        let mut active = ActiveFlushGuard {
            flusher,
            more_work: false,
        };
        let Some(inner) = weak_inner.upgrade() else {
            return;
        };
        let store = Store {
            _bg_owner: None,
            inner,
        };
        active.more_work = run_one_bg_flush_cycle(&store);
    }
}

pub(super) fn run_one_bg_flush_cycle(store: &Store) -> bool {
    // The walk for dead pages pins what was replaced since it began, and a set that is
    // partly written cannot be given back. So when pages are short, wait for the walk
    // here, before anything is frozen, and only then look at the store.
    let overlay = &store.inner.delta_overlay;
    if overlay.claims.marked_short()
        && !overlay
            .bg_flush
            .yield_to_walk(Instant::now() + DEFAULT_FLUSH_WAIT)
    {
        return true;
    }
    if store.is_fenced() {
        return false;
    }
    let epoch = {
        let Ok(mut state) = store.inner.delta_overlay.lock_state(&store.inner) else {
            return false;
        };
        // A queued wake can include bytes from the epoch we just committed.
        // Recheck under the overlay lock so a stream of small concurrent writes
        // cannot force a CoW root rewrite per write and exhaust the image.
        if state.charged() < store.overlay_soft_watermark_bytes() {
            return false;
        }
        if store.drain_projection(&mut state).is_err() {
            return false;
        }
        let Some(epoch) = state.begin_bg_flush() else {
            return false;
        };
        store.publish_overlay_state(&state);
        epoch
    };

    if let Err(commit_err) = store.commit_frozen_epoch(&epoch) {
        let is_closing = !commit_err.committed_any
            && (store.is_draining()
                || matches!(
                    &commit_err.error,
                    Error::ResourceExhausted(msg) if msg.as_ref() == "raw store is draining"
                ));
        let retryable_pre_mutation_refusal =
            !commit_err.committed_any && matches!(&commit_err.error, Error::ResourceExhausted(_));
        if !is_closing && !retryable_pre_mutation_refusal {
            store.inner.fenced.store(true, Ordering::Release);
        }
        if let Ok(mut state) = store.inner.delta_overlay.lock_state(&store.inner) {
            let merged = !state.active_is_empty();
            let restore_res = state.restore_aborted_bg_flush(&epoch);
            // The two sets were counted apart, so nothing more is promised until the
            // merged one is in the tree.
            if merged {
                *state.claimed_pages.get_mut() += store.inner.delta_overlay.claims.claim_free();
            }
            store.publish_overlay_state(&state);
            if let Err(restore_err) = restore_res
                && must_fence(&restore_err, WritePhase::Published)
            {
                store.inner.fenced.store(true, Ordering::Release);
            }
        }
        return false;
    }

    let Ok(mut state) = store.inner.delta_overlay.lock_state(&store.inner) else {
        return false;
    };
    // The epoch is durable in the tree; the claims of the active part stay.
    let held = epoch.claim.held.swap(0, Ordering::SeqCst);
    store.inner.delta_overlay.claims.release(held);
    let lease_res = state.finish_bg_flush_state();
    store.publish_overlay_state(&state);
    let Ok(more_work) = store.settle_after_tree_commit(|| {
        lease_res?;
        if state.is_empty() {
            state.checkpoint_wal()?;
            Ok(false)
        } else {
            // The active tail stays durable in the WAL until the next flush.
            Ok(state.charged() >= store.overlay_soft_watermark_bytes())
        }
    }) else {
        return false;
    };
    more_work
}

#[cfg(test)]
mod tests {
    use super::{Instant, thread};
    use crate::{KvOp, Limits, Store, device::Group};
    use std::time::Duration;

    #[test]
    // The waiter has to be asleep before the pause or the shutdown arrives.
    #[allow(clippy::disallowed_methods)]
    fn a_wait_for_a_walk_ends_at_its_deadline_a_pause_or_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let group = Group::create_image(dir.path().join("walk.img"), 32 << 20).unwrap();
        let store = Store::new(group, Limits::default()).unwrap();
        let flusher = &store.inner.delta_overlay.bg_flush;
        flusher.state.lock().walks_started += 1;
        let after = |wait| Instant::now() + Duration::from_millis(wait);
        assert!(flusher.yield_to_walk(after(20)));
        thread::scope(|scope| {
            let waiting = scope.spawn(|| flusher.yield_to_walk(after(60_000)));
            thread::sleep(Duration::from_millis(20));
            let _pause = flusher.pause_and_wait(&store.inner).unwrap();
            assert!(!waiting.join().unwrap());
        });
        thread::scope(|scope| {
            let waiting = scope.spawn(|| flusher.yield_to_walk(after(60_000)));
            thread::sleep(Duration::from_millis(20));
            flusher.shutdown_and_join();
            assert!(!waiting.join().unwrap());
        });
    }

    #[test]
    fn a_frozen_epoch_keeps_its_claims_until_it_is_in_the_tree() {
        let dir = tempfile::tempdir().unwrap();
        let wait = Duration::from_secs(30);
        // Sixteen separators fit until the last leaf changes its minimum.
        let keys: Vec<_> = (0..122).map(|i| [i; 224]).collect();
        let del = KvOp::Delete(&keys[120]);
        let add = KvOp::Put(&[120; 256], b"x");
        for (batch, edits) in [(2, [del, add]), (1, [del, add]), (1, [add, del])] {
            let case = tempfile::tempdir().unwrap();
            let group = Group::create_image(case.path().join("tree"), 32 << 20).unwrap();
            let store = Store::new(group, Limits::default()).unwrap();
            let rows: Vec<_> = keys.iter().map(|k| KvOp::Put(k, &[0; 256])).collect();
            let write = |ops: &[KvOp<'_>]| store.commit_kv_ops(ops, wait).unwrap();
            write(&rows);
            store.flush_delta_overlay().unwrap();
            edits.chunks(batch).for_each(write);
            assert!(store.inner.delta_overlay.claims.claimed() >= 2);
        }
        let group = Group::create_image(dir.path().join("claims.img"), 32 << 20).unwrap();
        let store = Store::new(group, Limits::default()).unwrap();
        store.set_overlay_flush_threshold_bytes(64 << 10).unwrap();
        let inner = &store.inner;
        let overlay = &inner.delta_overlay;
        let state = || overlay.lock_state(inner).unwrap();
        let put = |key: &[u8], value: &[u8]| {
            store.commit_kv_ops(&[KvOp::Put(key, value)], wait).unwrap();
            overlay.claims.claimed()
        };
        let writer = store.wait_flush_writer_permit(wait).unwrap();
        let first = put(b"a", &[1; 52 << 10]);
        while state().flushing.is_none() {
            std::thread::yield_now();
        }
        let second = put(b"b", &[2; 200]) - first;
        assert!(first > 0 && second > 0);
        drop(writer);
        let _pause = overlay.bg_flush.pause_and_wait(inner).unwrap();
        assert_eq!(overlay.claims.claimed(), second);
        let epoch = state().begin_bg_flush().unwrap();
        state().restore_aborted_bg_flush(&epoch).unwrap();
        assert_eq!(*state().claimed_pages.get_mut(), second);
        // Retired overflow pages still belong to the frozen epoch until settlement.
        put(b"a", b"small");
        let before = put(b"b", &[3; 52 << 10]);
        let epoch = state().begin_bg_flush().unwrap();
        let free = overlay.claims.claim_free();
        for (key, value) in super::super::snapshot::OverlayRawIter::from_runs(&epoch.runs) {
            let tx = store.begin_write_for_overlay_flush(wait).unwrap();
            let row = crate::tree::Mutation { key, value };
            tx.commit_overlay_batch(&[row], Some(&epoch.claim)).unwrap();
            if key == b"a" {
                let mut group = inner.lock_group().unwrap();
                inner.reclaim_pages(&mut group).unwrap();
                assert!(store.reserve_pages(1).is_err());
            }
        }
        overlay.claims.release(free);
        assert_eq!(overlay.claims.claimed(), before);
    }

    #[test]
    fn a_frozen_epoch_is_flushed_by_its_owner_alone() {
        let dir = tempfile::tempdir().unwrap();
        let group = Group::create_image(dir.path().join("owner.img"), 32 << 20).unwrap();
        let store = Store::new(group, Limits::default()).unwrap();
        store.put_kv(b"k", b"first").unwrap();
        let epoch = {
            let mut state = store.inner.delta_overlay.lock_state(&store.inner).unwrap();
            let epoch = state.begin_bg_flush().unwrap();
            store.publish_overlay_state(&state);
            epoch
        };
        store.put_kv(b"k", b"second").unwrap();
        // Every put takes a page of the ring.
        let root = store.generation().unwrap();
        let no_room = (0..4096).any(|_| match store.put_kv(b"f", b"f") {
            Ok(()) => store.generation().unwrap() != root,
            Err(crate::Error::Conflict(reason))
                if reason.as_ref() == "background overlay flush holds an epoch" =>
            {
                true
            }
            Err(error) => panic!("unexpected: {error}"),
        });
        assert!(no_room, "no put found the ring full");
        assert!(store.commit_frozen_epoch(&epoch).is_ok());
        let value = store.snapshot().unwrap().get(b"k").unwrap().unwrap();
        assert_eq!(value.as_slice(), b"second");
    }
}
