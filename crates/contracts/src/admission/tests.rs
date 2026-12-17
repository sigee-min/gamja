use super::*;
use std::sync::Barrier;
use std::time::Duration;

fn assert_drained(pool: &Credits, eff_reqs: usize, eff_bytes: usize) {
    assert!(
        pool.stats()
            .classes
            .iter()
            .all(|r| r.requests == 0 && r.bytes == 0)
    );
    assert_eq!(pool.total_requests.0.load(Ordering::Relaxed), 0);
    assert_eq!(pool.total_bytes.0.load(Ordering::Relaxed), 0);
    assert_eq!(pool.effective_requests.0.load(Ordering::Relaxed), eff_reqs);
    assert_eq!(pool.effective_bytes.0.load(Ordering::Relaxed), eff_bytes);
}

#[test]
fn protocol_floor_and_uncontended_fast_path() {
    let pool = Credits::new(4, 400, 100, [true; 3]).unwrap();
    assert_eq!(
        (
            pool.class_launch_capacity(Class::S3),
            pool.class_launch_capacity(Class::Other)
        ),
        (2, 1)
    );
    let s3 = pool.acquire(Class::S3, 2, 200).unwrap();
    assert!(pool.acquire(Class::S3, 1, 0).is_err());
    let nfs = pool.acquire(Class::Nfs, 1, 100).unwrap();
    let mut block = pool.acquire(Class::Block, 1, 90).unwrap();
    assert!(block.extend_bytes(101).is_err());
    block.extend_bytes(100).unwrap();
    assert_eq!(pool.stats().peak_bytes, 400);
    drop((block, nfs, s3));
    assert_drained(&pool, 3, 300);

    let fast = Credits::new(4, 4096, 1024, [true; 3]).unwrap();
    let dl = Instant::now() + Duration::from_secs(1);
    let mut c1 = fast.acquire(Class::S3, 1, 512).unwrap();
    c1.extend_bytes(1024).unwrap();
    let c2 = fast.acquire_until(Class::S3, 512, dl).unwrap();
    let c3 = fast.reserve_bytes_until(Class::S3, 256, dl).unwrap();
    let row = fast.stats().classes[Class::S3 as usize];
    assert_eq!((row.accepted, row.denied, row.admission_wait_ns), (2, 0, 0));
    drop((c1, c2, c3));
    assert_drained(&fast, 3, 3072);
}

#[test]
fn contended_sync_wait_timeout_and_rapid_wakeups() {
    let pool = Credits::new(1, 1024, 1024, [false; 3]).unwrap();
    let held = pool.acquire(Class::Block, 1, 1024).unwrap();
    assert!(matches!(
        pool.acquire_until(
            Class::Block,
            512,
            Instant::now() + Duration::from_millis(10)
        ),
        Err(Error::ResourceExhausted(_))
    ));
    let t1 = pool.stats().classes[Class::Block as usize];
    assert!(t1.denied == 1 && t1.admission_wait_ns > 0);

    let p2 = pool.clone();
    let w = std::thread::spawn(move || {
        p2.acquire_until(Class::Block, 512, Instant::now() + Duration::from_secs(2))
    });
    while pool.synchronous_waiters.0.load(Ordering::Acquire) == 0 {
        std::thread::yield_now();
    }
    #[allow(clippy::disallowed_methods)]
    std::thread::sleep(Duration::from_millis(5));
    drop(held);
    let granted = w.join().unwrap().unwrap();
    let t2 = pool.stats().classes[Class::Block as usize];
    assert!(t2.accepted == 2 && t2.admission_wait_ns > t1.admission_wait_ns);
    drop(granted);
    assert_eq!(pool.synchronous_waiters.0.load(Ordering::Relaxed), 0);

    let rapid = Credits::new(2, 200, 50, [false; 3]).unwrap();
    let barrier = Barrier::new(6);
    std::thread::scope(|s| {
        for tid in 0..6 {
            let (pool, b) = (&rapid, &barrier);
            s.spawn(move || {
                b.wait();
                let class = Class::ALL[tid % Class::ALL.len()];
                for _ in 0..100 {
                    let c = pool
                        .acquire_until(class, 100, Instant::now() + Duration::from_secs(5))
                        .unwrap();
                    std::thread::yield_now();
                    drop(c);
                }
            });
        }
    });
    let st = rapid.stats();
    assert_eq!(st.classes.iter().map(|r| r.accepted).sum::<u64>(), 600);
    assert_eq!(st.classes.iter().map(|r| r.denied).sum::<u64>(), 0);
    assert_eq!(rapid.synchronous_waiters.0.load(Ordering::Relaxed), 0);
    assert_drained(&rapid, 0, 0);
}

#[test]
fn sync_wait_grant_rollback_and_notify_do_not_self_deadlock() {
    // Exercise `req_dim` rollback on `bytes_dim` saturation while `sync_wait_mutex` is held:
    // previously `try_reserve_inner` called `notify_waiters()` and re-locked `sync_wait_mutex`.
    let pool = Credits::new(2, 100, 50, [false; 3]).unwrap();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let barrier = Barrier::new(2);
    std::thread::scope(|s| {
        s.spawn(|| {
            barrier.wait();
            while !stop.load(Ordering::Relaxed) {
                if let Some(c) = pool.try_reserve_bytes(Class::Block, 60) {
                    std::thread::yield_now();
                    drop(c);
                }
            }
        });
        barrier.wait();
        for _ in 0..500 {
            let granted = {
                let guard = pool.sync_wait_mutex.lock();
                let _waiter = WaiterGuard::enter(&pool.synchronous_waiters.0);
                pool.grant_holding_sync_lock(Class::S3, 1, 50, &guard)
                    .then(|| pool.lease(Class::S3, 1, 50))
            };
            drop(granted);
            std::thread::yield_now();
        }
        stop.store(true, Ordering::Relaxed);
    });
    assert_eq!(pool.synchronous_waiters.0.load(Ordering::Relaxed), 0);
    assert_drained(&pool, 0, 0);

    // Also exercise `notify_waiters_holding_sync_lock` directly while holding `sync_wait_mutex`.
    let guard = pool.sync_wait_mutex.lock();
    let _waiter = WaiterGuard::enter(&pool.synchronous_waiters.0);
    pool.notify_waiters_holding_sync_lock(&guard);
    drop(_waiter);
    drop(guard);
}

#[test]
fn multithreaded_contention_and_protected_floor_invariants() {
    let pool = Credits::new(6, 600, 100, [true; 3]).unwrap();
    let b1 = Barrier::new(8);
    std::thread::scope(|s| {
        for tid in 0..8 {
            let (pool, b) = (&pool, &b1);
            s.spawn(move || {
                b.wait();
                let class = Class::ALL[tid % Class::ALL.len()];
                for step in 0..600 {
                    let bytes = 40 + (step % 4) * 30;
                    if let Ok(mut c) = pool.acquire(class, 1, bytes) {
                        if step % 3 == 0 {
                            let _ = c.extend_bytes(bytes + 50);
                        }
                        let st = pool.stats();
                        assert!(st.peak_requests <= 6 && st.peak_bytes <= 600);
                    }
                    if step % 5 == 0
                        && let Some((n, extra)) = pool.reserve_available(class, 2, 50)
                    {
                        assert!((1..=2).contains(&n));
                        drop(extra);
                    }
                    if step % 7 == 0 {
                        drop(pool.try_reserve_bytes(class, 25));
                    }
                }
            });
        }
    });
    assert_drained(&pool, 3, 300);

    let storm = Credits::new(4, 400, 100, [true; 3]).unwrap();
    let b2 = Barrier::new(6);
    std::thread::scope(|s| {
        for tid in 0..6 {
            let (pool, b) = (&storm, &b2);
            s.spawn(move || {
                b.wait();
                if tid < 3 {
                    for _ in 0..800 {
                        let mut c = pool.acquire(FOREGROUND[tid], 1, 60).unwrap();
                        c.extend_bytes(100).unwrap();
                    }
                } else {
                    let cls = [Class::Background, Class::Control, Class::Other][tid - 3];
                    for _ in 0..800 {
                        drop(pool.acquire(cls, 1, 100));
                    }
                }
            });
        }
    });
    let st = storm.stats();
    for fg in FOREGROUND {
        let r = st.classes[fg as usize];
        assert_eq!((r.denied, r.accepted, r.requests, r.bytes), (0, 800, 0, 0));
    }
    assert!(st.peak_requests <= 4 && st.peak_bytes <= 400);
    assert_drained(&storm, 3, 300);
}

#[cfg(feature = "async-admission")]
#[test]
fn drop_skips_watch_notify_when_no_async_waiter_exists() {
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    let pool = Credits::new(2, 1024, 512, [false; 3]).unwrap();
    let rx = pool.released.subscribe();
    assert!(!rx.has_changed().unwrap());
    drop(pool.acquire(Class::S3, 1, 256).unwrap());
    assert_eq!(pool.async_waiters.0.load(Ordering::Relaxed), 0);
    assert!(!rx.has_changed().unwrap());

    let mut cx = Context::from_waker(Waker::noop());
    let fut = pin!(pool.acquire_async(
        Class::S3,
        256,
        tokio::time::Instant::now() + Duration::from_secs(1)
    ));
    let Poll::Ready(Ok(ac)) = fut.poll(&mut cx) else {
        panic!("expected ready")
    };
    assert_eq!(
        pool.stats().classes[Class::S3 as usize].admission_wait_ns,
        0
    );
    drop(ac);
    assert!(!rx.has_changed().unwrap());

    let held = pool.acquire(Class::S3, 2, 1024).unwrap();
    let exp = pin!(pool.reserve_bytes_async(
        Class::S3,
        128,
        tokio::time::Instant::now() - Duration::from_millis(1)
    ));
    assert!(matches!(
        exp.poll(&mut cx),
        Poll::Ready(Err(Error::ResourceExhausted(_)))
    ));
    assert_eq!(
        (
            pool.async_waiters.0.load(Ordering::Relaxed),
            pool.stats().classes[Class::S3 as usize].denied
        ),
        (0, 1)
    );
    drop(held);
    assert!(!rx.has_changed().unwrap());
}

#[test]
fn control_class_bypasses_other_saturation_and_accounts_accepted() {
    let pool = Credits::new(2, 256, 64, [false; 3]).unwrap();
    let other1 = pool.acquire(Class::Other, 1, 128).unwrap();
    let other2 = pool.acquire(Class::Other, 1, 128).unwrap();
    assert!(pool.acquire(Class::Other, 1, 1).is_err());

    let ctrl = pool.acquire(Class::Control, 1, 1024).unwrap();
    let stats_held = pool.stats();
    assert_eq!(stats_held.classes[Class::Control as usize].accepted, 1);
    assert_eq!(stats_held.classes[Class::Control as usize].requests, 1);
    assert_eq!(stats_held.classes[Class::Control as usize].bytes, 1024);
    drop(ctrl);
    drop((other1, other2));
    assert_drained(&pool, 0, 0);
}
