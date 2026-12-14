#![allow(clippy::disallowed_types)]
use super::*;
use std::{
    io::Read,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
};

const CONFIG: crate::Config = crate::Config {
    buffer_bytes: 4096,
    buffer_count: 2,
};
struct Lease(Arc<AtomicUsize>);
impl Drop for Lease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn reserve_hook(
    live: &Arc<AtomicUsize>,
    charges: Option<Arc<Mutex<Vec<usize>>>>,
) -> Arc<crate::MemoryReserve> {
    let c = live.clone();
    Arc::new(move |bytes| {
        if let Some(ch) = &charges {
            ch.lock().unwrap().push(bytes);
        }
        c.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Lease(c.clone())))
    })
}

#[test]
fn final_frame_visibility_credit_isolation_and_clone_reservation() {
    for mode in 0..3 {
        let (mut w, mut rx) = crate::frame_channel(CONFIG, 8192, None).unwrap();
        let ((rdy, rdy_rx), (go, go_rx)) = (mpsc::channel(), mpsc::channel());
        let p = thread::spawn(move || {
            for _ in 0..2 {
                let c = w.reserve_credit().unwrap();
                w.push(c, Bytes::from_static(&[7; 4096])).unwrap();
            }
            rdy.send(()).unwrap();
            go_rx.recv().unwrap();
            match mode {
                0 => w.finish(Ok(())),
                1 => w.finish(Err(io::Error::other("terminal digest mismatch"))),
                _ => panic!("source panic"),
            }
        });
        rdy_rx.recv().unwrap();
        let f1 = rx.blocking_recv().unwrap().unwrap();
        assert_eq!(f1.len(), 4096);
        drop(f1);
        go.send(()).unwrap();
        let fin = rx.blocking_recv().unwrap();
        if mode == 0 {
            assert_eq!(fin.unwrap().len(), 4096);
            assert!(rx.blocking_recv().is_none());
        } else {
            assert!(fin.is_err());
        }
        assert_eq!(p.join().is_err(), mode == 2);
    }

    // Foreign credit rejection & 1-slot multi-frame progress.
    let ((mut a, _ra), (mut b, _rb)) = (
        crate::frame_channel(CONFIG, 1, None).unwrap(),
        crate::frame_channel(CONFIG, 1, None).unwrap(),
    );
    let c = a.reserve_credit().unwrap();
    assert!(b.push(c, Bytes::from_static(b"x")).is_err() && a.frame_bytes() == 1);

    let (mut w, rx) = crate::frame_channel(
        crate::Config {
            buffer_count: 1,
            ..CONFIG
        },
        3 * 4096,
        None,
    )
    .unwrap();
    let p = thread::spawn(move || {
        for n in 0..3u8 {
            let c = w.reserve_credit().unwrap();
            w.push(c, Bytes::from(vec![n; 4096])).unwrap();
        }
        w.finish(Ok(()));
    });
    let mut data = Vec::new();
    rx.into_reader().read_to_end(&mut data).unwrap();
    p.join().unwrap();
    assert_eq!(data.len(), 3 * 4096);

    // Clone keeps credit/reservation and cancel wakes waiter.
    let (live, charges) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(Mutex::new(Vec::new())),
    );
    let res = reserve_hook(&live, Some(charges.clone()));
    let (mut w, mut rx) = crate::frame_channel(CONFIG, 12288, Some(&res)).unwrap();
    let (rdy, rdy_rx) = mpsc::channel();
    let p = thread::spawn(move || {
        for _ in 0..2 {
            let c = w.reserve_credit().unwrap();
            w.push(c, Bytes::from_static(&[2; 4096])).unwrap();
        }
        rdy.send(()).unwrap();
        w.reserve_credit().is_err()
    });
    rdy_rx.recv().unwrap();
    let one = rx.blocking_recv().unwrap().unwrap();
    let cl = one.slice(1..);
    drop((one, rx));
    assert!(p.join().unwrap() && live.load(Ordering::SeqCst) == 1 && cl[0] == 2);
    drop(cl);
    assert_eq!(
        (
            live.load(Ordering::SeqCst),
            charges.lock().unwrap().as_slice()
        ),
        (0, [2 * 256 + 4096].as_slice())
    );
}

#[test]
fn direct_fill_copy_fallback_and_body_admission_lifetime() {
    let live = Arc::new(AtomicUsize::new(0));
    let res = reserve_hook(&live, None);
    let (mut w, mut rx) = crate::frame_channel(
        crate::Config {
            buffer_count: 1,
            ..CONFIG
        },
        8192,
        Some(&res),
    )
    .unwrap();
    let (addr_tx, addr_rx) = mpsc::channel();
    let p = thread::spawn(move || {
        assert!(
            w.try_fill_frame(8192, &mut |_| panic!("oversized"))
                .is_none()
        );
        let failed = w
            .try_fill_frame(4096, &mut |out| {
                out[0] = 0x99;
                Err(Error::Corruption("short".into()))
            })
            .unwrap();
        assert!(matches!(failed, Err(Error::Corruption(_))));
        w.try_fill_frame(4096, &mut |out| {
            addr_tx.send(out.as_mut_ptr() as usize).unwrap();
            out.fill(0x37);
            Ok(())
        })
        .unwrap()
        .unwrap();
        w.try_fill_frame(4096, &mut |_| panic!("canceled"))
            .unwrap()
            .unwrap_err()
    });
    let bytes = rx.blocking_recv().unwrap().unwrap();
    assert!(bytes.as_ptr() as usize == addr_rx.recv().unwrap() && bytes.iter().all(|&b| b == 0x37));
    drop(rx);
    assert!(matches!(p.join().unwrap(), Error::Io(e) if e.kind() == io::ErrorKind::BrokenPipe));
    assert_eq!(live.load(Ordering::SeqCst), 2);
    drop(bytes);
    assert_eq!(live.load(Ordering::SeqCst), 0);

    // CopyWriter reuses configured payload slots and retains leases until last clone drops.
    let (mut w, mut rx) = crate::frame_channel(CONFIG, 16 * 4096, Some(&res)).unwrap();
    let p = thread::spawn(move || {
        let mut out = contracts::frames::CopyWriter(&mut w);
        for n in 0..16u8 {
            std::io::Write::write_all(&mut out, &[n; 4096]).unwrap();
        }
        w.finish(Ok(()));
    });
    let (mut addrs, mut last) = (std::collections::HashSet::new(), None);
    for n in 0..16u8 {
        let b = rx.blocking_recv().unwrap().unwrap();
        assert!(b.iter().all(|&x| x == n));
        addrs.insert(b.as_ptr() as usize);
        if n == 15 {
            last = Some(b.clone());
        }
    }
    assert!(rx.blocking_recv().is_none());
    drop(rx);
    p.join().unwrap();
    assert!(addrs.len() <= 2 && live.load(Ordering::SeqCst) == 2);
    drop(last);
    assert_eq!(live.load(Ordering::SeqCst), 0);

    // Body admission held until both producer exit & last frame clone; data drops before admission.
    let live = Arc::new(AtomicUsize::new(1));
    let (mut w, rx) = crate::frame_channel(CONFIG, 4096, None).unwrap();
    let comp = w
        .hold_until_last_frame(Box::new(Lease(live.clone())))
        .unwrap();
    let ((go, go_rx), (rdy, rdy_rx)) = (mpsc::channel(), mpsc::channel());
    let p = thread::spawn(move || {
        let _c = comp;
        let c = w.reserve_credit().unwrap();
        w.push(c, Bytes::from_static(&[0; 4096])).unwrap();
        rdy.send(()).unwrap();
        go_rx.recv().unwrap();
        w.finish(Ok(()));
    });
    rdy_rx.recv().unwrap();
    drop(rx);
    assert_eq!(live.load(Ordering::SeqCst), 1);
    go.send(()).unwrap();
    p.join().unwrap();
    assert_eq!(live.load(Ordering::SeqCst), 0);

    struct Data {
        bytes: [u8; 4096],
        live: Arc<AtomicUsize>,
    }
    impl AsRef<[u8]> for Data {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }
    impl Drop for Data {
        fn drop(&mut self) {
            self.live.fetch_sub(1, Ordering::SeqCst);
        }
    }
    struct Adm {
        live: Arc<AtomicUsize>,
        data: Arc<AtomicUsize>,
    }
    impl Drop for Adm {
        fn drop(&mut self) {
            assert_eq!(self.data.load(Ordering::SeqCst), 0);
            self.live.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let (live, data) = (Arc::new(AtomicUsize::new(1)), Arc::new(AtomicUsize::new(1)));
    let (mut w, mut rx) = crate::frame_channel(CONFIG, 4096, None).unwrap();
    let comp = w
        .hold_until_last_frame(Box::new(Adm {
            live: live.clone(),
            data: data.clone(),
        }))
        .unwrap();
    let p = thread::spawn(move || {
        let _c = comp;
        let c = w.reserve_credit().unwrap();
        w.push(
            c,
            Bytes::from_owner(Data {
                bytes: [7; 4096],
                live: data,
            }),
        )
        .unwrap();
        w.finish(Ok(()));
    });
    let b = rx.blocking_recv().unwrap().unwrap();
    let cl = b.slice(1..);
    drop(b);
    assert!(rx.blocking_recv().is_none());
    p.join().unwrap();
    assert_eq!(live.load(Ordering::SeqCst), 1);
    drop(cl);
    assert_eq!(live.load(Ordering::SeqCst), 0);

    for should_panic in [false, true] {
        let live = Arc::new(AtomicUsize::new(1));
        let (mut w, mut rx) = crate::frame_channel(CONFIG, 8192, None).unwrap();
        let comp = w
            .hold_until_last_frame(Box::new(Lease(live.clone())))
            .unwrap();
        let p = thread::spawn(move || {
            let _c = comp;
            for _ in 0..2 {
                let c = w.reserve_credit().unwrap();
                w.push(c, Bytes::from_static(&[9; 4096])).unwrap();
            }
            if should_panic {
                panic!("source failed");
            }
            w.finish(Err(io::Error::other("terminal digest mismatch")));
        });
        let ret = rx.blocking_recv().unwrap().unwrap();
        assert!(rx.blocking_recv().unwrap().is_err());
        assert_eq!(p.join().is_err(), should_panic);
        assert_eq!(live.load(Ordering::SeqCst), 1);
        drop(ret);
        assert_eq!(live.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn lazy_copy_payload_charges_match_estimator_and_enforce_admission_before_allocation() {
    let cfg = crate::Config {
        buffer_bytes: 4096,
        buffer_count: 4,
    };

    // Verify lazy copy-payload charges match the public estimator across length regimes:
    // single truncated buffer, multi-buffer with truncated final buffer, and normal full-pool.
    let cases = [
        (1500u64, 256 + 4096, 1500 + 256 + 4096),
        (4096 + 500, 2 * 256 + 4096, 2 * (4096 + 256) + 4096),
        (16 * 4096, 4 * 256 + 4096, 4 * (4096 + 256) + 4096),
    ];
    for (expected_bytes, expected_credits, expected_payload) in cases {
        assert_eq!(
            cfg.reservation_bytes_for(expected_bytes).unwrap(),
            expected_payload
        );

        let live = Arc::new(AtomicUsize::new(0));
        let charges = Arc::new(Mutex::new(Vec::new()));
        let res = reserve_hook(&live, Some(charges.clone()));
        let (mut w, _rx) = crate::frame_channel(cfg, expected_bytes, Some(&res)).unwrap();
        assert!(w.copy_pool.is_none());
        assert_eq!(charges.lock().unwrap().as_slice(), &[expected_credits]);

        // First copy triggers lazy copy-payload reservation with exact estimator charge.
        let first_len = (expected_bytes as usize).min(4096);
        let c1 = w.reserve_credit().unwrap();
        w.push_copy(c1, &vec![0xAB; first_len]).unwrap();
        assert!(w.copy_pool.is_some());
        assert_eq!(
            charges.lock().unwrap().as_slice(),
            &[expected_credits, expected_payload]
        );

        // Subsequent copy reuses the allocated copy_pool without charging again.
        if expected_bytes > first_len as u64 {
            let second_len = ((expected_bytes as usize) - first_len).min(4096);
            w.try_fill_frame(second_len, &mut |out| {
                out.fill(0xCD);
                Ok(())
            })
            .unwrap()
            .unwrap();
            assert_eq!(
                charges.lock().unwrap().as_slice(),
                &[expected_credits, expected_payload]
            );
        }
    }

    // Admission-before-allocation: denied lazy copy-payload reservation must not allocate copy_pool
    // or invoke the fill closure.
    let expected_bytes = 4096 + 500;
    let expected_credits = 2 * 256 + 4096;
    let expected_payload = cfg.reservation_bytes_for(expected_bytes).unwrap();
    let charges = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let ch = charges.clone();
    let cl = calls.clone();
    let deny_lazy: Arc<crate::MemoryReserve> = Arc::new(move |bytes| {
        ch.lock().unwrap().push(bytes);
        if cl.fetch_add(1, Ordering::SeqCst) == 0 {
            Ok(Box::new(()))
        } else {
            Err(Error::ResourceExhausted("copy pool quota".into()))
        }
    });

    let (mut w, _rx) = crate::frame_channel(cfg, expected_bytes, Some(&deny_lazy)).unwrap();
    let credit = w.reserve_credit().unwrap();
    assert!(matches!(
        w.push_copy(credit, &[1; 500]),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(w.copy_pool.is_none());
    assert_eq!(w.remaining_bytes(), expected_bytes);

    let fill_res = w
        .try_fill_frame(500, &mut |_| {
            panic!("fill closure must not run when admission is denied")
        })
        .unwrap();
    assert!(matches!(fill_res, Err(Error::ResourceExhausted(_))));
    assert!(w.copy_pool.is_none());
    assert_eq!(w.remaining_bytes(), expected_bytes);
    assert_eq!(
        charges.lock().unwrap().as_slice(),
        &[expected_credits, expected_payload, expected_payload]
    );
}

#[test]
fn cancelled_read_returns_reservations_before_releasing_admission() {
    struct Admission(Arc<AtomicUsize>);
    impl Drop for Admission {
        fn drop(&mut self) {
            assert_eq!(self.0.load(Ordering::SeqCst), 0);
        }
    }
    // A drained receiver needs cancellation access only. It must not hold admission.
    let live = Arc::new(AtomicUsize::new(1));
    let (mut writer, mut rx) = crate::frame_channel(CONFIG, 0, None).unwrap();
    let job = writer
        .hold_until_last_frame(Box::new(Lease(live.clone())))
        .unwrap();
    writer.finish(Ok(()));
    drop(job);
    assert_eq!(live.load(Ordering::SeqCst), 0);
    assert!(rx.blocking_recv().is_none());

    for producer_last in [true, false] {
        let live = Arc::new(AtomicUsize::new(0));
        let (mut writer, mut rx) =
            crate::frame_channel(CONFIG, 8192, Some(&reserve_hook(&live, None))).unwrap();
        let job = writer
            .hold_until_last_frame(Box::new(Admission(live.clone())))
            .unwrap();
        let credit = writer.reserve_credit().unwrap();
        writer.push_copy(credit, &[1; 4096]).unwrap();
        let frame = rx.blocking_recv().unwrap().unwrap();
        drop(rx);
        drop(writer);
        if producer_last {
            drop(frame);
            assert_eq!(live.load(Ordering::SeqCst), 1);
            drop(job);
        } else {
            drop(job);
            assert_eq!(live.load(Ordering::SeqCst), 2);
            drop(frame);
        }
        assert_eq!(live.load(Ordering::SeqCst), 0);
    }
}
