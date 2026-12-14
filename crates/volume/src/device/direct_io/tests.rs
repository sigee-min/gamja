#![forbid(unsafe_code)]

use super::{aligned::is_aligned_ptr, *};
use crate::{
    Error, Limits, PAGE_BYTES, Result, Store,
    device::{Group, IoFile},
};
use std::io;

#[test]
fn aligned_types_and_pool_enforce_4kib_alignment_reuse_and_lease_accounting() -> Result<()> {
    let page = AlignedPage::zeroed();
    let pair = AlignedPair::from_pair(&[0x5A; PAGE_BYTES]);
    assert!(
        is_aligned_ptr(page.as_ptr())
            && page.len() == PAGE_BYTES
            && is_aligned_ptr(pair.as_ptr())
            && pair.len() == 2 * PAGE_BYTES
    );
    assert_eq!(
        pair.split_pages(),
        (&[0x5A; PAGE_BYTES], &[0x5A; PAGE_BYTES])
    );
    assert!(
        matches!(
            AlignedBuf::new_zeroed(0, None),
            Err(Error::InvalidArgument(_))
        ) && matches!(
            AlignedBuf::new_zeroed(512, None),
            Err(Error::InvalidArgument(_))
        )
    );

    let dir = tempfile::tempdir()?;
    let store = Store::new(
        Group::create_image(dir.path().join("lease.img"), 16 << 20)?,
        Limits {
            cache_bytes: 0,
            ..Limits::default()
        },
    )?;
    let baseline = store.budget_stats().used_bytes;
    let small_lease = store.reserve_memory(PAGE_BYTES)?;
    assert!(
        matches!(
            AlignedBuf::new_zeroed(2 * PAGE_BYTES, Some(small_lease)),
            Err(Error::InvalidArgument(_))
        ) && store.budget_stats().used_bytes == baseline
    );

    let mut buf = AlignedBuf::new_leased(&store, 4 * PAGE_BYTES)?;
    assert!(
        is_aligned_ptr(buf.as_ptr())
            && buf.len() == 4 * PAGE_BYTES
            && store.budget_stats().used_bytes == baseline + 4 * PAGE_BYTES
    );
    buf.set_len(2 * PAGE_BYTES)?;
    assert!(
        matches!(buf.set_len(123), Err(Error::InvalidArgument(_)))
            && matches!(buf.set_len(5 * PAGE_BYTES), Err(Error::InvalidArgument(_)))
    );
    drop(buf);
    assert_eq!(store.budget_stats().used_bytes, baseline);

    let pool = AlignedPool::new(2, 8 * PAGE_BYTES);
    assert_eq!(pool.cached_bytes(), 0);
    let mut b1 = pool.checkout(&store, 3 * PAGE_BYTES)?;
    let ptr1 = b1.as_ptr();
    b1.fill(0xAA);
    pool.checkin(b1);
    assert_eq!(pool.cached_bytes(), 3 * PAGE_BYTES);
    let b2 = pool.checkout(&store, PAGE_BYTES)?;
    assert_eq!(
        (b2.as_ptr(), b2.len(), b2.capacity()),
        (ptr1, PAGE_BYTES, 3 * PAGE_BYTES)
    );
    pool.checkin(b2);
    pool.checkin(pool.checkout(&store, 12 * PAGE_BYTES)?);
    assert_eq!(pool.cached_bytes(), 3 * PAGE_BYTES);
    pool.clear();
    assert_eq!(
        (pool.cached_bytes(), store.budget_stats().used_bytes),
        (0, baseline)
    );
    Ok(())
}

#[test]
fn direct_io_submit_batch_linked_ordering_validation_and_aligned_tear_rmw() -> Result<()> {
    verify_io_backend()?;
    let dir = tempfile::tempdir()?;
    let (path_a, path_b) = (dir.path().join("a.bin"), dir.path().join("b.bin"));
    let (fa, fb) = (
        open_device_file(&path_a, DirectOpenFlags::create_new())?,
        open_device_file(&path_b, DirectOpenFlags::create_new())?,
    );
    fa.set_len(8 * PAGE_BYTES as u64)?;
    fb.set_len(8 * PAGE_BYTES as u64)?;
    let (file_a, file_b) = (IoFile::new(fa), IoFile::new(fb));

    let (page_a, pair_b) = (
        AlignedPage::from_array([0x11; PAGE_BYTES]),
        AlignedPair::from_pair(&[0x22; PAGE_BYTES]),
    );
    let mut ops = [
        DirectOp::Write {
            file: &file_a,
            offset: 0,
            buf: page_a.as_slice(),
            link: true,
        },
        DirectOp::Fsync {
            file: &file_a,
            datasync: true,
            link: true,
        },
        DirectOp::Write {
            file: &file_b,
            offset: PAGE_BYTES as u64,
            buf: pair_b.as_slice(),
            link: true,
        },
        DirectOp::Fsync {
            file: &file_b,
            datasync: true,
            link: false,
        },
    ];
    let results = submit_batch(&mut ops)?;
    assert_eq!(results.len(), 4);
    results.check_exact(0, PAGE_BYTES)?;
    results.result(1)?;
    results.check_exact(2, 2 * PAGE_BYTES)?;
    results.result(3)?;

    let (mut read_a, mut read_b) = (AlignedPage::zeroed(), AlignedPair::zeroed());
    let read_res = submit_batch(&mut [
        DirectOp::Read {
            file: &file_a,
            offset: 0,
            buf: read_a.as_mut_slice(),
            link: false,
        },
        DirectOp::Read {
            file: &file_b,
            offset: PAGE_BYTES as u64,
            buf: read_b.as_mut_slice(),
            link: false,
        },
    ])?;
    read_res.check_exact(0, PAGE_BYTES)?;
    read_res.check_exact(1, 2 * PAGE_BYTES)?;
    assert!(read_a.as_slice() == page_a.as_slice() && read_b.as_slice() == pair_b.as_slice());

    tear_write(&file_a, 0, &[0xEE; 777])?;
    let mut after_tear = AlignedPage::zeroed();
    file_a.read_exact_at(after_tear.as_mut_slice(), 0)?;
    assert!(after_tear[..777] == [0xEE; 777] && after_tear[777..] == [0x11; PAGE_BYTES - 777]);

    file_a.write_all_at(b"hello-direct", PAGE_BYTES as u64 + 13)?;
    let mut unaligned = [0u8; 12];
    file_a.read_exact_at(&mut unaligned, PAGE_BYTES as u64 + 13)?;
    assert_eq!(&unaligned, b"hello-direct");

    for (offset, buf) in [(512, page_a.as_slice()), (0, &page_a.as_slice()[..512])] {
        assert_eq!(
            submit_batch(&mut [DirectOp::Write {
                file: &file_a,
                offset,
                buf,
                link: false
            }])
            .err()
            .map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }

    let (ro_file, marker) = (
        IoFile::new(open_device_file(&path_a, DirectOpenFlags::read_only())?),
        AlignedPage::from_array([0xDD; PAGE_BYTES]),
    );
    let fail_res = submit_batch(&mut [
        DirectOp::Write {
            file: &ro_file,
            offset: 0,
            buf: marker.as_slice(),
            link: true,
        },
        DirectOp::Write {
            file: &file_b,
            offset: 0,
            buf: marker.as_slice(),
            link: false,
        },
    ])?;
    assert!(fail_res.result(0).is_err() && fail_res.result(1).is_err());
    let mut check_b = AlignedPage::zeroed();
    file_b.read_exact_at(check_b.as_mut_slice(), 0)?;
    assert!(
        check_b.as_slice() == [0; PAGE_BYTES]
            && fast_sync_enabled()
                == std::env::var_os("GAMJA_TEST_FAST_SYNC").is_some_and(|v| v == "1")
    );

    #[cfg(not(target_os = "linux"))]
    {
        let mut pages: Vec<AlignedPage> = (0..4)
            .map(|i| {
                let mut p = AlignedPage::zeroed();
                p.as_mut_slice().fill((i + 0x30) as u8);
                p
            })
            .collect();
        let mut wops: Vec<_> = pages
            .iter()
            .enumerate()
            .map(|(i, p)| DirectOp::Write {
                file: &file_b,
                offset: (i * PAGE_BYTES) as u64,
                buf: p.as_slice(),
                link: false,
            })
            .collect();
        let wr = submit_batch(&mut wops)?;
        for i in 0..4 {
            wr.check_exact(i, PAGE_BYTES)?;
        }
        let (mut o2, mut o0, mut o3, mut o1) = (
            AlignedPage::zeroed(),
            AlignedPage::zeroed(),
            AlignedPage::zeroed(),
            AlignedPage::zeroed(),
        );
        let before = platform::fallback_batch_read_ops();
        let rr = submit_batch(&mut [
            DirectOp::Read {
                file: &file_b,
                offset: 2 * PAGE_BYTES as u64,
                buf: o2.as_mut_slice(),
                link: false,
            },
            DirectOp::Read {
                file: &file_b,
                offset: 0,
                buf: o0.as_mut_slice(),
                link: false,
            },
            DirectOp::Read {
                file: &file_b,
                offset: 3 * PAGE_BYTES as u64,
                buf: o3.as_mut_slice(),
                link: false,
            },
            DirectOp::Read {
                file: &file_b,
                offset: PAGE_BYTES as u64,
                buf: o1.as_mut_slice(),
                link: false,
            },
        ])?;
        for i in 0..4 {
            rr.check_exact(i, PAGE_BYTES)?;
        }
        assert_eq!(platform::fallback_batch_read_ops() - before, 1);
        for (out, src) in [&o0, &o1, &o2, &o3].into_iter().zip(pages.iter_mut()) {
            assert_eq!(out.as_slice(), src.as_slice());
        }
    }
    Ok(())
}

pub(super) mod ring_wait_tests {
    use super::super::ring_wait::{
        FailStopPolicy, FailStopReason, InFlightGuard, ReapedCqe, RingWaitDriver,
        is_transient_wait_error, wait_and_reap,
    };
    use crate::PAGE_BYTES;
    use rustix::io::Errno;
    use std::{
        cell::RefCell,
        collections::VecDeque,
        io,
        panic::{AssertUnwindSafe, catch_unwind},
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };

    fn armed_guard<P: FailStopPolicy>(count: usize, fail_stop: &P) -> InFlightGuard<'_, P> {
        let mut guard = InFlightGuard::new(fail_stop);
        for _ in 0..count {
            guard.record_accepted();
        }
        guard
    }

    pub(in crate::device::direct_io) fn cancel_after_wait_error(
        codes: &[i32],
        index: usize,
        error: Errno,
    ) -> io::Result<super::BatchResults> {
        let mut ready: Vec<_> = codes
            .iter()
            .enumerate()
            .map(|(idx, &result)| ReapedCqe {
                user_data: idx as u64,
                result,
            })
            .collect();
        let mut cancelled = ready.split_off(index);
        cancelled.reverse();
        let mut driver = MockRingDriver::new(
            vec![WaitStep::Err(error.into(), ready)],
            Some(CancelAction::Ok(cancelled)),
        );
        let fail_stop = RecordingFailStop::new(Arc::new(AtomicBool::new(false)));
        let results = wait_and_reap(&mut driver, armed_guard(codes.len(), &fail_stop))?;
        assert_eq!(driver.cancel_calls, 1);
        assert!(fail_stop.events().is_empty());
        Ok(results)
    }

    enum WaitStep {
        Ok(Vec<ReapedCqe>),
        Err(io::Error, Vec<ReapedCqe>),
        Panic(&'static str),
    }

    enum CancelAction {
        Ok(Vec<ReapedCqe>),
        Err(io::Error, Vec<ReapedCqe>),
        Panic(&'static str),
    }

    struct MockRingDriver {
        steps: VecDeque<WaitStep>,
        ready_cqes: Vec<ReapedCqe>,
        cancel_action: Option<CancelAction>,
        cancel_calls: usize,
        wait_wants: Vec<usize>,
    }

    impl MockRingDriver {
        fn new(steps: Vec<WaitStep>, cancel_action: Option<CancelAction>) -> Self {
            Self {
                steps: steps.into(),
                ready_cqes: Vec::new(),
                cancel_action,
                cancel_calls: 0,
                wait_wants: Vec::new(),
            }
        }
    }

    impl RingWaitDriver for MockRingDriver {
        fn submit_and_wait(&mut self, want: usize) -> io::Result<usize> {
            self.wait_wants.push(want);
            match self.steps.pop_front() {
                Some(WaitStep::Ok(cqes)) => {
                    let n = cqes.len();
                    self.ready_cqes.extend(cqes);
                    Ok(n)
                }
                Some(WaitStep::Err(err, cqes)) => {
                    self.ready_cqes.extend(cqes);
                    Err(err)
                }
                Some(WaitStep::Panic(msg)) => panic!("{msg}"),
                None => panic!("MockRingDriver ran out of scripted wait steps"),
            }
        }

        fn drain_cqes(&mut self, mut on_cqe: impl FnMut(ReapedCqe)) {
            for cqe in self.ready_cqes.drain(..) {
                on_cqe(cqe);
            }
        }

        fn cancel_inflight(&mut self) -> io::Result<()> {
            self.cancel_calls += 1;
            match self.cancel_action.take() {
                Some(CancelAction::Ok(cqes)) => {
                    self.ready_cqes.extend(cqes);
                    Ok(())
                }
                Some(CancelAction::Err(err, cqes)) => {
                    self.ready_cqes.extend(cqes);
                    Err(err)
                }
                Some(CancelAction::Panic(msg)) => panic!("{msg}"),
                None => Err(io::Error::from_raw_os_error(Errno::NOSYS.raw_os_error())),
            }
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum RecordedReason {
        PermanentWaitError(Option<i32>),
        UnexpectedUnwind,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct FailStopEvent {
        count: usize,
        unreaped: usize,
        reason: RecordedReason,
        buffer_alive_at_fail_stop: bool,
    }

    struct RecordingFailStop {
        buffer_dropped: Arc<AtomicBool>,
        events: RefCell<Vec<FailStopEvent>>,
    }

    impl RecordingFailStop {
        fn new(buffer_dropped: Arc<AtomicBool>) -> Self {
            Self {
                buffer_dropped,
                events: RefCell::new(Vec::new()),
            }
        }

        fn events(&self) -> Vec<FailStopEvent> {
            self.events
                .borrow()
                .iter()
                .map(|e| FailStopEvent {
                    count: e.count,
                    unreaped: e.unreaped,
                    reason: match e.reason {
                        RecordedReason::PermanentWaitError(code) => {
                            RecordedReason::PermanentWaitError(code)
                        }
                        RecordedReason::UnexpectedUnwind => RecordedReason::UnexpectedUnwind,
                    },
                    buffer_alive_at_fail_stop: e.buffer_alive_at_fail_stop,
                })
                .collect()
        }
    }

    impl FailStopPolicy for RecordingFailStop {
        fn fail_stop(&self, count: usize, unreaped: usize, reason: FailStopReason<'_>) {
            let recorded_reason = match reason {
                FailStopReason::PermanentWaitError(err) => {
                    RecordedReason::PermanentWaitError(err.raw_os_error())
                }
                FailStopReason::UnexpectedUnwind => RecordedReason::UnexpectedUnwind,
            };
            self.events.borrow_mut().push(FailStopEvent {
                count,
                unreaped,
                reason: recorded_reason,
                buffer_alive_at_fail_stop: !self.buffer_dropped.load(Ordering::SeqCst),
            });
        }
    }

    struct BorrowedBufferGuard {
        dropped: Arc<AtomicBool>,
    }

    impl Drop for BorrowedBufferGuard {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn permanent_wait_error_with_unreaped_sqes_triggers_fail_stop_while_buffers_alive() {
        let buffer_dropped = Arc::new(AtomicBool::new(false));
        let fail_stop = RecordingFailStop::new(Arc::clone(&buffer_dropped));
        let mut driver = MockRingDriver::new(
            vec![WaitStep::Err(
                io::Error::from_raw_os_error(Errno::BADF.raw_os_error()),
                vec![ReapedCqe {
                    user_data: 0,
                    result: PAGE_BYTES as i32,
                }],
            )],
            Some(CancelAction::Err(
                io::Error::from_raw_os_error(Errno::BADF.raw_os_error()),
                Vec::new(),
            )),
        );

        let result = {
            let _borrowed_buf = BorrowedBufferGuard {
                dropped: Arc::clone(&buffer_dropped),
            };
            wait_and_reap(&mut driver, armed_guard(3, &fail_stop))
        };

        assert!(result.is_err());
        assert_eq!(driver.cancel_calls, 1);
        assert!(buffer_dropped.load(Ordering::SeqCst));
        assert_eq!(
            fail_stop.events(),
            vec![FailStopEvent {
                count: 3,
                unreaped: 2,
                reason: RecordedReason::PermanentWaitError(Some(Errno::BADF.raw_os_error())),
                buffer_alive_at_fail_stop: true,
            }]
        );
    }

    #[test]
    fn permanent_wait_error_recovered_when_sync_cancel_reaps_remaining_sqes() -> io::Result<()> {
        let buffer_dropped = Arc::new(AtomicBool::new(false));
        let fail_stop = RecordingFailStop::new(Arc::clone(&buffer_dropped));
        let canceled = -Errno::CANCELED.raw_os_error();
        let mut driver = MockRingDriver::new(
            vec![WaitStep::Err(
                io::Error::from_raw_os_error(Errno::IO.raw_os_error()),
                vec![ReapedCqe {
                    user_data: 0,
                    result: PAGE_BYTES as i32,
                }],
            )],
            Some(CancelAction::Ok(vec![
                ReapedCqe {
                    user_data: 2,
                    result: canceled,
                },
                ReapedCqe {
                    user_data: 1,
                    result: -Errno::NOSPC.raw_os_error(),
                },
            ])),
        );

        let res = wait_and_reap(&mut driver, armed_guard(3, &fail_stop))?;
        assert_eq!(driver.cancel_calls, 1);
        assert!(fail_stop.events().is_empty());
        assert_eq!(res.len(), 3);
        assert_eq!(
            res.wait_error.as_ref().and_then(io::Error::raw_os_error),
            Some(Errno::IO.raw_os_error())
        );
        res.check_exact(0, PAGE_BYTES)?;
        assert_eq!(
            res.result(1).err().and_then(|e| e.raw_os_error()),
            Some(Errno::NOSPC.raw_os_error())
        );
        assert_eq!(
            res.result(2).err().and_then(|e| e.raw_os_error()),
            Some(Errno::CANCELED.raw_os_error())
        );
        Ok(())
    }

    #[test]
    fn permanent_wait_error_after_all_cqes_already_completed_returns_without_cancel_or_fail_stop()
    -> io::Result<()> {
        let buffer_dropped = Arc::new(AtomicBool::new(false));
        let fail_stop = RecordingFailStop::new(Arc::clone(&buffer_dropped));
        let mut driver = MockRingDriver::new(
            vec![WaitStep::Err(
                io::Error::from_raw_os_error(Errno::FAULT.raw_os_error()),
                vec![
                    ReapedCqe {
                        user_data: 0,
                        result: PAGE_BYTES as i32,
                    },
                    ReapedCqe {
                        user_data: 1,
                        result: 0,
                    },
                ],
            )],
            None,
        );

        let res = wait_and_reap(&mut driver, armed_guard(2, &fail_stop))?;
        assert_eq!(driver.cancel_calls, 0);
        assert!(fail_stop.events().is_empty());
        assert_eq!(
            res.wait_error.as_ref().and_then(io::Error::raw_os_error),
            Some(Errno::FAULT.raw_os_error())
        );
        res.check_exact(0, PAGE_BYTES)?;
        assert_eq!(res.result(1)?, 0);
        Ok(())
    }

    #[test]
    fn transient_wait_errors_retry_drain_and_ignore_stray_or_duplicate_cqes() -> io::Result<()> {
        assert!(is_transient_wait_error(&io::Error::from_raw_os_error(
            Errno::INTR.raw_os_error()
        )));
        assert!(is_transient_wait_error(&io::Error::from_raw_os_error(
            Errno::BUSY.raw_os_error()
        )));
        assert!(is_transient_wait_error(&io::Error::from_raw_os_error(
            Errno::AGAIN.raw_os_error()
        )));
        assert!(!is_transient_wait_error(&io::Error::from_raw_os_error(
            Errno::BADF.raw_os_error()
        )));

        let buffer_dropped = Arc::new(AtomicBool::new(false));
        let fail_stop = RecordingFailStop::new(Arc::clone(&buffer_dropped));
        let mut driver = MockRingDriver::new(
            vec![
                WaitStep::Err(
                    io::Error::from_raw_os_error(Errno::INTR.raw_os_error()),
                    vec![ReapedCqe {
                        user_data: u64::MAX,
                        result: 0,
                    }],
                ),
                WaitStep::Err(
                    io::Error::from_raw_os_error(Errno::BUSY.raw_os_error()),
                    vec![ReapedCqe {
                        user_data: 0,
                        result: PAGE_BYTES as i32,
                    }],
                ),
                WaitStep::Err(
                    io::Error::from_raw_os_error(Errno::AGAIN.raw_os_error()),
                    vec![
                        // Duplicate of op 0 must not advance reaped count.
                        ReapedCqe {
                            user_data: 0,
                            result: -1,
                        },
                        ReapedCqe {
                            user_data: 1,
                            result: 2 * PAGE_BYTES as i32,
                        },
                    ],
                ),
                WaitStep::Err(io::Error::from(io::ErrorKind::WouldBlock), Vec::new()),
                WaitStep::Ok(vec![ReapedCqe {
                    user_data: 2,
                    result: 0,
                }]),
            ],
            None,
        );

        let res = wait_and_reap(&mut driver, armed_guard(3, &fail_stop))?;
        assert_eq!(driver.cancel_calls, 0);
        assert!(fail_stop.events().is_empty());
        assert_eq!(driver.wait_wants, vec![3, 3, 2, 1, 1]);
        res.check_exact(0, PAGE_BYTES)?;
        res.check_exact(1, 2 * PAGE_BYTES)?;
        assert_eq!(res.result(2)?, 0);
        Ok(())
    }

    #[test]
    fn normal_completion_out_of_order_and_linked_cancel_chain() -> io::Result<()> {
        let buffer_dropped = Arc::new(AtomicBool::new(false));
        let fail_stop = RecordingFailStop::new(Arc::clone(&buffer_dropped));

        // Empty batch returns immediately.
        let mut empty_driver = MockRingDriver::new(Vec::new(), None);
        let empty = wait_and_reap(&mut empty_driver, armed_guard(0, &fail_stop))?;
        assert_eq!(empty.len(), 0);
        assert!(empty_driver.wait_wants.is_empty());

        // Out-of-order normal batch across 2 waits.
        let mut normal_driver = MockRingDriver::new(
            vec![
                WaitStep::Ok(vec![
                    ReapedCqe {
                        user_data: 2,
                        result: PAGE_BYTES as i32,
                    },
                    ReapedCqe {
                        user_data: 0,
                        result: 2 * PAGE_BYTES as i32,
                    },
                ]),
                WaitStep::Ok(vec![
                    ReapedCqe {
                        user_data: 3,
                        result: 0,
                    },
                    ReapedCqe {
                        user_data: 1,
                        result: 0,
                    },
                ]),
            ],
            None,
        );
        let res = wait_and_reap(&mut normal_driver, armed_guard(4, &fail_stop))?;
        res.check_exact(0, 2 * PAGE_BYTES)?;
        assert_eq!(res.result(1)?, 0);
        res.check_exact(2, PAGE_BYTES)?;
        assert_eq!(res.result(3)?, 0);

        // Linked op failure chain (IOSQE_IO_LINK): op 0 fails with EIO, linked op 1 gets ECANCELED.
        let mut linked_driver = MockRingDriver::new(
            vec![
                WaitStep::Ok(vec![ReapedCqe {
                    user_data: 0,
                    result: -Errno::IO.raw_os_error(),
                }]),
                WaitStep::Err(
                    io::Error::from_raw_os_error(Errno::INTR.raw_os_error()),
                    Vec::new(),
                ),
                WaitStep::Ok(vec![ReapedCqe {
                    user_data: 1,
                    result: -Errno::CANCELED.raw_os_error(),
                }]),
            ],
            None,
        );
        let linked = wait_and_reap(&mut linked_driver, armed_guard(2, &fail_stop))?;
        assert_eq!(
            linked.result(0).err().and_then(|e| e.raw_os_error()),
            Some(Errno::IO.raw_os_error())
        );
        assert_eq!(
            linked.result(1).err().and_then(|e| e.raw_os_error()),
            Some(Errno::CANCELED.raw_os_error())
        );
        assert!(fail_stop.events().is_empty());
        Ok(())
    }

    #[test]
    fn unexpected_panic_while_inflight_invokes_fail_stop_before_borrowed_buffers_drop() {
        // Case 1: panic inside submit_and_wait while 2 of 3 SQEs are unreaped.
        let buffer_dropped = Arc::new(AtomicBool::new(false));
        let fail_stop = RecordingFailStop::new(Arc::clone(&buffer_dropped));
        let mut driver = MockRingDriver::new(
            vec![
                WaitStep::Ok(vec![ReapedCqe {
                    user_data: 0,
                    result: PAGE_BYTES as i32,
                }]),
                WaitStep::Panic("injected wait panic"),
            ],
            None,
        );

        let panicked = {
            let _borrowed_buf = BorrowedBufferGuard {
                dropped: Arc::clone(&buffer_dropped),
            };
            catch_unwind(AssertUnwindSafe(|| {
                let _ = wait_and_reap(&mut driver, armed_guard(3, &fail_stop));
            }))
            .is_err()
        };

        assert!(panicked);
        assert!(buffer_dropped.load(Ordering::SeqCst));
        assert_eq!(
            fail_stop.events(),
            vec![FailStopEvent {
                count: 3,
                unreaped: 2,
                reason: RecordedReason::UnexpectedUnwind,
                buffer_alive_at_fail_stop: true,
            }]
        );

        // Case 2: panic inside cancel_inflight while 1 of 2 SQEs is unreaped.
        let cancel_buf_dropped = Arc::new(AtomicBool::new(false));
        let cancel_fail_stop = RecordingFailStop::new(Arc::clone(&cancel_buf_dropped));
        let mut cancel_driver = MockRingDriver::new(
            vec![WaitStep::Err(
                io::Error::from_raw_os_error(Errno::IO.raw_os_error()),
                vec![ReapedCqe {
                    user_data: 0,
                    result: PAGE_BYTES as i32,
                }],
            )],
            Some(CancelAction::Panic("injected cancel panic")),
        );

        let cancel_panicked = {
            let _borrowed_buf = BorrowedBufferGuard {
                dropped: Arc::clone(&cancel_buf_dropped),
            };
            catch_unwind(AssertUnwindSafe(|| {
                let _ = wait_and_reap(&mut cancel_driver, armed_guard(2, &cancel_fail_stop));
            }))
            .is_err()
        };

        assert!(cancel_panicked);
        assert!(cancel_buf_dropped.load(Ordering::SeqCst));
        assert_eq!(
            cancel_fail_stop.events(),
            vec![FailStopEvent {
                count: 2,
                unreaped: 1,
                reason: RecordedReason::UnexpectedUnwind,
                buffer_alive_at_fail_stop: true,
            }]
        );
    }

    #[test]
    fn unwind_during_enqueue_after_accepting_sqes_invokes_fail_stop_before_buffers_drop() {
        struct MockSqPublisher {
            published: Arc<AtomicUsize>,
            pending: usize,
        }

        impl Drop for MockSqPublisher {
            fn drop(&mut self) {
                self.published.fetch_add(self.pending, Ordering::SeqCst);
            }
        }

        // Case 1: unwind before any entry is accepted -> guard stays unarmed, no fail-stop.
        let pre_buf_dropped = Arc::new(AtomicBool::new(false));
        let pre_fail_stop = RecordingFailStop::new(Arc::clone(&pre_buf_dropped));
        let pre_panicked = {
            let _borrowed_buf = BorrowedBufferGuard {
                dropped: Arc::clone(&pre_buf_dropped),
            };
            catch_unwind(AssertUnwindSafe(|| {
                let _guard = InFlightGuard::new(&pre_fail_stop);
                panic!("unwind before first sq.push");
            }))
            .is_err()
        };
        assert!(pre_panicked);
        assert!(pre_fail_stop.events().is_empty());

        // Case 2: unwind after 2 SQEs are accepted into the SQ (before wait_and_reap starts)
        // -> guard fires fail-stop before borrowed buffers can drop.
        let buf_dropped = Arc::new(AtomicBool::new(false));
        let fail_stop = RecordingFailStop::new(Arc::clone(&buf_dropped));
        let published = Arc::new(AtomicUsize::new(0));

        let enqueue_panicked = {
            let _borrowed_buf = BorrowedBufferGuard {
                dropped: Arc::clone(&buf_dropped),
            };
            catch_unwind(AssertUnwindSafe(|| {
                let mut guard = InFlightGuard::new(&fail_stop);
                {
                    let mut sq = MockSqPublisher {
                        published: Arc::clone(&published),
                        pending: 0,
                    };
                    for idx in 0..3 {
                        if idx == 2 {
                            panic!("injected enqueue panic after 2 accepted SQEs");
                        }
                        sq.pending += 1;
                        guard.record_accepted();
                    }
                }
                let mut driver = MockRingDriver::new(Vec::new(), None);
                let _ = wait_and_reap(&mut driver, guard);
            }))
            .is_err()
        };

        assert!(enqueue_panicked);
        assert_eq!(published.load(Ordering::SeqCst), 2);
        assert!(buf_dropped.load(Ordering::SeqCst));
        assert_eq!(
            fail_stop.events(),
            vec![FailStopEvent {
                count: 2,
                unreaped: 2,
                reason: RecordedReason::UnexpectedUnwind,
                buffer_alive_at_fail_stop: true,
            }]
        );
    }
}

#[test]
fn durable_chain_stops_before_proof_or_wrap_on_short_or_failed_write() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = IoFile::new(open_device_file(
        &dir.path().join("chain"),
        DirectOpenFlags::create_new(),
    )?);
    let page = AlignedPage::zeroed();
    let mut ops = [0, 1, 2].map(|i| DurableWrite {
        file: &file,
        offset: i * PAGE_BYTES as u64,
        buf: page.as_slice(),
    });
    for failed in 0..3 {
        for short in [false, true] {
            let mut issued = Vec::new();
            let results = ops::submit_durable_chain(&ops, |_, offset, buf| {
                issued.push(offset);
                if issued.len() == failed + 1 {
                    if short {
                        return Ok(0);
                    }
                    return Err(rustix::io::Errno::IO.into());
                }
                Ok(buf.len())
            })?;
            assert_eq!(
                issued,
                ops[..=failed]
                    .iter()
                    .map(|op| op.offset)
                    .collect::<Vec<_>>()
            );
            let error = results.check_exact(failed, PAGE_BYTES).unwrap_err();
            if short {
                assert_eq!(error.kind(), io::ErrorKind::WriteZero);
            } else {
                assert_eq!(
                    error.raw_os_error(),
                    Some(rustix::io::Errno::IO.raw_os_error())
                );
            }
            for i in failed + 1..3 {
                assert_eq!(
                    results.result(i).unwrap_err().raw_os_error(),
                    Some(rustix::io::Errno::CANCELED.raw_os_error())
                );
            }
        }
    }
    ops[2].offset += 1;
    assert!(ops::submit_durable_chain(&ops, |_, _, _| panic!("issued before validation")).is_err());
    Ok(())
}
