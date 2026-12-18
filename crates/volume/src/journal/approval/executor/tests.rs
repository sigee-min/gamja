#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::*;
use crate::journal::{
    Shard,
    approval::Decision,
    tests::{create_pool, reopen_pool},
};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Resource {
    Volume(u64),
}

fn range(resource: Resource, start: u64, end: u64) -> [Access<Resource>; 1] {
    [Access {
        resource,
        start,
        end,
        write: true,
    }]
}

fn approve_batch_bytes(
    work: Work<'_, u8>,
    mut validate: impl FnMut(u8) -> Result<u64>,
    mut project: impl FnMut(u8) -> Result<()>,
) -> BatchOutcomes<u64> {
    let Work::Mutations(items, publication) = work else {
        panic!("expected mutations")
    };
    let count = items.len();
    let (mut receipts, mut bytes) = ([None; MAX_BATCH], [0u8; MAX_BATCH]);
    let mut outcomes: [Option<Result<u64>>; MAX_BATCH] = std::array::from_fn(|_| None);
    let (mut encoded, mut payload_bytes, mut epochs, mut survivors, mut scount) = (
        [[0u8; Decision::HEADER_BYTES + 1]; MAX_BATCH],
        [[0u8; 1]; MAX_BATCH],
        [0u64; MAX_BATCH],
        [0usize; MAX_BATCH],
        0usize,
    );

    for (idx, (receipt, byte)) in items.into_iter().enumerate() {
        (receipts[idx], bytes[idx]) = (Some(receipt), byte);
        match validate(byte) {
            Ok(epoch) => {
                encoded[scount][Decision::HEADER_BYTES] = byte;
                payload_bytes[scount][0] = byte;
                epochs[scount] = epoch;
                survivors[scount] = idx;
                scount += 1;
            }
            Err(error) => {
                if crate::fault::must_fence(&error, crate::fault::WritePhase::Admission) {
                    publication.fence();
                }
                outcomes[idx] = Some(Err(error));
            }
        }
    }
    if scount != 0 && publication.healthy().is_ok() {
        let mut frame_refs: [[&[u8]; 1]; MAX_BATCH] = [[&[]]; MAX_BATCH];
        let mut records = Vec::with_capacity(scount);
        for ((s_idx, enc), (pay, fref)) in encoded[..scount].iter_mut().enumerate().zip(
            payload_bytes[..scount]
                .iter()
                .zip(frame_refs[..scount].iter_mut()),
        ) {
            fref[0] = pay.as_slice();
            records.push(BatchRecord {
                batch_index: survivors[s_idx],
                epoch: epochs[s_idx],
                encoded: enc,
                descriptor: &[],
                frames: &fref[..],
            });
        }
        let commit =
            publication.commit_batch(&mut records, |s_idx, _, _| project(bytes[survivors[s_idx]]));
        drop(records);
        match commit {
            Ok((_, published)) => {
                for (s_idx, rec) in published.iter().enumerate() {
                    outcomes[survivors[s_idx]] = Some(Decision::decode(rec).map(|d| d.order));
                }
            }
            Err(err) => {
                for &b_idx in &survivors[..scount] {
                    outcomes[b_idx] = Some(Err(match &err {
                        Error::OutcomeUnknown(m) => Error::OutcomeUnknown(m.clone()),
                        Error::Conflict(m) => Error::Conflict(m.clone()),
                        other => Error::OutcomeUnknown(other.to_string().into()),
                    }));
                }
            }
        }
    }
    let mut out = BatchOutcomes::new();
    for i in 0..count {
        out.push((
            receipts[i].unwrap(),
            outcomes[i]
                .take()
                .unwrap_or_else(|| Err(Error::OutcomeUnknown("missing batch outcome".into()))),
        ));
    }
    out
}

fn single_outcome<T>(batch: Option<BatchOutcomes<T>>) -> Option<(Receipt, Result<T>)> {
    let batch = batch?;
    assert_eq!(batch.len(), 1);
    batch.into_iter().next()
}

type TestExecutor = Executor<[Access<Resource>; 1], u8, 8>;

fn open_executor(dir: &std::path::Path) -> Result<(std::sync::Arc<crate::Store>, TestExecutor)> {
    let store = create_pool(dir);
    let container = store.block_container();
    let journal = ApprovalJournal::recover(
        [
            Shard::create_embedded(container, store.clone(), 0)?,
            Shard::create_embedded(container, store.clone(), 1)?,
        ],
        |_, _, _| unreachable!(),
    )?;
    Ok((store, Executor::new(journal)?))
}

#[test]
fn batch_dispatch_rejects_stale_item_without_failing_survivors() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (store, executor) = open_executor(dir.path())?;
    let regs = [1, 2, 3, 4].map(|v| executor.register(range(Resource::Volume(v), 0, 1)).unwrap());
    for (r, byte) in regs.into_iter().zip(*b"1234") {
        executor.prepared(r, byte)?;
    }

    let outcomes = executor
        .dispatch_batch(Duration::ZERO, |work| {
            approve_batch_bytes(
                work,
                |byte| {
                    if byte == b'2' {
                        Err(Error::Conflict("stale epoch on item 2".into()))
                    } else {
                        Ok(42)
                    }
                },
                |_| Ok(()),
            )
        })?
        .expect("4-item batch dispatched");
    assert_eq!(outcomes.len(), 4);
    assert_eq!(
        (outcomes[0].0, *outcomes[0].1.as_ref().unwrap()),
        (regs[0], 1)
    );
    assert!(matches!(outcomes[1].1, Err(Error::Conflict(_))));
    assert_eq!(
        (
            outcomes[2].0,
            *outcomes[2].1.as_ref().unwrap(),
            outcomes[3].0,
            *outcomes[3].1.as_ref().unwrap()
        ),
        (regs[2], 2, regs[3], 3)
    );
    assert_eq!(executor.pending_status()?.lanes, [3, 0]);
    drop((executor, store));

    let store = reopen_pool(dir.path());
    let container = store.block_container();
    let mut recovered = Vec::new();
    ApprovalJournal::recover(
        [
            Shard::open_embedded(container, store.clone(), 0, true)?,
            Shard::open_embedded(container, store.clone(), 1, true)?,
        ],
        |payload, record, decision| {
            let mut body = [0; 1];
            payload.read(&mut body)?;
            assert_eq!(&body, decision.mutation);
            recovered.push((
                record.sequence(),
                record.batch_start(),
                record.batch_len(),
                decision.order,
                decision.epoch,
                decision.mutation[0],
            ));
            Ok(())
        },
    )?;
    assert_eq!(
        recovered,
        [
            (1, 1, 3, 1, 42, b'1'),
            (2, 1, 3, 2, 42, b'3'),
            (3, 1, 3, 3, 42, b'4')
        ]
    );
    Ok(())
}

/// Dispatch one mutation whose worker optionally attempts a publication that the lane
/// rejects before any byte is written, then reports `reported` as the item outcome.
fn dispatch_failed_item(
    executor: &TestExecutor,
    attempt_publication: bool,
    reported: Error,
) -> Result<Result<u64>> {
    let receipt = executor.register(range(Resource::Volume(1), 0, 1))?;
    executor.prepared(receipt, b'x')?;
    let mut reported = Some(reported);
    let outcome = single_outcome(executor.dispatch_batch(Duration::ZERO, |work| {
        let Work::Mutations(items, publication) = work else {
            panic!("expected mutations")
        };
        let (receipt, _) = items.into_iter().next().expect("one item");
        if attempt_publication {
            // A record shorter than the decision header is a definite lane rejection.
            let mut undersized = [0u8; 1];
            let mut records = [BatchRecord {
                batch_index: 0,
                epoch: 1,
                encoded: &mut undersized,
                descriptor: &[],
                frames: &[],
            }];
            let rejected = publication.commit_batch(&mut records, |_, _, _| Ok(()));
            assert!(matches!(rejected, Err(Error::InvalidArgument(_))));
        }
        BatchOutcomes::single((receipt, Err(reported.take().expect("reported once"))))
    })?)
    .expect("one item dispatched");
    Ok(outcome.1)
}

#[test]
fn worker_outcomes_fence_by_the_phase_their_publication_reached() -> Result<()> {
    // Admission: nothing was attempted, so only an indeterminate outcome fences.
    for definite in [
        Error::Conflict("stale epoch".into()),
        Error::Corruption("bad request state".into()),
        Error::Io(std::io::Error::other("read failed")),
        Error::backend_message("opaque"),
    ] {
        let dir = tempfile::tempdir()?;
        let (_store, executor) = open_executor(dir.path())?;
        let kind = definite.kind();
        let outcome = dispatch_failed_item(&executor, false, definite)?;
        assert_eq!(outcome.map_err(|e| e.kind()), Err(kind));
        assert!(executor.pending_status().is_ok(), "{kind:?} fenced");
    }
    {
        let dir = tempfile::tempdir()?;
        let (_store, executor) = open_executor(dir.path())?;
        let outcome = dispatch_failed_item(&executor, false, Error::OutcomeUnknown("lost".into()))?;
        assert!(matches!(outcome, Err(Error::OutcomeUnknown(_))));
        assert!(matches!(
            executor.pending_status(),
            Err(Error::OutcomeUnknown(_))
        ));
    }

    // Staged: a publication was attempted, so I/O-class failures fence but a
    // definite rejection does not.
    {
        let dir = tempfile::tempdir()?;
        let (_store, executor) = open_executor(dir.path())?;
        let outcome = dispatch_failed_item(
            &executor,
            true,
            Error::InvalidArgument("approval decision outside proof size bound".into()),
        )?;
        assert!(matches!(outcome, Err(Error::InvalidArgument(_))));
        assert!(executor.pending_status().is_ok());
    }
    for uncertain in [
        Error::Corruption("partial payload".into()),
        Error::Io(std::io::Error::other("payload write failed")),
        Error::backend_message("opaque"),
    ] {
        let dir = tempfile::tempdir()?;
        let (_store, executor) = open_executor(dir.path())?;
        let kind = uncertain.kind();
        let outcome = dispatch_failed_item(&executor, true, uncertain)?;
        // The executor fenced, so the attempted item becomes indeterminate.
        assert!(matches!(outcome, Err(Error::OutcomeUnknown(_))), "{kind:?}");
        assert!(
            matches!(executor.pending_status(), Err(Error::OutcomeUnknown(_))),
            "{kind:?} did not fence"
        );
    }
    Ok(())
}
