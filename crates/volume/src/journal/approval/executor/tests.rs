#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::super::{BatchItems, tests::open_pair};
use super::*;
use crate::journal::{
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

fn bound(body: &[u8], term: u64) -> Vec<u8> {
    Decision::bind(body, body, [1; 16], u64::from(body[0]), term, 1).unwrap()
}

fn approve_batch_bytes(
    work: Work<'_, u8>,
    mut validate: impl FnMut(u8) -> Result<u64>,
    mut project: impl FnMut(Decision<'_>) -> Result<()>,
) -> BatchOutcomes<u64> {
    let Work::Mutations(items, publication) = work else {
        panic!("expected mutations")
    };
    let mut outcomes = BatchOutcomes::new();
    let mut survivors = BatchItems::new();
    for (idx, (receipt, byte)) in items.into_iter().enumerate() {
        match validate(byte) {
            Ok(epoch) => {
                let enc = [vec![0; Decision::HEADER_BYTES], bound(&[byte], 1)].concat();
                survivors.push((idx, epoch, byte, enc));
                outcomes.push((receipt, Err(Error::OutcomeUnknown("pending".into()))));
            }
            Err(error) => {
                if crate::fault::must_fence(&error, crate::fault::WritePhase::Admission) {
                    publication.fence();
                }
                outcomes.push((receipt, Err(error)));
            }
        }
    }
    if !survivors.is_empty() && publication.healthy().is_ok() {
        let commit = publication.commit_batch(
            &mut survivors,
            |(idx, epoch, byte, enc): &mut (usize, u64, u8, Vec<u8>)| BatchRecord {
                batch_index: *idx,
                epoch: *epoch,
                encoded: enc.as_mut_slice(),
                descriptor: &[],
                payload: std::slice::from_ref(byte),
            },
            |_, _, _, record| project(Decision::decode(record)?),
        );
        match commit {
            Ok((_, published)) => {
                for ((idx, ..), rec) in survivors.iter().zip(published.iter()) {
                    outcomes[*idx].1 = Decision::decode(rec).map(|d| d.order);
                }
            }
            Err(err) => {
                for (idx, ..) in survivors.iter() {
                    outcomes[*idx].1 = Err(err.duplicate());
                }
            }
        }
    }
    outcomes
}

fn single_outcome<T>(batch: Option<BatchOutcomes<T>>) -> Option<(Receipt, Result<T>)> {
    let batch = batch?;
    assert_eq!(batch.len(), 1);
    batch.into_iter().next()
}

type TestExecutor = Executor<[Access<Resource>; 1], u8, 8>;

fn open_executor(dir: &std::path::Path) -> Result<(std::sync::Arc<crate::Store>, TestExecutor)> {
    let store = create_pool(dir);
    let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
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
    let mut recovered = Vec::new();
    open_pair(&store, false, |payload, record, decision| {
        if record.sequence() == 2 {
            let raw = record.mutation();
            assert_eq!(&raw[..4], b"GJA1");
            assert_eq!(&raw[4..12], &2u64.to_be_bytes());
            assert_eq!(&raw[12..20], &42u64.to_be_bytes());
            assert_eq!(&raw[Decision::HEADER_BYTES..], bound(b"3", 1));
        }
        let mut body = [0; 1];
        payload.read(&mut body)?;
        assert_eq!(&body, decision.descriptor()?);
        recovered.push((
            record.sequence(),
            record.batch_start(),
            record.batch_len(),
            decision.order,
            decision.epoch,
            decision.mutation[0],
        ));
        Ok(())
    })?;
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

#[test]
fn replicated_headers_and_post_durable_failures_fail_closed() -> Result<()> {
    for fail_projection in [false, true] {
        let dir = tempfile::tempdir()?;
        let (_store, executor) = open_executor(dir.path())?;
        let r = executor.register(range(Resource::Volume(1), 0, 1))?;
        executor.prepared(r, b'r')?;

        let outcome = single_outcome(executor.dispatch_batch(Duration::ZERO, |work| {
            let Work::Mutations(items, publication) = work else {
                panic!("expected mutations")
            };
            let (receipt, byte) = items.into_iter().next().unwrap();
            let enc = [vec![0; Decision::HEADER_BYTES], bound(&[byte], 3)].concat();
            let mut batch = BatchItems::single((byte, enc));
            let res = publication.commit_batch_replicated(
                3,
                &mut batch,
                |(b, e): &mut (u8, Vec<u8>)| BatchRecord {
                    batch_index: 0,
                    epoch: 7,
                    encoded: e.as_mut_slice(),
                    descriptor: &[],
                    payload: std::slice::from_ref(b),
                },
                |_, published| {
                    let raw = published[0].mutation();
                    assert_eq!(&raw[..4], b"GJA1");
                    assert_eq!(&raw[4..12], &1u64.to_be_bytes());
                    assert_eq!(&raw[12..20], &7u64.to_be_bytes());
                    assert_eq!(&raw[20..28], &3u64.to_be_bytes());
                    assert_eq!(&raw[44..52], &1u64.to_be_bytes());
                    assert_eq!(&raw[Decision::HEADER_BYTES..], bound(b"r", 3));
                    assert_eq!(Decision::decode(&published[0])?.descriptor()?, b"r");
                    if fail_projection {
                        Ok(())
                    } else {
                        Err(Error::Conflict("quorum lost".into()))
                    }
                },
                |_, _, _| Ok(()),
                |_, _, _, _| Err(Error::Io(std::io::Error::other("proj failed"))),
            );
            BatchOutcomes::single((receipt, res.map(|_| ())))
        })?)
        .unwrap();
        assert!(matches!(outcome.1, Err(Error::OutcomeUnknown(_))));
        assert!(matches!(
            executor.pending_status(),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(executor.visible_sequences(), [0, 0]);
    }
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
            let mut batch = BatchItems::single([0u8; 1]);
            let rejected = publication.commit_batch(
                &mut batch,
                |enc: &mut [u8; 1]| BatchRecord {
                    batch_index: 0,
                    epoch: 1,
                    encoded: enc.as_mut_slice(),
                    descriptor: &[],
                    payload: &[],
                },
                |_, _, _, _| Ok(()),
            );
            assert!(matches!(rejected, Err(Error::InvalidArgument(_))));
        }
        BatchOutcomes::single((receipt, Err(reported.take().expect("reported once"))))
    })?)
    .expect("one item dispatched");
    Ok(outcome.1)
}

#[test]
fn worker_outcomes_fence_by_the_phase_their_publication_reached() -> Result<()> {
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
        assert!(matches!(outcome, Err(Error::OutcomeUnknown(_))), "{kind:?}");
        assert!(
            matches!(executor.pending_status(), Err(Error::OutcomeUnknown(_))),
            "{kind:?} did not fence"
        );
    }
    Ok(())
}
