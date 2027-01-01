#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::super::{BatchItems, Charge, tests::open_pair};
use super::*;
use crate::fault::WritePhase::{self, *};
use crate::journal::{
    approval::Decision,
    tests::{create_pool, reopen_pool},
};
use model::ErrorKind::OutcomeUnknown;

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
    let regs = [1, 2, 3, 4].map(|v| {
        executor
            .register(range(Resource::Volume(v), 0, 1), Charge::CONTROL)
            .unwrap()
    });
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

fn check_worker(
    run: impl FnOnce(BatchPublication<'_>, &mut BatchItems<Vec<u8>>) -> Result<()>,
    phase: WritePhase,
    expected: model::ErrorKind,
    fenced: bool,
) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (store, executor) = open_executor(dir.path())?;
    let r = executor.register(range(Resource::Volume(1), 0, 1), Charge::CONTROL)?;
    executor.prepared(r, b'r')?;
    let outcomes = executor
        .dispatch_batch(Duration::ZERO, |work| {
            let Work::Mutations(items, publication) = work else {
                unreachable!()
            };
            let term = if phase == Published { 1 } else { 3 };
            let enc = [vec![0; Decision::HEADER_BYTES], bound(&[items[0].1], term)].concat();
            BatchOutcomes::single((items[0].0, run(publication, &mut BatchItems::single(enc))))
        })?
        .unwrap();
    let kind = outcomes[0].1.as_ref().unwrap_err().kind();
    assert_eq!(
        kind,
        if fenced { OutcomeUnknown } else { expected },
        "{phase:?} {expected:?}"
    );
    assert_eq!(
        matches!(executor.pending_status(), Err(Error::OutcomeUnknown(_))),
        fenced
    );
    if phase != Published {
        assert_eq!(executor.visible_sequences(), [0, 0]);
    }
    if !fenced {
        assert!(!store.is_fenced());
        executor.pending_status()?;
        if expected == OutcomeUnknown {
            let log = executor.read_log(0, None, 1, usize::MAX, true)?;
            assert_eq!(log.entries[0].payload.as_deref(), Some(b"r".as_slice()));
        }
    }
    Ok(())
}

fn record(encoded: &mut Vec<u8>) -> BatchRecord<'_> {
    BatchRecord {
        batch_index: 0,
        epoch: 7,
        encoded,
        descriptor: &[],
        payload: b"r",
    }
}

#[test]
fn replicated_headers_and_post_durable_failures_fail_closed() -> Result<()> {
    for reply in [Ok(true), Ok(false), Err(Error::conflict("quorum lost"))] {
        let delayed = matches!(reply, Ok(false));
        let mut projected = false;
        let accepted = matches!(reply, Ok(true));
        check_worker(
            |publication, batch| {
                publication
                    .commit_batch_replicated(
                        3,
                        batch,
                        record,
                        |_, published| {
                            let raw = published[0].mutation();
                            assert_eq!(&raw[..4], b"GJA1");
                            for (offset, value) in [(4, 1u64), (12, 7), (20, 3), (44, 1)] {
                                assert_eq!(&raw[offset..offset + 8], &value.to_be_bytes());
                            }
                            assert_eq!(&raw[Decision::HEADER_BYTES..], bound(b"r", 3));
                            assert_eq!(Decision::decode(&published[0])?.descriptor()?, b"r");
                            reply
                        },
                        |_, _, _| Ok(()),
                        |_, _, _, _| {
                            projected = true;
                            Err(Error::Io(std::io::Error::other("projection")))
                        },
                    )
                    .map(drop)
            },
            Staged,
            OutcomeUnknown,
            !delayed,
        )?;
        assert_eq!(projected, accepted);
    }
    Ok(())
}

#[test]
fn worker_outcomes_fence_by_the_phase_their_publication_reached() -> Result<()> {
    let definite = [false, false, true];
    let uncertain = [false, true, true];
    for (error, fences) in [
        (Error::Unauthorized, definite),
        (Error::NotFound, definite),
        (Error::InvalidArgument("invalid".into()), definite),
        (Error::conflict("stale"), definite),
        (Error::ResourceExhausted("full".into()), definite),
        (Error::corruption("partial"), uncertain),
        (Error::Io(std::io::Error::other("write")), uncertain),
        (Error::backend_message("opaque"), uncertain),
        (Error::outcome_unknown("lost"), [true; 3]),
    ] {
        for (phase, fenced) in [Admission, Staged, Published].into_iter().zip(fences) {
            check_worker(
                |publication, batch| {
                    if phase == Staged {
                        batch[0].clear();
                    }
                    if phase != Admission {
                        let result = publication.commit_batch(batch, record, |_, _, _, _| Ok(()));
                        if phase == Staged {
                            assert!(matches!(result, Err(Error::InvalidArgument(_))));
                        } else {
                            result.unwrap();
                        }
                    }
                    Err(error.duplicate())
                },
                phase,
                error.kind(),
                fenced,
            )?;
        }
    }
    Ok(())
}
