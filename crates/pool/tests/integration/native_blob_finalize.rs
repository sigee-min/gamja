use crate::native_blob_support::*;
use contracts::BlobPort;
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use pool::blob::StageKind;
use std::{
    io::{self, Read},
    sync::Arc,
};
use volume::{
    Limits, Store,
    device::{FaultAction, FaultInjection, Group},
};

struct ErrorAtEof<'a>(&'a [u8]);
impl Read for ErrorAtEof<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.0.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "terminal digest failure",
            ));
        }
        self.0.read(output)
    }
}

#[test]
fn every_combined_final_batch_write_flush_and_torn_publication_recovers_intact_content()
-> Result<()> {
    for length in [0, 65536, 1048576, 3 * 1048576 + 1] {
        let f = Fixture::new()?;
        let source: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
        let (mut batches, mut chunks, mut bytes) = (0, 0, 0);
        pool::blob::slice_stream(&mut &source[..], |raw| {
            if chunks == 16 || bytes + raw.len() > 1048576 {
                batches += 1;
                chunks = 0;
                bytes = 0;
            }
            chunks += 1;
            bytes += raw.len();
            Ok(())
        })?;
        batches += usize::from(chunks != 0);
        let before = f.store.generation()?;
        let prepared = receipt(&f.blob, 1, &source)?;
        assert_eq!(
            f.store.generation()? - before,
            if batches <= 1 { 1 } else { 1 + batches as u64 }
        );
        assert_eq!(
            (prepared.content_hash, read(&f.blob, &prepared)?),
            (ChunkId::from_bytes(&source), source.clone())
        );
        let before_retry = f.store.generation()?;
        assert_eq!(
            (receipt(&f.blob, 1, &source)?, f.store.generation()?),
            (prepared, before_retry)
        );
    }
    for length in [0, 65536] {
        let f = Fixture::new()?;
        let bytes = vec![7; length];
        assert!(matches!(
            f.blob
                .prepare(DatasetId(7), OperationId(1), &mut ErrorAtEof(&bytes)),
            Err(Error::Io(_))
        ));
        let stage = f.blob.scan_stages(None, 1)?;
        assert!(stage.stages.is_empty());
        drop(stage);
        assert_eq!(read(&f.blob, &receipt(&f.blob, 1, &bytes)?)?, bytes);
    }
    {
        let f = Fixture::new()?;
        let bytes = vec![7; 2 * 1048576];
        assert!(matches!(
            f.blob
                .prepare(DatasetId(7), OperationId(1), &mut ErrorAtEof(&bytes)),
            Err(Error::Io(_))
        ));
        let stage = f.blob.scan_stages(None, 1)?;
        assert!(stage.stages[0].kind == StageKind::Pending && stage.stages[0].receipt.is_none());
        drop(stage);
        assert_eq!(read(&f.blob, &receipt(&f.blob, 1, &bytes)?)?, bytes);
    }

    let bytes = vec![0; 65536];
    for action in [
        FaultAction::FailBefore,
        FaultAction::FailAfter,
        FaultAction::Tear { bytes: 777 },
    ] {
        let mut uncertain = 0;
        for (failures, event) in (1..=32).enumerate() {
            let f = Fixture::new()?;
            let arm = || {
                let mut tx = f.store.begin_write().unwrap();
                let fault = Some(FaultInjection { event, action });
                tx.inject_fault(fault).unwrap();
                tx.abort().unwrap();
            };
            let mut input = AtEof(&bytes, Some(arm));
            let result = f.blob.prepare(DatasetId(7), OperationId(1), &mut input);
            uncertain += usize::from(matches!(&result, Err(Error::OutcomeUnknown(_))));
            if let Ok(prepared) = result {
                assert_eq!(read(&f.blob, &prepared)?, bytes);
                assert!(failures >= 1 && uncertain > 0);
                break;
            }
            assert!(f.store.is_fenced());
            let Fixture {
                _directory,
                path,
                store,
                blob,
            } = f;
            drop((blob, store));
            let store = Arc::new(Store::new(
                Group::open(std::slice::from_ref(&path))?,
                Limits::default(),
            )?);
            let blob = super::native_blob_support::open_test_blob(store.clone(), &path)?;
            let stage = blob.scan_stages(None, 1)?;
            assert!(stage.stages.is_empty() || stage.stages[0].kind == StageKind::Prepared);
            drop(stage);
            let prepared = receipt(&blob, 1, &bytes)?;
            assert_eq!(
                (prepared.content_hash, read(&blob, &prepared)?),
                (ChunkId::from_bytes(&bytes), bytes.clone())
            );
            drop((blob, store, _directory));
            assert!(
                event < 32,
                "combined finalization never reached an uninjected boundary"
            );
        }
    }
    Ok(())
}

/// Reads or rewrites the stored stage of an operation, as a writer without the held mark would.
fn record(store: &Store, operation: u128, keep: u8, add: u8) -> Result<(u8, Vec<u8>)> {
    let key = key(b's', DatasetId(7), &operation.to_be_bytes());
    let mut tx = store.begin_write()?;
    let mut value = tx.get(&key)?.ok_or(Error::NotFound)?.to_vec();
    value[4] = value[4] & keep | add;
    tx.put(&key, &value)?;
    tx.commit()?;
    Ok((value[4], value))
}

struct AtEof<'a, F: FnMut()>(&'a [u8], Option<F>);
impl<F: FnMut()> Read for AtEof<'_, F> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.0.is_empty()
            && let Some(mut at_eof) = self.1.take()
        {
            at_eof();
        }
        self.0.read(output)
    }
}

#[test]
fn a_retry_uses_stored_batches_only_from_a_stage_marked_as_held() -> Result<()> {
    const HELD: u8 = 0x40;
    let f = Fixture::new()?;
    let big = vec![7; 2 * 1048576];
    let small = vec![9; 65536];
    let interrupted = |operation| {
        f.blob
            .prepare(DatasetId(7), OperationId(operation), &mut ErrorAtEof(&big))
    };
    assert!(interrupted(1).is_err());
    let streamed = receipt(&f.blob, 2, &big)?;
    receipt(&f.blob, 3, &small)?;
    let applied = receipt(&f.blob, 4, &small)?;
    f.blob.apply_decision(&commit(&applied))?;
    // Pending, prepared by a stream, prepared by one commit.
    for (operation, kind, body) in [(1, 0, &big), (2, 1, &big), (3, 1, &small)] {
        assert_eq!(record(&f.store, operation, 0xff, 0)?.0, HELD | kind);
        let unmarked = record(&f.store, operation, !HELD, 0)?.1;
        assert!(matches!(
            receipt(&f.blob, operation, body),
            Err(Error::Corruption(_))
        ));
        assert_eq!(record(&f.store, operation, 0xff, 0)?.1, unmarked);
        record(&f.store, operation, 0xff, HELD)?;
    }
    // A committed stage answers a retry without the mark, as before the mark existed.
    record(&f.store, 4, !HELD, 0)?;
    assert_eq!(receipt(&f.blob, 4, &small)?, applied);
    // A lost publication already dropped the unmarked stage's share.
    record(&f.store, 3, !HELD, 0)?;
    let slab = f.blob.slab();
    let shared = slab.put(&small)?;
    slab.release(&shared)?;
    slab.release(&shared)?;
    f.blob.apply_decision(&abort(3))?;
    slab.pin(&shared)?;
    slab.release(&shared)?;
    // The mark alone cannot prove that a prepared body is still held.
    let body = vec![8; small.len()];
    receipt(&f.blob, 6, &body)?;
    receipt(&f.blob, 6, &body)?;
    let ptr = slab.put(&body)?;
    slab.release(&ptr)?;
    slab.release(&ptr)?;
    assert!(matches!(
        receipt(&f.blob, 6, &body),
        Err(Error::Corruption(_))
    ));
    // Ordinary reads do not depend on the mark.
    record(&f.store, 2, !HELD, 0)?;
    assert_eq!(read(&f.blob, &streamed)?, big);
    // A batch or the finish of a claim refuses a stored stage that lost the mark.
    let prefix = f.blob.scan_stages(None, 1)?.stages[0].logical_bytes as usize;
    for (id, input) in [(5, &big[..]), (1, &big[..prefix])] {
        let unmark = || drop(record(&f.store, id, !HELD, 0).unwrap());
        let mut reader = AtEof(input, Some(unmark));
        assert!(matches!(
            f.blob.prepare(DatasetId(7), OperationId(id), &mut reader),
            Err(Error::Conflict(_))
        ));
    }
    Ok(())
}
