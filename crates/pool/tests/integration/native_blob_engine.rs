use crate::native_blob_support::*;
use contracts::BlobPort;
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use pool::blob::StageKind;
use std::{
    io::{self, Read},
    sync::Arc,
};
use volume::{Limits, Store, device::Group};

struct Generated {
    position: usize,
    length: usize,
    step: usize,
    fail: bool,
}
impl Read for Generated {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        assert!(b.len() <= model::cdc::MAX_BYTES);
        if self.position == self.length {
            return if self.fail {
                Err(io::Error::other("injected stream interruption"))
            } else {
                Ok(0)
            };
        }
        let count = b.len().min(self.step).min(self.length - self.position);
        for (i, byte) in b[..count].iter_mut().enumerate() {
            *byte = ((self.position + i) % 251) as u8;
        }
        self.position += count;
        Ok(count)
    }
}

#[test]
fn native_blob_atomic_dedup_decisions_budget_and_interrupted_prefix_resume() -> Result<()> {
    {
        let f = Fixture::new()?;
        for (length, expected_chunks) in [(0, 0), (65536, 1), (model::cdc::MAX_BYTES + 1, 2)] {
            let bytes = vec![0; length];
            let mut chunks = 0;
            pool::blob::slice_bytes(&bytes, |_| {
                chunks += 1;
                Ok(())
            })?;
            assert_eq!(chunks, expected_chunks);
            let encoded = f.blob.encode_small(DatasetId(7), &bytes)?;
            let expected = ChunkId::from_bytes(&bytes);
            assert_eq!(encoded.content_hash(), expected);
            let mut tx = f.store.begin_write()?;
            let receipt = f.blob.prepare_encoded_in(&mut tx, &encoded)?;
            tx.commit()?;
            assert_eq!(
                (receipt.content_hash, read(&f.blob, &receipt)?),
                (expected, bytes)
            );
        }

        let baseline = f.store.budget_stats().used_bytes;
        let encoded = f.blob.encode_small(DatasetId(7), b"atomic data")?;
        assert!(f.store.budget_stats().used_bytes > baseline);
        let rejected = {
            let mut tx = f.store.begin_write()?;
            let r = f.blob.prepare_encoded_in(&mut tx, &encoded)?;
            tx.put(b"\x01namespace/file", b"visible")?;
            r
        };
        assert!(
            f.store.get(b"\x01namespace/file")?.is_none()
                && matches!(read(&f.blob, &rejected), Err(Error::NotFound))
        );
        let mut tx = f.store.begin_write()?;
        let committed = f.blob.prepare_encoded_in(&mut tx, &encoded)?;
        tx.put(b"\x01namespace/file", b"visible")?;
        tx.commit()?;
        assert_eq!(committed.operation_id, rejected.operation_id);
        assert_ne!(committed.operation_id.0 >> 127, 0);
        f.blob.apply_decision(&commit(&committed))?;
        assert!(matches!(
            f.blob.apply_decision(&abort(committed.operation_id.0)),
            Err(Error::Conflict(_))
        ));

        let other = Fixture::new()?;
        let mut other_tx = other.store.begin_write()?;
        assert!(matches!(
            f.blob.prepare_encoded_in(&mut other_tx, &encoded),
            Err(Error::InvalidArgument(_))
        ));
        other_tx.abort()?;
        let retained = f.store.budget_stats().used_bytes;
        drop(encoded);
        assert!(f.store.budget_stats().used_bytes < retained);

        let (first, second) = (
            f.blob.encode_small(DatasetId(7), &[1; 512])?,
            f.blob.encode_small(DatasetId(7), &[2; 512])?,
        );
        let mut tx = f.store.begin_write()?;
        let receipts = f
            .blob
            .prepare_many_encoded_in(&mut tx, &[&first, &second])?;
        tx.commit()?;
        let mut ptrs_a = Vec::new();
        let mut ptrs_b = Vec::new();
        f.blob.visit_receipt(&receipts[0], |p| {
            ptrs_a.push(p);
            Ok(())
        })?;
        f.blob.visit_receipt(&receipts[1], |p| {
            ptrs_b.push(p);
            Ok(())
        })?;
        assert_eq!(ptrs_a.len(), 1);
        assert_eq!(ptrs_b.len(), 1);
        assert_ne!(ptrs_a[0].content_id, ptrs_b[0].content_id);
        assert_eq!(read(&f.blob, &receipts[0])?, vec![1; 512]);
        assert_eq!(read(&f.blob, &receipts[1])?, vec![2; 512]);

        let fresh = Fixture::new()?;
        let explicit = receipt(&fresh.blob, (1u128 << 127) | 1, b"explicit")?;
        let enc = fresh.blob.encode_small(DatasetId(7), b"internal")?;
        let mut tx = fresh.store.begin_write()?;
        let internal = fresh.blob.prepare_encoded_in(&mut tx, &enc)?;
        tx.commit()?;
        assert!(
            explicit.operation_id != internal.operation_id
                && internal.operation_id == OperationId((1u128 << 127) | 2)
        );
    }

    {
        let f = Fixture::new()?;
        let bytes = vec![42; 2 * 1024 * 1024 + 17];
        let first = receipt(&f.blob, 1, &bytes)?;
        let a = f.blob.stats()?;
        assert!(
            a.stored_chunk_bytes < a.logical_chunk_bytes / 10
                && a.manifest_blocks < a.manifest_references
        );
        let second = receipt(&f.blob, 2, &bytes)?;
        let b = f.blob.stats()?;
        assert_eq!(
            (a.unique_chunks, a.stored_chunk_bytes),
            (b.unique_chunks, b.stored_chunk_bytes)
        );
        let (mut left, mut right) = (f.blob.manifest(&first)?, f.blob.manifest(&second)?);
        loop {
            let (l, r) = (left.next_chunk()?, right.next_chunk()?);
            assert_eq!(l, r);
            if l.is_none() {
                break;
            }
        }
        drop((left, right));

        let mut raw = vec![0; filesystem::BLOCK_BYTES];
        blake3::Hasher::new()
            .update(b"raw filesystem read budget")
            .finalize_xof()
            .fill(&mut raw);
        let raw_receipt = receipt(&f.blob, 10, &raw)?;
        let available = f.store.limits().memory_bytes - f.store.budget_stats().used_bytes;
        let pressure = f.store.reserve_memory(available - 1024 * 1024)?;
        assert_eq!(read(&f.blob, &raw_receipt)?, raw);
        let mut out = Vec::new();
        assert!(matches!(
            f.blob.read_range(&first, 0, first.logical_bytes, &mut out),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(out.is_empty() && f.store.activity().read_views == 0);
        drop(pressure);

        f.blob.read_range(&second, 262140, 37, &mut out)?;
        assert_eq!(out, vec![42; 37]);
        f.blob
            .prepare(DatasetId(8), OperationId(1), &mut &bytes[..])?;
        assert!(f.blob.stats()?.unique_chunks > a.unique_chunks);

        f.blob.apply_decision(&commit(&first))?;
        f.blob.apply_decision(&commit(&first))?;
        assert!(matches!(
            f.blob.apply_decision(&abort(1)),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            receipt(&f.blob, 1, b"other"),
            Err(Error::Conflict(_))
        ));
        f.blob.apply_decision(&abort(2))?;
        f.blob.apply_decision(&abort(2))?;
        assert!(matches!(read(&f.blob, &second), Err(Error::NotFound)));
        assert!(matches!(
            f.blob.apply_decision(&commit(&second)),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            f.blob.read_range(&first, u64::MAX, 1, &mut io::sink()),
            Err(Error::InvalidArgument(_))
        ));
    }

    let f = Fixture::new()?;
    assert!(
        f.blob
            .prepare(
                DatasetId(7),
                OperationId(9),
                &mut Generated {
                    position: 0,
                    length: 2 * 1024 * 1024,
                    step: 1337,
                    fail: true
                }
            )
            .is_err()
    );
    let page = f.blob.scan_stages(None, 128)?;
    let pending = page
        .stages
        .iter()
        .find(|s| s.operation_id == OperationId(9))
        .unwrap();
    assert!(pending.kind == StageKind::Pending && pending.logical_bytes > 0);
    drop(page);
    let mut cursor = f.blob.stage_manifest(DatasetId(7), OperationId(9))?;
    let mut count = 0;
    while cursor.next_chunk()?.is_some() {
        count += 1;
    }
    assert!(count > 0);
    drop(cursor);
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
    let blob = super::native_blob_support::open_test_blob(store, &path)?;
    assert!(matches!(
        blob.prepare(DatasetId(7), OperationId(9), &mut &b"changed prefix"[..]),
        Err(Error::Conflict(_))
    ));
    let resumed = blob.prepare(
        DatasetId(7),
        OperationId(9),
        &mut Generated {
            position: 0,
            length: 2 * 1024 * 1024 + 17,
            step: 17,
            fail: false,
        },
    )?;
    let mut output = Vec::new();
    blob.read_range(&resumed, 2 * 1024 * 1024 + 7, 10, &mut output)?;
    assert_eq!(
        output,
        (2 * 1024 * 1024 + 7..2 * 1024 * 1024 + 17)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>()
    );
    Ok(())
}
