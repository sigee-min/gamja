use crate::native_blob_support::*;
use contracts::BlobPort;
use contracts::slab::{Codec, ContentId, ExtentPtr, SlabPort};
use contracts_test_support::test_slab;
use model::binary::{Endian, Magic, seal_versioned_frame};
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use pool::blob::NativeBlob;
use std::{
    io::{self, Read},
    sync::Arc,
};
use volume::block_container::RingLane;
use volume::{
    Limits, Store,
    device::{FaultAction, FaultInjection, Group},
};

struct Zeros {
    remaining: usize,
}
impl Read for Zeros {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let count = b.len().min(self.remaining);
        b[..count].fill(0);
        self.remaining -= count;
        Ok(count)
    }
}

#[test]
fn payload_corruption_bounds_hash_index_range_isolation_and_cleanup_hooks() -> Result<()> {
    {
        let f = Fixture::new()?;
        let data: Vec<u8> = (0..3 * model::cdc::MAX_BYTES + 17)
            .map(|n| (n % 251) as u8)
            .collect();
        let prepared = receipt(&f.blob, 1, &data)?;
        let mut ptrs = Vec::new();
        f.blob.visit_receipt(&prepared, |ptr| {
            ptrs.push(ptr);
            Ok(())
        })?;
        let first_ptr = ptrs[0];
        let region = f.store.block_container().slab_region();
        let seg_len_buf = region.read_slot_bytes(first_ptr.slab_id, 0, 0, 4)?;
        let seg_len = u64::from(u32::from_be_bytes([
            seg_len_buf[0],
            seg_len_buf[1],
            seg_len_buf[2],
            seg_len_buf[3],
        ]));
        let stripe_len_buf = region.read_slot_bytes(first_ptr.slab_id, 0, 4 + seg_len, 4)?;
        let stripe_len = u64::from(u32::from_be_bytes([
            stripe_len_buf[0],
            stripe_len_buf[1],
            stripe_len_buf[2],
            stripe_len_buf[3],
        ]));
        let offset = 8 + seg_len + stripe_len + u64::from(first_ptr.byte_offset);
        let mut first = region.read_range(first_ptr.slab_id, 0, offset, 1)?;
        first[0] ^= 0x40;
        region.repair_range(first_ptr.slab_id, 0, offset, &first)?;

        let mut tail = Vec::new();
        f.blob
            .read_range(&prepared, data.len() as u64 - 1, 1, &mut tail)?;
        assert!(
            tail == [data[data.len() - 1]]
                && matches!(read(&f.blob, &prepared), Err(Error::Corruption(_)))
        );

        let mut suffix = Vec::with_capacity(24);
        suffix.extend_from_slice(&prepared.operation_id.0.to_be_bytes());
        suffix.extend_from_slice(&0u64.to_be_bytes());
        let manifest_key = key(b'm', DatasetId(7), &suffix);
        let mut value = f.store.get(&manifest_key)?.unwrap().as_ref().to_vec();
        let corrupt_idx = value.len() - 4;
        value[corrupt_idx] ^= 0xFF;
        f.store.transaction(|tx| tx.put(&manifest_key, &value))?;
        assert!(
            matches!(read(&f.blob, &prepared), Err(Error::Corruption(_)))
                && f.store.budget_stats().peak_bytes <= f.store.limits().memory_bytes
        );

        let intact = receipt(&f.blob, 2, b"original")?;
        assert_eq!(read(&f.blob, &intact)?, b"original");
    }

    {
        let f = Fixture::new()?;
        let (first, second) = (
            f.blob.prepare(
                DatasetId(7),
                OperationId(1),
                &mut Zeros {
                    remaining: 20 << 20,
                },
            )?,
            f.blob.prepare(
                DatasetId(7),
                OperationId(2),
                &mut Zeros {
                    remaining: 20 << 20,
                },
            )?,
        );
        let indexed = f.blob.stats()?.unique_chunks;
        f.blob.apply_decision(&abort(1))?;
        assert!(matches!(read(&f.blob, &first), Err(Error::NotFound)));
        let cleanup = f.blob.cleanup_aborted(DatasetId(7), OperationId(1), 16)?;
        assert!(cleanup.removed_blocks <= 16 && !cleanup.more);
        let mut output = Vec::new();
        f.blob.read_range(&second, 0, 65536, &mut output)?;
        assert!(output == vec![0; 65536] && f.blob.stats()?.unique_chunks == indexed);
        assert!(matches!(
            f.blob.cleanup_aborted(DatasetId(7), OperationId(2), 16),
            Err(Error::Conflict(_))
        ));

        let single = receipt(&f.blob, 3, b"relocation")?;
        let mut ptrs = Vec::new();
        f.blob.visit_receipt(&single, |ptr| {
            ptrs.push(ptr);
            Ok(())
        })?;
        assert_eq!(ptrs.len(), 1);
        assert_eq!(ptrs[0].raw_len as usize, b"relocation".len());
        let mut export = f.store.export(Some(pool::blob::PREFIX))?;
        let mut manifest_rows = 0;
        while let Some(row) = export.next_row()? {
            if !row.key().starts_with(pool::blob::PREFIX) {
                break;
            }
            if row.key().starts_with(b"\x80pool/blob/v1/m") {
                assert!(NativeBlob::payload_reference(row.key(), row.value())?.is_none());
                manifest_rows += 1;
            }
        }
        assert!(manifest_rows >= 1);
    }
    Ok(())
}

#[test]
fn atomic_data_and_metadata_flush_failure_reopens_only_the_old_root() -> Result<()> {
    let f = Fixture::new()?;
    let old = receipt(&f.blob, 1, b"old")?;
    f.blob.apply_decision(&commit(&old))?;
    let encoded = f.blob.encode_small(DatasetId(7), b"new")?;
    let mut tx = f.store.begin_write()?;
    let attempted = f.blob.prepare_encoded_in(&mut tx, &encoded)?;
    tx.put(b"\x01namespace/new", b"new")?;
    tx.inject_fault(Some(FaultInjection {
        event: 1,
        action: FaultAction::FailBefore,
    }))?;
    assert!(tx.commit().is_err() && f.store.is_fenced());
    let new_cid = contracts::slab::ContentId(encoded.content_hash().0);
    assert!(
        f.blob
            .fabric()
            .expect("native blob has SlabFabric")
            .cas_index()
            .lookup_live_ptr(new_cid)
            .is_none(),
        "failed KV commit must release staged slab extents"
    );
    drop(encoded);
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
    assert!(
        read(&blob, &old)? == b"old"
            && store.get(b"\x01namespace/new")?.is_none()
            && matches!(read(&blob, &attempted), Err(Error::NotFound))
    );
    drop(_directory);
    Ok(())
}

#[test]
fn checkpoint_reopen_restores_complete_state_or_nothing() -> Result<()> {
    let f = Fixture::new()?;
    let ring = f.store.block_container().ring_wal(RingLane::MetaWal);
    // A frame ending exactly at the lane edge does not hide the frames after it.
    ring.checkpoint(ring.last_seq(), None)?;
    let first = ring.append_frame(b"a")?;
    for _ in 1..ring.data_capacity() / 4096 {
        ring.append_frame(b"a")?;
    }
    ring.checkpoint(first + 1, None)?;
    let wrapped = ring.append_frame(b"wrapped")?;
    assert_eq!(ring.replay()?.last().map(|(seq, _)| *seq), Some(wrapped));
    ring.checkpoint(wrapped, None)?;
    let open = || open_test_slab_fabric(&f.store, &f.path);
    let (id, total) = (1u64.to_be_bytes(), 7u64.to_be_bytes());
    let slab = test_slab(1).to_bytes();
    // Checkpoint start, allocation fence, profile binding and total 7, all of slab 1.
    let bind = [&[21][..], &slab, b"\0\x01p", &id, b"\0\x01c", &[0; 7], &id].concat();
    let good = [&[0, 0, 0, 4, 16, 18][..], &id, &bind, &[11], &slab, &total].concat();
    let unknown = [&good[..good.len() - 41], &[255], &good[good.len() - 40..]].concat();
    let plain = [&[0, 0, 0, 3][..], &good[5..]].concat();
    let repeated = [&[0, 0, 0, 5, 16][..], &good[4..]].concat();
    // Zero chunks stands for a ring snapshot; otherwise a store checkpoint of that shape.
    let install = |bytes: &[u8], chunks: u32, length: usize| {
        if chunks == 0 {
            return ring.checkpoint(ring.last_seq(), Some(bytes));
        }
        let head = seal_versioned_frame(Magic::SlabMetaWal.as_bytes(), 1, Endian::Big, 0, |w| {
            w.write_u64_be(ring.last_seq());
            w.write_u32_be(chunks);
            w.write_u64_be(length as u64);
            w.write_bytes(&ChunkId::from_bytes(bytes).0);
            Ok(())
        })?;
        f.store.transaction(|tx| {
            tx.put(b"\x80slab/meta-ckpt/v1/head", &head)?;
            tx.put(b"\x80slab/meta-ckpt/v1/chunk/\0\0\0\0", bytes)
        })
    };
    for (bytes, chunks, length) in [
        (&unknown, 0, 0),
        (&[&good[..], &[0]].concat(), 0, 0),
        (&plain, 0, 0),
        (&vec![0; 4], 1, 4),
        (&vec![0, 0, 0, 2, 16], 1, 5),
        (&plain, 1, plain.len()),
        (&repeated, 1, repeated.len()),
        (&good, 2, good.len()),
        (&good, u32::MAX, u32::MAX as usize * 49_152),
        (&good[..good.len() - 1].to_vec(), 1, good.len() - 1),
    ] {
        install(bytes, chunks, length)?;
        let before = ring.replay()?;
        assert!(matches!(open(), Err(Error::Corruption(_))));
        assert_eq!(ring.replay()?, before);
    }
    install(&good, 1, good.len())?; // A store checkpoint the ring tail has not advanced past.
    let fabric = open()?;
    assert_eq!(ring.checkpoint_seq() + 1, ring.last_seq()); // This open.
    assert_eq!(fabric.cas_index().slab_usage(test_slab(1)), Some((7, 0)));

    let cas = fabric.cas_index();
    let claimed = fabric.put(b"claimed")?;
    let pointer = |n: u8, slab: u64, base: Option<ExtentPtr>| ExtentPtr {
        content_id: ContentId([n; 32]),
        slab_id: test_slab(slab),
        codec: base.map_or(Codec::Raw, |_| Codec::Delta),
        delta_base: base.and_then(|base| base.as_base()),
        ..claimed
    };
    (2..=65_537).for_each(|slab| cas.register_slab_bytes(test_slab(slab), 1));
    let drained = cas.insert_live(pointer(1, 2, None), None, 3)?;
    let base = cas.insert_live(pointer(2, 3, None), None, 1)?;
    let delta = cas.insert_live(pointer(3, 4, Some(base)), None, 1)?;
    cas.begin_drain_slab(drained.slab_id);
    cas.commit_relocated(&base, pointer(2, 5, None))?;
    let sequence = ring.checkpoint_seq();
    while ring.checkpoint_seq() == sequence {
        fabric.pin(&claimed)?;
        fabric.release_batch(&[claimed])?;
    }
    let tail = fabric.put(b"tail")?;
    fabric.apply_acquisition([7; 32], claimed)?;
    let sizes = (cas.total_bytes(), cas.live_bytes());
    // A snapshot that fits the lane cannot overwrite the uncheckpointed tail.
    let before = ring.replay()?;
    assert!(matches!(
        ring.checkpoint(ring.last_seq(), Some(&vec![0; ring.max_payload_len()])),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(ring.replay()?, before);
    drop((fabric, f.blob, f.store));
    for _ in 0..2 {
        let group = Group::open(std::slice::from_ref(&f.path))?;
        let store = Arc::new(Store::new(group, Limits::default())?);
        let fabric = open_test_slab_fabric(&store, &f.path)?;
        assert_eq!(fabric.get(&claimed)?.as_ref(), b"claimed");
        assert_eq!(fabric.get(&tail)?.as_ref(), b"tail");
        let cas = fabric.cas_index();
        let counts = [drained, base, delta, tail, claimed].map(|p| cas.refcount_of(p.content_id));
        assert_eq!(counts, [Some(3), Some(2), Some(1), Some(1), Some(2)]);
        assert_eq!((cas.total_bytes(), cas.live_bytes()), sizes);
        assert_eq!(fabric.acquisition_marker(&[7; 32]), Some(claimed));
    }
    Ok(())
}
