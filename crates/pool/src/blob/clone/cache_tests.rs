use super::*;
use crate::blob::format::ManifestId;
use contracts::BlobPort;
use model::{ChunkId, DatasetId, OperationId};
use std::sync::Arc;

#[test]
fn cached_locator_still_checks_each_manifest_item_length() {
    let direct = Stage {
        kind: StageKind::Committed,
        merkle_digest: false,
        epoch: 7,
        logical: 100,
        chunks: 5,
        hash: ChunkId([9; 32]),
        shared: None,
    };
    let direct_bytes = direct.encode();
    assert_eq!(
        (direct_bytes.len(), &direct_bytes[..4]),
        (77, b"NBS2".as_slice())
    );
    assert_eq!(
        Stage::decode(&direct_bytes)
            .unwrap()
            .manifest_id(OperationId(31)),
        ManifestId(31)
    );
    let shared = Stage {
        shared: Some(ManifestId(31)),
        ..direct.clone()
    };
    let shared_bytes = shared.encode();
    assert_eq!(
        (shared_bytes.len(), &shared_bytes[..4]),
        (77, b"NBS2".as_slice())
    );
    assert_eq!(
        Stage::decode(&shared_bytes)
            .unwrap()
            .manifest_id(OperationId(88)),
        ManifestId(31)
    );
    let header = SharedManifest::from_stage(&direct);
    assert_eq!(
        (
            header.encode().len(),
            SharedManifest::decode(&header.encode()).unwrap()
        ),
        (49, header)
    );
    header.check_stage(&shared).unwrap();
    assert!(
        header
            .check_stage(&Stage {
                chunks: 6,
                ..direct.clone()
            })
            .is_err()
    );
    let mut bad_stage = shared_bytes.to_vec();
    bad_stage[4] = 0;
    assert!(
        Stage::decode(&bad_stage).is_err()
            && Stage::decode(&shared_bytes[..61]).is_err()
            && Stage::decode(&direct_bytes[..60]).is_err()
    );
    let mut bad_header = header.encode();
    bad_header[0] = 2;
    assert!(SharedManifest::decode(&bad_header).is_err());

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        volume::Store::new(
            volume::device::Group::create_image(dir.path().join("cache"), 64 << 20).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let blob = NativeBlob::initialize(store.clone()).unwrap();
    let (dataset, operation, body) = (DatasetId(7), OperationId(77), vec![7; 8192]);
    let original = blob.prepare(dataset, operation, &mut &body[..]).unwrap();
    let mut cursor = blob.manifest(&original).unwrap();
    let _item = cursor.next_chunk().unwrap().unwrap();
    assert!(cursor.next_chunk().unwrap().is_none());
    drop(cursor);

    let ptrs = store
        .get(&keys::manifest_key(dataset, operation, 0))
        .unwrap()
        .map(|b| Block::decode(&b).unwrap().ptrs)
        .unwrap();
    let base_ptr = ptrs[0];
    drop(ptrs);

    let mut stage = Stage::decode(
        &store
            .get(&keys::stage(dataset, operation))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    stage.logical = 4 * body.len() as u64 - 1;
    stage.chunks = 4;
    stage.hash = ChunkId::from_bytes(&vec![7; stage.logical as usize]);
    let receipt = stage.receipt(dataset, operation).unwrap();
    let mut corrupt_ptrs = vec![base_ptr; 4];
    corrupt_ptrs[1].raw_len -= 2;
    store
        .transaction(|tx| {
            tx.put(&keys::stage(dataset, operation), &stage.encode())?;
            tx.put(
                &keys::manifest_key(dataset, operation, 0),
                &Block::encode_extents(1, &corrupt_ptrs)?,
            )
        })
        .unwrap();

    let generation = store.generation().unwrap();
    let mut tx = store.begin_write().unwrap();
    let result = blob.clone_receipt_in(&mut tx, &receipt);
    assert!(matches!(result, Err(Error::Corruption(_))));
    tx.abort().unwrap();
    assert_eq!(store.generation().unwrap(), generation);
    assert!(
        store
            .get(&keys::shared_manifest(dataset, operation.into()))
            .unwrap()
            .is_none()
    );
}

#[test]
fn inline_clone_pins_extents_with_zero_slab_reads_and_survives_source_release() -> Result<()> {
    use contracts::slab::SlabPort;

    use contracts::test_support::{ReadSpy, Spy};

    let dir = tempfile::tempdir()?;
    let store = Arc::new(volume::Store::new(
        volume::device::Group::create_image(dir.path().join("inline_clone"), 64 << 20)?,
        volume::Limits::default(),
    )?);
    let base = NativeBlob::initialize(store.clone())?;
    let reads = Arc::new(Spy::default());
    let counting: Arc<dyn SlabPort> = Arc::new(ReadSpy {
        inner: base.slab().clone(),
        reads: reads.clone(),
    });
    let blob = NativeBlob::open_with_slab(store.clone(), counting, base.fabric().cloned())?;

    let dataset = DatasetId(15);
    let body = vec![42u8; 4096];
    let original = blob.prepare(dataset, OperationId(3), &mut &body[..])?;

    let reads_before = reads.count();
    let mut tx = store.begin_write()?;
    let cloned = blob.clone_receipt_in(&mut tx, &original)?;
    tx.commit()?;
    assert_eq!(reads.count(), reads_before);

    let mut cursor = blob.manifest(&original)?;
    while let Some((_, ptr)) = cursor.next_extent()? {
        blob.slab().release(&ptr.unwrap())?;
    }
    drop(cursor);

    let mut actual = Vec::new();
    blob.read_range(&cloned, 0, body.len() as u64, &mut actual)?;
    assert_eq!(actual, body);
    Ok(())
}

#[test]
fn raw_manifest_enumeration_crosses_pages_and_releases_scan_memory() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(volume::Store::new(
        volume::device::Group::create_image(dir.path().join("manifest-pages"), 64 << 20)?,
        volume::Limits {
            cache_bytes: 0,
            ..volume::Limits::default()
        },
    )?);
    let blob = NativeBlob::initialize(store.clone())?;
    let dataset = DatasetId(17);
    let operation = OperationId(8);
    let body = vec![3; 4096];
    let original = blob.prepare(dataset, operation, &mut &body[..])?;
    let expected_ptr = {
        let bytes = store
            .get(&keys::manifest_key(dataset, operation, 0))?
            .ok_or_else(|| Error::corruption("missing seeded manifest"))?;
        Block::decode(&bytes)?.ptrs[0]
    };
    let mut stage = {
        let bytes = store
            .get(&keys::stage(dataset, operation))?
            .ok_or_else(|| Error::corruption("missing seeded stage"))?;
        Stage::decode(&bytes)?
    };
    let rows = 33;
    stage.chunks = rows;
    stage.logical = rows * u64::from(expected_ptr.raw_len);
    let receipt = stage.receipt(dataset, original.operation_id)?;
    let db = volume::kv::Database::raw(store.clone(), b"manifest-lease")?;
    for native in [false, true] {
        let tx = if native {
            db.begin_native_write()?
        } else {
            db.begin_write()?
        };
        tx.with_raw_kv(|raw| {
            let encoded = Block::encode_extents(1, &[expected_ptr])?;
            for row in 1..rows {
                raw.put(
                    &keys::manifest_key(dataset, operation, row * u64::from(expected_ptr.raw_len)),
                    &encoded,
                )?;
            }
            raw.put(&keys::manifest_key(dataset, OperationId(9), 0), &encoded)?;
            let baseline = store.budget_stats().used_bytes;
            let mut ptrs = Vec::with_capacity(rows as usize);
            collect_manifest_ptrs(raw, &receipt, &stage, &mut ptrs)?;
            assert_eq!(ptrs, vec![expected_ptr; rows as usize]);
            assert_eq!(store.budget_stats().used_bytes, baseline);

            // Failure in a later page must drop that page's lease too.
            raw.delete(&keys::manifest_key(
                dataset,
                operation,
                16 * u64::from(expected_ptr.raw_len),
            ))?;
            let baseline = store.budget_stats().used_bytes;
            ptrs.clear();
            assert!(matches!(
                collect_manifest_ptrs(raw, &receipt, &stage, &mut ptrs),
                Err(Error::Corruption(_))
            ));
            assert_eq!(store.budget_stats().used_bytes, baseline);
            Ok(())
        })?;
        drop(tx);
    }
    Ok(())
}
