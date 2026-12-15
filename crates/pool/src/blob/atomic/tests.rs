use super::*;
use contracts::BlobPort;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[test]
fn frozen_small_shared_context_and_batched_refresh_preserve_leases_and_reject_corrupt_bytes()
-> Result<()> {
    let mut noise = vec![0; 64 * 1024];
    blake3::Hasher::new()
        .update(b"native compression probe")
        .finalize_xof()
        .fill(&mut noise);
    assert!(!replication::slab::should_try_compress(&noise));
    assert!(replication::slab::should_try_compress(
        &b"level=info status=200 request_id=abc123\n".repeat(2048)
    ));
    assert!(replication::slab::should_try_compress(
        &noise[..64].repeat(1024)
    ));
    assert!(replication::slab::should_try_compress(&[b'a'; 64]));

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("pool.img");
    let store = Arc::new(volume::Store::new(
        volume::device::Group::create_image(&path, 64 << 20)?,
        volume::Limits {
            cache_bytes: 0,
            ..Default::default()
        },
    )?);
    let blob = NativeBlob::initialize(store.clone())?;
    let dataset = DatasetId(9);

    let baseline = store.budget_stats().used_bytes;
    let mut body = vec![0; MAX_SMALL_BYTES];
    blake3::Hasher::new()
        .update(b"owned raw upload")
        .finalize_xof()
        .fill(&mut body);
    let borrowed = blob.encode_small(dataset, &body)?;
    let reservation = store.reserve_memory(body.capacity())?;
    let frozen = contracts::puts::VerifiedBufferedPut::new(
        body.clone(),
        MAX_SMALL_BYTES,
        Box::new(reservation),
    )?
    .into_bytes();
    let frozen_ptr = frozen.as_ptr();
    assert_ne!(frozen_ptr, body.as_ptr());
    {
        let encoded = blob.encode_frozen_small(dataset, &frozen)?;
        assert_eq!(encoded.hash, borrowed.hash);
        assert_eq!(
            encoded
                .chunks
                .iter()
                .map(|c| c.logical as usize)
                .sum::<usize>(),
            MAX_SMALL_BYTES
        );
        let mut at = 0;
        for (fc, bc) in encoded.chunks.iter().zip(&borrowed.chunks) {
            let end = at + fc.logical as usize;
            let Some(Payload::SharedRaw(slice)) = &fc.payload else {
                panic!("incompressible chunk should keep SharedRaw")
            };
            assert_eq!(
                (fc.hash, slice.as_ptr() as usize),
                (bc.hash, frozen_ptr as usize + at)
            );
            at = end;
        }
        assert_eq!(
            store.budget_stats().used_bytes,
            baseline + borrowed._memory.bytes() + encoded._memory.bytes() + MAX_SMALL_BYTES
        );
    }
    let loan = frozen.slice(..1);
    drop(frozen);
    assert_eq!(
        store.budget_stats().used_bytes,
        baseline + borrowed._memory.bytes() + MAX_SMALL_BYTES
    );
    drop(loan);
    assert_eq!(
        store.budget_stats().used_bytes,
        baseline + borrowed._memory.bytes()
    );

    let mut hits = blob.encode_small(dataset, &body)?;
    let mut mismatch = blob.encode_small(dataset, &body)?;
    mismatch.chunks[0]
        .payload
        .as_mut()
        .unwrap()
        .owned_bytes_mut()[0] ^= 1;
    let mut tx = store.begin_write()?;
    blob.prepare_encoded_in(&mut tx, &borrowed)?;
    tx.commit()?;
    drop(borrowed);

    let reused = blob.encode_frozen_small(dataset, &Bytes::from(body))?;
    assert!(
        reused
            .chunks
            .iter()
            .all(|c| c.payload.is_none() && c.verified.is_some())
            && reused.body_backing.is_none()
    );
    let frozen_copy = Bytes::from(vec![7; MAX_SMALL_BYTES]);
    let zero_copy = blob.encode_frozen_small(dataset, &frozen_copy)?;
    assert!(
        zero_copy.body_backing.is_some()
            && zero_copy
                .chunks
                .iter()
                .map(|c| c.logical as usize)
                .sum::<usize>()
                == MAX_SMALL_BYTES
            && zero_copy
                .chunks
                .iter()
                .all(|c| matches!(c.payload, Some(Payload::SharedRaw(_))))
    );
    drop((reused, zero_copy, frozen_copy));

    blob.refresh_encoded(std::slice::from_mut(&mut hits))?;
    assert!(
        hits.chunks
            .iter()
            .all(|c| c.verified.is_some() && c.payload.is_none())
    );
    assert!(matches!(
        blob.refresh_encoded(std::slice::from_mut(&mut mismatch)),
        Err(Error::Corruption(_))
    ));
    drop((hits, mismatch));

    let mut first = vec![0; 65536];
    blake3::Hasher::new()
        .update(b"request-local-raw-codec-test")
        .finalize_xof()
        .fill(&mut first);
    let expected_first = first.clone();
    let second = vec![8; 16384];
    let baseline = store.budget_stats().used_bytes;
    let independent = [
        blob.encode_small(dataset, &first)?,
        blob.encode_small(dataset, &second)?,
    ];
    let shared = blob.encode_many_small(dataset, &[&first, &second])?;
    for (a, b) in independent.iter().zip(&shared) {
        assert_eq!((a.hash, a.logical), (b.hash, b.logical));
        for (ac, bc) in a.chunks.iter().zip(&b.chunks) {
            let (ap, bp) = (ac.payload.as_ref().unwrap(), bc.payload.as_ref().unwrap());
            assert_eq!(ap.as_slice(), bp.as_slice());
        }
    }
    drop(independent);
    first.fill(0);
    assert_eq!(
        store.budget_stats().used_bytes,
        baseline + shared.iter().map(|b| b._memory.bytes()).sum::<usize>()
    );
    let mut tx = store.begin_write()?;
    let receipts = blob.prepare_many_encoded_in(&mut tx, &[&shared[0], &shared[1]])?;
    tx.commit()?;
    drop(shared);
    for (receipt, expected) in receipts.iter().zip([&expected_first, &second]) {
        let mut actual = Vec::new();
        blob.read_range(receipt, 0, receipt.logical_bytes, &mut actual)?;
        assert_eq!(&actual, expected);
    }

    let oversized = vec![0; MAX_SMALL_BYTES + 1];
    assert!(matches!(
        blob.encode_many_small(dataset, &[&oversized]),
        Err(Error::InvalidArgument(_))
    ));
    assert!(
        blob.encode_many_small(dataset, &[&b""[..]; MAX_ATOMIC_BLOBS + 1])
            .is_err()
    );
    assert!(
        blob.encode_many_small(dataset, &[&oversized[..MAX_SMALL_BYTES]; 3])
            .is_err()
    );

    let mut manifest = blob.manifest(&receipts[1])?;
    let (_, ptr) = manifest.next_extent()?.unwrap();
    let ptr = ptr.unwrap();
    drop(manifest);
    assert_eq!(ptr.raw_len as usize, second.len());
    let mut corrupt = blob.encode_small(dataset, &second)?;
    corrupt.chunks[0].logical += 1;
    let (baseline, generation) = (store.budget_stats().used_bytes, store.generation()?);
    assert!(matches!(
        blob.refresh_encoded(std::slice::from_mut(&mut corrupt)),
        Err(Error::Corruption(_))
    ));
    assert_eq!(
        (
            store.budget_stats().used_bytes,
            store.generation()?,
            store.activity().read_views,
            blob.inner.active.load(Ordering::Acquire)
        ),
        (baseline, generation, 0, 0)
    );
    Ok(())
}

#[test]
fn pin_extent_dedup_hit_performs_zero_slab_reads_and_survives_first_delete() -> Result<()> {
    use contracts::test_support::{ReadSpy, Spy};

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("dedup_pin.img");
    let store = Arc::new(volume::Store::new(
        volume::device::Group::create_image(&path, 64 << 20)?,
        volume::Limits::default(),
    )?);
    let base = NativeBlob::initialize(store.clone())?;
    let reads = Arc::new(Spy::default());
    let counting_slab: Arc<dyn SlabPort> = Arc::new(ReadSpy {
        inner: base.slab().clone(),
        reads: reads.clone(),
    });
    let blob = NativeBlob::open_with_slab(store.clone(), counting_slab, base.fabric().cloned())?;

    let dataset = DatasetId(12);
    let mut payload = vec![0u8; 96 * 1024];
    blake3::Hasher::new()
        .update(b"sf19-zero-read-pin")
        .finalize_xof()
        .fill(&mut payload);

    let first = blob.encode_small(dataset, &payload)?;
    let mut tx1 = store.begin_write()?;
    let receipt1 = blob.prepare_encoded_in(&mut tx1, &first)?;
    tx1.commit()?;

    let mut second = blob.encode_small(dataset, &payload)?;
    assert!(second.chunks.iter().all(|c| c.verified.is_some()));
    blob.refresh_encoded(std::slice::from_mut(&mut second))?;
    let reads_before = reads.count();
    let _guard = blob.materialize_encoded(&mut second)?;
    let mut tx2 = store.begin_write()?;
    let receipt2 = blob.prepare_encoded_in(&mut tx2, &second)?;
    tx2.commit()?;
    _guard.disarm();
    assert_eq!(reads.count(), reads_before);

    let mut cursor = blob.manifest(&receipt1)?;
    while let Some((_, ptr)) = cursor.next_extent()? {
        blob.slab().release(&ptr.unwrap())?;
    }
    drop(cursor);

    let mut actual = Vec::new();
    blob.read_range(&receipt2, 0, payload.len() as u64, &mut actual)?;
    assert_eq!(actual, payload);
    Ok(())
}

struct TrackingSlab {
    inner: Arc<dyn SlabPort>,
    puts: Arc<AtomicUsize>,
    pins: Arc<AtomicUsize>,
    releases: Arc<AtomicUsize>,
}

impl TrackingSlab {
    fn new(
        inner: Arc<dyn SlabPort>,
    ) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let puts = Arc::new(AtomicUsize::new(0));
        let pins = Arc::new(AtomicUsize::new(0));
        let releases = Arc::new(AtomicUsize::new(0));
        (
            Self {
                inner,
                puts: Arc::clone(&puts),
                pins: Arc::clone(&pins),
                releases: Arc::clone(&releases),
            },
            puts,
            pins,
            releases,
        )
    }
}

impl SlabPort for TrackingSlab {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let ptr = self.inner.put(raw)?;
        self.puts.fetch_add(1, Ordering::Relaxed);
        Ok(ptr)
    }
    fn put_batch(&self, chunks: &[(&[u8], model::cdc::Sketch)]) -> Result<Vec<ExtentPtr>> {
        let ptrs = self.inner.put_batch(chunks)?;
        self.puts.fetch_add(ptrs.len(), Ordering::Relaxed);
        Ok(ptrs)
    }
    fn put_stream(&self, input: &mut dyn std::io::Read) -> Result<Vec<ExtentPtr>> {
        let ptrs = self.inner.put_stream(input)?;
        self.puts.fetch_add(ptrs.len(), Ordering::Relaxed);
        Ok(ptrs)
    }
    fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        let ptrs = self.inner.put_aligned(raw, frame_bytes)?;
        self.puts.fetch_add(ptrs.len(), Ordering::Relaxed);
        Ok(ptrs)
    }
    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        let pinned = self.inner.pin(ptr)?;
        self.pins.fetch_add(1, Ordering::Relaxed);
        Ok(pinned)
    }
    fn pin_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<ExtentPtr>> {
        let pinned = self.inner.pin_batch(ptrs)?;
        self.pins.fetch_add(pinned.len(), Ordering::Relaxed);
        Ok(pinned)
    }
    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.inner.get(ptr)
    }
    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        self.inner.get_batch(ptrs)
    }
    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        self.inner.release(ptr)?;
        self.releases.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn release_batch(&self, ptrs: &[ExtentPtr]) -> Result<()> {
        self.inner.release_batch(ptrs)?;
        self.releases.fetch_add(ptrs.len(), Ordering::Relaxed);
        Ok(())
    }
    fn compact(&self) -> Result<contracts::slab::CompactReport> {
        self.inner.compact()
    }
}

fn release_receipt_extents(blob: &NativeBlob, receipt: &PreparedReceipt) -> Result<()> {
    let mut cursor = blob.manifest(receipt)?;
    while let Some((_, ptr)) = cursor.next_extent()? {
        blob.slab().release(&ptr.unwrap())?;
    }
    Ok(())
}

#[test]
fn prepare_encoded_abort_drop_and_overlay_release_puts_and_dedup_pins() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("guard_abort_drop.img");
    let store = Arc::new(volume::Store::new(
        volume::device::Group::create_image(&path, 64 << 20)?,
        volume::Limits::default(),
    )?);
    let base = NativeBlob::initialize(store.clone())?;
    let fabric = base.fabric().cloned().expect("native blob has SlabFabric");
    let (tracking, puts, pins, releases) = TrackingSlab::new(base.slab().clone());
    let blob = NativeBlob::open_with_slab(store.clone(), Arc::new(tracking), Some(fabric.clone()))?;

    let dataset = DatasetId(19);
    let mut p1 = vec![0u8; 40 * 1024];
    blake3::Hasher::new()
        .update(b"issue-830-base-payload")
        .finalize_xof()
        .fill(&mut p1);
    let mut p2 = vec![0u8; 40 * 1024];
    blake3::Hasher::new()
        .update(b"issue-830-staged-payload")
        .finalize_xof()
        .fill(&mut p2);

    // Commit p1 so its chunks exist in CAS for subsequent dedup-pin paths.
    let enc_base = blob.encode_small(dataset, &p1)?;
    let mut tx0 = store.begin_write()?;
    let receipt_base = blob.prepare_encoded_in(&mut tx0, &enc_base)?;
    tx0.commit()?;
    let base_live_bytes = fabric.cas_index().live_bytes();
    assert!(base_live_bytes > 0);

    let enc_dup = blob.encode_small(dataset, &p1)?;
    assert!(
        enc_dup.chunks.iter().all(|c| c.verified.is_some()),
        "p1 chunks should hit CAS dedup pin path"
    );
    let enc_new = blob.encode_small(dataset, &p2)?;
    assert!(
        enc_new.chunks.iter().all(|c| c.payload.is_some()),
        "p2 chunks should hit slab put_batch path"
    );
    let new_chunks = enc_new.chunks.len();
    let dup_chunks = enc_dup.chunks.len();
    let new_content_ids: Vec<ContentId> =
        enc_new.chunks.iter().map(|c| ContentId(c.hash.0)).collect();

    // 1. Explicit tx.abort() releases both payload puts and dedup pins.
    let (puts_before, pins_before, rel_before) = (
        puts.load(Ordering::Relaxed),
        pins.load(Ordering::Relaxed),
        releases.load(Ordering::Relaxed),
    );
    let mut tx_abort = store.begin_write()?;
    let _ = blob.prepare_many_encoded_in(&mut tx_abort, &[&enc_new, &enc_dup])?;
    assert_eq!(puts.load(Ordering::Relaxed) - puts_before, new_chunks);
    assert_eq!(pins.load(Ordering::Relaxed) - pins_before, dup_chunks);
    assert_eq!(releases.load(Ordering::Relaxed), rel_before);
    assert!(
        new_content_ids
            .iter()
            .all(|cid| fabric.cas_index().lookup_live_ptr(*cid).is_some())
    );
    tx_abort.abort()?;
    assert_eq!(
        releases.load(Ordering::Relaxed) - rel_before,
        new_chunks + dup_chunks
    );
    assert!(
        new_content_ids
            .iter()
            .all(|cid| fabric.cas_index().lookup_live_ptr(*cid).is_none())
    );
    assert_eq!(fabric.cas_index().live_bytes(), base_live_bytes);

    // 2. Implicit drop(tx) without commit releases both payload puts and dedup pins.
    let rel_before = releases.load(Ordering::Relaxed);
    {
        let mut tx_drop = store.begin_write()?;
        let _ = blob.prepare_encoded_in(&mut tx_drop, &enc_new)?;
        let _ = blob.prepare_encoded_in(&mut tx_drop, &enc_dup)?;
    }
    assert_eq!(
        releases.load(Ordering::Relaxed) - rel_before,
        new_chunks + dup_chunks
    );
    assert!(
        new_content_ids
            .iter()
            .all(|cid| fabric.cas_index().lookup_live_ptr(*cid).is_none())
    );
    assert_eq!(fabric.cas_index().live_bytes(), base_live_bytes);

    // 3. Overlay kv::WriteTransaction (prepare_encoded_kv) dropped without commit releases extents.
    let db = kv::Database::raw(store.clone(), b"issue830_overlay")?;
    let rel_before = releases.load(Ordering::Relaxed);
    {
        let overlay_tx = db.begin_write()?;
        overlay_tx.with_raw_kv(|raw| blob.prepare_encoded_kv(raw, &enc_new))?;
        overlay_tx.with_raw_kv(|raw| blob.prepare_encoded_kv(raw, &enc_dup))?;
    }
    assert_eq!(
        releases.load(Ordering::Relaxed) - rel_before,
        new_chunks + dup_chunks
    );
    assert!(
        new_content_ids
            .iter()
            .all(|cid| fabric.cas_index().lookup_live_ptr(*cid).is_none())
    );
    assert_eq!(fabric.cas_index().live_bytes(), base_live_bytes);

    // 4. Successful commit retains both payload puts and dedup pins and remains readable.
    let rel_before = releases.load(Ordering::Relaxed);
    let mut tx_ok = store.begin_write()?;
    let receipts = blob.prepare_many_encoded_in(&mut tx_ok, &[&enc_new, &enc_dup])?;
    tx_ok.commit()?;
    assert_eq!(releases.load(Ordering::Relaxed), rel_before);

    let mut read_new = Vec::new();
    blob.read_range(&receipts[0], 0, p2.len() as u64, &mut read_new)?;
    assert_eq!(read_new, p2);
    let mut read_dup = Vec::new();
    blob.read_range(&receipts[1], 0, p1.len() as u64, &mut read_dup)?;
    assert_eq!(read_dup, p1);

    // Releasing the original base receipt must leave committed dedup receipt readable.
    release_receipt_extents(&blob, &receipt_base)?;
    let mut read_dup_after = Vec::new();
    blob.read_range(&receipts[1], 0, p1.len() as u64, &mut read_dup_after)?;
    assert_eq!(read_dup_after, p1);

    // Releasing all committed receipts must drop CAS live_bytes to exact 0 (zero leaked refcounts).
    release_receipt_extents(&blob, &receipts[0])?;
    release_receipt_extents(&blob, &receipts[1])?;
    assert_eq!(fabric.cas_index().live_bytes(), 0);
    Ok(())
}

#[test]
fn prepare_encoded_commit_failure_releases_puts_and_dedup_pins() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("guard_commit_fail.img");
    let store = Arc::new(volume::Store::new(
        volume::device::Group::create_image(&path, 64 << 20)?,
        volume::Limits::default(),
    )?);
    let base = NativeBlob::initialize(store.clone())?;
    let fabric = base.fabric().cloned().expect("native blob has SlabFabric");
    let (tracking, puts, pins, releases) = TrackingSlab::new(base.slab().clone());
    let blob = NativeBlob::open_with_slab(store.clone(), Arc::new(tracking), Some(fabric.clone()))?;

    let dataset = DatasetId(23);
    let mut p1 = vec![0u8; 40 * 1024];
    blake3::Hasher::new()
        .update(b"issue-830-fail-base")
        .finalize_xof()
        .fill(&mut p1);
    let mut p2 = vec![0u8; 40 * 1024];
    blake3::Hasher::new()
        .update(b"issue-830-fail-new")
        .finalize_xof()
        .fill(&mut p2);

    let enc_base = blob.encode_small(dataset, &p1)?;
    let mut tx0 = store.begin_write()?;
    let receipt_base = blob.prepare_encoded_in(&mut tx0, &enc_base)?;
    tx0.commit()?;
    let mut base_ptrs = Vec::new();
    let mut cursor = blob.manifest(&receipt_base)?;
    while let Some((_, ptr)) = cursor.next_extent()? {
        base_ptrs.push(ptr.unwrap());
    }
    drop(cursor);
    let base_live_bytes = fabric.cas_index().live_bytes();
    assert!(base_live_bytes > 0);

    let enc_dup = blob.encode_small(dataset, &p1)?;
    let enc_new = blob.encode_small(dataset, &p2)?;
    let new_chunks = enc_new.chunks.len();
    let dup_chunks = enc_dup.chunks.len();
    let new_content_ids: Vec<ContentId> =
        enc_new.chunks.iter().map(|c| ContentId(c.hash.0)).collect();

    let (puts_before, pins_before, rel_before) = (
        puts.load(Ordering::Relaxed),
        pins.load(Ordering::Relaxed),
        releases.load(Ordering::Relaxed),
    );
    let mut tx_fail = store.begin_write()?;
    let _ = blob.prepare_many_encoded_in(&mut tx_fail, &[&enc_new, &enc_dup])?;
    tx_fail.inject_fault(Some(volume::device::FaultInjection {
        event: 1,
        action: volume::device::FaultAction::FailBefore,
    }))?;
    assert!(
        tx_fail.commit().is_err(),
        "injected FailBefore must fail commit"
    );
    assert_eq!(puts.load(Ordering::Relaxed) - puts_before, new_chunks);
    assert_eq!(pins.load(Ordering::Relaxed) - pins_before, dup_chunks);
    assert_eq!(
        releases.load(Ordering::Relaxed) - rel_before,
        new_chunks + dup_chunks
    );
    assert!(
        new_content_ids
            .iter()
            .all(|cid| fabric.cas_index().lookup_live_ptr(*cid).is_none())
    );
    assert_eq!(fabric.cas_index().live_bytes(), base_live_bytes);

    // Releasing the committed base extents must leave exact 0 live bytes in CAS.
    blob.slab().release_batch(&base_ptrs)?;
    assert_eq!(fabric.cas_index().live_bytes(), 0);
    Ok(())
}

#[test]
fn overlay_commit_rejection_before_append_releases_puts_and_dedup_pins() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dataset = DatasetId(29);
    let mut p1 = vec![0u8; 40 * 1024];
    blake3::Hasher::new()
        .update(b"issue-830-pre-append-base")
        .finalize_xof()
        .fill(&mut p1);
    let mut p2 = vec![0u8; 40 * 1024];
    blake3::Hasher::new()
        .update(b"issue-830-pre-append-new")
        .finalize_xof()
        .fill(&mut p2);

    // 1. Store fenced by another writer before this overlay batch reaches WAL append.
    {
        let path = dir.path().join("guard_overlay_fenced.img");
        let store = Arc::new(volume::Store::new(
            volume::device::Group::create_image(&path, 64 << 20)?,
            volume::Limits::default(),
        )?);
        let base = NativeBlob::initialize(store.clone())?;
        let fabric = base.fabric().cloned().expect("native blob has SlabFabric");
        let (tracking, puts, pins, releases) = TrackingSlab::new(base.slab().clone());
        let blob =
            NativeBlob::open_with_slab(store.clone(), Arc::new(tracking), Some(fabric.clone()))?;

        let enc_base = blob.encode_small(dataset, &p1)?;
        let mut tx0 = store.begin_write()?;
        let receipt_base = blob.prepare_encoded_in(&mut tx0, &enc_base)?;
        tx0.commit()?;
        let mut base_ptrs = Vec::new();
        let mut cursor = blob.manifest(&receipt_base)?;
        while let Some((_, ptr)) = cursor.next_extent()? {
            base_ptrs.push(ptr.unwrap());
        }
        drop(cursor);
        let base_live_bytes = fabric.cas_index().live_bytes();
        assert!(base_live_bytes > 0);

        let enc_dup = blob.encode_small(dataset, &p1)?;
        let enc_new = blob.encode_small(dataset, &p2)?;
        let new_chunks = enc_new.chunks.len();
        let dup_chunks = enc_dup.chunks.len();
        let new_content_ids: Vec<ContentId> =
            enc_new.chunks.iter().map(|c| ContentId(c.hash.0)).collect();

        let db = kv::Database::raw(store.clone(), b"issue830_fenced")?;
        let (puts_before, pins_before, rel_before) = (
            puts.load(Ordering::Relaxed),
            pins.load(Ordering::Relaxed),
            releases.load(Ordering::Relaxed),
        );
        let overlay_tx = db.begin_write()?;
        overlay_tx.with_raw_kv(|raw| blob.prepare_encoded_kv(raw, &enc_new))?;
        overlay_tx.with_raw_kv(|raw| blob.prepare_encoded_kv(raw, &enc_dup))?;
        assert_eq!(puts.load(Ordering::Relaxed) - puts_before, new_chunks);
        assert_eq!(pins.load(Ordering::Relaxed) - pins_before, dup_chunks);

        // Another writer fences the store before `overlay_tx` attempts WAL append.
        store.inject_overlay_wal_sync_failure_after_write()?;
        let fence_err = store
            .put_kv(b"issue830/other-writer-fence", b"boom")
            .unwrap_err();
        assert_eq!(fence_err.kind(), model::ErrorKind::OutcomeUnknown);
        assert!(store.is_fenced());

        // `overlay_tx.commit()` sees the pre-existing fence (OutcomeUnknown) before its WAL append
        // and must roll back every staged put and dedup pin.
        let commit_err = overlay_tx.commit().unwrap_err();
        assert_eq!(commit_err.kind(), model::ErrorKind::OutcomeUnknown);
        assert_eq!(
            releases.load(Ordering::Relaxed) - rel_before,
            new_chunks + dup_chunks
        );
        assert!(
            new_content_ids
                .iter()
                .all(|cid| fabric.cas_index().lookup_live_ptr(*cid).is_none())
        );
        assert_eq!(fabric.cas_index().live_bytes(), base_live_bytes);

        blob.slab().release_batch(&base_ptrs)?;
        assert_eq!(fabric.cas_index().live_bytes(), 0);
    }

    // 2. Prior-epoch ring-full preflush fails with OutcomeUnknown before incoming WAL append.
    {
        let path = dir.path().join("guard_overlay_preflush_fail.img");
        let store = Arc::new(volume::Store::new(
            volume::device::Group::create_image(&path, 64 << 20)?,
            volume::Limits::default(),
        )?);
        let base = NativeBlob::initialize(store.clone())?;
        let fabric = base.fabric().cloned().expect("native blob has SlabFabric");
        let (tracking, puts, pins, releases) = TrackingSlab::new(base.slab().clone());
        let blob =
            NativeBlob::open_with_slab(store.clone(), Arc::new(tracking), Some(fabric.clone()))?;

        let enc_base = blob.encode_small(dataset, &p1)?;
        let mut tx0 = store.begin_write()?;
        let receipt_base = blob.prepare_encoded_in(&mut tx0, &enc_base)?;
        tx0.commit()?;
        let mut base_ptrs = Vec::new();
        let mut cursor = blob.manifest(&receipt_base)?;
        while let Some((_, ptr)) = cursor.next_extent()? {
            base_ptrs.push(ptr.unwrap());
        }
        drop(cursor);
        let base_live_bytes = fabric.cas_index().live_bytes();
        assert!(base_live_bytes > 0);

        // Keep prior epochs buffered in the overlay WAL until the ring is nearly full so the
        // incoming batch deterministically hits the pre-append `flush_overlay_state` path.
        store.set_overlay_flush_threshold_bytes(usize::MAX)?;
        let ring_cap = store.overlay_wal_ring_capacity()?;
        let filler_val = vec![0x5Au8; 64 * 1024];
        let mut seq = 0u64;
        while ring_cap.saturating_sub(store.overlay_wal_used_bytes()?) > 80 * 1024 {
            let key = format!("issue830/fill/{seq:06}");
            store.put_kv(key.as_bytes(), &filler_val)?;
            seq += 1;
        }
        // Top off with small 4 KiB frames until less than 2 pages remain in the ring.
        let small_val = vec![0xA5u8; 3 * 1024];
        while ring_cap.saturating_sub(store.overlay_wal_used_bytes()?)
            > 2 * volume::PAGE_BYTES as u64
        {
            let key = format!("issue830/fill-small/{seq:06}");
            store.put_kv(key.as_bytes(), &small_val)?;
            seq += 1;
        }

        let enc_dup = blob.encode_small(dataset, &p1)?;
        let enc_new = blob.encode_small(dataset, &p2)?;
        let new_chunks = enc_new.chunks.len();
        let dup_chunks = enc_dup.chunks.len();
        let new_content_ids: Vec<ContentId> =
            enc_new.chunks.iter().map(|c| ContentId(c.hash.0)).collect();

        let db = kv::Database::raw(store.clone(), b"issue830_preflush")?;
        let (puts_before, pins_before, rel_before) = (
            puts.load(Ordering::Relaxed),
            pins.load(Ordering::Relaxed),
            releases.load(Ordering::Relaxed),
        );
        let overlay_tx = db.begin_write()?;
        overlay_tx.with_raw_kv(|raw| blob.prepare_encoded_kv(raw, &enc_new))?;
        overlay_tx.with_raw_kv(|raw| blob.prepare_encoded_kv(raw, &enc_dup))?;
        assert_eq!(puts.load(Ordering::Relaxed) - puts_before, new_chunks);
        assert_eq!(pins.load(Ordering::Relaxed) - pins_before, dup_chunks);

        // Inject a WAL checkpoint failure so flushing the older epoch returns OutcomeUnknown
        // before any byte of `overlay_tx` reaches the WAL.
        store.inject_overlay_wal_checkpoint_failure()?;
        let commit_err = overlay_tx.commit().unwrap_err();
        assert_eq!(commit_err.kind(), model::ErrorKind::OutcomeUnknown);
        assert!(store.is_fenced());
        assert_eq!(
            releases.load(Ordering::Relaxed) - rel_before,
            new_chunks + dup_chunks
        );
        assert!(
            new_content_ids
                .iter()
                .all(|cid| fabric.cas_index().lookup_live_ptr(*cid).is_none())
        );
        assert_eq!(fabric.cas_index().live_bytes(), base_live_bytes);

        blob.slab().release_batch(&base_ptrs)?;
        assert_eq!(fabric.cas_index().live_bytes(), 0);
    }

    Ok(())
}

#[test]
fn overlay_wal_sync_failure_after_write_retains_extents_for_replayed_metadata() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("guard_overlay_sync_fail_replay.img");
    let dataset = DatasetId(31);
    let mut p1 = vec![0u8; 40 * 1024];
    blake3::Hasher::new()
        .update(b"issue-830-sync-fail-base")
        .finalize_xof()
        .fill(&mut p1);
    let mut p2 = vec![0u8; 40 * 1024];
    blake3::Hasher::new()
        .update(b"issue-830-sync-fail-new")
        .finalize_xof()
        .fill(&mut p2);

    let (receipt_base, receipt_new, receipt_dup) = {
        let store = Arc::new(volume::Store::new(
            volume::device::Group::create_image(&path, 64 << 20)?,
            volume::Limits::default(),
        )?);
        let base = NativeBlob::initialize(store.clone())?;
        let fabric = base.fabric().cloned().expect("native blob has SlabFabric");
        let (tracking, puts, pins, releases) = TrackingSlab::new(base.slab().clone());
        let blob =
            NativeBlob::open_with_slab(store.clone(), Arc::new(tracking), Some(fabric.clone()))?;

        let enc_base = blob.encode_small(dataset, &p1)?;
        let mut tx0 = store.begin_write()?;
        let receipt_base = blob.prepare_encoded_in(&mut tx0, &enc_base)?;
        tx0.commit()?;

        let enc_dup = blob.encode_small(dataset, &p1)?;
        let enc_new = blob.encode_small(dataset, &p2)?;
        let new_chunks = enc_new.chunks.len();
        let dup_chunks = enc_dup.chunks.len();
        let new_content_ids: Vec<ContentId> =
            enc_new.chunks.iter().map(|c| ContentId(c.hash.0)).collect();

        let db = kv::Database::raw(store.clone(), b"issue830_sync_fail")?;
        let (puts_before, pins_before, rel_before) = (
            puts.load(Ordering::Relaxed),
            pins.load(Ordering::Relaxed),
            releases.load(Ordering::Relaxed),
        );
        let overlay_tx = db.begin_write()?;
        let receipt_new = overlay_tx.with_raw_kv(|raw| blob.prepare_encoded_kv(raw, &enc_new))?;
        let receipt_dup = overlay_tx.with_raw_kv(|raw| blob.prepare_encoded_kv(raw, &enc_dup))?;
        assert_eq!(puts.load(Ordering::Relaxed) - puts_before, new_chunks);
        assert_eq!(pins.load(Ordering::Relaxed) - pins_before, dup_chunks);

        // Simulate a WAL sync_data failure after frame bytes have been written to the ring WAL.
        store.inject_overlay_wal_sync_failure_after_write()?;
        let commit_err = overlay_tx.commit().unwrap_err();
        assert_eq!(commit_err.kind(), model::ErrorKind::OutcomeUnknown);
        assert!(store.is_fenced());

        // Guards must have been disarmed so extents are retained for WAL replay.
        assert_eq!(releases.load(Ordering::Relaxed), rel_before);
        assert!(
            new_content_ids
                .iter()
                .all(|cid| fabric.cas_index().lookup_live_ptr(*cid).is_some())
        );

        (receipt_base, receipt_new, receipt_dup)
    };

    // Reopen the Store + NativeBlob: RingWal::replay() recovers the written Manifest/Stage rows,
    // and every replayed receipt must resolve to readable extents.
    let reopened_store = Arc::new(volume::Store::open(
        std::slice::from_ref(&path),
        volume::Limits::default(),
    )?);
    let reopened_blob = NativeBlob::open(reopened_store.clone())?;
    let reopened_fabric = reopened_blob
        .fabric()
        .cloned()
        .expect("reopened native blob has SlabFabric");

    let mut read_new = Vec::new();
    reopened_blob.read_range(&receipt_new, 0, p2.len() as u64, &mut read_new)?;
    assert_eq!(read_new, p2);

    let mut read_dup = Vec::new();
    reopened_blob.read_range(&receipt_dup, 0, p1.len() as u64, &mut read_dup)?;
    assert_eq!(read_dup, p1);

    // Releasing the original base receipt must leave the replayed dedup receipt readable.
    release_receipt_extents(&reopened_blob, &receipt_base)?;
    let mut read_dup_after = Vec::new();
    reopened_blob.read_range(&receipt_dup, 0, p1.len() as u64, &mut read_dup_after)?;
    assert_eq!(read_dup_after, p1);

    // Releasing all remaining receipts must drop CAS live_bytes to exact 0.
    release_receipt_extents(&reopened_blob, &receipt_new)?;
    release_receipt_extents(&reopened_blob, &receipt_dup)?;
    assert_eq!(reopened_fabric.cas_index().live_bytes(), 0);
    Ok(())
}
