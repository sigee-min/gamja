use super::*;
use crate::blob::{StageKind, read};
use contracts::BlobPort;
use model::{
    ChunkId, CommittedObject, DatasetId, Error, OperationDecision, OperationId, Result,
    UploadRequest,
};
use std::{
    io::{self, Read},
    sync::Arc,
};
use volume::{Limits, Store, device::Group};

fn commit_decision(receipt: &model::PreparedReceipt) -> OperationDecision {
    OperationDecision::Committed(CommittedObject {
        dataset_id: receipt.dataset_id,
        key: "obj".into(),
        generation: 1,
        receipt: receipt.clone(),
    })
}

fn abort_decision(dataset_id: DatasetId, operation_id: OperationId) -> OperationDecision {
    OperationDecision::Aborted(UploadRequest {
        dataset_id,
        operation_id,
        key: "obj".into(),
        expected_generation: 0,
    })
}

fn read_all(blob: &NativeBlob, receipt: &model::PreparedReceipt) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    blob.read_range(receipt, 0, receipt.logical_bytes, &mut out)?;
    Ok(out)
}

fn assert_stored_size(blob: &NativeBlob, prepared: &contracts::PreparedBlob) -> Result<()> {
    let mut manifest = blob.manifest(&prepared.receipt)?;
    let mut expected = 0u64;
    while let Some((_, extent)) = manifest.next_extent()? {
        expected += u64::from(extent.expect("native extent pointer").stored_len);
    }
    assert_eq!(prepared.stored_bytes, expected);
    Ok(())
}

struct FailAfterBytes {
    data: Vec<u8>,
    fail_at: usize,
    pos: usize,
}

impl Read for FailAfterBytes {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.fail_at {
            return Err(io::Error::other("simulated mid-stream failure"));
        }
        let n = buf.len().min(self.fail_at - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn small_new_blob_prepares_in_one_cow_commit_and_commits_via_wal_with_crash_recovery() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("oneshot_small.img");
    let data: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
    let ds = DatasetId(7);
    let op = OperationId(11);

    let receipt = {
        let store = Arc::new(Store::new(
            Group::create_image(&path, 32 << 20)?,
            Limits::default(),
        )?);
        let blob = NativeBlob::initialize(store.clone())?;

        let gen_before = store.generation()?;
        let prepared = blob.prepare_with_size(ds, op, &mut &data[..])?;
        assert_stored_size(&blob, &prepared)?;
        let receipt = prepared.receipt;
        assert_eq!(store.generation()? - gen_before, 1);

        let snap = store.snapshot()?;
        let stage = read::stage(&snap, ds, op)?;
        assert_eq!(stage.kind, StageKind::Prepared);
        assert_eq!(stage.epoch, 2);
        drop(snap);

        // Retry of prepared operation hits terminal path with zero CoW commits.
        let gen_before_retry = store.generation()?;
        let retry = blob.prepare_with_size(ds, op, &mut &data[..])?;
        assert_stored_size(&blob, &retry)?;
        assert_eq!(retry.receipt, receipt);
        assert_eq!(store.generation()?, gen_before_retry);

        let gen_before_commit = store.generation()?;
        blob.apply_decision(&commit_decision(&receipt))?;
        assert_eq!(store.generation()?, gen_before_commit);
        assert!(store.overlay_pending_ops() > 0);

        // Idempotent repeat commit must also succeed with zero CoW commits.
        blob.apply_decision(&commit_decision(&receipt))?;
        assert_eq!(store.generation()?, gen_before_commit);

        receipt
    };

    // Reopen Store without explicit overlay flush to verify RPO=0 WAL replay of Committed stage.
    let store = Arc::new(Store::new(Group::open(&[path])?, Limits::default())?);
    let blob = NativeBlob::open(store.clone())?;
    let snap = store.snapshot()?;
    let recovered = read::stage(&snap, ds, op)?;
    assert_eq!(recovered.kind, StageKind::Committed);
    assert_eq!(recovered.epoch, 2);
    drop(snap);

    assert_eq!(read_all(&blob, &receipt)?, data);
    assert!(matches!(
        blob.apply_decision(&abort_decision(ds, op)),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[test]
fn empty_zero_byte_blob_prepares_in_one_cow_commit_and_recovers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("oneshot_empty.img");
    let ds = DatasetId(7);
    let op = OperationId(22);

    let receipt = {
        let store = Arc::new(Store::new(
            Group::create_image(&path, 32 << 20)?,
            Limits::default(),
        )?);
        let blob = NativeBlob::initialize(store.clone())?;

        let gen_before = store.generation()?;
        let receipt = blob.prepare(ds, op, &mut &[][..])?;
        assert_eq!(store.generation()? - gen_before, 1);
        assert_eq!(receipt.logical_bytes, 0);
        assert_eq!(receipt.content_hash, ChunkId::from_bytes(&[]));

        let gen_before_commit = store.generation()?;
        blob.apply_decision(&commit_decision(&receipt))?;
        assert_eq!(store.generation()?, gen_before_commit);
        receipt
    };

    let store = Arc::new(Store::new(Group::open(&[path])?, Limits::default())?);
    let blob = NativeBlob::open(store.clone())?;
    let snap = store.snapshot()?;
    assert_eq!(read::stage(&snap, ds, op)?.kind, StageKind::Committed);
    drop(snap);
    assert!(read_all(&blob, &receipt)?.is_empty());
    Ok(())
}

#[test]
fn large_multibatch_blob_falls_back_to_claim_and_streams_batches() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("multibatch.img");
    let store = Arc::new(Store::new(
        Group::create_image(&path, 32 << 20)?,
        Limits::default(),
    )?);
    let blob = NativeBlob::initialize(store.clone())?;

    let data: Vec<u8> = (0..(2 * MAX_SMALL_BYTES + 137))
        .map(|i| (i % 251) as u8)
        .collect();
    let (mut batches, mut chunks, mut bytes) = (0usize, 0usize, 0usize);
    super::slice_stream(&mut &data[..], |raw| {
        if chunks == 16 || bytes + raw.len() > MAX_SMALL_BYTES {
            batches += 1;
            chunks = 0;
            bytes = 0;
        }
        chunks += 1;
        bytes += raw.len();
        Ok(())
    })?;
    batches += usize::from(chunks != 0);
    assert!(batches > 1);

    let gen_before = store.generation()?;
    let prepared = blob.prepare_with_size(DatasetId(7), OperationId(33), &mut &data[..])?;
    assert_stored_size(&blob, &prepared)?;
    let receipt = prepared.receipt;
    assert_eq!(store.generation()? - gen_before, 1 + batches as u64);
    assert_eq!(read_all(&blob, &receipt)?, data);
    Ok(())
}

#[test]
fn zero_codec_stream_returns_real_zero_stored_bytes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("zero.img"), 32 << 20)?,
        Limits::default(),
    )?);
    let blob = NativeBlob::initialize(store)?;
    let payload = vec![0u8; 128 * 1024];
    let prepared =
        blob.prepare_with_size(DatasetId(7), OperationId(34), &mut payload.as_slice())?;
    assert_eq!(prepared.receipt.logical_bytes, payload.len() as u64);
    assert_eq!(prepared.stored_bytes, 0);
    assert_stored_size(&blob, &prepared)
}

#[test]
fn existing_pending_stage_hits_resume_path_and_completes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("resume.img");
    let store = Arc::new(Store::new(
        Group::create_image(&path, 32 << 20)?,
        Limits::default(),
    )?);
    let blob = NativeBlob::initialize(store.clone())?;
    let ds = DatasetId(7);
    let op = OperationId(44);

    let data: Vec<u8> = (0..(2 * MAX_SMALL_BYTES + 64))
        .map(|i| (i % 241) as u8)
        .collect();
    let mut partial = FailAfterBytes {
        data: data.clone(),
        fail_at: MAX_SMALL_BYTES + 512 * 1024,
        pos: 0,
    };
    assert!(blob.prepare(ds, op, &mut partial).is_err());

    let snap = store.snapshot()?;
    let pending = read::stage(&snap, ds, op)?;
    assert_eq!(pending.kind, StageKind::Pending);
    assert!(pending.logical > 0);
    drop(snap);

    assert!(matches!(
        blob.prepare(ds, op, &mut &b"wrong prefix"[..]),
        Err(Error::Conflict(_))
    ));
    // Simulate a process restart with only the durable pending prefix left.
    drop(blob);
    drop(store);
    let store = Arc::new(Store::new(Group::open(&[path])?, Limits::default())?);
    let blob = NativeBlob::open(store.clone())?;
    let prepared = blob.prepare_with_size(ds, op, &mut &data[..])?;
    assert_stored_size(&blob, &prepared)?;
    let receipt = prepared.receipt;
    assert_eq!(read_all(&blob, &receipt)?, data);
    blob.apply_decision(&commit_decision(&receipt))?;
    assert_eq!(
        read::stage(&store.snapshot()?, ds, op)?.kind,
        StageKind::Committed
    );
    Ok(())
}

fn mixed_multichunk_payload(approx_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(approx_bytes);
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    while out.len() < approx_bytes {
        // Alternate compressible runs with pseudo-random bytes so FastCDC cuts >= 4 varied chunks.
        let pattern = b"gamja-parallel-zstd-parity-segment-0123456789abcdef\n";
        for _ in 0..1024 {
            if out.len() >= approx_bytes {
                break;
            }
            let take = pattern.len().min(approx_bytes - out.len());
            out.extend_from_slice(&pattern[..take]);
        }
        for _ in 0..(48 * 1024) {
            if out.len() >= approx_bytes {
                break;
            }
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push(state as u8);
        }
    }
    out
}

#[test]
fn multichunk_parallel_blake3_and_zstd_matches_sequential_encoding_byte_for_byte() -> Result<()> {
    let data = mixed_multichunk_payload(900 * 1024);
    assert!(data.len() <= MAX_SMALL_BYTES);

    let dir = tempfile::tempdir()?;
    let seq_store = Arc::new(Store::new(
        Group::create_image(dir.path().join("seq.img"), 32 << 20)?,
        Limits::default(),
    )?);
    NativeBlob::initialize(seq_store.clone())?;
    let ds = DatasetId(17);

    // Sequential per-chunk encoding baseline via Chunk::encode_input.
    let mut seq_chunks = Vec::new();
    model::cdc::slice_with_super_features(&data, model::cdc::FastCdcParams::DEFAULT, |raw, sk| {
        seq_chunks.push(super::encoded::Chunk::encode_input(
            None,
            super::encoded::RawInput::Borrowed(raw),
            sk,
        )?);
        Ok(())
    })?;
    assert!(
        seq_chunks.len() >= 4 && seq_chunks.len() <= 16,
        "expected 4..=16 chunks for parallel oneshot parity test, got {}",
        seq_chunks.len()
    );

    // Parallel NativeBlob::prepare oneshot encoding on a fresh store.
    let par_store = Arc::new(Store::new(
        Group::create_image(dir.path().join("par.img"), 32 << 20)?,
        Limits::default(),
    )?);
    let par_blob = NativeBlob::initialize(par_store.clone())?;
    let receipt = par_blob.prepare(ds, OperationId(1), &mut &data[..])?;
    assert_eq!(receipt.logical_bytes, data.len() as u64);
    assert_eq!(receipt.content_hash, ChunkId::from_bytes(&data));
    assert_eq!(read_all(&par_blob, &receipt)?, data);

    let mut cursor = par_blob.manifest(&receipt)?;
    let mut index = 0usize;
    while let Some((entry, ptr)) = cursor.next_extent()? {
        let seq = &seq_chunks[index];
        let ptr = ptr.expect("slab manifest stores ExtentPtr");
        assert_eq!(entry.logical_bytes, seq.logical);
        assert_eq!(ptr.raw_len, seq.logical);
        assert_eq!(ChunkId(ptr.content_id.0), seq.hash);
        let decoded = par_blob.slab().get(&ptr)?;
        assert_eq!(ChunkId::from_bytes(&decoded), seq.hash);
        index += 1;
    }
    assert_eq!(index, seq_chunks.len());
    drop(cursor);

    // Second prepare on the same store must deduplicate all >=4 chunks via SlabFabric CAS.
    let dedup_before = par_blob.fabric().map_or(0, |f| f.cas_index().dedup_hits());
    let dedup_receipt = par_blob.prepare(ds, OperationId(2), &mut &data[..])?;
    assert_eq!(dedup_receipt.content_hash, receipt.content_hash);
    assert_eq!(dedup_receipt.logical_bytes, receipt.logical_bytes);
    assert!(
        par_blob
            .fabric()
            .is_some_and(|f| f.cas_index().dedup_hits() >= dedup_before + seq_chunks.len() as u64)
    );
    assert_eq!(read_all(&par_blob, &dedup_receipt)?, data);
    Ok(())
}

/// Real [`SlabFabric`] wrapper with exact live-reference accounting and an injected failure that
/// fires after the `fail_on`-th idempotent release batch was already applied by the fabric.
struct AbortSlab {
    inner: Arc<replication::slab::SlabFabric>,
    live: std::sync::atomic::AtomicI64,
    applied: parking_lot::Mutex<std::collections::HashSet<[u8; 32]>>,
    idempotent_calls: std::sync::atomic::AtomicUsize,
    fail_before: std::sync::atomic::AtomicBool,
    fail_on: std::sync::atomic::AtomicUsize,
}

impl AbortSlab {
    fn acquired(&self, count: usize) {
        self.live
            .fetch_add(count as i64, std::sync::atomic::Ordering::SeqCst);
    }

    fn live(&self) -> i64 {
        self.live.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl contracts::slab::SlabPort for AbortSlab {
    fn put(&self, raw: &[u8]) -> Result<contracts::slab::ExtentPtr> {
        let ptr = self.inner.put(raw)?;
        self.acquired(1);
        Ok(ptr)
    }
    fn put_batch(
        &self,
        chunks: &[(&[u8], model::cdc::Sketch)],
    ) -> Result<Vec<contracts::slab::ExtentPtr>> {
        let ptrs = self.inner.put_batch(chunks)?;
        self.acquired(ptrs.len());
        Ok(ptrs)
    }
    fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<contracts::slab::ExtentPtr>> {
        let ptrs = self.inner.put_stream(input)?;
        self.acquired(ptrs.len());
        Ok(ptrs)
    }
    fn put_aligned(
        &self,
        raw: &[u8],
        frame_bytes: usize,
    ) -> Result<Vec<contracts::slab::ExtentPtr>> {
        let ptrs = self.inner.put_aligned(raw, frame_bytes)?;
        self.acquired(ptrs.len());
        Ok(ptrs)
    }
    fn pin(&self, ptr: &contracts::slab::ExtentPtr) -> Result<contracts::slab::ExtentPtr> {
        let pinned = self.inner.pin(ptr)?;
        self.acquired(1);
        Ok(pinned)
    }
    fn get(&self, ptr: &contracts::slab::ExtentPtr) -> Result<bytes::Bytes> {
        self.inner.get(ptr)
    }
    fn get_batch(&self, ptrs: &[contracts::slab::ExtentPtr]) -> Result<Vec<bytes::Bytes>> {
        self.inner.get_batch(ptrs)
    }
    fn release(&self, ptr: &contracts::slab::ExtentPtr) -> Result<()> {
        self.inner.release(ptr)?;
        self.live.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    fn release_idempotent_batch(
        &self,
        items: &[([u8; 32], contracts::slab::ExtentPtr)],
    ) -> Result<()> {
        use std::sync::atomic::Ordering;
        if self.fail_before.load(Ordering::SeqCst) {
            return Err(Error::OutcomeUnknown(
                "injected crash before release".into(),
            ));
        }
        self.inner.release_idempotent_batch(items)?;
        let mut seen = self.applied.lock();
        let fresh = items
            .iter()
            .filter(|(token, _)| seen.insert(*token))
            .count();
        drop(seen);
        self.live.fetch_sub(fresh as i64, Ordering::SeqCst);
        let call = self.idempotent_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == self.fail_on.load(Ordering::SeqCst) {
            return Err(Error::OutcomeUnknown(
                "injected crash after releasing abort extents".into(),
            ));
        }
        Ok(())
    }
    fn compact(&self) -> Result<contracts::slab::CompactReport> {
        self.inner.compact()
    }
}

const ABORT_BLOCKS: usize = 2 * stage::MAX_CLEANUP_BLOCKS + 8;

struct AbortFixture {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    slab: Arc<AbortSlab>,
    blob: NativeBlob,
    ptrs: Vec<contracts::slab::ExtentPtr>,
}

/// One PENDING upload whose Manifest spans `ABORT_BLOCKS` single-extent blocks, so its abort
/// needs three bounded cleanup batches.
fn abort_fixture(dataset: DatasetId, operation: OperationId) -> Result<AbortFixture> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("abort.img"), 32 << 20)?,
        Limits::default(),
    )?);
    let slab = Arc::new(AbortSlab {
        inner: test_support::default_local_slab(&store)?,
        live: 0.into(),
        applied: parking_lot::Mutex::new(std::collections::HashSet::new()),
        idempotent_calls: 0.into(),
        fail_before: false.into(),
        fail_on: usize::MAX.into(),
    });
    let blob = NativeBlob::initialize_with_slab(
        store.clone(),
        slab.clone(),
        Some(Arc::clone(&slab.inner)),
    )?;
    let raws: Vec<Vec<u8>> = (0..ABORT_BLOCKS)
        .map(|i| format!("abort-chunk-{i:04}-").repeat(8).into_bytes())
        .collect();
    let batch: Vec<(&[u8], model::cdc::Sketch)> = raws
        .iter()
        .map(|raw| (raw.as_slice(), model::cdc::Sketch::ZERO))
        .collect();
    let ptrs = contracts::slab::SlabPort::put_batch(slab.as_ref(), &batch)?;
    blob.claim(dataset, operation)?;
    let mut tx = store.begin_write_wait(WRITER_WAIT)?;
    let mut offset = 0u64;
    for ptr in &ptrs {
        batch::write_manifest(
            &mut tx,
            dataset,
            operation,
            offset,
            std::slice::from_ref(ptr),
        )?;
        offset += u64::from(ptr.raw_len);
    }
    tx.commit()?;
    Ok(AbortFixture {
        _dir: dir,
        store,
        slab,
        blob,
        ptrs,
    })
}

fn prefix_rows(store: &Store, prefix: &[u8]) -> Result<usize> {
    Ok(store
        .snapshot()?
        .scan_prefix(prefix, None, 128)?
        .entries
        .len())
}

fn manifest_rows(f: &AbortFixture, dataset: DatasetId, operation: OperationId) -> Result<usize> {
    prefix_rows(&f.store, &keys::manifest_prefix(dataset, operation))
}

fn intent_rows(f: &AbortFixture) -> Result<usize> {
    prefix_rows(
        &f.store,
        contracts::slab::release_intent::RELEASE_INTENT_PREFIX,
    )
}

fn is_live(f: &AbortFixture, ptr: &contracts::slab::ExtentPtr) -> bool {
    f.slab
        .inner
        .cas_index()
        .lookup_live_ptr(ptr.content_id)
        .is_some()
}

#[test]
fn multi_batch_abort_releases_every_upload_reference_before_acknowledging() -> Result<()> {
    let (dataset, operation) = (DatasetId(11), OperationId(41));
    let f = abort_fixture(dataset, operation)?;
    assert_eq!(manifest_rows(&f, dataset, operation)?, ABORT_BLOCKS);
    assert_eq!(f.slab.live(), ABORT_BLOCKS as i64);

    f.blob.apply_decision(&abort_decision(dataset, operation))?;

    assert_eq!(manifest_rows(&f, dataset, operation)?, 0);
    assert_eq!(intent_rows(&f)?, 0);
    assert_eq!(f.slab.live(), 0);
    assert!(f.ptrs.iter().all(|ptr| !is_live(&f, ptr)));
    let batches = ABORT_BLOCKS.div_ceil(stage::MAX_CLEANUP_BLOCKS);
    assert_eq!(
        f.slab
            .idempotent_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        batches
    );
    let stage = read::stage(&f.store.snapshot()?, dataset, operation)?;
    assert_eq!(stage.kind, StageKind::Aborted);

    // A duplicate replay of the acknowledged decision releases nothing twice.
    f.blob.apply_decision(&abort_decision(dataset, operation))?;
    assert_eq!(f.slab.live(), 0);
    Ok(())
}

#[test]
fn interrupted_abort_replays_durable_release_intent_without_leak_or_double_release() -> Result<()> {
    use std::sync::atomic::Ordering;
    let (dataset, operation) = (DatasetId(12), OperationId(42));
    let f = abort_fixture(dataset, operation)?;
    // A second, independent reference to an extent released by the interrupted second batch.
    let shared = f.ptrs[stage::MAX_CLEANUP_BLOCKS + 1];
    let survivor = contracts::slab::SlabPort::pin(f.slab.as_ref(), &shared)?;
    f.slab.fail_on.store(2, Ordering::SeqCst);

    assert!(matches!(
        f.blob.apply_decision(&abort_decision(dataset, operation)),
        Err(Error::OutcomeUnknown(_))
    ));
    // The interrupted batch's Manifest rows are gone, but its release intent survived the
    // failure, and the third batch was never started before the decision was acknowledged.
    assert_eq!(
        manifest_rows(&f, dataset, operation)?,
        ABORT_BLOCKS - 2 * stage::MAX_CLEANUP_BLOCKS
    );
    assert_eq!(intent_rows(&f)?, 1);

    f.slab.fail_on.store(usize::MAX, Ordering::SeqCst);
    f.blob.apply_decision(&abort_decision(dataset, operation))?;

    assert_eq!(manifest_rows(&f, dataset, operation)?, 0);
    assert_eq!(intent_rows(&f)?, 0);
    // Replaying the already-applied intent tokens never dropped the surviving reference.
    assert_eq!(f.slab.live(), 1);
    assert!(is_live(&f, &shared));
    assert_eq!(
        contracts::slab::SlabPort::get(f.slab.as_ref(), &survivor)?.as_ref(),
        format!("abort-chunk-{:04}-", stage::MAX_CLEANUP_BLOCKS + 1)
            .repeat(8)
            .as_bytes()
    );
    contracts::slab::SlabPort::release(f.slab.as_ref(), &survivor)?;
    assert_eq!(f.slab.live(), 0);
    assert!(f.ptrs.iter().all(|ptr| !is_live(&f, ptr)));
    Ok(())
}

#[test]
fn abort_cleanup_rejects_out_of_range_batch_limits() -> Result<()> {
    let (dataset, operation) = (DatasetId(13), OperationId(43));
    let f = abort_fixture(dataset, operation)?;
    f.blob.apply_decision(&abort_decision(dataset, operation))?;
    for limit in [0, stage::MAX_CLEANUP_BLOCKS + 1] {
        assert!(matches!(
            f.blob.cleanup_aborted(dataset, operation, limit),
            Err(Error::InvalidArgument(_))
        ));
    }
    let done = f
        .blob
        .cleanup_aborted(dataset, operation, stage::MAX_CLEANUP_BLOCKS)?;
    assert!(done.removed_blocks == 0 && !done.more);
    Ok(())
}

#[test]
fn stream_put_outcomes_match_published_extents_including_restart_resume() -> Result<()> {
    use model::{ObjectCondition, ObjectReference, PublicationRequest, PutOutcome};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("put-outcomes.img");
    let pool = crate::Pool::create_image(&path, 128 << 20, Limits::default())?;
    let dataset = DatasetId(7);
    let service = pool.offline_user_objects();
    let small = vec![7u8; 128 * 1024];
    let large: Vec<u8> = (0..2 * MAX_SMALL_BYTES + 137)
        .map(|i| (i % 251) as u8)
        .collect();
    let request = |key: &str| PublicationRequest {
        dataset_id: dataset,
        key: key.to_owned(),
        request_id: ChunkId::from_bytes(key.as_bytes()),
        signature: ChunkId::from_bytes(key.as_bytes()),
        condition: ObjectCondition::Missing,
        application_metadata: vec![],
    };
    let assert_outcome = |pool: &crate::Pool, outcome: PutOutcome| -> Result<()> {
        let PutOutcome::Committed { info, stored_bytes } = outcome else {
            panic!("local stream must be committed");
        };
        let ObjectReference::Blob(receipt) = info.reference else {
            panic!("stream must publish a Blob");
        };
        assert_stored_size(
            &pool.blob(),
            &contracts::PreparedBlob {
                receipt,
                stored_bytes,
            },
        )
    };
    assert_outcome(
        &pool,
        service
            .publication()
            .unwrap()
            .put_object_once(&request("one-shot"), &mut small.as_slice())?,
    )?;
    assert_outcome(
        &pool,
        service.put_object(
            dataset,
            "multi-batch",
            &mut large.as_slice(),
            ObjectCondition::Missing,
            &[],
        )?,
    )?;

    let resumable = request("resume-after-reopen");
    let pending =
        contracts::NamespacePublication::reserve_publication(pool.metadata().as_ref(), &resumable)?;
    let mut interrupted = FailAfterBytes {
        data: large.clone(),
        fail_at: MAX_SMALL_BYTES + 512 * 1024,
        pos: 0,
    };
    assert!(
        pool.blob()
            .prepare_with_size(dataset, pending.operation_id, &mut interrupted)
            .is_err()
    );
    let stage = read::stage(&pool.store.snapshot()?, dataset, pending.operation_id)?;
    assert_eq!(stage.kind, StageKind::Pending);
    assert!(stage.logical > 0);
    drop(service);
    drop(pool);

    let pool = crate::Pool::open(&[path], Limits::default())?;
    let service = pool.offline_user_objects();
    assert_outcome(
        &pool,
        service
            .publication()
            .unwrap()
            .put_object_once(&resumable, &mut large.as_slice())?,
    )?;
    let replay = service
        .publication()
        .unwrap()
        .put_object_once(&resumable, &mut large.as_slice())?;
    assert!(matches!(replay, PutOutcome::Replayed { .. }));
    Ok(())
}

#[test]
fn dataset_purge_recovers_before_and_after_slab_release() -> Result<()> {
    use contracts::slab::{SlabPort, release_intent::RELEASE_INTENT_PREFIX};
    use std::sync::atomic::Ordering;

    for before in [true, false] {
        let (dataset, operation) = (DatasetId(21), OperationId(71));
        let f = abort_fixture(dataset, operation)?;
        let survivor = f.slab.pin(&f.ptrs[0])?;
        f.slab.fail_before.store(before, Ordering::SeqCst);
        f.slab.fail_on.store(1, Ordering::SeqCst);
        assert!(matches!(
            f.blob.purge_dataset_batch(dataset, 64),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(manifest_rows(&f, dataset, operation)?, 0);
        assert_eq!(intent_rows(&f)?, 1);
        // Only the pending release remains after the last stage and manifest.
        assert_eq!(f.blob.dataset_key_count(dataset)?, 1);
        assert_eq!(
            f.slab.live(),
            if before { ABORT_BLOCKS as i64 + 1 } else { 1 }
        );
        let AbortFixture {
            _dir: dir,
            store,
            slab,
            blob,
            ptrs,
        } = f;
        drop((blob, slab, store));

        let store = Arc::new(Store::new(
            Group::open(&[dir.path().join("abort.img")])?,
            Limits::default(),
        )?);
        let blob = NativeBlob::open(store.clone())?;
        for _ in 0..2 {
            assert_eq!(blob.purge_dataset_batch(dataset, 64)?, 0);
            assert_eq!(blob.dataset_key_count(dataset)?, 0);
            assert_eq!(prefix_rows(&store, RELEASE_INTENT_PREFIX)?, 0);
            assert_eq!(
                blob.slab().get(&survivor)?.as_ref(),
                "abort-chunk-0000-".repeat(8).as_bytes()
            );
        }
        blob.slab().release(&survivor)?;
        let cas = blob.fabric().unwrap().cas_index();
        assert!(
            ptrs.iter()
                .all(|ptr| cas.lookup_live_ptr(ptr.content_id).is_none())
        );
        assert_eq!(cas.live_bytes(), 0);
    }
    Ok(())
}

#[test]
fn dataset_purge_resumes_after_gc_acknowledges_a_partial_batch() -> Result<()> {
    use std::sync::atomic::Ordering;
    let (dataset, operation) = (DatasetId(22), OperationId(72));
    let f = abort_fixture(dataset, operation)?;
    f.slab.fail_before.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.blob.purge_dataset_batch(dataset, 8),
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(manifest_rows(&f, dataset, operation)?, ABORT_BLOCKS - 8);
    f.slab.fail_before.store(false, Ordering::SeqCst);
    assert_eq!(
        crate::gc::drain_slab_release_intents(&f.store, f.slab.as_ref())?,
        8
    );
    assert_eq!(intent_rows(&f)?, 0);
    for (i, ptr) in f.ptrs.iter().enumerate() {
        assert_eq!(is_live(&f, ptr), i >= 8);
    }
    for _ in 0..ABORT_BLOCKS.div_ceil(8) {
        let deleted = f.blob.purge_dataset_batch(dataset, 8)?;
        assert!((1..=8).contains(&deleted));
    }
    assert_eq!(f.blob.purge_dataset_batch(dataset, 8)?, 0);
    assert_eq!(f.blob.dataset_key_count(dataset)?, 0);
    assert_eq!(intent_rows(&f)?, 0);
    assert_eq!(f.slab.live(), 0);
    assert_eq!(f.slab.inner.cas_index().live_bytes(), 0);
    Ok(())
}
