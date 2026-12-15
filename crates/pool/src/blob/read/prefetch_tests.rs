use super::*;
use bytes::Bytes;
use contracts::{
    frames::{FrameCredit, FrameSink},
    slab::{Codec, ContentId, SlabId, SlabPort},
};
use model::{AtomicPeak, DatasetId, OperationId, cdc};
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    sync::{Arc, atomic::AtomicUsize, mpsc},
    time::Duration,
};
use volume::{Limits, Store, device::Group};

const CHUNK_BYTES: usize = cdc::MAX_BYTES;
const CHUNKS: usize = 16;

#[derive(Default)]
struct Decoded {
    live: AtomicUsize,
    peak: AtomicPeak,
}

struct UncachedChunk {
    data: Vec<u8>,
    decoded: Arc<Decoded>,
}

impl AsRef<[u8]> for UncachedChunk {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for UncachedChunk {
    fn drop(&mut self) {
        self.decoded
            .live
            .fetch_sub(self.data.len(), Ordering::Relaxed);
    }
}

struct UncachedSlab {
    decoded: Arc<Decoded>,
    calls: AtomicUsize,
    first_batch_ready: mpsc::Sender<()>,
    other_batch_ready: Mutex<mpsc::Receiver<()>>,
}

impl SlabPort for UncachedSlab {
    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        let decoded = ptrs
            .iter()
            .map(|ptr| {
                let data = chunk(ptr.byte_offset as usize / CHUNK_BYTES);
                assert_eq!(data.len(), ptr.raw_len as usize);
                assert_eq!(ContentId::from_bytes(&data), ptr.content_id);
                let live = self.decoded.live.fetch_add(data.len(), Ordering::Relaxed) + data.len();
                self.decoded.peak.observe(live as u64);
                Bytes::from_owner(UncachedChunk {
                    data,
                    decoded: self.decoded.clone(),
                })
            })
            .collect();
        if self.calls.fetch_add(1, Ordering::Relaxed) == 0 {
            // Hold both first batches live concurrently, regardless of scheduling.
            self.first_batch_ready.send(()).unwrap();
            self.other_batch_ready
                .lock()
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
        }
        Ok(decoded)
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        Ok(self.get_batch(std::slice::from_ref(ptr))?.pop().unwrap())
    }

    contracts::reject_slab_writes!();
}

fn chunk(index: usize) -> Vec<u8> {
    vec![index as u8 + 1; CHUNK_BYTES]
}

fn max_chunk_manifest(store: &Store) -> PreparedReceipt {
    let mut digest = blake3::Hasher::new();
    let ptrs: Vec<_> = (0..CHUNKS)
        .map(|index| {
            let raw = chunk(index);
            digest.update(&raw);
            ExtentPtr {
                content_id: ContentId::from_bytes(&raw),
                slab_id: SlabId(1),
                byte_offset: (index * CHUNK_BYTES) as u32,
                stored_len: CHUNK_BYTES as u32,
                raw_len: CHUNK_BYTES as u32,
                codec: Codec::Raw,
                delta_base: None,
            }
        })
        .collect();
    install_manifest(store, &ptrs, ChunkId(*digest.finalize().as_bytes()))
}

fn install_manifest(store: &Store, ptrs: &[ExtentPtr], hash: ChunkId) -> PreparedReceipt {
    let dataset = DatasetId(7);
    let operation = OperationId(831);
    let stage = Stage {
        kind: crate::blob::StageKind::Prepared,
        epoch: 2,
        logical: ptrs.iter().map(|ptr| u64::from(ptr.raw_len)).sum(),
        chunks: ptrs.len() as u64,
        hash,
        shared: None,
        merkle_digest: false,
    };
    store
        .transaction(|tx| {
            crate::blob::batch::write_manifest(tx, dataset, operation, 0, ptrs)?;
            tx.put(&keys::stage(dataset, operation), &stage.encode())
        })
        .unwrap();
    stage.receipt(dataset, operation).unwrap()
}

fn concurrent_reads(read: impl Fn(Arc<NativeBlob>, &PreparedReceipt, &Decoded) + Sync) {
    let dir = tempfile::tempdir().unwrap();
    let group = Group::create_image(dir.path().join("prefetch.img"), 128 << 20).unwrap();
    let limits = Limits {
        cache_bytes: 0,
        ..Limits::for_memory_budget(8 << 20).unwrap()
    };
    let store = Arc::new(Store::new(group, limits).unwrap());
    let (first_ready, first_batch) = mpsc::channel();
    let (second_ready, second_batch) = mpsc::channel();
    let slab = |first_batch_ready, other_batch_ready| {
        Arc::new(UncachedSlab {
            decoded: Arc::new(Decoded::default()),
            calls: AtomicUsize::new(0),
            first_batch_ready,
            other_batch_ready: Mutex::new(other_batch_ready),
        })
    };
    let slabs = [
        slab(first_ready, second_batch),
        slab(second_ready, first_batch),
    ];
    let readers = [
        NativeBlob::initialize_with_slab(store.clone(), slabs[0].clone(), None).unwrap(),
        NativeBlob::open_with_slab(store.clone(), slabs[1].clone(), None).unwrap(),
    ];
    let receipt = max_chunk_manifest(&store);
    let baseline = store.budget_stats().used_bytes;
    // Leave room for both read leases and metadata, with less than a third read lease free.
    let pressure = store
        .reserve_memory(store.limits().memory_bytes - baseline - 2 * READ_BYTES - (1 << 20))
        .unwrap();
    std::thread::scope(|scope| {
        for (blob, slab) in readers.into_iter().zip(slabs) {
            let (read, receipt) = (&read, &receipt);
            scope.spawn(move || {
                read(Arc::new(blob), receipt, &slab.decoded);
                assert_eq!(slab.decoded.live.load(Ordering::Relaxed), 0);
                assert!(slab.calls.load(Ordering::Relaxed) > 1);
            });
        }
    });
    drop(pressure);
    assert_eq!(store.budget_stats().used_bytes, baseline);
}

#[test]
fn range_prefetch_accounts_for_concurrent_uncached_batches_and_partial_chunks() {
    concurrent_reads(|blob, receipt, decoded| {
        let mut output = blake3::Hasher::new();
        blob.range(receipt, 0, receipt.logical_bytes, &mut output)
            .unwrap();
        assert_eq!(*output.finalize().as_bytes(), receipt.content_hash.0);
        assert_eq!(decoded.peak.load(), READ_BYTES as u64);

        let snapshot = blob.store().snapshot().unwrap();
        let head = snapshot.reserve_memory(4096).unwrap();
        let body = blob
            .pinned_body(snapshot, receipt.clone(), head, false)
            .unwrap();
        let mut output = Vec::new();
        body.copy((CHUNK_BYTES - 1) as u64, 2, &mut output).unwrap();
        assert_eq!(output, [1, 2]);
    });
}

#[derive(Default)]
struct RetainingSink {
    digest: blake3::Hasher,
    loans: VecDeque<Bytes>,
}

impl FrameSink for RetainingSink {
    fn frame_bytes(&self) -> usize {
        CHUNK_BYTES
    }

    fn reserve_credit(&mut self) -> Result<FrameCredit> {
        if self.loans.len() == 2 {
            self.loans.pop_front();
        }
        Ok(Box::new(()))
    }

    fn push(&mut self, _: FrameCredit, data: Bytes) -> Result<()> {
        self.digest.update(&data);
        self.loans.push_back(data);
        Ok(())
    }
}

#[test]
fn frame_prefetch_accounts_for_concurrent_uncached_batches_and_outstanding_loans() {
    concurrent_reads(|blob, receipt, decoded| {
        let mut sink = RetainingSink::default();
        blob.range_frames(receipt, 0, receipt.logical_bytes, &mut sink)
            .unwrap();
        assert_eq!(*sink.digest.finalize().as_bytes(), receipt.content_hash.0);
        assert_eq!(decoded.peak.load(), READ_BYTES as u64);
        assert_eq!(decoded.live.load(Ordering::Relaxed), 2 * CHUNK_BYTES);
        assert_eq!(blob.frame_read_stats().live_chunk_loans, 2);
        assert!(blob.store().budget_stats().used_bytes >= READ_BYTES);
        drop(sink);
        assert_eq!(blob.frame_read_stats().live_chunk_loans, 0);
    });
}

#[test]
fn cold_delta_base_is_admitted_before_range_or_frame_decode() {
    let dir = tempfile::tempdir().unwrap();
    let group = Group::create_image(dir.path().join("cold-delta.img"), 128 << 20).unwrap();
    let limits = Limits {
        cache_bytes: 0,
        ..Limits::default()
    };
    let store = Arc::new(Store::new(group, limits).unwrap());
    let writer = NativeBlob::initialize(store.clone()).unwrap();
    let base_len = contracts::slab::MAX_CHUNK_BYTES as usize;
    let mut base = crate::test_support::pattern_bytes(base_len, 0xdead_beef);
    base[..base_len / 4].fill(0);
    let mut target = base[base_len - 32 * 1024..].to_vec();
    target[128..256].fill(0x3c);
    let sketch = cdc::Sketch([1, 2, 3]);
    let base_ptr = writer.slab().put_batch(&[(&base, sketch)]).unwrap()[0];
    let target_ptr = writer.slab().put_batch(&[(&target, sketch)]).unwrap()[0];
    assert_eq!(base_ptr.codec, Codec::Zstd);
    assert_eq!(target_ptr.codec, Codec::Delta);
    assert_eq!(target_ptr.delta_base, base_ptr.as_base());
    let receipt = install_manifest(&store, &[target_ptr], ChunkId::from_bytes(&target));
    drop(writer);

    // A fresh fabric has no prepared dictionary. The Store also disables its Slab read cache.
    let blob = NativeBlob::open(store.clone()).unwrap();
    let fabric = blob.fabric().unwrap();
    let baseline = store.budget_stats().used_bytes;
    let pressure = store
        .reserve_memory(store.limits().memory_bytes - baseline - READ_BYTES - 2 * CHUNK_BYTES)
        .unwrap();
    let mut sink = RetainingSink::default();
    assert!(matches!(
        blob.range_frames(&receipt, 0, 1, &mut sink),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(sink.loans.is_empty());
    drop(pressure);

    let pressure = store
        .reserve_memory(store.limits().memory_bytes - baseline - 4 * CHUNK_BYTES)
        .unwrap();
    let mut output = Vec::new();
    assert!(matches!(
        blob.range(&receipt, 0, 1, &mut output),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(output.is_empty());
    assert_eq!(fabric.reader().stats().direct_1hop_reads, 0);
    drop(pressure);

    blob.range(&receipt, 0, 1, &mut output).unwrap();
    assert_eq!(output, target[..1]);
    assert_eq!(fabric.reader().stats().direct_1hop_reads, 2);
    blob.range_frames(&receipt, 0, 1, &mut sink).unwrap();
    assert_eq!(sink.loans[0].as_ref(), &target[..1]);
    assert_eq!(fabric.reader().stats().direct_1hop_reads, 4);
    drop(sink);
    assert_eq!(store.budget_stats().used_bytes, baseline);
}
