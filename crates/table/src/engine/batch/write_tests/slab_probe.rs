use super::*;
use crate::test_support::{
    K4TableCluster, ReplicatedTableKvBridge, assert_primary_to_follower_failover_parity,
    assert_zero_residual_storage, get, tkey,
};
use contracts::slab::{CompactReport, ExtentPtr, SlabPort};
use model::cdc::Sketch;

struct Meter {
    slab: Arc<dyn SlabPort>,
    bridge: Arc<ReplicatedTableKvBridge>,
    puts: AtomicUsize,
    bytes: AtomicUsize,
    releases: AtomicUsize,
    approvals: parking_lot::Mutex<Vec<(usize, usize, usize)>>,
}

impl Meter {
    fn counts(&self) -> (usize, usize, usize) {
        (
            self.puts.load(Ordering::Relaxed),
            self.bytes.load(Ordering::Relaxed),
            self.releases.load(Ordering::Relaxed),
        )
    }
}

impl KvDurabilityPort for Meter {
    fn before_write(&self, scope: u64) -> Result<()> {
        self.bridge.before_write(scope)
    }
    fn commit_kv_ops(&self, scope: u64, ops: &[u8]) -> Result<bool> {
        self.approvals.lock().push(self.counts());
        self.bridge.commit_kv_ops(scope, ops)
    }
}

impl SlabPort for Meter {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        self.puts.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(raw.len(), Ordering::Relaxed);
        self.slab.put(raw)
    }
    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        self.puts.fetch_add(chunks.len(), Ordering::Relaxed);
        self.bytes.fetch_add(
            chunks.iter().map(|(raw, _)| raw.len()).sum(),
            Ordering::Relaxed,
        );
        self.slab.put_batch(chunks)
    }
    fn put_stream(&self, input: &mut dyn std::io::Read) -> Result<Vec<ExtentPtr>> {
        self.slab.put_stream(input)
    }
    fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        self.slab.put_aligned(raw, frame_bytes)
    }
    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        self.slab.pin(ptr)
    }
    fn get(&self, ptr: &ExtentPtr) -> Result<bytes::Bytes> {
        self.slab.get(ptr)
    }
    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<bytes::Bytes>> {
        self.slab.get_batch(ptrs)
    }
    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        self.releases.fetch_add(1, Ordering::Relaxed);
        self.slab.release(ptr)
    }
    fn compact(&self) -> Result<CompactReport> {
        self.slab.compact()
    }
}

fn exercise_split(cluster: &K4TableCluster, shard: usize, round: usize) -> Result<Vec<TableKey>> {
    let store = &cluster.primary_stores[shard];
    let meter = Arc::new(Meter {
        slab: cluster.slab.clone(),
        bridge: ReplicatedTableKvBridge::primary(
            store.clone(),
            cluster.follower_stores[shard].clone(),
        ),
        puts: AtomicUsize::new(0),
        bytes: AtomicUsize::new(0),
        releases: AtomicUsize::new(0),
        approvals: parking_lot::Mutex::default(),
    });
    let engine = TableEngine::with_bridge(
        store.clone(),
        meter.clone(),
        meter.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    // Five sparse rows plus the counter fill the first chunk. The sixth row
    // trips the savepoint limit while still inline, isolating probe traffic.
    let mut ops = put_ops(8);
    let mut keys = Vec::new();
    let mut bytes = 0;
    for (i, op) in ops.iter_mut().enumerate() {
        let BatchWriteOp::Put(item) = op else {
            unreachable!()
        };
        let pk = format!("s{shard}-r{round}-{i}");
        keys.push(tkey(&pk, Some(1)));
        item.insert("pk".into(), AttributeValue::S(pk));
        item.remove("value");
        if i >= 6 {
            let size = if i == 6 { 8192 } else { 300 << 10 };
            item.insert("payload".into(), AttributeValue::S("x".repeat(size)));
            bytes += crate::engine::codec::encode_item_bytes(item)?.len();
        }
    }
    let mut invalid = ops.clone();
    if let BatchWriteOp::Put(item) = &mut invalid[7] {
        // Five LSI entries, a base row and a counter cannot fit by themselves.
        item.insert("value".into(), AttributeValue::N("2".into()));
    }
    assert!(
        engine
            .batch_write(&batch(invalid))
            .is_err_and(|e| is_write_op_limit_error(&e))
    );
    assert!(meter.approvals.lock().is_empty());
    assert_eq!(meter.counts(), (0, 0, 0));
    assert!(get(&engine, TID, keys[0].clone(), true)?.is_none());

    assert!(
        engine
            .batch_write(&batch(ops.clone()))?
            .unprocessed
            .is_empty()
    );
    assert_eq!(*meter.approvals.lock(), [(0, 0, 0), (3, bytes, 0)]);
    assert_eq!(meter.counts(), (3, bytes, 0));
    for (key, op) in keys.iter().zip(ops) {
        let BatchWriteOp::Put(item) = op else {
            unreachable!()
        };
        assert_eq!(get(&engine, TID, key.clone(), true)?, Some(item));
    }
    Ok(keys)
}

#[test]
fn split_suffix_only_writes_slabs_during_execution() -> Result<()> {
    let mut cluster = K4TableCluster::new("batch-probe")?;
    let mut schema = batch_schema(5);
    schema.incarnation = 1;
    for engine in &cluster.primary_engines {
        engine.create_table(&schema)?;
    }
    let mut keys = vec![Vec::new(); cluster.shard_count()];
    for round in 0..2 {
        if round == 1 {
            std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
            cluster.restart();
        }
        cluster.primary_engines.clear();
        cluster.follower_engines.clear();
        cluster.primary_stores.clear();
        for (shard, path) in cluster.primary_paths.iter().enumerate() {
            let store = Arc::new(Store::new(
                Group::open(std::slice::from_ref(path))?,
                Limits {
                    max_write_operations: 6,
                    ..Limits::default()
                },
            )?);
            cluster.primary_stores.push(store);
            keys[shard].extend(exercise_split(&cluster, shard, round)?);
        }
        cluster.restart();
        assert_primary_to_follower_failover_parity(&mut cluster, TID, &keys)?;
    }
    for engine in &cluster.primary_engines {
        engine.delete_table(TID)?;
    }
    assert_zero_residual_storage(&cluster.primary_stores, &[TID], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[TID], &cluster.slab)
}
