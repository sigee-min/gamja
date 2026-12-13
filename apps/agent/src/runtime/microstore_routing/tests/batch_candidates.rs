use super::*;
use contracts::{
    frames::Bytes,
    slab::{CompactReport, ExtentPtr},
};
use model::cdc::Sketch;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

#[derive(Default)]
struct Meter {
    live: AtomicUsize,
    peak: AtomicUsize,
    fetched: AtomicUsize,
}

// Measure from the first slab fetch, before decoding or rejecting a row.
// The decoder retains all chunks of a candidate until decoding finishes.
struct Chunk(Bytes, Arc<Meter>);

impl AsRef<[u8]> for Chunk {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        self.1.live.fetch_sub(self.0.len(), SeqCst);
    }
}

struct Probe(Arc<dyn SlabPort>, Arc<Meter>);

impl Probe {
    fn track(&self, bytes: Bytes) -> Bytes {
        let n = bytes.len();
        let live = self.1.live.fetch_add(n, SeqCst) + n;
        self.1.peak.fetch_max(live, SeqCst);
        self.1.fetched.fetch_add(n, SeqCst);
        Bytes::from_owner(Chunk(bytes, self.1.clone()))
    }
}

impl SlabPort for Probe {
    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.0.get(ptr).map(|b| self.track(b))
    }
    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        Ok(self
            .0
            .get_batch(ptrs)?
            .into_iter()
            .map(|b| self.track(b))
            .collect())
    }
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        self.0.put(raw)
    }
    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        self.0.put_batch(chunks)
    }
    fn put_stream(&self, input: &mut dyn std::io::Read) -> Result<Vec<ExtentPtr>> {
        self.0.put_stream(input)
    }
    fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        self.0.put_aligned(raw, frame_bytes)
    }
    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        self.0.pin(ptr)
    }
    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        self.0.release(ptr)
    }
    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        self.0.release_idempotent_batch(items)
    }
    fn compact(&self) -> Result<CompactReport> {
        self.0.compact()
    }
}

#[test]
fn four_shard_batch_reserves_before_fetching_rejected_candidates() -> Result<()> {
    let fx = MultiDiskFixture::open(4)?;
    let probe = Arc::new(Probe(fx.slab.clone(), Arc::default()));
    let router = MicroStoreTableRouter::new(
        fx.router.clone(),
        TableRuntimeConfig::default(),
        probe.clone(),
        None,
    );
    let mut req = BatchGetReq {
        page_bytes: None,
        tables: Vec::new(),
    };
    const SIZE: usize = 15 << 20;
    for shard in 0..4 {
        let id = fx.find_table_id_for_shard(shard, 500);
        let mut schema = user_schema(id, &format!("_gamja.idp.candidates{shard}"));
        schema.throughput = ProvisionedThroughput {
            read_capacity_units: 0,
            write_capacity_units: 0,
        };
        schema.ownership = TableOwnership::PlatformManaged {
            service: PlatformService::Idp,
        };
        router.create_table_with_id(&schema)?;
        let mut row = item("head", "live");
        row.insert("payload".into(), AttributeValue::B(vec![51; SIZE]));
        router.put_item(&PutItemReq {
            table_id: id,
            item: row,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        req.tables.push(BatchGetTableKeys {
            table_id: id,
            keys: vec![key("head")],
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        });
    }
    let meter = &probe.1;
    meter.fetched.store(0, SeqCst);
    meter.peak.store(0, SeqCst);
    let resp = router.batch_get(&req)?;
    assert_eq!(resp.tables[0].items.len(), 1);
    for slot in &resp.tables[1..] {
        assert!(slot.items.is_empty());
        assert_eq!(slot.unprocessed_keys, [key("head")]);
    }
    let peak = meter.peak.load(SeqCst);
    assert!(
        (SIZE..=MAX_PLATFORM_WIRE_FRAME_BYTES).contains(&peak),
        "{peak}"
    );
    // Even if the executor serializes all work, exactly one candidate may
    // have been fetched: the head retry with the entire grant.
    assert_eq!(meter.fetched.load(SeqCst), peak);
    assert_eq!(meter.live.load(SeqCst), 0);
    drop(resp);
    // A narrow projection must still reserve the source. The single-head
    // retries can return all four rows after releasing each source payload.
    for table in &mut req.tables {
        table.projection_expr = Some("val".into());
    }
    meter.fetched.store(0, SeqCst);
    meter.peak.store(0, SeqCst);
    let projected = router.batch_get(&req)?;
    for slot in projected.tables {
        assert!(slot.unprocessed_keys.is_empty());
        assert_eq!(
            slot.items,
            [BTreeMap::from([(
                "val".into(),
                AttributeValue::S("live".into())
            )])]
        );
    }
    assert_eq!(meter.peak.load(SeqCst), peak);
    assert_eq!(meter.fetched.load(SeqCst), 4 * peak);
    assert_eq!(meter.live.load(SeqCst), 0);
    eprintln!(
        "candidate peak={peak} bytes, grant={} bytes",
        MAX_PLATFORM_WIRE_FRAME_BYTES
    );
    Ok(())
}
