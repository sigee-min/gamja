use contracts::{
    NamespacePublication,
    object_meta::{ObjectMeta, S3_METADATA_VERSION, encode},
    s3_events::S3EventSubscriberLookup,
};
use filesystem::metadata::MetadataStore;
use model::{ChunkId, DatasetId, ObjectCondition, PreparedReceipt, PublicationRequest, Result};
use std::sync::Arc;
use volume::kv::Database;

struct Subscribers;

impl S3EventSubscriberLookup for Subscribers {
    fn subscribed_bucket_name(&self, dataset: DatasetId) -> Result<Option<Arc<str>>> {
        Ok((dataset == DatasetId(7)).then(|| Arc::from("bench-bucket")))
    }

    fn current_principal(&self) -> Option<String> {
        Some("static:AKIA0000000000000001".into())
    }
}

/// Interleave subscribed and unsubscribed PUTs on the same store so
/// filesystem jitter affects both samples.
#[test]
fn bench_subscribed_vs_unsubscribed_put_latency() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let grp = volume::device::Group::create_image(dir.path().join("bench.img"), 128 << 20)?;
    let raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
    let meta = MetadataStore::initialize(Database::raw(raw, b"metadata")?)?;
    meta.attach_s3_event_subscribers(Arc::new(Subscribers));

    let warmup = 32usize;
    let iters = 400usize;
    let mut unsub = Vec::with_capacity(iters);
    let mut sub = Vec::with_capacity(iters);

    for i in 0..(iters + warmup) {
        for (offset, dataset_id, samples) in
            [(0, DatasetId(8), &mut unsub), (1, DatasetId(7), &mut sub)]
        {
            let request = PublicationRequest {
                dataset_id,
                request_id: ChunkId::from_bytes(&((i as u64) * 2 + offset).to_le_bytes()),
                signature: ChunkId::from_bytes(b"s3-events-test-sig"),
                key: format!("obj-{i:06}.bin"),
                condition: ObjectCondition::Any,
                application_metadata: encode(&ObjectMeta {
                    version: S3_METADATA_VERSION,
                    etag: format!("etag-{:02x}", i % 250),
                    content_type: "text/plain".into(),
                    content_encoding: None,
                    metadata: Default::default(),
                    modified: 1_700_000_000,
                    sse_kms: None,
                    storage_profile: None,
                    checksums: Default::default(),
                })?,
            };
            let upload = meta.reserve_publication(&request)?;
            let payload = b"payload-4096";
            let receipt = PreparedReceipt {
                dataset_id,
                operation_id: upload.operation_id,
                content_hash: ChunkId::from_bytes(payload),
                logical_bytes: payload.len() as u64,
            };
            let start = std::time::Instant::now();
            meta.commit_publication(&request, &upload, &receipt)?;
            let elapsed = start.elapsed().as_nanos();
            if i >= warmup {
                samples.push(elapsed);
            }
        }
    }

    unsub.sort_unstable();
    sub.sort_unstable();
    let pct = |xs: &[u128], q: f64| xs[((xs.len() as f64 - 1.0) * q) as usize] as f64 / 1_000.0;
    let unsub_p50 = pct(&unsub, 0.50);
    let sub_p50 = pct(&sub, 0.50);
    let unsub_p95 = pct(&unsub, 0.95);
    let sub_p95 = pct(&sub, 0.95);
    let unsub_p99 = pct(&unsub, 0.99);
    let sub_p99 = pct(&sub, 0.99);
    eprintln!(
        "commit_publication interleaved ({iters} iters each): unsub p50={unsub_p50:.1}us p95={unsub_p95:.1}us p99={unsub_p99:.1}us | \
         sub p50={sub_p50:.1}us ({:+.2}%) p95={sub_p95:.1}us ({:+.2}%) p99={sub_p99:.1}us ({:+.2}%)",
        (sub_p50 - unsub_p50) / unsub_p50 * 100.0,
        (sub_p95 - unsub_p95) / unsub_p95 * 100.0,
        (sub_p99 - unsub_p99) / unsub_p99 * 100.0,
    );
    Ok(())
}
