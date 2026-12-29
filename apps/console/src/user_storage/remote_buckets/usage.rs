//! Bounded logical usage collection across remote S3 buckets.

use super::super::unmeasured_space;
use super::RemoteBucketStorage;
use contracts::containers::Container;
use dashboard::usage::{MAX_USAGE_SPACES, StorageSpaceKind, StorageSpaceUsage};
use model::{DatasetId, Error, Result};

impl RemoteBucketStorage {
    /// Collect bounded logical usage telemetry across S3 buckets.
    /// Never fabricates zeros when a bucket cannot be scanned (`logical_bytes: None`).
    pub(crate) fn collect_usage(
        &self,
        filter: Option<&[String]>,
        max_items_per_bucket: usize,
    ) -> Result<(Vec<StorageSpaceUsage>, bool)> {
        let (cached, from_cache) = self.buckets_cache.get_or_load(self.catalog.as_ref())?;
        let mut containers: Vec<Container> = match filter {
            Some(allowed) => cached
                .iter()
                .filter(|c| allowed.iter().any(|a| a == &c.name || a == &c.id))
                .cloned()
                .collect(),
            None => cached.to_vec(),
        };
        let mut list_truncated = false;
        if containers.len() > MAX_USAGE_SPACES {
            containers.truncate(MAX_USAGE_SPACES);
            list_truncated = true;
        }
        let mut spaces = Vec::with_capacity(containers.len());
        let mut saw_stale = false;
        for c in containers {
            let usage = self.measure_bucket(&c, max_items_per_bucket, &mut saw_stale);
            spaces.push(usage);
        }
        if saw_stale && from_cache {
            self.buckets_cache.invalidate();
        }
        Ok((spaces, list_truncated))
    }

    fn measure_bucket(
        &self,
        container: &Container,
        max_items: usize,
        saw_stale: &mut bool,
    ) -> StorageSpaceUsage {
        let dataset = DatasetId(container.dataset);
        let _lease = match self.catalog.enter(dataset) {
            Ok(lease) => lease,
            Err(Error::NotFound | Error::Conflict(_)) => {
                *saw_stale = true;
                return unmeasured_space(StorageSpaceKind::Bucket, container);
            }
            Err(_) => {
                return unmeasured_space(StorageSpaceKind::Bucket, container);
            }
        };
        let mut after: Option<String> = None;
        let mut scanned = 0usize;
        let mut logical_bytes = 0u64;
        let mut item_count = 0u64;
        let mut latest_ms: Option<u64> = None;
        let mut truncated = false;

        'scan: loop {
            let Ok(page) = self.objects.list_objects(dataset, "", after.as_deref(), 64) else {
                if scanned == 0 {
                    return unmeasured_space(StorageSpaceKind::Bucket, container);
                }
                truncated = true;
                break;
            };
            for (idx, obj) in page.objects.iter().enumerate() {
                scanned += 1;
                logical_bytes = logical_bytes.saturating_add(obj.size);
                item_count = item_count.saturating_add(1);
                if let Some(secs) = obj.modified_unix_seconds {
                    let ms = secs.saturating_mul(1000);
                    latest_ms = Some(latest_ms.map_or(ms, |cur| cur.max(ms)));
                }
                if scanned >= max_items {
                    truncated = idx + 1 < page.objects.len() || page.next_cursor.is_some();
                    break 'scan;
                }
            }
            match page.next_cursor {
                Some(cursor) if !page.objects.is_empty() => after = Some(cursor),
                _ => break,
            }
        }

        StorageSpaceUsage {
            kind: StorageSpaceKind::Bucket,
            id: container.name.clone(),
            name: container.name.clone(),
            dataset: Some(container.dataset),
            logical_bytes: Some(logical_bytes),
            stored_bytes: None,
            item_count: Some(item_count),
            truncated,
            read_only: container.read_only,
            owner: None,
            updated_at_ms: latest_ms,
        }
    }
}
