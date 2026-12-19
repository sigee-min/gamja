//! Bounded per-storage logical usage aggregator across buckets, file shares, and OCI registry.

use crate::shared::now_ms;
use crate::{
    registry_view::RemoteRegistryView,
    user_storage::{RemoteBucketStorage, RemoteFileShareStorage, collect_share_usage},
};
use dashboard::usage::{
    MAX_USAGE_SPACES, StorageSpaceUsage, StorageUsageProvider, StorageUsageReport,
    StorageUsageSummary, UsageScope, sort_spaces,
};
use model::Result;
use std::sync::Arc;

const DEFAULT_MAX_BUCKET_SCAN_ITEMS: usize = 2048;
const DEFAULT_MAX_SHARE_SCAN_ITEMS: usize = 2048;
const DEFAULT_MAX_SHARE_SCAN_DIRS: usize = 256;
const DEFAULT_MAX_REGISTRY_IMAGES_PER_REPO: usize = 64;

/// Bounded per-storage logical usage aggregator across buckets, file shares, and OCI registry.
/// Carries no identity claims and makes no authorization decisions.
pub struct ConsoleUsageProvider {
    buckets: Arc<RemoteBucketStorage>,
    shares: Arc<RemoteFileShareStorage>,
    registry: Option<Arc<RemoteRegistryView>>,
    max_bucket_items: usize,
    max_share_items: usize,
    max_share_dirs: usize,
    max_registry_images: usize,
}

impl ConsoleUsageProvider {
    pub fn new(
        buckets: Arc<RemoteBucketStorage>,
        shares: Arc<RemoteFileShareStorage>,
        registry: Option<Arc<RemoteRegistryView>>,
    ) -> Self {
        Self {
            buckets,
            shares,
            registry,
            max_bucket_items: DEFAULT_MAX_BUCKET_SCAN_ITEMS,
            max_share_items: DEFAULT_MAX_SHARE_SCAN_ITEMS,
            max_share_dirs: DEFAULT_MAX_SHARE_SCAN_DIRS,
            max_registry_images: DEFAULT_MAX_REGISTRY_IMAGES_PER_REPO,
        }
    }
}

impl StorageUsageProvider for ConsoleUsageProvider {
    fn collect_usage(&self, scope: &UsageScope) -> Result<StorageUsageReport> {
        collect_sources([
            (scope.buckets.as_deref() != Some(&[])).then(|| {
                self.buckets
                    .collect_usage(scope.buckets.as_deref(), self.max_bucket_items)
            }),
            (scope.shares.as_deref() != Some(&[])).then(|| {
                collect_share_usage(
                    &self.shares,
                    scope.shares.as_deref(),
                    self.max_share_items,
                    self.max_share_dirs,
                )
            }),
            self.registry
                .as_ref()
                .filter(|_| scope.registries.as_deref() != Some(&[]))
                .map(|reg| {
                    reg.collect_usage(
                        scope.registries.as_deref(),
                        MAX_USAGE_SPACES,
                        self.max_registry_images,
                    )
                }),
        ])
    }
}

type UsagePage = Result<(Vec<StorageSpaceUsage>, bool)>;

fn collect_sources(sources: [Option<UsagePage>; 3]) -> Result<StorageUsageReport> {
    let mut spaces = Vec::new();
    let mut list_truncated = false;
    for source in sources.into_iter().flatten() {
        let (items, truncated) = source?;
        spaces.extend(items);
        list_truncated |= truncated;
    }
    sort_spaces(&mut spaces);
    if spaces.len() > MAX_USAGE_SPACES {
        spaces.truncate(MAX_USAGE_SPACES);
        list_truncated = true;
    }
    let summary = StorageUsageSummary::from_spaces(&spaces, list_truncated, now_ms());
    Ok(StorageUsageReport { summary, spaces })
}

#[test]
fn usage_distinguishes_each_source_failure_from_empty_and_truncated_pages() -> Result<()> {
    for index in 0..3 {
        let mut pages = std::array::from_fn(|_| Some(Ok((Vec::new(), false))));
        pages[index] = Some(Err(model::Error::NotFound));
        assert!(matches!(
            collect_sources(pages),
            Err(model::Error::NotFound)
        ));
    }
    for truncated in [false, true] {
        let report = collect_sources([Some(Ok((vec![], truncated))), None, None])?;
        assert!(report.spaces.is_empty());
        assert_eq!(report.summary.truncated, truncated);
    }
    Ok(())
}
