//! Permission-filtered storage usage collection over rollup-backed telemetry providers.

use super::scan::{scan_bucket_filtered, scan_share_filtered};
use crate::user_storage::{
    Catalog as UserCatalog,
    registry::{Grants, Registry as UserRegistry},
};
use auth::{
    identity::Identity,
    user::{Access, storage::Storage as UserStorage},
};
use contracts::authz::Arn;
use contracts::usage::{
    MAX_USAGE_SPACES, StorageSpaceKind, StorageSpaceUsage, StorageUsageProvider,
    StorageUsageReport, StorageUsageSummary, UsageScope, sort_spaces,
};
use model::{Result, time::now_ms};
use std::collections::BTreeMap;

pub(super) struct UsageCollectContext<'a> {
    pub(super) usage_provider: Option<&'a dyn StorageUsageProvider>,
    pub(super) user_catalog: Option<&'a dyn UserCatalog>,
    pub(super) user_files: Option<&'a dyn UserStorage>,
    pub(super) user_registry: Option<&'a dyn UserRegistry>,
    pub(super) registry_region: &'a str,
    pub(super) access: &'a Access,
    pub(super) identity: Option<&'a Identity>,
    pub(super) can_catalog_registry: bool,
    pub(super) bucket_read_only: &'a BTreeMap<String, bool>,
    pub(super) share_read_only: &'a BTreeMap<String, bool>,
    pub(super) scope: &'a UsageScope,
}

/// Returns an explicit degraded empty report when no rollup-backed usage provider is wired.
/// Missing measurements stay `None` rather than fabricating zeros or running unbounded O(N) scans.
pub(super) fn unavailable_usage_report(captured_at_ms: u64) -> StorageUsageReport {
    StorageUsageReport {
        summary: StorageUsageSummary {
            total_logical_bytes: None,
            total_stored_bytes: None,
            total_items: None,
            bucket_logical_bytes: None,
            share_logical_bytes: None,
            registry_logical_bytes: None,
            bucket_count: 0,
            share_count: 0,
            registry_count: 0,
            truncated: true,
            captured_at_ms,
        },
        spaces: Vec::new(),
    }
}

pub(super) fn collect_usage_report(ctx: UsageCollectContext<'_>) -> Result<StorageUsageReport> {
    let captured_at_ms = now_ms();
    let Some(provider) = ctx.usage_provider else {
        return Ok(unavailable_usage_report(captured_at_ms));
    };

    let (mut filtered, mut list_truncated) = filter_provider_spaces(provider, &ctx)?;

    sort_spaces(&mut filtered);
    if filtered.len() > MAX_USAGE_SPACES {
        filtered.truncate(MAX_USAGE_SPACES);
        list_truncated = true;
    }
    let summary = StorageUsageSummary::from_spaces(&filtered, list_truncated, captured_at_ms);
    Ok(StorageUsageReport {
        summary,
        spaces: filtered,
    })
}

fn filter_provider_spaces(
    provider: &dyn StorageUsageProvider,
    ctx: &UsageCollectContext<'_>,
) -> Result<(Vec<StorageSpaceUsage>, bool)> {
    let raw = provider.collect_usage(ctx.scope)?;
    // Only treat the provider's summary truncation as list-level truncation when the
    // provider actually reached the space-count cap; otherwise per-space `truncated`
    // flags drive `summary.truncated` so unauthorized spaces cannot leak their flag.
    let list_cap_hit = raw.summary.truncated && raw.spaces.len() >= MAX_USAGE_SPACES;
    let mut kept = Vec::with_capacity(raw.spaces.len().min(MAX_USAGE_SPACES));

    for mut space in raw.spaces {
        match space.kind {
            StorageSpaceKind::Bucket => {
                if !filter_bucket_space(&mut space, ctx) {
                    continue;
                }
                kept.push(space);
            }
            StorageSpaceKind::Share => {
                if !filter_share_space(&mut space, ctx) {
                    continue;
                }
                kept.push(space);
            }
            StorageSpaceKind::Registry => {
                if !filter_registry_space(&mut space, ctx) {
                    continue;
                }
                kept.push(space);
            }
        }
    }

    Ok((kept, list_cap_hit))
}

fn filter_bucket_space(space: &mut StorageSpaceUsage, ctx: &UsageCollectContext<'_>) -> bool {
    let bucket_name = non_empty_name_or_id(space).to_owned();
    if !ctx.access.allows(
        contracts::iam_actions::s3::LIST_BUCKET,
        &Arn::s3_bucket(&bucket_name).to_gamja_arn(),
    ) {
        return false;
    }
    space.read_only = ctx
        .bucket_read_only
        .get(&bucket_name)
        .copied()
        .unwrap_or_else(|| {
            let arn = Arn::s3_object(&bucket_name, "*").to_gamja_arn();
            !ctx.access
                .allows(contracts::iam_actions::s3::PUT_OBJECT, &arn)
                && !ctx
                    .access
                    .allows(contracts::iam_actions::s3::DELETE_OBJECT, &arn)
        });
    if !has_full_bucket_read(ctx.access, &bucket_name) {
        // Caller only has partial prefix access inside this bucket. Never
        // leak whole-bucket byte counts from unauthorized prefixes.
        if let Some(cat) = ctx.user_catalog {
            let (bytes, items, truncated, updated_at_ms) =
                scan_bucket_filtered(cat, ctx.access, &bucket_name);
            space.logical_bytes = bytes;
            space.stored_bytes = None;
            space.item_count = items;
            space.truncated = truncated;
            space.updated_at_ms = updated_at_ms;
        } else {
            space.logical_bytes = None;
            space.stored_bytes = None;
            space.item_count = None;
            space.truncated = true;
        }
    }
    true
}

fn filter_share_space(space: &mut StorageSpaceUsage, ctx: &UsageCollectContext<'_>) -> bool {
    if !ctx.access.allows_share("share", &space.id, "") {
        return false;
    }
    space.read_only = space.read_only
        || ctx
            .share_read_only
            .get(&space.id)
            .copied()
            .unwrap_or_else(|| {
                !ctx.access.allows_share("put", &space.id, "")
                    && !ctx.access.allows_share("delete", &space.id, "")
            });
    if !has_full_share_read(ctx.access, &space.id) {
        if let Some(files) = ctx.user_files {
            let (bytes, items, truncated, updated_at_ms) =
                scan_share_filtered(files, ctx.access, &space.id);
            space.logical_bytes = bytes;
            space.stored_bytes = None;
            space.item_count = items;
            space.truncated = truncated;
            space.updated_at_ms = updated_at_ms;
        } else {
            space.logical_bytes = None;
            space.stored_bytes = None;
            space.item_count = None;
            space.truncated = true;
        }
    }
    true
}

fn filter_registry_space(space: &mut StorageSpaceUsage, ctx: &UsageCollectContext<'_>) -> bool {
    if !ctx.can_catalog_registry {
        return false;
    }
    let repo_name = non_empty_name_or_id(space);
    let (can_pull, can_write) = registry_repo_access(ctx, repo_name);
    if !can_pull {
        return false;
    }
    space.read_only = !can_write;
    true
}

fn non_empty_name_or_id(space: &StorageSpaceUsage) -> &str {
    if !space.name.is_empty() {
        space.name.as_str()
    } else {
        space.id.as_str()
    }
}

fn all_registry_grants() -> Grants {
    Grants {
        any_access: true,
        any_pull: true,
        any_push: true,
        catalog: true,
        pull: true,
        push: true,
        delete: true,
        ..Default::default()
    }
}

fn has_full_bucket_read(access: &Access, bucket: &str) -> bool {
    access.covers_bucket_read(bucket)
}

fn has_full_share_read(access: &Access, share_id: &str) -> bool {
    access.covers_share_read(share_id)
}

fn registry_repo_access(ctx: &UsageCollectContext<'_>, repo: &str) -> (bool, bool) {
    let allows = |action| {
        ctx.access
            .allows_registry(ctx.registry_region, action, repo)
    };
    let Some(port) = ctx.user_registry else {
        return (allows("pull"), allows("push") || allows("delete"));
    };
    let grants = ctx
        .identity
        .map_or_else(all_registry_grants, |id| port.grants(id, Some(repo)));
    let role = |action| ctx.identity.is_none() || ctx.access.registry_only || allows(action);
    (
        grants.pull && role("pull"),
        (grants.push && role("push")) || (grants.delete && role("delete")),
    )
}

