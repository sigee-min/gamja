//! Stateless remote S3 bucket & POSIX file-share adapters and user-browsing ports
//! for `gamja-console` over pooled `ObjectClient`, `FilesClient`, and `CatalogClient`
//! (zero local `pool`, `volume`, `kv`, or `filesystem` dependencies).

// Shared: bucket/share adapters behind the read-only usage aggregation (`storage_usage`) the
// Admin Console cluster view and the User Portal usage page both call.
pub mod catalog;
pub mod remote_buckets;
mod share_usage;
mod shares;

// User Portal browsing, upload, and registry-grant ports (`gamja-console-user` only).
#[cfg(feature = "user")]
pub mod listing;
#[cfg(feature = "user")]
pub mod registry;
#[cfg(test)]
#[cfg(feature = "user")]
mod tests;
#[cfg(feature = "user")]
pub mod uploads;

pub use catalog::{Catalog, Entry, Page};
pub use remote_buckets::RemoteBucketStorage;
pub use share_usage::collect_share_usage;
pub use shares::{RemoteFileShareStorage, new_file_share_storage};

use contracts::{
    containers::Container,
    usage::{StorageSpaceKind, StorageSpaceUsage},
};

pub(super) fn unmeasured_space(kind: StorageSpaceKind, container: &Container) -> StorageSpaceUsage {
    let id = match kind {
        StorageSpaceKind::Bucket => container.name.clone(),
        StorageSpaceKind::Share | StorageSpaceKind::Registry => container.id.clone(),
    };
    StorageSpaceUsage {
        kind,
        id,
        name: container.name.clone(),
        dataset: Some(container.dataset),
        logical_bytes: None,
        stored_bytes: None,
        item_count: None,
        truncated: true,
        read_only: container.read_only,
        owner: None,
        updated_at_ms: None,
    }
}
