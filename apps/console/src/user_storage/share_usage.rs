use super::{shares::RemoteFileShareStorage, unmeasured_space};
use contracts::{
    containers::{Container, Directory as ContainerDirectory, Kind as ContainerKind},
    files::{FileKind, FilesPort},
    usage::{MAX_USAGE_SPACES, StorageSpaceKind, StorageSpaceUsage},
};
use model::{DatasetId, Result, exec::global_fanout_pool};
use std::{
    collections::{BTreeSet, VecDeque},
    sync::Arc,
};

/// Collect bounded logical usage telemetry across POSIX/NFS/WebDAV file shares.
/// Hardlinked inodes within the same share are deduplicated; unmeasurable shares remain `None`.
pub fn collect_share_usage(
    storage: &RemoteFileShareStorage,
    filter: Option<&[String]>,
    max_items_per_share: usize,
    max_dirs_per_share: usize,
) -> Result<(Vec<StorageSpaceUsage>, bool)> {
    let mut containers = storage.catalog().containers(ContainerKind::Share)?;
    if let Some(allowed) = filter {
        containers.retain(|c| allowed.iter().any(|a| a == &c.id || a == &c.name));
    }
    let mut list_truncated = false;
    if containers.len() > MAX_USAGE_SPACES {
        containers.truncate(MAX_USAGE_SPACES);
        list_truncated = true;
    }
    let catalog = Arc::clone(storage.catalog());
    let targets: Vec<(Container, Arc<dyn FilesPort>)> = containers
        .into_iter()
        .map(|c| {
            let files = storage.open_files(DatasetId(c.dataset));
            (c, files)
        })
        .collect();
    let spaces = global_fanout_pool().map(targets, move |(c, files)| {
        measure_share_container(
            catalog.as_ref(),
            files.as_ref(),
            &c,
            max_items_per_share,
            max_dirs_per_share,
        )
    })?;
    Ok((spaces, list_truncated))
}

fn measure_share_container(
    catalog: &dyn ContainerDirectory,
    files: &dyn FilesPort,
    container: &Container,
    max_items: usize,
    max_dirs: usize,
) -> StorageSpaceUsage {
    let dataset = DatasetId(container.dataset);
    let Ok(_lease) = catalog.enter(dataset) else {
        return unmeasured_space(StorageSpaceKind::Share, container);
    };
    let Ok(info) = files.export_info() else {
        return unmeasured_space(StorageSpaceKind::Share, container);
    };

    let mut queue = VecDeque::new();
    queue.push_back(info.root);
    let mut visited_dirs = BTreeSet::new();
    visited_dirs.insert(info.root);
    let mut seen_inodes = BTreeSet::new();
    let mut dirs_scanned = 0usize;
    let mut items_scanned = 0usize;
    let mut logical_bytes = 0u64;
    let mut item_count = 0u64;
    let mut latest_ms: Option<u64> = None;
    let mut truncated = false;

    while let Some(dir_inode) = queue.pop_front() {
        if dirs_scanned >= max_dirs {
            truncated = true;
            break;
        }
        dirs_scanned += 1;
        let mut cookie = 0u64;
        loop {
            let Ok(page) = files.readdir(dir_inode, cookie, 64) else {
                if dirs_scanned == 1 && items_scanned == 0 {
                    return unmeasured_space(StorageSpaceKind::Share, container);
                }
                truncated = true;
                break;
            };
            for (idx, entry) in page.entries.iter().enumerate() {
                cookie = entry.cookie;
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                items_scanned += 1;
                match files.getattr(entry.inode) {
                    Ok(attrs) => match attrs.kind {
                        FileKind::Directory => {
                            if visited_dirs.insert(attrs.inode) {
                                if dirs_scanned + queue.len() < max_dirs {
                                    queue.push_back(attrs.inode);
                                } else {
                                    truncated = true;
                                }
                            }
                        }
                        FileKind::File | FileKind::Symlink => {
                            if seen_inodes.insert(attrs.inode) {
                                logical_bytes = logical_bytes.saturating_add(attrs.size);
                                item_count = item_count.saturating_add(1);
                                if attrs.mtime.seconds > 0 {
                                    let ms = (attrs.mtime.seconds as u64).saturating_mul(1000);
                                    latest_ms = Some(latest_ms.map_or(ms, |cur| cur.max(ms)));
                                }
                            }
                        }
                    },
                    Err(_) => {
                        truncated = true;
                    }
                }
                if items_scanned >= max_items {
                    truncated |= idx + 1 < page.entries.len() || !page.eof || !queue.is_empty();
                    return StorageSpaceUsage {
                        kind: StorageSpaceKind::Share,
                        id: container.id.clone(),
                        name: container.name.clone(),
                        dataset: Some(container.dataset),
                        logical_bytes: Some(logical_bytes),
                        stored_bytes: None,
                        item_count: Some(item_count),
                        truncated,
                        read_only: container.read_only,
                        owner: None,
                        updated_at_ms: latest_ms,
                    };
                }
            }
            if page.eof || page.entries.is_empty() {
                break;
            }
        }
    }

    StorageSpaceUsage {
        kind: StorageSpaceKind::Share,
        id: container.id.clone(),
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

