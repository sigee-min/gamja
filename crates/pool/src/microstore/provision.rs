//! Configured storage targets of [`super::MicroStoreRouter`]. A start opens existing
//! storage only: it creates no file or directory and formats nothing.

use super::{MicroStoreConfig, MicroStoreShard, disks::validate_disks, health};
use crate::{Pool, approval::Owner};
use contracts::replication::ReplicaId;
use model::{Error, Result};
use placement::MediaClass;
use replication::slab::SlabFabric;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use volume::{
    Store,
    budget::{MemoryBudget, with_shared_budget},
    device::{Group, LockedMember},
};

/// Physical disk specification registered with [`super::MicroStoreRouter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskSpec {
    pub disk_id: String,
    pub control_path: PathBuf,
    pub devices: Vec<PathBuf>,
    pub media_class: MediaClass,
    pub shards_override: Option<usize>,
}

/// Parameters for binding Shard `0` directly to an already-open primary [`Owner`]
/// alongside optional additional independent physical disks.
pub struct PrimaryMicroStoreSpec {
    pub config: MicroStoreConfig,
    pub primary_owner: Arc<Owner>,
    pub primary_disk_id: String,
    pub primary_media_class: MediaClass,
    pub extra_disks: Vec<DiskSpec>,
    pub fabric: Option<Arc<SlabFabric>>,
}

/// Parameters for opening a unified [`super::MicroStoreRouter`] anchored on Shard `0`'s
/// already-open [`Owner`], any remaining shards `1..count-1` on `primary_disk`, `extra_disks`,
/// and one shared node-wide [`MemoryBudget`].
pub struct PrimaryDiskMicroStoreSpec {
    pub config: MicroStoreConfig,
    pub primary_owner: Arc<Owner>,
    /// What is left of the primary disk after [`open_primary_shard_store`].
    pub primary_disk: ClaimedDisk,
    pub primary_replica_id: Option<ReplicaId>,
    pub extra_disks: Vec<ClaimedDisk>,
    pub fabric: Option<Arc<SlabFabric>>,
    pub memory_budget: Arc<MemoryBudget>,
}

/// A disk whose shard targets are locked and initialized, not yet opened.
pub struct ClaimedDisk {
    pub(super) spec: DiskSpec,
    pub(super) shards: Vec<Vec<LockedMember>>,
}

/// Lock every configured shard target and check it before any of them is written. A
/// refusal names every target that is not ready and leaves files and directories as
/// they are.
pub fn claim_disks(
    config: &MicroStoreConfig,
    disks: &[DiskSpec],
    expected_pool_id: Option<[u8; 16]>,
) -> Result<Vec<ClaimedDisk>> {
    config.validate()?;
    validate_disks(disks)?;
    let mut claimed = Vec::with_capacity(disks.len());
    let mut refused = Vec::new();
    // Whether a listed target is one that initializing could answer.
    let mut unready = false;
    let mut primary_pool = None;
    for (index, spec) in disks.iter().enumerate() {
        let count = config.shard_count_for(spec)?;
        let Layout { source, targets } = match shard_targets(spec, count) {
            Ok(layout) => layout,
            Err(err) => {
                let path = spec.control_path.display();
                refused.push(format!("disk `{}` at {path}: {err}", spec.disk_id));
                continue;
            }
        };
        // Where an image and shard stores share a name, a new store can end in front
        // of data, so a missing one is named without advice to initialize it.
        let beside = shards_beside(&spec.control_path);
        let missing: Vec<_> = targets
            .iter()
            .flatten()
            .filter(|path| !path.exists())
            .collect();
        let image = match source {
            Source::BesideImage => true,
            Source::Explicit => targets
                .iter()
                .flatten()
                .any(|path| path.starts_with(&beside)),
            Source::Control | Source::Directory => false,
        };
        let lost = !spec.control_path.exists() && beside.exists();
        let held_back = (image || lost) && !missing.is_empty();
        if held_back {
            let (control, missing) = (spec.control_path.display(), list(&missing));
            let found = if image {
                format!("{control} is one image, whose data are not read with {count} shards")
            } else {
                format!("{control} is gone and {} is there", beside.display())
            };
            refused.push(format!(
                "disk `{}`: {found}; missing: {missing}. Initialize nothing before you know \
                 where this disk's data are (tools/deploy/helm/README.md 2.7)",
                spec.disk_id
            ));
        }
        let mut shards = Vec::with_capacity(targets.len());
        for (shard, paths) in targets.into_iter().enumerate() {
            let mut members = Vec::with_capacity(paths.len());
            for path in &paths {
                if held_back && !path.exists() {
                    continue;
                }
                match LockedMember::lock(path) {
                    Ok(member) => {
                        if index == 0
                            && shard == 0
                            && let Some(found) = member.pool_id()
                        {
                            primary_pool = Some((path.clone(), found));
                        }
                        members.push(member);
                    }
                    Err(err) => {
                        unready = true;
                        refused.push(format!(
                            "disk `{}` shard {shard} at {}: {err}",
                            spec.disk_id,
                            path.display()
                        ));
                    }
                }
            }
            if members.len() == paths.len()
                && let Err(err) = LockedMember::check_group(&members)
            {
                let (id, paths) = (&spec.disk_id, list(&paths));
                refused.push(format!("disk `{id}` shard {shard} at {paths}: {err}"));
            }
            shards.push(members);
        }
        claimed.push(ClaimedDisk {
            spec: spec.clone(),
            shards,
        });
    }
    if let (Some(expected), Some((path, found)), Some(spec)) =
        (expected_pool_id, primary_pool, disks.first())
        && found != expected
    {
        let mismatch = format!(
            "disk `{}` at {}: pool {} does not match expected_pool_id {}",
            spec.disk_id,
            path.display(),
            model::hex::encode(&found),
            model::hex::encode(&expected)
        );
        refused.insert(0, mismatch);
    }
    if !refused.is_empty() {
        let initialize = if unready {
            " Only for a new installation, or a disk or shard added on purpose, initialize the \
             new target before the start with `gamja storage create-image` or \
             `gamja storage format-device`"
        } else {
            ""
        };
        return Err(Error::Conflict(
            format!(
                "storage was not opened, nothing was created or written: {}. Check first that \
                 every volume is mounted and holds its original disk.{initialize}",
                refused.join("; ")
            )
            .into(),
        ));
    }
    Ok(claimed)
}

/// Open shard `0` of the claimed primary disk and take it out of the claim.
pub fn open_primary_shard_store(
    config: &MicroStoreConfig,
    disk: &mut ClaimedDisk,
    memory_budget: &Arc<MemoryBudget>,
) -> Result<Arc<Store>> {
    if disk.shards.is_empty() {
        return Err(Error::InvalidArgument(
            "the primary disk has no unopened shard".into(),
        ));
    }
    open_store(config, disk.shards.remove(0), memory_budget)
}

fn open_store(
    config: &MicroStoreConfig,
    members: Vec<LockedMember>,
    memory_budget: &Arc<MemoryBudget>,
) -> Result<Arc<Store>> {
    let store = with_shared_budget(memory_budget, || {
        Pool::open_store_with_profile(
            Group::open_locked(members)?,
            config.limits.clone(),
            &config.runtime_profile,
        )
    })?;
    crate::owner::lifecycle::approve_store_backings(&store)?;
    Ok(store)
}

pub(super) fn open_disk_shards(
    config: &MicroStoreConfig,
    disk: ClaimedDisk,
    fabric: Option<&Arc<SlabFabric>>,
    memory_budget: &Arc<MemoryBudget>,
    next_shard_id: &mut u32,
) -> Result<Vec<MicroStoreShard>> {
    let count = disk.shards.len();
    let mut created = Vec::with_capacity(count);
    let mut id_cursor = *next_shard_id;
    let media_class = disk.spec.media_class;
    let mut disk_id = disk.spec.disk_id;

    for (local_idx, members) in disk.shards.into_iter().enumerate() {
        let shard_id = id_cursor;
        id_cursor = id_cursor.checked_add(1).ok_or(Error::ResourceExhausted(
            "micro-store shard_id overflow".into(),
        ))?;
        let store = open_store(config, members, memory_budget)?;
        let owner = with_shared_budget(memory_budget, || {
            Owner::open_bound_store_with_fabric(store, fabric.cloned())
        })?;
        let owner = Arc::new(owner);
        owner.runtime().set_shard_id(shard_id);
        let store = owner.raw_store();
        let container = store.block_container();
        let replica_id = ReplicaId(container.replica_id());
        let slab_region = Arc::clone(container.slab_region());
        let shard_disk_id = if local_idx + 1 == count {
            std::mem::take(&mut disk_id)
        } else {
            disk_id.clone()
        };
        created.push(MicroStoreShard {
            shard_id,
            disk_id: shard_disk_id,
            media_class,
            replica_id,
            slab_region,
            store,
            owner,
            health: health::ShardHealthState::new(),
        });
    }

    *next_shard_id = id_cursor;
    Ok(created)
}

fn list(paths: &[impl AsRef<Path>]) -> String {
    let paths = paths.iter().map(|path| path.as_ref().display().to_string());
    paths.collect::<Vec<_>>().join(", ")
}

/// Where the shard stores of a disk are when its control path is a file.
fn shards_beside(control: &Path) -> PathBuf {
    let mut path = control.as_os_str().to_owned();
    path.push(".shards");
    PathBuf::from(path)
}

// All members of a resolved disk have the same source.
enum Source {
    Explicit,
    Control,
    Directory,
    BesideImage,
}

struct Layout {
    source: Source,
    targets: Vec<Vec<PathBuf>>,
}

fn shard_targets(disk: &DiskSpec, count: usize) -> Result<Layout> {
    let control = &disk.control_path;
    let devices = &disk.devices;
    // A sole repetition of the control path declares no separate members.
    if !devices.is_empty() && devices != std::slice::from_ref(control) {
        let mut seen = BTreeSet::new();
        if let Some(path) = devices.iter().find(|path| !seen.insert(*path)) {
            return Err(Error::InvalidArgument(
                format!("duplicate device {}", path.display()).into(),
            ));
        }
        if count > 1 && devices.len() != count {
            return Err(Error::InvalidArgument(
                format!(
                    "expected one device per shard for {count} shards, got {}",
                    list(devices)
                )
                .into(),
            ));
        }
        let targets = if count == 1 {
            vec![devices.clone()]
        } else {
            devices.iter().map(|p| vec![p.clone()]).collect()
        };
        return Ok(Layout {
            source: Source::Explicit,
            targets,
        });
    }

    let (source, base_dir) = match fs::symlink_metadata(control) {
        Ok(m) if m.is_dir() => (Source::Directory, control.clone()),
        _ if count == 1 => {
            return Ok(Layout {
                source: Source::Control,
                targets: vec![vec![control.clone()]],
            });
        }
        Ok(m) if m.is_file() => (Source::BesideImage, shards_beside(control)),
        Ok(_) => {
            return Err(Error::InvalidArgument(
                "multi-shard raw block disk requires K distinct device paths or a mounted directory".into(),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            (Source::Directory, control.clone())
        }
        Err(err) => return Err(err.into()),
    };
    let targets = (0..count)
        .map(|idx| vec![base_dir.join(format!("shard-{idx:03}")).join("pool.img")])
        .collect();
    Ok(Layout { source, targets })
}

/// Create each missing image of `disks` where a start looks for it. For fixtures.
#[cfg(any(test, feature = "test-raw-store"))]
pub fn create_missing_images(cfg: &MicroStoreConfig, disks: &[DiskSpec], size: u64) -> Result<()> {
    for disk in disks {
        let targets = shard_targets(disk, cfg.shard_count_for(disk)?)?.targets;
        for paths in targets.iter().filter(|p| p.len() == 1 && !p[0].exists()) {
            fs::create_dir_all(paths[0].parent().unwrap_or(&disk.control_path))?;
            drop(Pool::create_image(&paths[0], size, Default::default())?);
        }
    }
    Ok(())
}
