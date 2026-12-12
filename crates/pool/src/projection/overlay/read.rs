#![forbid(unsafe_code)]
//! Read-only and COW-branch-merged virtual POSIX metadata lookup and `readdir` traversal.

use super::{MAX_MERGED_SCAN, decode_inode_id};
use crate::projection::keys::{self, ProjectionCatalogRecord};
use branch::view::OverlaySnapshot;
use contracts::files::{FilesError, ROOT_INODE};
use contracts::unified_view::{
    ProjectedDirPage, ProjectedInode, ProjectedInodeKind, ProjectionId, ProjectionMode,
    validate_entry_name,
};
use model::{Error, Result};
use std::{collections::HashSet, sync::Arc};
use volume::Store;

const MAX_SCAN: usize = volume::tree::MAX_SCAN;

/// Adapter unifying read-only snapshot access and copy-on-write branch overlay views so
/// branch resolution, directory traversal, and inode resolution share a single pinned snapshot.
enum ProjectionReader {
    ReadOnly(volume::Snapshot),
    CowBranch(OverlaySnapshot<'static>),
}

struct DentryScanBatch {
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    next_after: Option<Vec<u8>>,
}

impl ProjectionReader {
    fn from_snapshot(snapshot: volume::Snapshot, mode: &ProjectionMode) -> Result<Self> {
        match mode {
            ProjectionMode::ReadOnly => Ok(Self::ReadOnly(snapshot)),
            ProjectionMode::CowBranchOverlay { branch_id } => Ok(Self::CowBranch(
                OverlaySnapshot::from_snapshot(snapshot, branch_id, None)?,
            )),
        }
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match self {
            Self::ReadOnly(snap) => Ok(snap.get(key)?.map(|v| v.as_slice().to_vec())),
            Self::CowBranch(view) => view.get(key),
        }
    }

    fn load_inode(
        &self,
        projection_id: &ProjectionId,
        incarnation: u128,
        inode: u64,
    ) -> Result<ProjectedInode> {
        resolve_inode(projection_id, incarnation, inode, None, |key| self.get(key))
    }

    fn max_scan_batch(&self) -> usize {
        match self {
            Self::ReadOnly(_) => MAX_SCAN,
            Self::CowBranch(_) => MAX_MERGED_SCAN,
        }
    }

    fn scan_prefix_batch(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        want: usize,
    ) -> Result<DentryScanBatch> {
        match self {
            Self::ReadOnly(snap) => {
                let batch = want.clamp(1, MAX_SCAN);
                let page = snap.scan_prefix(prefix, after, batch)?;
                if page.entries.is_empty() {
                    return Ok(DentryScanBatch {
                        entries: Vec::new(),
                        next_after: None,
                    });
                }
                let mut entries = Vec::with_capacity(page.entries.len());
                for (key, value) in &page.entries {
                    if !key.starts_with(prefix) {
                        return Ok(DentryScanBatch {
                            entries,
                            next_after: None,
                        });
                    }
                    entries.push((key.clone(), value.as_slice().to_vec()));
                }
                Ok(DentryScanBatch {
                    entries,
                    next_after: page.next_cursor.clone(),
                })
            }
            Self::CowBranch(view) => {
                let ask = want.saturating_add(1).min(MAX_MERGED_SCAN);
                let rows = view.scan_merged(prefix, after, ask)?;
                if rows.is_empty() {
                    return Ok(DentryScanBatch {
                        entries: Vec::new(),
                        next_after: None,
                    });
                }
                let row_count = rows.len();
                let take_count = row_count.min(want);
                let mut entries = Vec::with_capacity(take_count);
                for (key, value) in rows.iter().take(take_count) {
                    if !key.starts_with(prefix) {
                        return Ok(DentryScanBatch {
                            entries,
                            next_after: None,
                        });
                    }
                    entries.push((key.clone(), value.clone()));
                }
                let next_after = if row_count > want {
                    rows[want]
                        .0
                        .starts_with(prefix)
                        .then(|| entries.last().map(|(k, _)| k.clone()))
                        .flatten()
                } else if row_count < ask {
                    None
                } else {
                    let probe_after = entries.last().map(|(k, _)| k.as_slice());
                    let probe = view.scan_merged(prefix, probe_after, 1)?;
                    probe
                        .first()
                        .is_some_and(|(k, _)| k.starts_with(prefix))
                        .then(|| entries.last().map(|(k, _)| k.clone()))
                        .flatten()
                };
                Ok(DentryScanBatch {
                    entries,
                    next_after,
                })
            }
        }
    }
}

/// Resolve the current path from the canonical parent/name links in one pinned namespace.
/// The inode codec's persisted path is a materialized value, not a namespace authority:
/// moving any ancestor changes the current path without rewriting descendant records.
pub(super) fn resolve_inode(
    projection_id: &ProjectionId,
    incarnation: u128,
    inode_id: u64,
    forbidden_ancestor: Option<u64>,
    get: impl Fn(&[u8]) -> Result<Option<Vec<u8>>>,
) -> Result<ProjectedInode> {
    let load = |id| {
        let key = keys::proj_inode_key(projection_id, incarnation, id);
        let inode = keys::decode_inode(&get(&key)?.ok_or(Error::NotFound)?)?;
        if inode.inode != id {
            return Err(Error::Corruption("projected inode id mismatch".into()));
        }
        Ok(inode)
    };
    let mut inode = load(inode_id)?;
    let mut current = inode_id;
    let mut parent = inode.parent_inode;
    let mut name = inode.name.clone();
    let mut kind = inode.kind;
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    loop {
        if forbidden_ancestor == Some(current) {
            return Err(Error::InvalidArgument(
                "cannot move directory into its own descendant".into(),
            ));
        }
        if current == ROOT_INODE {
            if parent != ROOT_INODE || name != "/" || kind != ProjectedInodeKind::Directory {
                return Err(Error::Corruption("invalid projected root inode".into()));
            }
            break;
        }
        if !seen.insert(current) {
            return Err(Error::Corruption(
                "projected directory hierarchy cycle".into(),
            ));
        }
        validate_entry_name(&name)
            .map_err(|_| Error::Corruption("invalid persisted projected inode name".into()))?;
        names.push(name);
        current = parent;
        let ancestor = load(current).map_err(|err| match err {
            Error::NotFound => Error::Corruption("missing projected parent inode".into()),
            other => other,
        })?;
        if ancestor.kind != ProjectedInodeKind::Directory {
            return Err(Error::Corruption(
                "projected parent inode is not a directory".into(),
            ));
        }
        parent = ancestor.parent_inode;
        name = ancestor.name;
        kind = ancestor.kind;
    }
    inode.full_path = names
        .iter()
        .rev()
        .fold("/".to_owned(), |path, name| join_child_path(path, name));
    Ok(inode)
}

pub(super) fn join_child_path(mut parent_path: String, name: &str) -> String {
    if parent_path != "/" {
        parent_path.push('/');
    }
    parent_path.push_str(name);
    parent_path
}

/// Prove that `mode`'s read path opens (for `CowBranchOverlay`: the branch view resolves).
///
/// The catalog publishes a projection only after this succeeds, so every visible projection
/// opens through the exact reader every lookup, `readdir`, and range read uses.
pub(in crate::projection) fn verify_readable(
    store: &Arc<Store>,
    mode: &ProjectionMode,
) -> Result<()> {
    ProjectionReader::from_snapshot(store.snapshot()?, mode).map(drop)
}

pub(in crate::projection) fn load_inode(
    snapshot: volume::Snapshot,
    mounted: &ProjectionCatalogRecord,
    inode: u64,
) -> Result<ProjectedInode> {
    let reader = ProjectionReader::from_snapshot(snapshot, &mounted.record.mode)?;
    reader.load_inode(&mounted.record.projection_id, mounted.incarnation, inode)
}

pub(in crate::projection) fn lookup_child(
    snapshot: volume::Snapshot,
    mounted: &ProjectionCatalogRecord,
    parent_inode: u64,
    name: &str,
) -> Result<ProjectedInode> {
    let pid = &mounted.record.projection_id;
    let dkey = keys::proj_dentry_key(pid, mounted.incarnation, parent_inode, name)?;
    let reader = ProjectionReader::from_snapshot(snapshot, &mounted.record.mode)?;
    let parent = reader.load_inode(pid, mounted.incarnation, parent_inode)?;
    if parent.kind != ProjectedInodeKind::Directory {
        return Err(FilesError::NotDirectory.into());
    }
    let child_bytes = reader.get(&dkey)?.ok_or(Error::NotFound)?;
    let child_inode = decode_inode_id(&child_bytes)?;
    reader.load_inode(pid, mounted.incarnation, child_inode)
}

pub(in crate::projection) fn list_dir(
    snapshot: volume::Snapshot,
    mounted: &ProjectionCatalogRecord,
    dir_inode: u64,
) -> Result<Vec<ProjectedInode>> {
    let pid = &mounted.record.projection_id;
    let reader = ProjectionReader::from_snapshot(snapshot, &mounted.record.mode)?;
    let dir = reader.load_inode(pid, mounted.incarnation, dir_inode)?;
    if dir.kind != ProjectedInodeKind::Directory {
        return Err(FilesError::NotDirectory.into());
    }
    let prefix = keys::proj_dentry_prefix(pid, mounted.incarnation, dir_inode);
    let child_inodes = collect_dentries(&reader, &prefix)?;
    let mut entries = Vec::with_capacity(child_inodes.len());
    for (_, child_id) in child_inodes {
        entries.push(reader.load_inode(pid, mounted.incarnation, child_id)?);
    }
    Ok(entries)
}

pub(in crate::projection) fn list_dir_page(
    snapshot: volume::Snapshot,
    mounted: &ProjectionCatalogRecord,
    dir_inode: u64,
    after: Option<&str>,
    limit: usize,
) -> Result<ProjectedDirPage> {
    if limit == 0 {
        return Err(Error::InvalidArgument(
            "readdir_page limit must be positive".into(),
        ));
    }
    let pid = &mounted.record.projection_id;
    let prefix = keys::proj_dentry_prefix(pid, mounted.incarnation, dir_inode);
    let after_key = after
        .map(|name| keys::proj_dentry_key(pid, mounted.incarnation, dir_inode, name))
        .transpose()?;
    let reader = ProjectionReader::from_snapshot(snapshot, &mounted.record.mode)?;
    let dir = reader.load_inode(pid, mounted.incarnation, dir_inode)?;
    if dir.kind != ProjectedInodeKind::Directory {
        return Err(FilesError::NotDirectory.into());
    }
    let (child_ids, eof) = collect_dentries_page(&reader, &prefix, after_key.as_deref(), limit)?;
    let mut entries = Vec::with_capacity(child_ids.len());
    for child_id in child_ids {
        entries.push(reader.load_inode(pid, mounted.incarnation, child_id)?);
    }
    Ok(ProjectedDirPage {
        directory: dir,
        entries,
        eof,
    })
}

fn collect_dentries_page(
    reader: &ProjectionReader,
    prefix: &[u8],
    after_key: Option<&[u8]>,
    limit: usize,
) -> Result<(Vec<u64>, bool)> {
    let mut child_ids = Vec::with_capacity(limit.min(reader.max_scan_batch()));
    let mut cursor: Option<Vec<u8>> = after_key.map(|k| k.to_vec());
    loop {
        let want = (limit - child_ids.len()).min(reader.max_scan_batch());
        let batch = reader.scan_prefix_batch(prefix, cursor.as_deref(), want)?;
        if batch.entries.is_empty() {
            return Ok((child_ids, true));
        }
        for (key, value) in &batch.entries {
            keys::decode_dentry_name(key, prefix)?;
            child_ids.push(decode_inode_id(value)?);
        }
        if child_ids.len() >= limit || batch.next_after.is_none() {
            return Ok((child_ids, batch.next_after.is_none()));
        }
        cursor = batch.next_after;
    }
}

fn collect_dentries(reader: &ProjectionReader, prefix: &[u8]) -> Result<Vec<(String, u64)>> {
    let mut out = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let batch = reader.scan_prefix_batch(prefix, cursor.as_deref(), reader.max_scan_batch())?;
        if batch.entries.is_empty() {
            break;
        }
        for (key, value) in &batch.entries {
            let name = keys::decode_dentry_name(key, prefix)?.to_owned();
            out.push((name, decode_inode_id(value)?));
        }
        if batch.next_after.is_none() {
            break;
        }
        cursor = batch.next_after;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Pool;
    use crate::projection::overlay::{
        OverlayRename, OverlayStoreContext, create_entry_overlay, rename_entry_overlay,
        unlink_entry_overlay,
    };
    use contracts::{
        branch::BranchId,
        files::ROOT_INODE,
        storage::{KvDurabilityPort, NoopKvDurabilityPort},
        unified_view::{
            CreateProjectionReq, MountProjectionSpec, ProjectedSourceObject, ProjectionActor,
            ProjectionPort, ProjectionRbacScope, ProjectionSource,
        },
    };
    use std::collections::HashSet;
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use volume::Limits;

    fn test_cow_projection(
        pool: &Pool,
        id: &str,
        branch: &str,
        names: &[&str],
    ) -> Result<ProjectionCatalogRecord> {
        let pid = ProjectionId::parse(id)?;
        let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
        proj.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
            projection_id: pid.clone(),
            export_path: format!("/{id}"),
            source: ProjectionSource::S3Bucket {
                bucket: "b".into(),
                prefix: "p/".into(),
            },
            mode: ProjectionMode::CowBranchOverlay {
                branch_id: BranchId::parse(branch)?,
            },
            rbac: ProjectionRbacScope {
                owner_principal: "alice".into(),
                allowed_principals: Vec::new(),
                allow_read_roles: Vec::new(),
                allow_write_roles: Vec::new(),
                read_only_for_non_owners: true,
            },
            entries: names
                .iter()
                .map(|name| ProjectedSourceObject {
                    logical_path: (*name).to_owned(),
                    size_bytes: 0,
                    chunks: Vec::new(),
                })
                .collect(),
        }))?;
        let (_, mounted, _) = proj.read_projection(&pid)?;
        Ok(mounted)
    }

    #[test]
    fn cow_lookup_and_listing_pin_one_snapshot_across_interleaved_unlink_and_rename() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(
            dir.path().join("cow-pinned-read.img"),
            64 << 20,
            Limits::default(),
        )?;
        let store = pool.raw_store();
        let durability: Arc<dyn KvDurabilityPort> = Arc::new(NoopKvDurabilityPort);
        let record = test_cow_projection(
            &pool,
            "cow-pinned-read",
            "cow-pinned-read-b1",
            &["alpha.txt", "beta.txt", "gamma.txt"],
        )?;

        let pid = &record.record.projection_id;
        let inc = record.incarnation;
        // 1. Lookup interleaving: open reader, resolve dentry, then unlink & rename before inode load.
        let lookup_reader =
            ProjectionReader::from_snapshot(store.snapshot()?, &record.record.mode)?;
        assert_eq!(store.activity().read_views, 1);
        let alpha_dkey = keys::proj_dentry_key(pid, inc, ROOT_INODE, "alpha.txt")?;
        let beta_dkey = keys::proj_dentry_key(pid, inc, ROOT_INODE, "beta.txt")?;
        let alpha_id = decode_inode_id(&lookup_reader.get(&alpha_dkey)?.ok_or(Error::NotFound)?)?;
        let beta_id = decode_inode_id(&lookup_reader.get(&beta_dkey)?.ok_or(Error::NotFound)?)?;

        // 2. Listing interleaving: open a second pinned reader and scan dentries BEFORE mutations.
        let list_reader = ProjectionReader::from_snapshot(store.snapshot()?, &record.record.mode)?;
        assert_eq!(store.activity().read_views, 2);
        let prefix = keys::proj_dentry_prefix(pid, inc, ROOT_INODE);
        let scanned_all = collect_dentries(&list_reader, &prefix)?;
        assert_eq!(scanned_all.len(), 3);
        let (page_ids, page_eof) = collect_dentries_page(&list_reader, &prefix, None, 2)?;
        assert_eq!(page_ids.len(), 2);
        assert!(!page_eof);

        // Mutate concurrently in the branch overlay: unlink alpha.txt and rename beta.txt -> delta.txt.
        let fmt = contracts::branch::BranchFrameFormatSource::new_gjbr02();
        let ctx = OverlayStoreContext {
            store: &store,
            durability: &durability,
            frame_format: &fmt,
        };
        unlink_entry_overlay(ctx, &record, ROOT_INODE, "alpha.txt")?;
        rename_entry_overlay(
            ctx,
            &record,
            OverlayRename {
                src_parent: ROOT_INODE,
                src_name: "beta.txt",
                dst_parent: ROOT_INODE,
                dst_name: "delta.txt",
            },
            201,
        )?;

        // Both pinned readers still resolve the coherent pre-mutation inodes without NotFound or torn names.
        let alpha_inode = lookup_reader.load_inode(pid, inc, alpha_id)?;
        let beta_inode = lookup_reader.load_inode(pid, inc, beta_id)?;
        assert_eq!(alpha_inode.name, "alpha.txt");
        assert_eq!(beta_inode.name, "beta.txt");

        let mut listed_names = Vec::with_capacity(scanned_all.len());
        for (dentry_name, child_id) in &scanned_all {
            let inode = list_reader.load_inode(pid, inc, *child_id)?;
            assert_eq!(inode.name, *dentry_name);
            listed_names.push(inode.name);
        }
        assert_eq!(listed_names, vec!["alpha.txt", "beta.txt", "gamma.txt"]);

        let page_names: Vec<String> = page_ids
            .iter()
            .map(|id| Ok(list_reader.load_inode(pid, inc, *id)?.name))
            .collect::<Result<_>>()?;
        assert_eq!(page_names, vec!["alpha.txt", "beta.txt"]);

        // Second page on the same pinned reader still observes gamma.txt (not delta.txt).
        let after_key = keys::proj_dentry_key(pid, inc, ROOT_INODE, "beta.txt")?;
        let (tail_ids, tail_eof) =
            collect_dentries_page(&list_reader, &prefix, Some(&after_key), 2)?;
        assert!(tail_eof);
        let tail_names: Vec<String> = tail_ids
            .iter()
            .map(|id| Ok(list_reader.load_inode(pid, inc, *id)?.name))
            .collect::<Result<_>>()?;
        assert_eq!(tail_names, vec!["gamma.txt"]);

        drop(list_reader);
        drop(lookup_reader);
        assert_eq!(store.activity().read_views, 0);

        // Fresh lookups and listings observe the coherent post-mutation state.
        assert!(matches!(
            lookup_child(store.snapshot()?, &record, ROOT_INODE, "alpha.txt"),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            lookup_child(store.snapshot()?, &record, ROOT_INODE, "beta.txt"),
            Err(Error::NotFound)
        ));
        let delta = lookup_child(store.snapshot()?, &record, ROOT_INODE, "delta.txt")?;
        assert_eq!(delta.name, "delta.txt");
        let post_names: Vec<String> = list_dir(store.snapshot()?, &record, ROOT_INODE)?
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(post_names, vec!["delta.txt", "gamma.txt"]);
        let post_page = list_dir_page(store.snapshot()?, &record, ROOT_INODE, None, 10)?;
        assert!(post_page.eof);
        assert_eq!(
            post_page
                .entries
                .into_iter()
                .map(|e| e.name)
                .collect::<Vec<_>>(),
            vec!["delta.txt", "gamma.txt"]
        );
        assert_eq!(store.activity().read_views, 0);
        Ok(())
    }

    #[test]
    fn cow_directory_moves_derive_descendant_paths_across_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("projection-directory-moves.img");
        let limits = Limits::default();
        let pid = ProjectionId::parse("directory-moves")?;
        let actor = ProjectionActor::new("alice", &[]);
        let (destination, moved, deep, base, overlay, added);
        {
            let pool = Pool::create_image(&image, 64 << 20, limits.clone())?;
            let record = test_cow_projection(
                &pool,
                pid.as_str(),
                "directory-moves-b1",
                &[
                    "old/moving/deep/base.txt",
                    "old/moving-sibling/stays.txt",
                    "destination/keep.txt",
                ],
            )?;
            let proj =
                pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
            let old = proj.lookup(&pid, ROOT_INODE, "old", "alice", &[])?.inode;
            destination = proj
                .lookup(&pid, ROOT_INODE, "destination", "alice", &[])?
                .inode;
            moved = proj.lookup(&pid, old, "moving", "alice", &[])?.inode;
            deep = proj.lookup(&pid, moved, "deep", "alice", &[])?.inode;
            base = proj.lookup(&pid, deep, "base.txt", "alice", &[])?.inode;
            overlay = proj
                .mkdir_overlay(&pid, deep, "overlay", 0o755, "alice", &[])?
                .inode;
            added = proj
                .create_overlay_file(&pid, overlay, "added.txt", 0o644, "alice", &[])?
                .inode;
            assert_eq!(proj.write_overlay(&pid, added, 0, b"content", actor)?, 7);

            let pinned =
                ProjectionReader::from_snapshot(pool.raw_store().snapshot()?, &record.record.mode)?;
            proj.rename_overlay(&pid, old, "moving", old, "renamed", actor)?;
            assert_eq!(
                proj.getattr(&pid, base, "alice", &[])?.full_path,
                "/old/renamed/deep/base.txt"
            );
            proj.rename_overlay(&pid, old, "renamed", destination, "moved", actor)?;
            assert_eq!(
                pinned
                    .load_inode(&pid, record.incarnation, added)?
                    .full_path,
                "/old/moving/deep/overlay/added.txt"
            );
            assert_eq!(
                pinned.load_inode(&pid, record.incarnation, base)?.full_path,
                "/old/moving/deep/base.txt"
            );
            drop(pinned);

            assert!(matches!(
                proj.lookup(&pid, old, "renamed", "alice", &[]),
                Err(Error::NotFound)
            ));
            assert_eq!(
                proj.lookup(&pid, old, "moving-sibling", "alice", &[])?
                    .full_path,
                "/old/moving-sibling"
            );
            assert!(matches!(
                proj.rename_overlay(&pid, destination, "moved", overlay, "cycle", actor),
                Err(Error::InvalidArgument(_))
            ));
            // A same-entry rename remains a no-op, including for a moved directory.
            proj.rename_overlay(&pid, destination, "moved", destination, "moved", actor)?;
            assert_eq!(
                proj.create_overlay_file(&pid, deep, "fresh.txt", 0o644, "alice", &[])?
                    .full_path,
                "/destination/moved/deep/fresh.txt"
            );
            assert_eq!(
                proj.mkdir_overlay(&pid, overlay, "fresh-dir", 0o755, "alice", &[])?
                    .full_path,
                "/destination/moved/deep/overlay/fresh-dir"
            );
            assert_eq!(
                proj.getattr(&pid, added, "alice", &[])?.full_path,
                "/destination/moved/deep/overlay/added.txt"
            );
            let mut data = Vec::new();
            assert_eq!(proj.read_range(&pid, added, 0, 7, actor, &mut data)?, 7);
            assert_eq!(data, b"content");
        }

        {
            let pool = Pool::open(std::slice::from_ref(&image), limits.clone())?;
            let proj =
                pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
            assert_eq!(proj.getattr(&pid, ROOT_INODE, "alice", &[])?.full_path, "/");
            for (id, path) in [
                (moved, "/destination/moved"),
                (deep, "/destination/moved/deep"),
                (base, "/destination/moved/deep/base.txt"),
                (overlay, "/destination/moved/deep/overlay"),
                (added, "/destination/moved/deep/overlay/added.txt"),
            ] {
                let inode = proj.getattr(&pid, id, "alice", &[])?;
                assert_eq!(inode.full_path, path);
                assert_eq!(
                    proj.lookup(&pid, inode.parent_inode, &inode.name, "alice", &[])?,
                    inode
                );
            }
            assert_eq!(
                proj.lookup(&pid, destination, "moved", "alice", &[])?.inode,
                moved
            );
            let mut data = Vec::new();
            assert_eq!(proj.read_range(&pid, added, 0, 7, actor, &mut data)?, 7);
            assert_eq!(data, b"content");
            let expected = [
                "/destination/moved/deep/base.txt",
                "/destination/moved/deep/fresh.txt",
                "/destination/moved/deep/overlay",
            ];
            let entries = proj.readdir(&pid, deep, "alice", &[])?;
            assert_eq!(
                entries
                    .iter()
                    .map(|e| e.full_path.as_str())
                    .collect::<Vec<_>>(),
                expected
            );
            let page = proj.readdir_page(&pid, deep, None, 2, "alice", &[])?;
            assert!(!page.eof);
            assert_eq!(page.entries, entries[..2]);
            let tail = proj.readdir_page(&pid, deep, Some("fresh.txt"), 2, "alice", &[])?;
            assert!(tail.eof);
            assert_eq!(tail.entries, entries[2..]);
            assert_eq!(
                proj.create_overlay_file(&pid, overlay, "after-reopen.txt", 0o644, "alice", &[])?
                    .full_path,
                "/destination/moved/deep/overlay/after-reopen.txt"
            );
        }
        let pool = Pool::open(std::slice::from_ref(&image), limits)?;
        assert_eq!(
            pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
                .lookup(&pid, overlay, "after-reopen.txt", "alice", &[])?
                .full_path,
            "/destination/moved/deep/overlay/after-reopen.txt"
        );
        Ok(())
    }

    #[test]
    fn path_resolution_fails_closed_on_corrupt_ancestry() -> Result<()> {
        let pid = ProjectionId::parse("corrupt-ancestry")?;
        let node = |inode, parent_inode, name: &str, kind| ProjectedInode {
            inode,
            parent_inode,
            name: name.to_owned(),
            full_path: "/untrusted-persisted-path".into(),
            kind,
            size_bytes: 0,
            mode: 0o755,
            mtime_secs: 0,
            spans: Vec::new(),
        };
        let root = node(ROOT_INODE, ROOT_INODE, "/", ProjectedInodeKind::Directory);
        let leaf = node(3, 2, "leaf", ProjectedInodeKind::File);
        let inc = 7u128;
        for parent in [
            None,
            Some(node(2, 2, "parent", ProjectedInodeKind::Directory)),
            Some(node(2, 3, "parent", ProjectedInodeKind::Directory)),
            Some(node(2, ROOT_INODE, "parent", ProjectedInodeKind::File)),
            Some(node(4, ROOT_INODE, "parent", ProjectedInodeKind::Directory)),
            Some(node(2, ROOT_INODE, "..", ProjectedInodeKind::Directory)),
        ] {
            let get = |key: &[u8]| {
                if key == keys::proj_inode_key(&pid, inc, ROOT_INODE) {
                    return keys::encode_inode(&root).map(Some);
                }
                if key == keys::proj_inode_key(&pid, inc, 2) {
                    return parent.as_ref().map(keys::encode_inode).transpose();
                }
                if key == keys::proj_inode_key(&pid, inc, 3) {
                    return keys::encode_inode(&leaf).map(Some);
                }
                Ok(None)
            };
            assert!(matches!(
                resolve_inode(&pid, inc, 3, None, get),
                Err(Error::Corruption(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn cow_concurrent_lookup_and_listing_return_coherent_views_under_mutation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(
            dir.path().join("cow-concurrent-read.img"),
            64 << 20,
            Limits::default(),
        )?;
        let store = pool.raw_store();
        let durability: Arc<dyn KvDurabilityPort> = Arc::new(NoopKvDurabilityPort);
        let record = test_cow_projection(
            &pool,
            "cow-concurrent-read",
            "cow-concurrent-read-b1",
            &["stable.txt"],
        )?;

        let writer_store = Arc::clone(&store);
        let writer_durability = Arc::clone(&durability);
        let writer_record = record.clone();

        let writer = std::thread::spawn(move || -> Result<()> {
            let fmt = contracts::branch::BranchFrameFormatSource::new_gjbr02();
            let ctx = OverlayStoreContext {
                store: &writer_store,
                durability: &writer_durability,
                frame_format: &fmt,
            };
            for i in 0..32u64 {
                create_entry_overlay(
                    ctx,
                    &writer_record,
                    ROOT_INODE,
                    "ephemeral-a.txt",
                    ProjectedInodeKind::File,
                    0o644,
                    100 + i,
                )?;
                rename_entry_overlay(
                    ctx,
                    &writer_record,
                    OverlayRename {
                        src_parent: ROOT_INODE,
                        src_name: "ephemeral-a.txt",
                        dst_parent: ROOT_INODE,
                        dst_name: "ephemeral-b.txt",
                    },
                    200 + i,
                )?;
                unlink_entry_overlay(ctx, &writer_record, ROOT_INODE, "ephemeral-b.txt")?;
            }
            Ok(())
        });

        // Capture reader failures (including assertions) so the writer is always joined.
        let reader_result = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
            while !writer.is_finished() {
                for target in ["ephemeral-a.txt", "ephemeral-b.txt", "stable.txt"] {
                    match lookup_child(store.snapshot()?, &record, ROOT_INODE, target) {
                        Ok(inode) => assert_eq!(inode.name, target),
                        Err(Error::NotFound) if target != "stable.txt" => {}
                        Err(err) => return Err(err),
                    }
                }

                let entries = list_dir(store.snapshot()?, &record, ROOT_INODE)?;
                let names: HashSet<&str> = entries.iter().map(|e| e.name.as_str()).collect();
                assert!(names.contains("stable.txt"));
                assert_eq!(names.len(), entries.len());
                assert!(
                    !(names.contains("ephemeral-a.txt") && names.contains("ephemeral-b.txt")),
                    "torn rename visible in list_dir: {names:?}"
                );

                let page = list_dir_page(store.snapshot()?, &record, ROOT_INODE, None, 10)?;
                assert!(page.eof);
                let page_names: HashSet<&str> =
                    page.entries.iter().map(|e| e.name.as_str()).collect();
                assert!(page_names.contains("stable.txt"));
                assert!(
                    !(page_names.contains("ephemeral-a.txt")
                        && page_names.contains("ephemeral-b.txt")),
                    "torn rename visible in list_dir_page: {page_names:?}"
                );
            }
            Ok(())
        }));

        writer.join().expect("writer thread panicked")?;
        match reader_result {
            Ok(result) => result?,
            Err(panic) => resume_unwind(panic),
        }
        assert_eq!(store.activity().read_views, 0);
        Ok(())
    }
}
