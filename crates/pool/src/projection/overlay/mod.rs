#![forbid(unsafe_code)]
//! Virtual POSIX metadata lookup, `readdir`, and `CowBranchOverlay` mutation isolation.

mod read;
mod write;

use branch::MAX_MERGED_SCAN;
use model::{Error, Result};

pub(super) use read::{list_dir, list_dir_page, load_inode, lookup_child, verify_readable};
pub(super) use write::{
    OverlayRename, OverlayStoreContext, OverlayWriteContext, create_entry_overlay,
    rename_entry_overlay, resume_receipt_retirements, unlink_entry_overlay, write_file_overlay,
};

pub(super) fn decode_inode_id(bytes: &[u8]) -> Result<u64> {
    model::binary::read_u64_be(bytes)
        .map_err(|_| Error::Corruption("invalid projected inode id".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Pool;
    use contracts::{
        BlobPort,
        branch::BranchId,
        files::ROOT_INODE,
        unified_view::{
            CreateProjectionReq, MountProjectionSpec, ProjectedChunkSpan, ProjectedInodeKind,
            ProjectedSourceObject, ProjectionId, ProjectionMode, ProjectionRbacScope,
            ProjectionSource,
        },
    };
    use model::{CommittedObject, DatasetId, OperationDecision, OperationId};
    use std::io::Cursor;
    use volume::Limits;

    fn rbac() -> ProjectionRbacScope {
        ProjectionRbacScope {
            owner_principal: "alice".into(),
            allowed_principals: Vec::new(),
            allow_read_roles: Vec::new(),
            allow_write_roles: Vec::new(),
            read_only_for_non_owners: true,
        }
    }

    #[test]
    fn projection_reader_unifies_readonly_and_cow_branch_listing_and_lookup() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(
            dir.path().join("proj-reader.img"),
            64 << 20,
            Limits::default(),
        )?;
        let (proj, store) = (
            pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02()),
            pool.raw_store(),
        );
        let receipt =
            pool.blob()
                .prepare(DatasetId(1), OperationId(7001), &mut Cursor::new(b"hello"))?;
        pool.blob()
            .apply_decision(&OperationDecision::Committed(CommittedObject {
                dataset_id: DatasetId(1),
                key: "seed/hello".into(),
                generation: 1,
                receipt: receipt.clone(),
            }))?;
        let span = ProjectedChunkSpan::from_receipt(0, 5, &receipt);

        let total_files = volume::tree::MAX_SCAN + 12;
        let entries: Vec<ProjectedSourceObject> = (0..total_files)
            .map(|i| ProjectedSourceObject {
                logical_path: format!("dir/file-{i:04}.txt"),
                size_bytes: 5,
                chunks: vec![span.clone()],
            })
            .collect();

        let spec = |id: &str, exp: &str, mode| -> Result<_> {
            Ok(CreateProjectionReq::new(MountProjectionSpec {
                projection_id: ProjectionId::parse(id)?,
                export_path: exp.into(),
                source: ProjectionSource::S3Bucket {
                    bucket: "b".into(),
                    prefix: "p/".into(),
                },
                mode,
                rbac: rbac(),
                entries: entries.clone(),
            }))
        };
        let ro_id = ProjectionId::parse("ro-reader-test")?;
        proj.create_projection(&spec(ro_id.as_str(), "/ro", ProjectionMode::ReadOnly)?)?;
        let (_, ro_ref, _) = proj.read_projection(&ro_id)?;
        let ro_dir = lookup_child(store.snapshot()?, &ro_ref, 1, "dir")?;
        assert_eq!(ro_dir.kind, ProjectedInodeKind::Directory);
        let all_ro = list_dir(store.snapshot()?, &ro_ref, ro_dir.inode)?;
        assert_eq!(
            (
                all_ro.len(),
                all_ro[0].name.as_str(),
                all_ro[total_files - 1].name.as_str()
            ),
            (
                total_files,
                "file-0000.txt",
                format!("file-{:04}.txt", total_files - 1).as_str()
            )
        );
        let p1 = list_dir_page(store.snapshot()?, &ro_ref, ro_dir.inode, None, 100)?;
        let p2 = list_dir_page(
            store.snapshot()?,
            &ro_ref,
            ro_dir.inode,
            Some(&p1.entries[99].name),
            100,
        )?;
        assert_eq!(
            (
                p1.entries.len(),
                p1.eof,
                p2.entries.len(),
                p2.eof,
                store.activity().read_views
            ),
            (100, false, total_files - 100, true, 0)
        );

        let cow_id = ProjectionId::parse("cow-reader-test")?;
        proj.create_projection(&spec(
            cow_id.as_str(),
            "/cow",
            ProjectionMode::CowBranchOverlay {
                branch_id: BranchId::parse("proj-overlay-b1")?,
            },
        )?)?;
        let (_, cow_ref, _) = proj.read_projection(&cow_id)?;
        let cow_dir = lookup_child(store.snapshot()?, &cow_ref, 1, "dir")?;
        let durability: std::sync::Arc<dyn contracts::storage::KvDurabilityPort> =
            std::sync::Arc::new(contracts::storage::NoopKvDurabilityPort);
        let fmt = contracts::branch::BranchFrameFormatSource::new_gjbr02();
        let created = create_entry_overlay(
            OverlayStoreContext {
                store: &store,
                durability: &durability,
                frame_format: &fmt,
            },
            &cow_ref,
            cow_dir.inode,
            "zzz-extra.txt",
            ProjectedInodeKind::File,
            0o644,
            100,
        )?;
        assert_eq!(
            lookup_child(store.snapshot()?, &cow_ref, cow_dir.inode, "zzz-extra.txt")?.inode,
            created.inode
        );
        let all_cow = list_dir(store.snapshot()?, &cow_ref, cow_dir.inode)?;
        assert_eq!(
            (all_cow.len(), all_cow[total_files].name.as_str()),
            (total_files + 1, "zzz-extra.txt")
        );
        let exact = list_dir_page(
            store.snapshot()?,
            &cow_ref,
            cow_dir.inode,
            None,
            total_files,
        )?;
        let tail = list_dir_page(
            store.snapshot()?,
            &cow_ref,
            cow_dir.inode,
            Some(&exact.entries[total_files - 1].name),
            10,
        )?;
        assert_eq!(
            (
                exact.entries.len(),
                exact.eof,
                tail.entries.len(),
                tail.entries[0].name.as_str(),
                tail.eof,
                store.activity().read_views
            ),
            (total_files, false, 1, "zzz-extra.txt", true, 0)
        );
        Ok(())
    }

    #[test]
    fn cow_directory_pages_at_branch_merged_scan_limit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(
            dir.path().join("proj-merged-scan-limit.img"),
            64 << 20,
            Limits::default(),
        )?;
        let (proj, store) = (
            pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02()),
            pool.raw_store(),
        );
        let file_name = |i| format!("file-{i:016x}.txt");
        let pid = ProjectionId::parse("merged-scan-limit")?;
        proj.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
            projection_id: pid.clone(),
            export_path: "/cow".into(),
            source: ProjectionSource::S3Bucket {
                bucket: "b".into(),
                prefix: "p/".into(),
            },
            mode: ProjectionMode::CowBranchOverlay {
                branch_id: BranchId::parse("merged-scan-limit")?,
            },
            rbac: rbac(),
            entries: (0..MAX_MERGED_SCAN)
                .map(|i| ProjectedSourceObject {
                    logical_path: file_name(i),
                    size_bytes: 0,
                    chunks: Vec::new(),
                })
                .collect(),
        }))?;
        let (_, record, _) = proj.read_projection(&pid)?;

        let exact = list_dir_page(
            store.snapshot()?,
            &record,
            ROOT_INODE,
            None,
            MAX_MERGED_SCAN,
        )?;
        assert!(exact.eof);
        assert!(
            exact
                .entries
                .iter()
                .map(|entry| entry.name.as_str())
                .eq((0..MAX_MERGED_SCAN).map(file_name))
        );

        let durability: std::sync::Arc<dyn contracts::storage::KvDurabilityPort> =
            std::sync::Arc::new(contracts::storage::NoopKvDurabilityPort);
        let fmt = contracts::branch::BranchFrameFormatSource::new_gjbr02();
        let extra = create_entry_overlay(
            OverlayStoreContext {
                store: &store,
                durability: &durability,
                frame_format: &fmt,
            },
            &record,
            ROOT_INODE,
            "zzz-extra.txt",
            ProjectedInodeKind::File,
            0o644,
            100,
        )?;

        let first = list_dir_page(
            store.snapshot()?,
            &record,
            ROOT_INODE,
            None,
            MAX_MERGED_SCAN,
        )?;
        assert_eq!(first.entries, exact.entries);
        assert!(!first.eof);
        let tail = list_dir_page(
            store.snapshot()?,
            &record,
            ROOT_INODE,
            Some(&first.entries[MAX_MERGED_SCAN - 1].name),
            MAX_MERGED_SCAN,
        )?;
        assert_eq!(tail.entries, vec![extra.clone()]);
        assert!(tail.eof);

        let combined = list_dir_page(
            store.snapshot()?,
            &record,
            ROOT_INODE,
            None,
            MAX_MERGED_SCAN + 1,
        )?;
        assert_eq!(combined.entries.len(), MAX_MERGED_SCAN + 1);
        assert_eq!(combined.entries[..MAX_MERGED_SCAN], first.entries);
        assert_eq!(combined.entries[MAX_MERGED_SCAN], extra);
        assert!(combined.eof);
        Ok(())
    }
}
