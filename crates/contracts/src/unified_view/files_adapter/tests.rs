use super::*;
use crate::{
    files::{FilesNamespaceReadPort, ROOT_INODE},
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, ProjectedDirPage, ProjectedInode,
        ProjectedInodeKind, ProjectionActor, ProjectionId, ProjectionMode, ProjectionPort,
        ProjectionRbacScope, ProjectionRef, ProjectionSource,
    },
};
use model::Error;
use std::{
    collections::BTreeMap,
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

struct PagedSpyProjectionPort {
    entries: BTreeMap<String, ProjectedInode>,
    full_readdir_calls: AtomicUsize,
    page_calls: AtomicUsize,
    getattr_calls: AtomicUsize,
}

impl PagedSpyProjectionPort {
    fn root() -> ProjectedInode {
        ProjectedInode {
            inode: ROOT_INODE,
            parent_inode: ROOT_INODE,
            name: "/".into(),
            full_path: "/".into(),
            kind: ProjectedInodeKind::Directory,
            size_bytes: 0,
            mode: 0o555,
            mtime_secs: 1,
            spans: Vec::new(),
        }
    }

    fn with_names(names: &[&str]) -> Self {
        let entries = names
            .iter()
            .enumerate()
            .map(|(i, n)| {
                (
                    (*n).to_owned(),
                    ProjectedInode {
                        inode: 100 + (names.len() - i) as u64,
                        parent_inode: ROOT_INODE,
                        name: (*n).to_owned(),
                        full_path: format!("/{n}"),
                        kind: ProjectedInodeKind::File,
                        size_bytes: 0,
                        mode: 0o444,
                        mtime_secs: 1,
                        spans: Vec::new(),
                    },
                )
            })
            .collect();
        Self {
            entries,
            full_readdir_calls: AtomicUsize::new(0),
            page_calls: AtomicUsize::new(0),
            getattr_calls: AtomicUsize::new(0),
        }
    }
}

impl ProjectionPort for PagedSpyProjectionPort {
    fn create_projection(&self, _: &CreateProjectionReq) -> model::Result<ProjectionRef> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn get_projection(&self, id: &ProjectionId) -> model::Result<ProjectionRef> {
        Ok(ProjectionRef {
            projection_id: id.clone(),
            export_path: "/proj/test".into(),
            source: ProjectionSource::S3Bucket {
                bucket: "b".into(),
                prefix: "".into(),
            },
            mode: ProjectionMode::ReadOnly,
            rbac: ProjectionRbacScope {
                owner_principal: "alice".into(),
                allowed_principals: Vec::new(),
                allow_read_roles: Vec::new(),
                allow_write_roles: Vec::new(),
                read_only_for_non_owners: true,
            },
            file_count: self.entries.len() as u64,
            dir_count: 1,
            total_bytes: 0,
            copied_bytes: 0,
            created_at_ms: 0,
        })
    }
    fn list_projections(&self) -> model::Result<Vec<ProjectionRef>> {
        Ok(Vec::new())
    }
    fn delete_projection(&self, _: &DeleteProjectionReq) -> model::Result<()> {
        Ok(())
    }
    fn getattr(
        &self,
        _: &ProjectionId,
        inode: u64,
        _: &str,
        _: &[String],
    ) -> model::Result<ProjectedInode> {
        self.getattr_calls.fetch_add(1, Ordering::Relaxed);
        if inode == ROOT_INODE {
            return Ok(Self::root());
        }
        self.entries
            .values()
            .find(|n| n.inode == inode)
            .cloned()
            .ok_or(Error::NotFound)
    }
    fn lookup(
        &self,
        _: &ProjectionId,
        parent: u64,
        name: &str,
        _: &str,
        _: &[String],
    ) -> model::Result<ProjectedInode> {
        if parent != ROOT_INODE {
            return Err(Error::NotFound);
        }
        if let Some(error) = scripted_lookup_error(name) {
            return Err(error);
        }
        self.entries.get(name).cloned().ok_or(Error::NotFound)
    }
    fn readdir(
        &self,
        _: &ProjectionId,
        _: u64,
        _: &str,
        _: &[String],
    ) -> model::Result<Vec<ProjectedInode>> {
        self.full_readdir_calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.entries.values().cloned().collect())
    }
    fn readdir_page(
        &self,
        _: &ProjectionId,
        dir: u64,
        after: Option<&str>,
        limit: usize,
        _: &str,
        _: &[String],
    ) -> model::Result<ProjectedDirPage> {
        if limit == 0 {
            return Err(Error::InvalidArgument("limit must be positive".into()));
        }
        if dir != ROOT_INODE {
            return Err(Error::NotFound);
        }
        self.page_calls.fetch_add(1, Ordering::Relaxed);
        let mut filtered: Vec<_> = self
            .entries
            .iter()
            .filter(|(k, _)| after.is_none_or(|c| k.as_str() > c))
            .take(limit + 1)
            .map(|(_, v)| v.clone())
            .collect();
        let eof = filtered.len() <= limit;
        filtered.truncate(limit);
        Ok(ProjectedDirPage {
            directory: Self::root(),
            entries: filtered,
            eof,
        })
    }
    fn read_range(
        &self,
        _: &ProjectionId,
        _: u64,
        _: u64,
        _: u64,
        _: ProjectionActor<'_>,
        _: &mut dyn Write,
    ) -> model::Result<u64> {
        Ok(0)
    }
    fn write_overlay(
        &self,
        _: &ProjectionId,
        _: u64,
        _: u64,
        _: &[u8],
        _: ProjectionActor<'_>,
    ) -> model::Result<u64> {
        Err(Error::Unauthorized)
    }
    fn create_overlay_file(
        &self,
        _: &ProjectionId,
        _: u64,
        _: &str,
        _: u32,
        _: &str,
        _: &[String],
    ) -> model::Result<ProjectedInode> {
        Err(Error::Unauthorized)
    }
    fn mkdir_overlay(
        &self,
        _: &ProjectionId,
        _: u64,
        _: &str,
        _: u32,
        _: &str,
        _: &[String],
    ) -> model::Result<ProjectedInode> {
        Err(Error::Unauthorized)
    }
    fn unlink_overlay(
        &self,
        _: &ProjectionId,
        _: u64,
        _: &str,
        _: &str,
        _: &[String],
    ) -> model::Result<()> {
        Err(Error::Unauthorized)
    }
    fn rename_overlay(
        &self,
        _: &ProjectionId,
        _: u64,
        _: &str,
        _: u64,
        _: &str,
        _: ProjectionActor<'_>,
    ) -> model::Result<()> {
        Err(Error::Unauthorized)
    }
}

/// Errors a projection port reports for scripted lookup names: typed POSIX
/// outcomes through `Error::from(FilesError)`, plus legacy free-text producers.
fn scripted_lookup_error(name: &str) -> Option<Error> {
    Some(match name {
        "exists" => FilesError::Exists.into(),
        "not-empty" => FilesError::NotEmpty.into(),
        "not-dir" => FilesError::NotDirectory.into(),
        "is-dir" => FilesError::IsDirectory.into(),
        "stale" => FilesError::Stale.into(),
        "denied" => Error::Unauthorized,
        "legacy-exists" => Error::conflict("projected entry 'x' already exists"),
        "legacy-is-dir" => Error::InvalidArgument("cannot read directory inode".into()),
        _ => return None,
    })
}

#[test]
fn projection_errors_use_the_single_exact_files_error_authority() {
    let files = ProjectedFilesAdapter::new(
        Arc::new(PagedSpyProjectionPort::with_names(&["a"])),
        ProjectionId::parse("err-proj").unwrap(),
        "alice",
        Vec::new(),
    );
    for (name, expected) in [
        ("exists", FilesError::Exists),
        ("not-empty", FilesError::NotEmpty),
        ("not-dir", FilesError::NotDirectory),
        ("is-dir", FilesError::IsDirectory),
        ("stale", FilesError::Stale),
        ("denied", FilesError::Access),
        (
            "legacy-exists",
            FilesError::conflict("projected entry 'x' already exists"),
        ),
        (
            "legacy-is-dir",
            FilesError::invalid("cannot read directory inode"),
        ),
        ("missing", FilesError::NotFound),
    ] {
        assert_eq!(files.lookup(ROOT_INODE, name), Err(expected), "{name}");
    }
}

#[test]
fn cursor_paging_readdir_and_readdir_names_avoid_full_readdir() {
    let empty_spy = Arc::new(PagedSpyProjectionPort::with_names(&[]));
    let empty_port = ProjectedFilesAdapter::new(
        empty_spy.clone(),
        ProjectionId::parse("empty-proj").unwrap(),
        "alice",
        Vec::new(),
    )
    .with_cursor_paging(true);
    let empty = empty_port.readdir(ROOT_INODE, 0, 4).unwrap();
    assert!(
        empty.entries.is_empty()
            && empty.eof
            && empty_spy.full_readdir_calls.load(Ordering::Relaxed) == 0
    );

    let spy = Arc::new(PagedSpyProjectionPort::with_names(&[
        "a", "b", "c", "d", "e", "f", "g",
    ]));
    let files = ProjectedFilesAdapter::new(
        spy.clone(),
        ProjectionId::parse("spy-proj").unwrap(),
        "alice",
        Vec::new(),
    )
    .with_cursor_paging(true);
    let pairs = |p: &crate::files::DirPage| -> Vec<(u64, String)> {
        p.entries
            .iter()
            .map(|e| (e.cookie, e.name.clone()))
            .collect()
    };

    for (cookie, limit, eof, expected) in [
        (0, 3, false, vec![(1, "a"), (2, "b"), (3, "c")]),
        (2, 3, false, vec![(3, "c"), (4, "d"), (5, "e")]),
        (5, 2, true, vec![(6, "f"), (7, "g")]),
    ] {
        let p = files.readdir(ROOT_INODE, cookie, limit).unwrap();
        assert_eq!(p.eof, eof);
        assert_eq!(
            pairs(&p),
            expected
                .into_iter()
                .map(|(c, n)| (c, n.to_owned()))
                .collect::<Vec<_>>()
        );
    }
    assert_eq!(
        (
            spy.full_readdir_calls.load(Ordering::Relaxed),
            spy.page_calls.load(Ordering::Relaxed)
        ),
        (0, 3)
    );

    files.cursor_cache.as_ref().unwrap().clear();
    let cold = files.readdir(ROOT_INODE, 4, 3).unwrap();
    assert!(cold.eof);
    assert_eq!(
        pairs(&cold),
        vec![(5, "e".into()), (6, "f".into()), (7, "g".into())]
    );

    for (after, eof, expected) in [
        (Some("c"), false, vec!["d", "e"]),
        (Some("e"), true, vec!["f", "g"]),
    ] {
        let calls = spy.page_calls.load(Ordering::Relaxed);
        let p = files.readdir_names(ROOT_INODE, after, 2).unwrap();
        assert_eq!(spy.page_calls.load(Ordering::Relaxed), calls + 1);
        assert_eq!(spy.getattr_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            p.directory,
            super::helpers::to_file_attributes(&PagedSpyProjectionPort::root())
        );
        for entry in &p.entries {
            assert_eq!(
                entry.attrs,
                Some(super::helpers::to_file_attributes(
                    &spy.entries[&entry.name]
                ))
            );
        }
        assert_eq!(p.eof, eof);
        assert_eq!(
            p.entries
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            expected
        );
    }
    assert_eq!(spy.full_readdir_calls.load(Ordering::Relaxed), 0);
}
