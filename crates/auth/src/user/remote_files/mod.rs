//! Canonical remote [`Storage`] + [`CollectionStorage`] + [`PropertyStorage`] adapter
//! bridging `contracts::containers::Directory` and `contracts::files::FilesPort`.
//!
//! App-specific behavioral differences (read-only mode, custom writability checks, upload
//! size caps, conditional overwrite support, and cross-share error messages) are injected
//! via the [`RemoteFilesPolicy`] strategy trait.

pub mod cache;
mod collection;
pub mod io;
pub mod policy;
mod properties;

pub use cache::{ContainerListCache, SHARE_CACHE_TTL};
pub use policy::{DefaultFilesPolicy, RemoteFilesPolicy};

use crate::user::storage::{
    Binding, CollectionStorage, Directory as ListingDir, MoveOutcome, Node, PropertyStorage,
    Reader, Share, Storage,
};
use cache::ExportInfoCache;
use contracts::{
    containers::{Container, Directory as CatalogDirectory, Kind as ContainerKind},
    files::{EntryCondition, FileAttributes, FileKind, FileSetAttributes, FilesError, FilesPort},
};
use io::{RemotePinnedReader, RemoteVersionReader, format_version, to_node};
use model::{DatasetId, Error, Result};
use policy::BoundedReader;
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

/// Factory producing a [`FilesPort`] scoped to a share's [`DatasetId`].
pub type FilesPortFactory = dyn Fn(DatasetId) -> Arc<dyn FilesPort> + Send + Sync;

/// Remote file-share storage adapter parameterized by an app-defined [`RemoteFilesPolicy`].
pub struct RemoteFilesStorage<P: RemoteFilesPolicy = DefaultFilesPolicy> {
    catalog: Arc<dyn CatalogDirectory>,
    open_files: Arc<FilesPortFactory>,
    public_host: String,
    public_port: u16,
    policy: P,
    shares_cache: ContainerListCache,
    export_info_cache: ExportInfoCache,
}

impl RemoteFilesStorage<DefaultFilesPolicy> {
    /// Creates a remote file-share adapter with [`DefaultFilesPolicy`] configured for `read_only`.
    pub fn new(
        catalog: Arc<dyn CatalogDirectory>,
        open_files: Arc<FilesPortFactory>,
        public_host: String,
        public_port: u16,
        read_only: bool,
    ) -> Self {
        Self::with_policy(
            catalog,
            open_files,
            public_host,
            public_port,
            DefaultFilesPolicy {
                read_only,
                ..Default::default()
            },
        )
    }
}

impl<P: RemoteFilesPolicy> RemoteFilesStorage<P> {
    /// Creates a remote file-share adapter with an explicit [`RemoteFilesPolicy`] strategy.
    pub fn with_policy(
        catalog: Arc<dyn CatalogDirectory>,
        open_files: Arc<FilesPortFactory>,
        public_host: String,
        public_port: u16,
        policy: P,
    ) -> Self {
        Self {
            catalog,
            open_files,
            public_host,
            public_port,
            policy,
            shares_cache: ContainerListCache::new(ContainerKind::Share, SHARE_CACHE_TTL),
            export_info_cache: ExportInfoCache::new(),
        }
    }

    /// Returns the underlying catalog directory handle (for app-specific telemetry/reporting).
    pub fn catalog(&self) -> &Arc<dyn CatalogDirectory> {
        &self.catalog
    }

    /// Opens a [`FilesPort`] handle scoped to `dataset`.
    pub fn open_files(&self, dataset: DatasetId) -> Arc<dyn FilesPort> {
        (self.open_files)(dataset)
    }

    /// Returns the active [`RemoteFilesPolicy`] strategy.
    pub fn policy(&self) -> &P {
        &self.policy
    }

    fn share_metadata(&self, c: &Container) -> Share {
        Share {
            id: c.id.clone(),
            name: c.name.clone(),
            host: self.public_host.clone(),
            port: self.public_port,
            read_only: self.policy.is_share_read_only(c),
            export_path: if c.slot == 0 {
                "/".into()
            } else {
                format!("/{}", c.name)
            },
        }
    }

    fn replace_file_with_limit(
        &self,
        files: &dyn FilesPort,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        metadata: &[u8],
        input: &mut dyn Read,
    ) -> Result<FileAttributes> {
        match self.policy.max_file_bytes() {
            Some(limit) => {
                let mut bounded = BoundedReader::new(input, limit);
                let result =
                    files.replace_file(parent, name, condition, metadata, None, &mut bounded);
                if bounded.exceeded() {
                    return Err(Error::ResourceExhausted(
                        format!("file exceeds maximum size of {limit} bytes").into(),
                    ));
                }
                result.map_err(Error::from)
            }
            None => files
                .replace_file(parent, name, condition, metadata, None, input)
                .map_err(Error::from),
        }
    }
}

impl<P: RemoteFilesPolicy> Storage for RemoteFilesStorage<P> {
    fn as_collection(&self) -> Option<&dyn CollectionStorage> {
        Some(self)
    }

    fn as_properties(&self) -> Option<&dyn PropertyStorage> {
        Some(self)
    }

    fn bind(&self, share: &str) -> Result<Binding> {
        let entered = self.enter_share(share)?;
        Ok(Binding {
            id: entered.container.dataset.to_string(),
            lease: Arc::from(entered.lease),
        })
    }

    fn open_read(&self, share: &str, path: &str, version: &str) -> Result<Box<dyn Reader>> {
        self.with_share(share, |a, _, _| {
            let attrs = a.version(path, version)?;
            if attrs.kind != FileKind::File {
                return Err(Error::InvalidArgument(
                    "only regular files can be read".into(),
                ));
            }
            a.files.open(attrs.inode)?;
            Ok(Box::new(RemotePinnedReader {
                files: a.files.clone(),
                attributes: attrs,
            }) as Box<dyn Reader>)
        })
    }

    fn copy_conditional(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target: &str,
        target_version: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        if target_version.is_some() && !self.policy.allow_conditional_overwrite() {
            return Err(Error::InvalidArgument(
                "conditional overwrite unsupported".into(),
            ));
        }
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, target)?;
            a.writable()?;
            let attrs = a.version(path, version)?;
            if attrs.kind != FileKind::File {
                return Err(Error::InvalidArgument(
                    "only regular files can be copied".into(),
                ));
            }
            let condition = a.target_condition(target, target_version)?;
            let props = a.files.properties_get(attrs.inode)?;
            let (_, metadata) =
                a.files
                    .metadata_for_version(attrs.inode, attrs.generation, attrs.change)?;
            let (parent, name) = a.parent(target)?;
            let mut input = RemoteVersionReader {
                cancel,
                files: a.files.as_ref(),
                attributes: attrs,
                offset: 0,
            };
            let next = a.files.replace_file(
                parent,
                &name,
                condition,
                &metadata,
                Some(&props),
                &mut input,
            )?;
            Ok(to_node(name, next))
        })
    }

    fn move_conditional(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target: &str,
        target_version: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        if target_version.is_some() && !self.policy.allow_conditional_overwrite() {
            return Err(Error::InvalidArgument(
                "conditional overwrite unsupported".into(),
            ));
        }
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            self.check_writable_path(c, shares, target)?;
            a.writable()?;
            if cancel.load(Ordering::Acquire) {
                return Err(Error::ResourceExhausted("move canceled".into()));
            }
            let src = a.version(path, version)?;
            let target_cond = a.target_condition(target, target_version)?;
            let (from, name) = a.parent(path)?;
            let (to, new_name) = a.parent(target)?;
            a.files.rename_checked(
                from,
                &name,
                to,
                &new_name,
                EntryCondition::Version {
                    inode: src.inode,
                    generation: src.generation,
                    change: src.change,
                },
                target_cond,
            )?;
            Ok(MoveOutcome {
                source_removed: true,
            })
        })
    }

    fn share(&self, id: &str) -> Result<Arc<Share>> {
        let (shares, _) = self.shares_cache.get_or_load(self.catalog.as_ref())?;
        // Unlike lease-backed file operations, discovery accepts only an
        // advertised ID (never a name alias) and uses the listing snapshot.
        let container = shares.iter().find(|c| c.id == id).ok_or(Error::NotFound)?;
        Ok(Arc::new(self.share_metadata(container)))
    }

    fn shares(&self) -> Result<Vec<Share>> {
        let (shares, _) = self.shares_cache.get_or_load(self.catalog.as_ref())?;
        Ok(shares.iter().map(|c| self.share_metadata(c)).collect())
    }

    fn list(
        &self,
        share: &str,
        path: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ListingDir> {
        self.with_share(share, |a, _, _| {
            let inode = a.resolve(path)?;
            let page = a.files.readdir_names(inode, after, limit)?;
            let next_cursor = if page.eof {
                None
            } else {
                page.entries.last().map(|e| e.name.clone())
            };
            let entries = page
                .entries
                .into_iter()
                .map(|e| {
                    let attrs = e
                        .attrs
                        .ok_or_else(|| FilesError::io("name page missing entry attributes"))?;
                    Ok(to_node(e.name, attrs))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(ListingDir {
                version: format_version(&page.directory),
                entries,
                next_cursor,
            })
        })
    }

    fn stat(&self, share: &str, path: &str) -> Result<Node> {
        self.with_share(share, |a, _, _| {
            let inode = a.resolve(path)?;
            let attrs = a.files.getattr(inode)?;
            Ok(to_node(path.rsplit('/').next().unwrap_or("").into(), attrs))
        })
    }

    fn download(
        &self,
        share: &str,
        path: &str,
        version: &str,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.with_share(share, |a, _, _| {
            let inode = a.resolve(path)?;
            let attrs = a.files.getattr(inode)?;
            if attrs.kind != FileKind::File || format_version(&attrs) != version {
                return Err(Error::Conflict("file changed before download".into()));
            }
            a.files.open(inode)?;
            let res = a
                .files
                .read_stream(
                    inode,
                    Some((attrs.generation, attrs.change)),
                    0,
                    attrs.size,
                    output,
                )
                .map_err(Error::from)
                .and_then(|copied| {
                    if copied != attrs.size {
                        Err(Error::Conflict("file changed while downloading".into()))
                    } else {
                        Ok(())
                    }
                });
            let closed = a.files.close(inode).map_err(Error::from);
            res.and(closed)
        })
    }

    fn upload(&self, share: &str, path: &str, input: &mut dyn Read) -> Result<Node> {
        self.upload_typed(share, path, input, "application/octet-stream")
    }

    fn upload_typed(
        &self,
        share: &str,
        path: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        let metadata = self.policy.encode_upload_metadata(content_type)?;
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            a.writable()?;
            let (parent, name) = a.parent(path)?;
            match a.files.lookup(parent, &name) {
                Ok(_) => return Err(Error::Conflict("file already exists".into())),
                Err(FilesError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
            let attrs = self.replace_file_with_limit(
                a.files.as_ref(),
                parent,
                &name,
                EntryCondition::Missing,
                &metadata,
                input,
            )?;
            Ok(to_node(name, attrs))
        })
    }

    fn replace(
        &self,
        share: &str,
        path: &str,
        version: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        let metadata = self.policy.encode_upload_metadata(content_type)?;
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            a.writable()?;
            let attrs = a.version(path, version)?;
            let (parent, name) = a.parent(path)?;
            let next = self.replace_file_with_limit(
                a.files.as_ref(),
                parent,
                &name,
                EntryCondition::Version {
                    inode: attrs.inode,
                    generation: attrs.generation,
                    change: attrs.change,
                },
                &metadata,
                input,
            )?;
            Ok(to_node(name, next))
        })
    }

    fn mkdir(&self, share: &str, path: &str) -> Result<()> {
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            a.writable()?;
            let (parent, name) = a.parent(path)?;
            let parent_attrs = a.files.getattr(parent)?;
            a.files.create(
                parent,
                &name,
                FileKind::Directory,
                &FileSetAttributes {
                    mode: Some(0o755),
                    uid: Some(parent_attrs.uid),
                    gid: Some(parent_attrs.gid),
                    ..Default::default()
                },
                None,
            )?;
            Ok(())
        })
    }

    fn delete(&self, share: &str, path: &str, version: &str) -> Result<()> {
        self.with_share(share, |a, c, shares| {
            self.check_writable_path(c, shares, path)?;
            a.writable()?;
            let attrs = a.version(path, version)?;
            let (parent, name) = a.parent(path)?;
            a.files
                .remove_checked(
                    parent,
                    &name,
                    EntryCondition::Version {
                        inode: attrs.inode,
                        generation: attrs.generation,
                        change: attrs.change,
                    },
                )
                .map_err(Error::from)
        })
    }

    fn copy(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        if share != target_share {
            return Err(Error::InvalidArgument(
                self.policy.cross_share_copy_error().into(),
            ));
        }
        self.copy_conditional(share, path, version, target, None, cancel)
    }

    fn move_item(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        if share != target_share {
            return Err(Error::InvalidArgument(
                self.policy.cross_share_move_error().into(),
            ));
        }
        self.move_conditional(share, path, version, target, None, cancel)
    }
}
