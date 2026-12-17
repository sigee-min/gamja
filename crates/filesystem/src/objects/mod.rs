//! Gateway object operations backed by the same persistent inode tree as NFS.
pub mod branch;
mod branch_codec;
mod listing;
mod listing_native;
mod read;
mod write;

pub use branch::{
    BranchedObjectService, ObjectBranchStore, ObjectBranchView, SyncBlobPort, SyncNamespacePort,
    decode_branch_object_key, encode_branch_object_key,
};
pub use branch_codec::{
    BranchObjectEntry, decode_branch_entry, decode_branch_receipt, parse_dataset_obj_key,
};
pub use branch_codec::{encode_branch_object_key_bytes, encode_object_preimage};

use crate::FileSystem;
use ::model::{
    ChunkId, DatasetId, Error, FileReference, ObjectCondition, ObjectInfo, ObjectPage, Result,
};
use contracts::{
    BlobPort, NamespacePort, ObjectPublication, ObjectService,
    files::{FileAttributes, FileKind, FileSetAttributes},
    validation::validate_posix_object_key,
};
use std::{
    io::{Read, Write},
    sync::Arc,
};

/// One configured dataset backed by the exact filesystem instance exported through NFS.
pub struct FileObjects<M, B> {
    pub(crate) filesystem: Arc<FileSystem<M, B>>,
    pub(crate) dataset: DatasetId,
    pub(crate) export_id: [u8; 16],
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> FileObjects<M, B> {
    pub fn new(filesystem: Arc<FileSystem<M, B>>) -> Result<Self> {
        let dataset = filesystem.dataset_id();
        let export_id = filesystem.export_id().map_err(object_error)?;
        Ok(Self {
            filesystem,
            dataset,
            export_id,
        })
    }

    pub fn dataset_id(&self) -> DatasetId {
        self.dataset
    }

    pub(crate) fn check_dataset(&self, dataset: DatasetId) -> Result<()> {
        if dataset != self.dataset {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    pub(crate) fn reference(&self, attributes: &FileAttributes) -> FileReference {
        FileReference {
            export_id: self.export_id,
            inode: attributes.inode,
            generation: attributes.generation,
            change: attributes.change,
        }
    }

    pub(crate) fn describe(
        &self,
        key: &str,
        attributes: &FileAttributes,
        hash: Option<ChunkId>,
        metadata: Vec<u8>,
    ) -> Result<ObjectInfo> {
        ObjectInfo::from_file(
            self.dataset,
            key.to_owned(),
            self.reference(attributes),
            attributes.size,
            hash,
            metadata,
            u64::try_from(attributes.mtime.seconds).ok(),
        )
    }

    pub(crate) fn file_attributes(&self, key: &str) -> Result<FileAttributes> {
        let (parent, name) = self.resolve_parent(key, false)?;
        let inode = self.filesystem.lookup(parent, name).map_err(object_error)?;
        let attributes = self.filesystem.getattr(inode).map_err(object_error)?;
        if attributes.kind != FileKind::File {
            return Err(Error::NotFound);
        }
        Ok(attributes)
    }
}

impl<M: NamespacePort + Send + Sync + 'static, B: BlobPort + Send + Sync + 'static> ObjectService
    for FileObjects<M, B>
{
    fn open_read(
        &self,
        dataset: DatasetId,
        key: &str,
    ) -> Option<Result<contracts::shard::ReadReply>> {
        Some(self.read_plan(dataset, key))
    }
    fn verified_frames(
        &self,
        object: &ObjectInfo,
    ) -> Option<&dyn contracts::frames::VerifiedFrameSource> {
        (object.dataset_id == self.dataset
            && matches!(object.reference, ::model::ObjectReference::File(_))
            && self.filesystem.has_verified_frames())
        .then_some(self)
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.check_dataset(dataset)?;
        validate_key(key)?;
        if let Some((attributes, hash, metadata)) = self
            .filesystem
            .head_native_object(key)
            .map_err(object_error)?
        {
            return self.describe(key, &attributes, hash, metadata);
        }
        let attributes = self.file_attributes(key)?;
        let (hash, metadata) = self
            .filesystem
            .metadata_for_version(attributes.inode, attributes.generation, attributes.change)
            .map_err(object_error)?;
        self.describe(key, &attributes, hash, metadata)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<::model::PutOutcome> {
        self.check_dataset(dataset)?;
        self.replace(key, input, condition, application_metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.check_dataset(object.dataset_id)?;
        self.read_object(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.check_dataset(dataset)?;
        self.delete(key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.check_dataset(dataset)?;
        self.list(prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.check_dataset(dataset)?;
        self.file_attributes(source)?;
        let (source_parent, source_name) = self.resolve_parent(source, false)?;
        let (target_parent, target_name) = self.resolve_parent(destination, true)?;
        self.filesystem
            .rename(source_parent, source_name, target_parent, target_name)
            .map_err(object_error)
    }
}

/// [`Error::Conflict`] detail for an object key whose path shape collides with
/// the shared filesystem namespace.
pub(crate) const PATH_CONFLICT_MESSAGE: &str =
    "shared object path conflicts with filesystem namespace";

/// Object-service policy layered on the single file-kind codec
/// (`From<crate::model::Error> for ::model::Error`, which encodes every kind
/// exactly as `contracts::files::FilesError` does): an object key whose path
/// shape collides with the shared namespace (a directory where an object is
/// addressed, or a file where a key prefix is addressed) is a conflict for
/// object clients rather than an invalid argument. Every other kind is
/// classified by the codec unchanged; in particular a stale inode is the
/// `FilesError::STALE_MESSAGE` conflict (409), as before the codec existed.
pub(crate) fn object_error(error: crate::model::Error) -> Error {
    match error {
        crate::model::Error::NotDirectory | crate::model::Error::IsDirectory => {
            Error::conflict(PATH_CONFLICT_MESSAGE)
        }
        error => error.into(),
    }
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> ObjectPublication
    for FileObjects<M, B>
{
    fn lookup_publication(
        &self,
        request: &::model::PublicationRequest,
    ) -> Result<Option<ObjectInfo>> {
        self.check_dataset(request.dataset_id)?;
        self.filesystem
            .lookup_object_publication(request)
            .map_err(object_error)
    }
    fn put_object_once(
        &self,
        request: &::model::PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<::model::PutOutcome> {
        self.check_dataset(request.dataset_id)?;
        if let Some(object) = self.lookup_publication(request)? {
            return Ok(::model::PutOutcome::Replayed {
                info: object.replayed(),
            });
        }
        let (parent, name) = self.resolve_parent(&request.key, true)?;
        let condition = self.entry_condition(&request.key, request.condition)?;
        self.filesystem
            .replace_object_once(parent, name, input, condition, request)
            .map_err(object_error)
    }
}

pub(crate) fn validate_key(key: &str) -> Result<()> {
    validate_posix_object_key(key)
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> FileObjects<M, B> {
    pub(crate) fn resolve_parent<'a>(&self, key: &'a str, create: bool) -> Result<(u64, &'a str)> {
        validate_key(key)?;
        let (parent_path, name) = key.rsplit_once('/').unwrap_or(("", key));
        let mut parent = self.filesystem.root();
        if !parent_path.is_empty() {
            for component in parent_path.split('/') {
                let child = match self.filesystem.lookup(parent, component) {
                    Ok(inode) => inode,
                    Err(crate::model::Error::NotFound) if create => {
                        match self.filesystem.create_node(
                            parent,
                            component,
                            FileKind::Directory,
                            &FileSetAttributes {
                                mode: Some(0o755),
                                ..Default::default()
                            },
                            None,
                        ) {
                            Ok(inode) => inode,
                            Err(crate::model::Error::Exists) => self
                                .filesystem
                                .lookup(parent, component)
                                .map_err(object_error)?,
                            Err(error) => return Err(object_error(error)),
                        }
                    }
                    Err(error) => return Err(object_error(error)),
                };
                if self.filesystem.getattr(child).map_err(object_error)?.kind != FileKind::Directory
                {
                    return Err(Error::Conflict(
                        "an intermediate shared key component is not a directory"
                            .to_owned()
                            .into(),
                    ));
                }
                parent = child;
            }
        }
        Ok((parent, name))
    }
}
