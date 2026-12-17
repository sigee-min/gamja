use std::io::Write;

use crate::FileSystem;
use ::model::{
    CommittedObject, Error, FileReference, ObjectInfo, ObjectReference, PreparedReceipt, Result,
};
use contracts::{BlobPort, NamespacePort};

use super::{FileObjects, object_error};

pub(crate) fn checked_blob_receipt(
    object: &ObjectInfo,
    offset: u64,
    length: u64,
) -> Result<&PreparedReceipt> {
    let ObjectReference::Blob(receipt) = &object.reference else {
        return Err(Error::InvalidArgument(
            "object is not a blob receipt reference".into(),
        ));
    };
    if object.dataset_id != receipt.dataset_id
        || object.size != receipt.logical_bytes
        || object.content_hash != Some(receipt.content_hash)
    {
        return Err(Error::Corruption("invalid object reference".into()));
    }
    let expected = ObjectInfo::from_blob(
        CommittedObject {
            dataset_id: object.dataset_id,
            key: object.key.clone(),
            generation: object.generation,
            receipt: receipt.clone(),
        },
        Vec::new(),
    )?;
    if expected.version != object.version {
        return Err(Error::InvalidArgument(
            "object version and reference disagree".into(),
        ));
    }
    offset
        .checked_add(length)
        .filter(|&end| end <= object.size)
        .ok_or_else(|| Error::InvalidArgument("read exceeds object size".into()))?;
    Ok(receipt)
}

struct OpenInode<'a, M: NamespacePort, B: BlobPort> {
    filesystem: &'a FileSystem<M, B>,
    inode: u64,
}
impl<M: NamespacePort, B: BlobPort> Drop for OpenInode<'_, M, B> {
    fn drop(&mut self) {
        let _ = self.filesystem.close_inode(self.inode);
    }
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> FileObjects<M, B> {
    fn checked_reference<'a>(
        &self,
        object: &'a ObjectInfo,
        offset: u64,
        length: u64,
    ) -> Result<&'a FileReference> {
        self.check_dataset(object.dataset_id)?;
        let ObjectReference::File(reference) = &object.reference else {
            return Err(Error::InvalidArgument(
                "object is not a filesystem reference".into(),
            ));
        };
        if reference.export_id != self.export_id {
            return Err(Error::Conflict("filesystem export changed".into()));
        }
        let expected = ObjectInfo::from_file(
            self.dataset,
            object.key.clone(),
            reference.clone(),
            object.size,
            None,
            vec![],
            None,
        )?;
        if expected.version != object.version {
            return Err(Error::InvalidArgument(
                "object version and reference disagree".into(),
            ));
        }
        if offset
            .checked_add(length)
            .is_none_or(|end| end > object.size)
        {
            return Err(Error::InvalidArgument("read exceeds object size".into()));
        }
        Ok(reference)
    }
    pub(crate) fn read_object(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        if matches!(object.reference, ObjectReference::Blob(_)) {
            self.check_dataset(object.dataset_id)?;
            let receipt = checked_blob_receipt(object, offset, length)?;
            return self
                .filesystem
                .read_blob_range(receipt, offset, length, output)
                .map_err(object_error);
        }
        let reference = self.checked_reference(object, offset, length)?;
        self.filesystem
            .open_inode(reference.inode)
            .map_err(object_error)?;
        let _opened = OpenInode {
            filesystem: &self.filesystem,
            inode: reference.inode,
        };
        self.copy_open(reference, offset, length, output)
    }
    fn copy_open(
        &self,
        reference: &FileReference,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let end = offset + length; // checked by checked_reference before opening the inode.
        let mut position = offset;
        let mut buffer = [0u8; 64 * 1024];
        if length == 0 {
            self.filesystem
                .read_version(
                    reference.inode,
                    reference.generation,
                    reference.change,
                    offset,
                    &mut [],
                )
                .map_err(object_error)?;
        }
        while position < end {
            let size = (end - position).min(buffer.len() as u64) as usize;
            let count = self
                .filesystem
                .read_version(
                    reference.inode,
                    reference.generation,
                    reference.change,
                    position,
                    &mut buffer[..size],
                )
                .map_err(object_error)?;
            if count != size {
                return Err(Error::Corruption(
                    "filesystem returned a truncated object version".into(),
                ));
            }
            output.write_all(&buffer[..count])?;
            position += count as u64;
        }
        Ok(())
    }
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync>
    contracts::frames::VerifiedFrameSource for FileObjects<M, B>
{
    fn get_range_frames(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        let reference = self.checked_reference(object, offset, length)?;
        self.filesystem
            .open_inode(reference.inode)
            .map_err(object_error)?;
        let _opened = OpenInode {
            filesystem: &self.filesystem,
            inode: reference.inode,
        };
        if self
            .filesystem
            .read_version_base_frames(
                crate::VersionBaseFramesRequest {
                    inode: reference.inode,
                    generation: reference.generation,
                    change: reference.change,
                    size: object.size,
                    offset,
                    length,
                },
                sink,
            )
            .map_err(object_error)?
        {
            return Ok(());
        }
        self.copy_open(
            reference,
            offset,
            length,
            &mut contracts::frames::CopyWriter(sink),
        )
    }
}

use ::model::DatasetId;
use contracts::ObjectService;
use contracts::shard::{ReadBody, ReadReply};

struct Body<M: NamespacePort, B: BlobPort> {
    objects: FileObjects<M, B>,
    reference: FileReference,
    size: u64,
    _memory: Option<Box<dyn Send>>,
}

impl<M: NamespacePort + Send + Sync + 'static, B: BlobPort + Send + Sync + 'static>
    FileObjects<M, B>
{
    pub(crate) fn read_plan(&self, dataset: DatasetId, key: &str) -> Result<ReadReply> {
        self.check_dataset(dataset)?;
        super::validate_key(key)?;
        if let Some(pinned) = self.filesystem.pin_object(key).map_err(object_error)? {
            return Ok(ReadReply {
                object: self.describe(key, &pinned.attributes, pinned.hash, pinned.metadata)?,
                body: pinned.body,
            });
        }
        let memory = self
            .filesystem
            .reserve_read_plan(std::mem::size_of::<Body<M, B>>())
            .map_err(object_error)?;
        let object = self.head_object(dataset, key)?;
        let ObjectReference::File(reference) = &object.reference else {
            return Err(Error::Corruption(
                "file owner returned another reference".into(),
            ));
        };
        let body = Box::new(Body {
            objects: FileObjects {
                filesystem: self.filesystem.clone(),
                dataset: self.dataset,
                export_id: self.export_id,
            },
            reference: reference.clone(),
            size: object.size,
            _memory: memory,
        });
        Ok(ReadReply { object, body })
    }
}

impl<M: NamespacePort, B: BlobPort> Body<M, B> {
    fn range(&self, offset: u64, length: u64) -> Result<()> {
        if offset.checked_add(length).is_none_or(|end| end > self.size) {
            return Err(Error::InvalidArgument(
                "read exceeds selected file version".into(),
            ));
        }
        Ok(())
    }
}

impl<M: NamespacePort + Send + Sync + 'static, B: BlobPort + Send + Sync + 'static> ReadBody
    for Body<M, B>
{
    fn copy(self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        self.range(offset, length)?;
        self.objects
            .filesystem
            .open_inode(self.reference.inode)
            .map_err(object_error)?;
        let _opened = OpenInode {
            filesystem: &self.objects.filesystem,
            inode: self.reference.inode,
        };
        // Existing per-block version checks reject mutation instead of mixing versions.
        self.objects
            .copy_open(&self.reference, offset, length, output)
    }

    fn supports_frames(&self) -> bool {
        self.objects.filesystem.has_verified_frames()
    }

    fn frames(
        self: Box<Self>,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        self.range(offset, length)?;
        self.objects
            .filesystem
            .open_inode(self.reference.inode)
            .map_err(object_error)?;
        let _opened = OpenInode {
            filesystem: &self.objects.filesystem,
            inode: self.reference.inode,
        };
        if self
            .objects
            .filesystem
            .read_version_base_frames(
                crate::VersionBaseFramesRequest {
                    inode: self.reference.inode,
                    generation: self.reference.generation,
                    change: self.reference.change,
                    size: self.size,
                    offset,
                    length,
                },
                sink,
            )
            .map_err(object_error)?
        {
            return Ok(());
        }
        self.objects.copy_open(
            &self.reference,
            offset,
            length,
            &mut contracts::frames::CopyWriter(sink),
        )
    }
}
