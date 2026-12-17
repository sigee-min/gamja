use contracts::files::{EntryCondition, FileKind};
use std::io::Read;

use contracts::{BlobPort, NamespacePort};

use ::model::{Error, ObjectCondition, PutOutcome, Result};

use super::{FileObjects, object_error};

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> FileObjects<M, B> {
    pub(crate) fn entry_condition(
        &self,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<EntryCondition> {
        Ok(match condition {
            ObjectCondition::Any => EntryCondition::Any,
            ObjectCondition::Missing => EntryCondition::Missing,
            ObjectCondition::Version(version) => {
                let attributes = self.file_attributes(key).map_err(|error| match error {
                    Error::NotFound => {
                        Error::Conflict("conditional object no longer exists".into())
                    }
                    other => other,
                })?;
                if self.describe(key, &attributes, None, vec![])?.version != version {
                    return Err(Error::Conflict("shared object version changed".into()));
                }
                EntryCondition::Version {
                    inode: attributes.inode,
                    generation: attributes.generation,
                    change: attributes.change,
                }
            }
        })
    }

    pub(crate) fn replace(
        &self,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<PutOutcome> {
        contracts::object_meta::validate_application_metadata(metadata)?;
        let (parent, name) = self.resolve_parent(key, true)?;
        let condition = self.entry_condition(key, condition)?;
        let (attributes, hash, mutation, stored_bytes) = self
            .filesystem
            .replace_object_with_size(parent, name, input, condition, metadata)
            .map_err(object_error)?;
        Ok(PutOutcome::Committed {
            info: self
                .describe(key, &attributes, Some(hash), metadata.to_vec())?
                .with_mutation(mutation),
            stored_bytes,
        })
    }

    pub(crate) fn delete(&self, key: &str, condition: ObjectCondition) -> Result<()> {
        let (parent, name) = self.resolve_parent(key, false)?;
        let inode = match self.filesystem.lookup(parent, name) {
            Ok(inode) => inode,
            Err(crate::model::Error::NotFound)
                if !matches!(condition, ObjectCondition::Version(_)) =>
            {
                return Ok(());
            }
            Err(error) => return Err(object_error(error)),
        };
        let attributes = self.filesystem.getattr(inode).map_err(object_error)?;
        if attributes.kind != FileKind::File {
            return Err(Error::NotFound);
        }
        let expected = match condition {
            ObjectCondition::Missing => {
                return Err(Error::Conflict("object already exists".into()));
            }
            ObjectCondition::Version(version)
                if self.describe(key, &attributes, None, vec![])?.version != version =>
            {
                return Err(Error::Conflict("shared object version changed".into()));
            }
            _ => EntryCondition::Version {
                inode: attributes.inode,
                generation: attributes.generation,
                change: attributes.change,
            },
        };
        self.filesystem
            .remove_object(parent, name, expected)
            .map_err(object_error)
    }
}
