//! Publication results survive unlink/replacement. These rows never pin data extents for GC.
use crate::{FileSystem, format::*, model::*};
use ::model::{
    ChunkId, FileReference, MAX_RESULT_BYTES, ObjectInfo, PublicationRequest,
    decode_publication_result, encode_publication_result,
};
use contracts::files::FileAttributes;
use contracts::{BlobPort, NamespacePort};
use volume::kv::WriteTransaction;

pub(crate) const OBJECT_OPERATIONS: volume::kv::TableDefinition<&[u8], &[u8]> =
    volume::kv::TableDefinition::new("object_operations");
fn decode(bytes: &[u8], request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
    if bytes.len() < 34 || bytes.len() > 34 + MAX_RESULT_BYTES || bytes[0] != 1 {
        return Err(corrupt("invalid object publication ledger"));
    }
    if bytes[1..33] != request.fingerprint()?.0 {
        return Err(Error::Conflict);
    }
    match bytes[33] {
        0 if bytes.len() == 34 => Ok(None),
        1 => {
            let object = decode_publication_result(&bytes[34..])?;
            if object.dataset_id != request.dataset_id
                || object.key != request.key
                || object.application_metadata != request.application_metadata
            {
                return Err(corrupt("publication result identity mismatch"));
            }
            Ok(Some(object))
        }
        _ => Err(corrupt("invalid object publication state")),
    }
}
pub(crate) fn lookup_in(
    tx: &WriteTransaction<'_>,
    request: &PublicationRequest,
) -> Result<Option<ObjectInfo>> {
    let table = tx.open_table(OBJECT_OPERATIONS).map_err(backend)?;
    let row = table
        .get(request.request_id.0.as_slice())
        .map_err(backend)?
        .ok_or_else(|| corrupt("missing publication reservation"))?;
    decode(row.value(), request)
}
pub(crate) fn commit_in(
    tx: &WriteTransaction<'_>,
    export_id: [u8; 16],
    request: &PublicationRequest,
    attributes: &FileAttributes,
    hash: ChunkId,
) -> Result<ObjectInfo> {
    let object = ObjectInfo::from_file(
        request.dataset_id,
        request.key.clone(),
        FileReference {
            export_id,
            inode: attributes.inode,
            generation: attributes.generation,
            change: attributes.change,
        },
        attributes.size,
        Some(hash),
        request.application_metadata.clone(),
        u64::try_from(attributes.mtime.seconds).ok(),
    )?;
    let mut bytes = vec![1];
    bytes.extend(request.fingerprint()?.0);
    bytes.push(1);
    bytes.extend(encode_publication_result(&object)?);
    tx.open_table(OBJECT_OPERATIONS)
        .map_err(backend)?
        .insert(request.request_id.0.as_slice(), bytes.as_slice())
        .map_err(backend)?;
    Ok(object)
}
impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn lookup_object_publication(
        &self,
        request: &PublicationRequest,
    ) -> Result<Option<ObjectInfo>> {
        self.require_approval_healthy()?;
        request.validate()?;
        if request.dataset_id != self.dataset {
            return Err(Error::Invalid);
        }
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(OBJECT_OPERATIONS).map_err(backend)?;
        let Some(row) = table
            .get(request.request_id.0.as_slice())
            .map_err(backend)?
        else {
            return Ok(None);
        };
        decode(row.value(), request)
    }
    pub(crate) fn reserve_object_publication(
        &self,
        request: &PublicationRequest,
    ) -> Result<Option<ObjectInfo>> {
        self.require_approval_healthy()?;
        request.validate()?;
        if request.dataset_id != self.dataset {
            return Err(Error::Invalid);
        }
        let tx = self.begin_write()?;
        let mut table = tx.open_table(OBJECT_OPERATIONS).map_err(backend)?;
        if let Some(row) = table
            .get(request.request_id.0.as_slice())
            .map_err(backend)?
        {
            return decode(row.value(), request);
        }
        let mut bytes = vec![1];
        bytes.extend(request.fingerprint()?.0);
        bytes.push(0);
        table
            .insert(request.request_id.0.as_slice(), bytes.as_slice())
            .map_err(backend)?;
        drop(table);
        tx.commit().map_err(uncertain)?;
        Ok(None)
    }
}
