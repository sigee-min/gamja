use super::super::branch_codec::{decode_branch_entry, entry_to_object_info};
use super::{BranchedObjectService, resolve_non_main_selector, validate_branch_key};
use ::model::{DatasetId, Error, ObjectInfo, ObjectReference, Result};
use contracts::{
    branch::BranchSelector,
    shard::{ReadReply, ReadRequest, range_reply},
};
use std::io::Write;

impl BranchedObjectService {
    pub fn head_object_branch(
        &self,
        dataset: DatasetId,
        key: &str,
        selector: Option<&BranchSelector>,
    ) -> Result<ObjectInfo> {
        let Some(sel) = resolve_non_main_selector(selector) else {
            return self.inner.head_object(dataset, key);
        };
        let view = self.open_branch_view(sel)?;
        let okey = validate_branch_key(dataset, key)?;
        self.visible_object(
            dataset,
            key,
            view.as_of_generation(),
            view.get(&okey)?.as_deref(),
        )
    }

    /// An encoded deletion masks the main namespace; only an absent overlay record falls back.
    /// Publication uses this same resolution on its serialized pre-write record.
    pub(super) fn visible_object(
        &self,
        dataset: DatasetId,
        key: &str,
        generation: u64,
        raw: Option<&[u8]>,
    ) -> Result<ObjectInfo> {
        if let Some(raw) = raw {
            let entry = decode_branch_entry(raw)?;
            return entry_to_object_info(dataset, key, generation, &entry)?.ok_or(Error::NotFound);
        }
        self.inner.head_object(dataset, key)
    }

    pub fn open_read_branch(
        &self,
        dataset: DatasetId,
        key: &str,
        selector: Option<&BranchSelector>,
    ) -> Option<Result<ReadReply>> {
        let Some(sel) = resolve_non_main_selector(selector) else {
            return self.inner.open_read(dataset, key);
        };
        Some((|| {
            let view = self.open_branch_view(sel)?;
            let okey = validate_branch_key(dataset, key)?;
            if let Some(raw) = view.get(&okey)? {
                let entry = decode_branch_entry(&raw)?;
                let object = entry_to_object_info(dataset, key, view.as_of_generation(), &entry)?
                    .ok_or(Error::NotFound)?;
                // A COW pre-image can still be resident in the approval journal.
                // Read the selected receipt through its owning service, not the
                // checkpointed Blob store alone.
                return Ok(range_reply(&self.inner, object));
            }
            contracts::shard::open_local(
                &self.inner,
                ReadRequest {
                    dataset,
                    key,
                    expected_version: None,
                },
            )
        })())
    }

    pub fn get_range_branch(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
        selector: Option<&BranchSelector>,
    ) -> Result<()> {
        let Some(sel) = resolve_non_main_selector(selector) else {
            return self.inner.get_range(object, offset, length, output);
        };
        let _view = self.open_branch_view(sel)?;
        let _okey = validate_branch_key(object.dataset_id, &object.key)?;
        if matches!(object.reference, ObjectReference::Blob(_)) {
            super::super::read::checked_blob_receipt(object, offset, length)?;
        }
        self.inner.get_range(object, offset, length, output)
    }
}
