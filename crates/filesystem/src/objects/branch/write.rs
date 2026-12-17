use super::super::branch_codec::{
    BranchObjectEntry, encode_deleted_entry, encode_receipt_entry_meta, entry_to_object_info,
};
use super::{
    BranchedObjectService, ObjectBranchView, resolve_non_main_selector, validate_branch_key,
};
use ::model::{DatasetId, Error, ObjectCondition, ObjectMutation, PreparedReceipt, Result};
use contracts::branch::{BranchId, BranchSelector};
use std::io::Read;

pub(super) fn ensure_mutable_branch(sel: &BranchSelector) -> Result<()> {
    if sel.as_of_ms.is_some() {
        return Err(Error::InvalidArgument(
            "cannot mutate historical as_of branch view".into(),
        ));
    }
    let branch_id = sel.branch_id()?.unwrap_or_else(BranchId::main);
    if branch_id.is_main() {
        return Err(Error::InvalidArgument(
            "cannot write branch overlay on reserved 'main' branch".into(),
        ));
    }
    Ok(())
}

impl BranchedObjectService {
    pub fn put_object_branch(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        application_metadata: &[u8],
        selector: Option<&BranchSelector>,
    ) -> Result<::model::PutOutcome> {
        let Some(sel) = resolve_non_main_selector(selector) else {
            return self
                .inner
                .put_object(dataset, key, input, condition, application_metadata);
        };
        ensure_mutable_branch(sel)?;
        contracts::object_meta::validate_application_metadata(application_metadata)?;
        let view = self.open_branch_view(sel)?;
        let okey = validate_branch_key(dataset, key)?;
        self.check_condition(dataset, key, condition, view.as_ref(), &okey)?;

        let op = self.namespace.allocate_operation(dataset)?;
        let prepared = self.blob.prepare_with_size(dataset, op, input)?;
        let receipt = prepared.receipt;
        let modified = Some(::model::time::now_secs());
        let meta_hdr = encode_receipt_entry_meta(modified, application_metadata)?;
        let mutation =
            self.publish_receipt(view.as_ref(), dataset, key, &okey, &receipt, &meta_hdr)?;
        let entry = BranchObjectEntry::LiveReceipt {
            modified_secs: modified,
            application_metadata: application_metadata.to_vec(),
            receipt,
        };
        Ok(::model::PutOutcome::Committed {
            info: entry_to_object_info(dataset, key, view.as_of_generation().max(1), &entry)?
                .ok_or(Error::NotFound)?
                .with_mutation(mutation),
            stored_bytes: prepared.stored_bytes,
        })
    }

    pub(super) fn publish_receipt(
        &self,
        view: &dyn ObjectBranchView,
        dataset: DatasetId,
        key: &str,
        overlay_key: &[u8],
        receipt: &PreparedReceipt,
        meta: &[u8],
    ) -> Result<ObjectMutation> {
        view.put_receipt(
            overlay_key,
            receipt,
            meta,
            &|raw| match self.visible_object(dataset, key, view.as_of_generation(), raw) {
                Ok(_) => Ok(ObjectMutation::Replaced),
                Err(Error::NotFound) => Ok(ObjectMutation::Created),
                Err(error) => Err(error),
            },
        )
    }

    pub fn delete_object_branch(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
        selector: Option<&BranchSelector>,
    ) -> Result<()> {
        let Some(sel) = resolve_non_main_selector(selector) else {
            return self.inner.delete_object(dataset, key, condition);
        };
        ensure_mutable_branch(sel)?;
        let view = self.open_branch_view(sel)?;
        let okey = validate_branch_key(dataset, key)?;
        self.check_condition(dataset, key, condition, view.as_ref(), &okey)?;
        view.put(&okey, &encode_deleted_entry())
    }
}
