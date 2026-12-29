//! Zero-copy COW branch overlay and `BranchSelector` adapter for object storage.

mod list;
mod read;
mod write;

use ::model::{DatasetId, Error, ObjectCondition, ObjectMutation, Result};
use contracts::{
    ObjectService,
    branch::{AsOfPoint, BranchId, BranchSelector},
    object_condition::{ETagCondition, ObjectCondition as HttpPrecondition, PreconditionError},
};
use std::sync::Arc;

use super::branch_codec::dataset_obj_key;
pub use super::branch_codec::{decode_branch_object_key, encode_branch_object_key};

/// Synchronous branch overlay operations backed by `pool::branch::BranchOverlayView`.
pub trait ObjectBranchView: Send + Sync {
    fn branch_id(&self) -> &BranchId;
    fn as_of_generation(&self) -> u64;
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;
    fn publish(
        &self,
        key: &[u8],
        input: &mut dyn std::io::Read,
        encode: &dyn Fn(&model::PreparedReceipt) -> model::Result<Vec<u8>>,
        check: &dyn Fn(Option<&[u8]>) -> model::Result<model::ObjectMutation>,
    ) -> model::Result<(contracts::PreparedBlob, model::ObjectMutation)>;
    fn edit(
        &self,
        edits: &[(&[u8], &[u8])],
        check: &dyn Fn(Option<&[u8]>) -> Result<ObjectMutation>,
    ) -> Result<ObjectMutation>;
    fn scan_prefix(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>>;
}

/// Branch catalog port opening [`ObjectBranchView`] instances.
pub trait ObjectBranchStore: Send + Sync {
    fn open_view(
        &self,
        branch_id: &BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<Arc<dyn ObjectBranchView>>;

    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64>;
}

/// Branch-aware object adapter combining a base [`ObjectService`] (`main`) with [`ObjectBranchStore`].
#[derive(Clone)]
pub struct BranchedObjectService {
    pub(super) inner: Arc<dyn ObjectService>,
    pub(super) branch_store: Arc<dyn ObjectBranchStore>,
}

impl BranchedObjectService {
    pub fn new(inner: Arc<dyn ObjectService>, branch_store: Arc<dyn ObjectBranchStore>) -> Self {
        Self {
            inner,
            branch_store,
        }
    }

    pub fn inner(&self) -> &Arc<dyn ObjectService> {
        &self.inner
    }

    pub fn branch_store(&self) -> &Arc<dyn ObjectBranchStore> {
        &self.branch_store
    }

    pub(super) fn open_branch_view(
        &self,
        selector: &BranchSelector,
    ) -> Result<Arc<dyn ObjectBranchView>> {
        selector.validate()?;
        let branch_id = selector.branch_id()?.unwrap_or_else(BranchId::main);
        self.branch_store
            .open_view(&branch_id, Some(selector.as_of_point()))
    }

    fn classify(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
        generation: u64,
        raw: Option<&[u8]>,
    ) -> Result<ObjectMutation> {
        let current = match self.visible_object(dataset, key, generation, raw) {
            Ok(info) => Some(info),
            Err(Error::NotFound) => None,
            Err(error) => return Err(error),
        };
        let effect = if current.is_some() {
            ObjectMutation::Replaced
        } else {
            ObjectMutation::Created
        };
        let http_cond = match condition {
            ObjectCondition::Any => return Ok(effect),
            ObjectCondition::Missing => {
                HttpPrecondition::from_etags(None, Some(ETagCondition::Any))
            }
            ObjectCondition::Version(expected) => HttpPrecondition::from_etags(
                Some(ETagCondition::Strong(expected.to_string())),
                None,
            ),
        };
        let current_etag = current.as_ref().map(|info| info.version.to_string());
        let current_pair = current
            .as_ref()
            .zip(current_etag.as_deref())
            .map(|(info, etag)| (info.version, etag));
        http_cond
            .resolve_write(current_pair)
            .map(|_| effect)
            .map_err(|err| match err {
                PreconditionError::PreconditionFailed => {
                    Error::Conflict(if matches!(condition, ObjectCondition::Missing) {
                        "object already exists on branch".into()
                    } else {
                        "branch object version changed".into()
                    })
                }
                _ => Error::Conflict("branch object precondition failed".into()),
            })
    }

    pub fn rename_object_branch(
        &self,
        dataset: DatasetId,
        source: &str,
        destination: &str,
        selector: Option<&BranchSelector>,
    ) -> Result<()> {
        let Some(sel) = resolve_non_main_selector(selector) else {
            return self.inner.rename_object(dataset, source, destination);
        };
        write::ensure_mutable_branch(sel)?;
        let info = self.head_object_branch(dataset, source, Some(sel))?;
        let src_okey = validate_branch_key(dataset, source)?;
        let dst_okey = validate_branch_key(dataset, destination)?;
        if src_okey == dst_okey {
            return Ok(());
        }
        let ::model::ObjectReference::Blob(receipt) = info.reference else {
            return Err(Error::InvalidArgument(
                "branch rename requires a blob receipt reference".into(),
            ));
        };
        let meta_hdr = super::branch_codec::encode_receipt_entry_meta(
            info.modified_unix_seconds,
            &info.application_metadata,
        )?;
        let view = self.open_branch_view(sel)?;
        let value = contracts::branch_cow::encode_receipt_payload(
            &receipt,
            &meta_hdr,
            volume::tree::MAX_VALUE_BYTES - 1,
        )?;
        view.edit(
            &[
                (&src_okey, &super::branch_codec::encode_deleted_entry()),
                (&dst_okey, &value),
            ],
            &|raw| {
                self.classify(
                    dataset,
                    source,
                    ObjectCondition::Version(info.version),
                    view.as_of_generation(),
                    raw,
                )
            },
        )
        .map(drop)
    }
}

pub(super) fn resolve_non_main_selector(
    selector: Option<&BranchSelector>,
) -> Option<&BranchSelector> {
    if selector.is_none_or(BranchSelector::is_main_latest) {
        return None;
    }
    selector
}

pub(super) fn validate_branch_key(dataset: DatasetId, key: &str) -> Result<Vec<u8>> {
    dataset_obj_key(dataset, key)
}
