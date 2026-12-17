#![forbid(unsafe_code)]
//! Pool-only GC-tracked receipt payload encoding for `\x82br/` COW branch overlays.

pub use contracts::branch_cow::decode_receipt_payload;
use model::{PreparedReceipt, Result};

/// Reserve one byte for the enclosing overlay tag.
pub fn encode_receipt_payload(receipt: &PreparedReceipt, app_meta: &[u8]) -> Result<Vec<u8>> {
    contracts::branch_cow::encode_receipt_payload(
        receipt,
        app_meta,
        volume::tree::MAX_VALUE_BYTES - 1,
    )
}

#[derive(PartialEq, Eq)]
pub(super) enum ReceiptDomain {
    Object(model::DatasetId),
    Inode,
    Other,
}

/// Only object records and projection inodes own bodies. Projection receipt
/// indexes and arbitrary user bytes never establish reachability.
pub(super) fn receipt_domain(key: &[u8]) -> Result<ReceiptDomain> {
    use crate::projection::keys::{ProjectionRecordKey, classify_projection_record_key};
    if key.starts_with(contracts::branch_cow::BRANCH_OBJ_PREFIX) {
        let (dataset, _) = filesystem::objects::parse_dataset_obj_key(key)
            .ok_or_else(|| model::Error::corruption("invalid branch object key"))?;
        return Ok(ReceiptDomain::Object(dataset));
    }
    Ok(match classify_projection_record_key(key)? {
        Some(ProjectionRecordKey::Inode) => ReceiptDomain::Inode,
        _ => ReceiptDomain::Other,
    })
}
