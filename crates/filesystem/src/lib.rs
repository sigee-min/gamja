#![forbid(unsafe_code)]
//! Persistent inode namespace and sparse block mappings, independent of network protocols.
mod approval;
mod data;
mod directory;
mod format;
pub use format::MAX_NODE_BYTES;
mod lifecycle;
pub mod metadata;
pub mod model;
mod object;
pub mod objects;
mod port;
mod properties;
mod store;
mod trees;

pub use crate::metadata::{
    MetadataStore, NativeCommit, NativeObjectTarget, SCHEMA_VERSION, visit_snapshot_datasets,
    visit_snapshot_outbox_receipts, visit_snapshot_receipts,
};
pub use approval::{ApprovedWriteCheck, ApprovedWriteOutcome, CowBarrierScope, FilesApproval};
pub use data::atomic::{
    ApprovedBatch, ApprovedEdit, ApprovedPayload, ApprovedView, ApprovedWrite, AtomicBlockPlan,
    AtomicBlockWriter, PreparedBatch, WriteFragment, WriteSource,
};
pub use format::BLOCK_BYTES;
pub(crate) use object::{NativeListing, NativeListingNode, VersionBaseFramesRequest};
pub use objects::{
    BranchObjectEntry, BranchedObjectService, FileObjects, ObjectBranchStore, ObjectBranchView,
    SyncBlobPort, SyncNamespacePort, decode_branch_entry, decode_branch_object_key,
    decode_branch_receipt, encode_branch_object_key, encode_branch_object_key_bytes,
    encode_object_preimage, parse_dataset_obj_key,
};
pub use store::{FileSystem, read_export_identity};
pub use trees::LinkBytePrecondition;

pub mod roots;
