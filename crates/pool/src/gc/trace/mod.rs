pub mod extent_roots;
mod mark;
mod roots;
mod survey;

pub use extent_roots::{
    BlockExtentRootVisitor, BranchExtentRootVisitor, FilesExtentRootVisitor,
    ObjectsExtentRootVisitor, WormExtentRootVisitor, trace_snapshot_extent_roots,
};
pub(crate) use extent_roots::{manifest_row_extents, visit_block_owners};
pub(super) use roots::{TracePolicy, live_set};
pub(super) use survey::survey_snapshot;
