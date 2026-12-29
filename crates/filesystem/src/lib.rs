#![forbid(unsafe_code)]
//! Persistent inode namespace and sparse block mappings, independent of network protocols.
mod approval;
mod data;
mod directory;
mod format;
mod lifecycle;
pub mod metadata;
pub mod model;
mod object;
pub mod objects;
mod port;
mod properties;
pub mod roots;
mod store;
mod trees;

pub use approval::{CowBarrierScope, FilesApproval};
pub use data::atomic::{AtomicBlockPlan, AtomicBlockWriter, PreparedBatch};
pub use format::BLOCK_BYTES;
pub(crate) use object::{NativeListing, NativeListingNode, VersionBaseFramesRequest};
pub use store::FileSystem;
