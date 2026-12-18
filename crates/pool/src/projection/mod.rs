#![forbid(unsafe_code)]
//! Cross-protocol zero-copy unified view core: virtual POSIX tree catalog, `O(log chunks)`
//! direct range streaming, `CowBranchOverlay` isolation, RBAC enforcement, and GC roots.

mod catalog;
mod gc_roots;
pub mod keys;
mod overlay;
mod read;
mod tree_builder;

pub use catalog::ProjectionStore;
pub(crate) use catalog::is_confirmed_reclaimed_entry;
pub use gc_roots::visit_projection_live_receipts;
pub use keys::{PROJ_INODE_PREFIX, PROJ_PREFIX};
