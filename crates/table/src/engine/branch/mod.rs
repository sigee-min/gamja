//! Zero-overhead `main` fast-path and branch-isolated CRUD/Query/Scan on `TableEngine`.

mod decode;
pub(in crate::engine) mod gsi;
mod transaction;
mod write;

pub use crate::engine::branch_view::{is_main_latest_context, selector_from_context};
pub use branch::is_main_latest_selector;
pub use decode::branch_row_prefix;
