//! Zero-overhead `main` fast-path and branch-isolated CRUD/Query/Scan on `TableEngine`.

mod decode;
mod gsi;
mod read;
mod write;

pub use crate::engine::branch_view::{is_main_latest_context, selector_from_context};
pub use branch::is_main_latest_selector;
pub use decode::{DecodedBranchRow, branch_row_prefix, parse_row_key_table_id};
