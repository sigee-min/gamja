//! Zero-overhead `main` fast-path and branch-isolated CRUD/Query/Scan on `TableEngine`.

mod decode;
pub(in crate::engine) mod gsi;
mod transaction;
mod write;

pub use decode::branch_row_prefix;
