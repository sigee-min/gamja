//! Explicit offline maintenance routines for `crates/rdb`.
//!
//! No routine in this module runs automatically on startup, reads, or writes.

pub mod vector_key_rebuild;
