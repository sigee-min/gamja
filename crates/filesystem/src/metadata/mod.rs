//! Durable namespace and operation decisions over the native COW store.
mod cow;
mod database;
mod format;
mod namespace;
mod native;
mod operation;
mod outbox;
mod publication;
mod roots;
mod s3_events;

pub use database::MetadataStore;
pub use format::SCHEMA_VERSION;
pub use native::{NativeCommit, NativeObjectTarget};
pub use outbox::visit_snapshot_outbox_receipts;
pub use roots::{visit_snapshot_datasets, visit_snapshot_receipts};
