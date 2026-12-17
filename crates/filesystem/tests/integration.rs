#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/metadata_s3_events.rs"]
mod metadata_s3_events;
#[path = "integration/objects_branch.rs"]
mod objects_branch;
#[path = "integration/objects_shared.rs"]
mod objects_shared;
#[path = "integration/objects_support.rs"]
mod objects_support;
#[path = "integration/recovery.rs"]
mod recovery;
#[path = "integration/safety.rs"]
mod safety;
#[path = "integration/support/mod.rs"]
mod support;
