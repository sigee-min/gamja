#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/atomic_overwrite.rs"]
mod atomic_overwrite;
#[path = "integration/clone_objects.rs"]
mod clone_objects;
#[path = "integration/device_evacuation.rs"]
mod device_evacuation;
#[path = "integration/fault_matrix.rs"]
mod fault_matrix;
#[path = "integration/gc.rs"]
mod gc;
#[path = "integration/native_blob_engine.rs"]
mod native_blob_engine;
#[path = "integration/native_blob_faults.rs"]
mod native_blob_faults;
#[path = "integration/native_blob_finalize.rs"]
mod native_blob_finalize;
#[path = "integration/native_blob_support.rs"]
mod native_blob_support;
#[path = "integration/ops_engines.rs"]
mod ops_engines;
#[path = "integration/pinned_reads.rs"]
mod pinned_reads;
#[path = "integration/replication.rs"]
mod replication_integration;
#[path = "integration/replication_support.rs"]
mod replication_support;
#[path = "integration/shared_approval_runtime.rs"]
mod shared_approval_runtime;
#[path = "integration/small_objects.rs"]
mod small_objects;
#[path = "integration/support.rs"]
mod support;
#[path = "integration/worm_shield.rs"]
mod worm_shield;
