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
#[path = "integration/decision_outbox.rs"]
mod decision_outbox;
#[path = "integration/device_evacuation.rs"]
mod device_evacuation;
#[path = "integration/fault_matrix.rs"]
mod fault_matrix;
#[path = "integration/gc.rs"]
mod gc;
#[path = "integration/k4_harness.rs"]
mod k4_harness;
#[path = "integration/native_blob_concurrency.rs"]
mod native_blob_concurrency;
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
#[path = "integration/owner.rs"]
mod owner;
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
