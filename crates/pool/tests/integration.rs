#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/atomic_overwrite.rs"]
mod atomic_overwrite;
#[path = "integration/device_evacuation.rs"]
mod device_evacuation;
#[path = "integration/gc.rs"]
mod gc;
#[path = "integration/native_blob_faults.rs"]
mod native_blob_faults;
#[path = "integration/native_blob_finalize.rs"]
mod native_blob_finalize;
#[path = "integration/native_blob_support.rs"]
mod native_blob_support;
#[path = "integration/small_objects.rs"]
mod small_objects;
#[path = "integration/support.rs"]
mod support;
#[path = "integration/worm_shield.rs"]
mod worm_shield;
