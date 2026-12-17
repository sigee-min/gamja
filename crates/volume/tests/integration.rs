#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/commit_metrics.rs"]
mod commit_metrics;
#[path = "integration/commit_queue.rs"]
mod commit_queue;
#[path = "integration/device_faults.rs"]
mod device_faults;
#[path = "integration/device_gc.rs"]
mod device_gc;
#[path = "integration/device_images.rs"]
mod device_images;
#[cfg(unix)]
#[path = "integration/device_queue.rs"]
mod device_queue;
#[path = "integration/device_replacement.rs"]
mod device_replacement;
#[path = "integration/device_scratch.rs"]
mod device_scratch;
#[path = "integration/kv_native.rs"]
mod kv_native;
#[path = "integration/kv_tables.rs"]
mod kv_tables;
#[path = "integration/online_geometry.rs"]
mod online_geometry;
#[path = "integration/support.rs"]
mod support;
#[path = "integration/transaction_batch.rs"]
mod transaction_batch;
#[path = "integration/transaction_store.rs"]
mod transaction_store;
#[path = "integration/tree_basic.rs"]
mod tree_basic;
#[path = "integration/tree_batch.rs"]
mod tree_batch;
#[path = "integration/tree_bulk.rs"]
mod tree_bulk;
#[path = "integration/tree_faults.rs"]
mod tree_faults;
#[path = "integration/tree_prop.rs"]
mod tree_prop;
#[path = "integration/tree_random.rs"]
mod tree_random;
#[path = "integration/tree_simd.rs"]
mod tree_simd;
#[path = "integration/tree_support.rs"]
mod tree_support;
