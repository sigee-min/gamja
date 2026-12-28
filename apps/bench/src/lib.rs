#![forbid(unsafe_code)]
//! Shared safe helpers for Gamja benchmark and CI metrics binaries.

use contracts::table::{
    AttributeType, KeyAttribute, KeySchema, ProvisionedThroughput, TableId, TableOwnership,
    TableSchema,
};
use std::{path::Path, sync::Arc};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

pub mod ci_metrics;
pub mod memory;
pub mod s3_fixture;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Opens a [`TableEngine`] backed by the embedded slab container of `store`.
pub fn open_table_engine(store: Arc<Store>) -> Result<Arc<TableEngine>> {
    let slab = Arc::new(replication::slab::SlabFabric::open_embedded_container(
        store.block_container(),
        Some(Arc::clone(&store)),
    )?);
    Ok(Arc::new(TableEngine::new(store, slab)))
}

/// Creates a volume image at `image_path` and opens a [`Store`] + embedded [`TableEngine`].
pub fn open_embedded_table_engine(
    image_path: &Path,
    capacity_bytes: u64,
    limits: Limits,
) -> Result<(Arc<Store>, Arc<TableEngine>)> {
    let group = Group::create_image(image_path, capacity_bytes)?;
    let store = Arc::new(Store::new(group, limits)?);
    let engine = open_table_engine(Arc::clone(&store))?;
    Ok((store, engine))
}

/// Builds the root-owned table used by key-value benchmarks.
pub fn build_kv_schema(id: TableId, name: &str) -> TableSchema {
    TableSchema {
        id,
        name: name.into(),
        ownership: TableOwnership::user("root"),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::Number,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}
