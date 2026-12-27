#![forbid(unsafe_code)]
//! Shared safe helpers for Gamja benchmark and CI metrics binaries.

use contracts::table::{
    AttributeType, KeyAttribute, KeySchema, ProvisionedThroughput, TableId, TableOwnership,
    TableSchema,
};

pub mod ci_metrics;
pub mod memory;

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
