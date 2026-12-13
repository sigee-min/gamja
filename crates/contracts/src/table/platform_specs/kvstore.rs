//! Canonical `_gamja.kvstore.*` platform table names and specifications.

use super::{AttributeType, EnsurePlatformTableSpec, PlatformService, spec};
use crate::table::kv_retirement::{ATTR_PK, ATTR_SK, ATTR_TTL_SECS};

/// Canonical KVStore key-value data table name.
pub const KVSTORE_DATA_TABLE: &str = "_gamja.kvstore.data";
/// Canonical KVStore Pub/Sub channel and message table name.
pub const KVSTORE_PUBSUB_TABLE: &str = "_gamja.kvstore.pubsub";
/// Canonical KVStore cluster catalog and metadata table name.
pub const KVSTORE_CLUSTERS_TABLE: &str = "_gamja.kvstore.clusters";

/// Canonical KVStore data table (`_gamja.kvstore.data`) keyed by `(pk, sk)` with native `ttl_secs`.
pub fn kvstore_data_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Kvstore,
        KVSTORE_DATA_TABLE,
        (ATTR_PK, AttributeType::String),
        Some((ATTR_SK, AttributeType::String)),
        Vec::new(),
        Some(ATTR_TTL_SECS),
    )
}

/// Canonical KVStore Pub/Sub table (`_gamja.kvstore.pubsub`) keyed by `(pk, sk)` with native `ttl_secs`.
pub fn kvstore_pubsub_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Kvstore,
        KVSTORE_PUBSUB_TABLE,
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        Vec::new(),
        Some("ttl_secs"),
    )
}

/// Canonical KVStore clusters table (`_gamja.kvstore.clusters`) keyed by `(pk, sk)`.
pub fn kvstore_clusters_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Kvstore,
        KVSTORE_CLUSTERS_TABLE,
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Complete ordered set of `_gamja.kvstore.*` platform table specifications.
pub fn kvstore_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![
        kvstore_data_spec(),
        kvstore_pubsub_spec(),
        kvstore_clusters_spec(),
    ]
}
