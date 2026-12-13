//! RDB catalog platform table specifications.

use super::{AttributeType, EnsurePlatformTableSpec, PlatformService, spec};

pub fn rdb_clusters_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.clusters",
        ("cluster_id", AttributeType::String),
        None,
        Vec::new(),
        None,
    )
}

pub fn rdb_databases_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.databases",
        ("cluster_id", AttributeType::String),
        Some(("db_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_schemas_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.schemas",
        ("db_id", AttributeType::String),
        Some(("schema_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_tables_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.tables",
        ("db_id", AttributeType::String),
        Some(("table_key", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_indexes_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.indexes",
        ("db_id", AttributeType::String),
        Some(("index_key", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_roles_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.roles",
        ("cluster_id", AttributeType::String),
        Some(("role_name", AttributeType::String)),
        Vec::new(),
        None,
    )
}

pub fn rdb_snapshots_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Rdb,
        "_gamja.rdb.snapshots",
        ("db_id", AttributeType::String),
        Some(("snapshot_id", AttributeType::String)),
        Vec::new(),
        None,
    )
}

/// Complete ordered set of `_gamja.rdb.*` catalog platform table specifications.
pub fn rdb_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![
        rdb_clusters_spec(),
        rdb_databases_spec(),
        rdb_schemas_spec(),
        rdb_tables_spec(),
        rdb_indexes_spec(),
        rdb_roles_spec(),
        rdb_snapshots_spec(),
    ]
}
