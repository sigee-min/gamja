//! Persistent catalog domain types stored in `_gamja.rdb.*`.

use contracts::rdb::RdbColumnType;

/// Cluster metadata persisted in `_gamja.rdb.clusters`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterMeta {
    pub cluster_id: String,
    pub schema_epoch: u64,
    pub next_oid: u32,
    pub created_at_ms: u64,
}

/// Database metadata persisted in `_gamja.rdb.databases` (including 0ms COW branch lineage).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatabaseMeta {
    pub db_id: u32,
    pub cluster_id: String,
    pub name: String,
    pub owner: String,
    pub parent_db_id: Option<u32>,
    pub branch_id: Option<String>,
    pub base_snapshot_seq: u64,
    pub extensions: Vec<ExtensionMeta>,
    pub created_at_ms: u64,
}

/// Installed database extension (`vector`, `aws_commons`, `aws_sqs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionMeta {
    pub name: String,
    pub version: String,
    pub schema: String,
}

/// Schema metadata persisted in `_gamja.rdb.schemas`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaMeta {
    pub schema_oid: u32,
    pub db_id: u32,
    pub name: String,
    pub owner: String,
}

/// Column definition inside a [`TableMeta`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColumnDef {
    pub name: String,
    pub col_type: RdbColumnType,
    pub nullable: bool,
    pub default_sql: Option<String>,
    pub is_serial: bool,
    pub is_identity: bool,
    pub is_primary_key: bool,
    pub is_unique: bool,
}

/// Table-level constraint definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TableConstraint {
    PrimaryKey {
        name: String,
        columns: Vec<String>,
    },
    Unique {
        name: String,
        columns: Vec<String>,
    },
    Check {
        name: String,
        expr_sql: String,
    },
    ForeignKey {
        name: String,
        columns: Vec<String>,
        ref_schema: String,
        ref_table: String,
        ref_columns: Vec<String>,
    },
}

/// Table metadata persisted in `_gamja.rdb.tables`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableMeta {
    pub table_oid: u32,
    pub db_id: u32,
    pub schema_name: String,
    pub name: String,
    pub owner: String,
    pub columns: Vec<ColumnDef>,
    pub constraints: Vec<TableConstraint>,
    pub primary_key_cols: Vec<usize>,
    pub schema_version: u64,
    pub created_at_ms: u64,
}

impl TableMeta {
    pub fn column_index(&self, name: &str) -> Option<usize> {
        self.columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(name))
    }

    pub(crate) fn column_index_exact(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|c| c.name == name)
    }

    pub(crate) fn column_types(&self) -> Vec<RdbColumnType> {
        self.columns.iter().map(|c| c.col_type.clone()).collect()
    }

    /// Logical storage table key used for deterministic shard routing and KV prefixes.
    pub fn storage_key(&self) -> (u32, u32) {
        (self.db_id, self.table_oid)
    }
}

/// Returns `true` when `con` is a foreign-key constraint referencing `schema.table` (case-insensitive).
pub(crate) fn fk_targets_table(con: &TableConstraint, schema: &str, table: &str) -> bool {
    matches!(
        con,
        TableConstraint::ForeignKey {
            ref_schema,
            ref_table,
            ..
        } if ref_schema.eq_ignore_ascii_case(schema) && ref_table.eq_ignore_ascii_case(table)
    )
}

/// Index access method (`USING btree|hnsw|spfresh`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IndexMethod {
    BTree = 0,
    Hnsw = 1,
    Spfresh = 2,
}

impl IndexMethod {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::BTree),
            1 => Some(Self::Hnsw),
            2 => Some(Self::Spfresh),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BTree => "btree",
            Self::Hnsw => "hnsw",
            Self::Spfresh => "spfresh",
        }
    }
}

/// Vector operator class for `pgvector` indexes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VectorOpClass {
    L2 = 0,
    Cosine = 1,
    InnerProduct = 2,
}

impl VectorOpClass {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::L2),
            1 => Some(Self::Cosine),
            2 => Some(Self::InnerProduct),
            _ => None,
        }
    }

    pub const fn to_distance_metric(self) -> vector::DistanceMetric {
        match self {
            Self::L2 => vector::DistanceMetric::L2,
            Self::Cosine => vector::DistanceMetric::Cosine,
            Self::InnerProduct => vector::DistanceMetric::Dot,
        }
    }
}

/// Secondary or vector index metadata persisted in `_gamja.rdb.indexes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexMeta {
    pub index_oid: u32,
    pub db_id: u32,
    pub schema_name: String,
    pub table_oid: u32,
    pub table_name: String,
    pub name: String,
    pub unique: bool,
    pub method: IndexMethod,
    pub columns: Vec<String>,
    pub vector_op_class: Option<VectorOpClass>,
    pub created_at_ms: u64,
}

/// Database role persisted in `_gamja.rdb.roles`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleMeta {
    pub role_oid: u32,
    pub cluster_id: String,
    pub name: String,
    pub can_login: bool,
    pub is_superuser: bool,
    pub scram_verifier: Option<String>,
    pub member_of: Vec<String>,
    pub created_at_ms: u64,
}

impl RoleMeta {
    pub fn has_rds_iam(&self) -> bool {
        self.member_of
            .iter()
            .any(|r| r.eq_ignore_ascii_case("rds_iam"))
    }
}

/// Named snapshot metadata persisted in `_gamja.rdb.snapshots`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub snapshot_id: String,
    pub db_id: u32,
    pub snapshot_seq: u64,
    pub timestamp_ms: u64,
}

impl ExtensionMeta {
    pub(crate) fn supported(name: &str) -> contracts::rdb::RdbResult<Self> {
        let version = contracts::stack_rpc::rdb::extension_version(name).ok_or_else(|| {
            contracts::rdb::RdbError::feature_not_supported(format!(
                "extension \"{name}\" is not available"
            ))
        })?;
        Ok(Self {
            name: name.into(),
            version: version.into(),
            schema: "public".into(),
        })
    }
}
