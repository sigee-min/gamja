//! PostgreSQL `pg_catalog.*` and `information_schema.*` virtual introspection tables
//! supporting `psql`, `sqlx`, `Prisma`, `Drizzle`, `JDBC`, `psycopg3`, and `DBeaver`.

use crate::catalog::{DatabaseMeta, IndexMeta, RdbCatalog, TableConstraint, TableMeta};
use contracts::rdb::{RdbColumnMeta, RdbColumnType, RdbResult, RdbRow, RdbValue};
use std::collections::{BTreeMap, BTreeSet};

/// Virtual table scan result `(column_metas, rows)`.
pub struct VirtualTableData {
    pub columns: Vec<RdbColumnMeta>,
    pub rows: Vec<RdbRow>,
}

/// Resolve a `pg_catalog.*` or `information_schema.*` virtual table if `schema`/`name` matches.
pub fn scan_virtual_table(
    catalog: &RdbCatalog,
    cluster_id: &str,
    db: &DatabaseMeta,
    schema: Option<&str>,
    table_name: &str,
) -> RdbResult<Option<VirtualTableData>> {
    let lname = table_name.to_ascii_lowercase();
    let lschema = schema.map(str::to_ascii_lowercase);
    let is_pg = matches!(lschema.as_deref(), None | Some("pg_catalog"));
    let is_info = lschema.as_deref() == Some("information_schema");

    if is_pg {
        match lname.as_str() {
            "pg_class" => return Ok(Some(build_pg_class(catalog, db)?)),
            "pg_namespace" => return Ok(Some(build_pg_namespace(catalog, db)?)),
            "pg_attribute" => return Ok(Some(build_pg_attribute(catalog, db)?)),
            "pg_type" => return Ok(Some(build_pg_type())),
            "pg_index" => return Ok(Some(build_pg_index(catalog, db)?)),
            "pg_constraint" => return Ok(Some(build_pg_constraint(catalog, db)?)),
            "pg_database" => return Ok(Some(build_pg_database(catalog, cluster_id)?)),
            "pg_roles" => return Ok(Some(build_pg_roles(catalog, cluster_id)?)),
            "pg_extension" => return Ok(Some(build_pg_extension(db))),
            "pg_settings" => return Ok(Some(build_pg_settings())),
            _ => {}
        }
    }
    if is_info {
        match lname.as_str() {
            "tables" => return Ok(Some(build_info_tables(catalog, db)?)),
            "columns" => return Ok(Some(build_info_columns(catalog, db)?)),
            "schemata" => return Ok(Some(build_info_schemata(catalog, db)?)),
            "table_constraints" => return Ok(Some(build_info_primary_keys(catalog, db, false)?)),
            "key_column_usage" => return Ok(Some(build_info_primary_keys(catalog, db, true)?)),
            _ => {}
        }
    }
    Ok(None)
}

fn col(name: &str, ty: RdbColumnType) -> RdbColumnMeta {
    RdbColumnMeta::simple(name, ty, true)
}

fn build_pg_namespace(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("oid", RdbColumnType::Int4),
        col("nspname", RdbColumnType::Text),
    ];
    let mut rows = vec![
        RdbRow {
            values: vec![RdbValue::Int4(11), RdbValue::Text("pg_catalog".into())],
        },
        RdbRow {
            values: vec![
                RdbValue::Int4(13191),
                RdbValue::Text("information_schema".into()),
            ],
        },
    ];
    for s in catalog.list_schemas(db.db_id)? {
        rows.push(RdbRow {
            values: vec![RdbValue::Int4(s.schema_oid as i32), RdbValue::Text(s.name)],
        });
    }
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_pg_class(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("oid", RdbColumnType::Int4),
        col("relname", RdbColumnType::Text),
        col("relnamespace", RdbColumnType::Int4),
        col("relkind", RdbColumnType::Text),
        col("reltuples", RdbColumnType::Float4),
    ];
    let schemas = catalog.list_schemas(db.db_id)?;
    let schema_oid_of = |name: &str| -> i32 {
        schemas
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .map_or(2200, |s| s.schema_oid as i32)
    };
    let tables = catalog.list_tables(db.db_id)?;
    let indexes = catalog.list_indexes(db.db_id)?;
    let mut rows = Vec::new();
    for t in &tables {
        rows.push(RdbRow {
            values: vec![
                RdbValue::Int4(t.table_oid as i32),
                RdbValue::Text(t.name.clone()),
                RdbValue::Int4(schema_oid_of(&t.schema_name)),
                RdbValue::Text("r".into()),
                RdbValue::Float4(0.0),
            ],
        });
    }
    for (pk, index_oid) in primary_indexes(&tables, &indexes) {
        rows.push(RdbRow {
            values: vec![
                RdbValue::Int4(index_oid as i32),
                RdbValue::Text(pk.name),
                RdbValue::Int4(schema_oid_of(&pk.table.schema_name)),
                RdbValue::Text("i".into()),
                RdbValue::Float4(0.0),
            ],
        });
    }
    for ix in indexes {
        rows.push(RdbRow {
            values: vec![
                RdbValue::Int4(ix.index_oid as i32),
                RdbValue::Text(ix.name),
                RdbValue::Int4(schema_oid_of(&ix.schema_name)),
                RdbValue::Text("i".into()),
                RdbValue::Float4(0.0),
            ],
        });
    }
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_pg_attribute(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("attrelid", RdbColumnType::Int4),
        col("attname", RdbColumnType::Text),
        col("atttypid", RdbColumnType::Int4),
        col("attnum", RdbColumnType::Int2),
        col("attnotnull", RdbColumnType::Bool),
        col("attisdropped", RdbColumnType::Bool),
    ];
    let mut rows = Vec::new();
    for t in catalog.list_tables(db.db_id)? {
        for (idx, c) in t.columns.iter().enumerate() {
            rows.push(RdbRow {
                values: vec![
                    RdbValue::Int4(t.table_oid as i32),
                    RdbValue::Text(c.name.clone()),
                    RdbValue::Int4(c.col_type.pg_type_oid() as i32),
                    RdbValue::Int2((idx + 1) as i16),
                    RdbValue::Bool(!c.nullable),
                    RdbValue::Bool(false),
                ],
            });
        }
    }
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_pg_type() -> VirtualTableData {
    let cols = vec![
        col("oid", RdbColumnType::Int4),
        col("typname", RdbColumnType::Text),
        col("typnamespace", RdbColumnType::Int4),
        col("typlen", RdbColumnType::Int2),
    ];
    let rows = RdbColumnType::PG_BUILTINS
        .iter()
        .map(|&(oid, name, len)| RdbRow {
            values: vec![
                RdbValue::Int4(oid as i32),
                RdbValue::Text(name.into()),
                RdbValue::Int4(11),
                RdbValue::Int2(len),
            ],
        })
        .collect();
    VirtualTableData {
        columns: cols,
        rows,
    }
}

/// The clustered primary index is the table keyspace itself, not a separately
/// stored secondary index. Its identity and ordered columns come from TableMeta.
struct PrimaryKey<'a> {
    table: &'a TableMeta,
    name: String,
}

impl<'a> PrimaryKey<'a> {
    fn of(table: &'a TableMeta) -> Option<Self> {
        if table.primary_key_cols.is_empty() {
            return None;
        }
        let name = table
            .constraints
            .iter()
            .find_map(|c| match c {
                TableConstraint::PrimaryKey { name, .. } if !name.is_empty() => Some(name.clone()),
                _ => None,
            })
            .unwrap_or_else(|| format!("{}_pkey", table.name));
        Some(Self { table, name })
    }

    fn table_oid(&self) -> RdbValue {
        RdbValue::Int4(self.table.table_oid as i32)
    }

    fn key_numbers(&self) -> RdbValue {
        RdbValue::Array(
            self.table
                .primary_key_cols
                .iter()
                .map(|&i| RdbValue::Int2((i + 1) as i16))
                .collect(),
        )
    }

    fn info_identity(&self, db: &DatabaseMeta) -> Vec<RdbValue> {
        vec![
            RdbValue::Text(db.name.clone()),
            RdbValue::Text(self.table.schema_name.clone()),
            RdbValue::Text(self.name.clone()),
            RdbValue::Text(db.name.clone()),
            RdbValue::Text(self.table.schema_name.clone()),
            RdbValue::Text(self.table.name.clone()),
        ]
    }
}

/// Virtual primary-index relation OIDs derive from the table OID, not a
/// separately allocated/persisted index. Prefer the opposite end of the u32
/// space from the ascending catalog allocator; resolve any collision against
/// the actual relation OIDs in deterministic table-OID order. All three
/// virtual catalog projections use this same mapping.
fn primary_indexes<'a>(
    tables: &'a [TableMeta],
    indexes: &[IndexMeta],
) -> Vec<(PrimaryKey<'a>, u32)> {
    let mut occupied: BTreeSet<u32> = tables
        .iter()
        .map(|t| t.table_oid)
        .chain(indexes.iter().map(|ix| ix.index_oid))
        .collect();
    let mut keys: Vec<_> = tables.iter().filter_map(PrimaryKey::of).collect();
    keys.sort_by_key(|pk| pk.table.table_oid);
    keys.into_iter()
        .map(|pk| {
            let mut oid = !pk.table.table_oid;
            while oid == 0 || !occupied.insert(oid) {
                oid = oid.wrapping_sub(1);
            }
            (pk, oid)
        })
        .collect()
}

fn key_type() -> RdbColumnType {
    RdbColumnType::Array(Box::new(RdbColumnType::Int2))
}

fn build_pg_index(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("indexrelid", RdbColumnType::Int4),
        col("indrelid", RdbColumnType::Int4),
        col("indisunique", RdbColumnType::Bool),
        col("indisprimary", RdbColumnType::Bool),
        col("indisvalid", RdbColumnType::Bool),
        col("indkey", key_type()),
    ];
    let tables = catalog.list_tables(db.db_id)?;
    let by_oid: BTreeMap<_, _> = tables.iter().map(|t| (t.table_oid, t)).collect();
    let indexes = catalog.list_indexes(db.db_id)?;
    let mut rows = indexes
        .iter()
        .map(|ix| RdbRow {
            values: vec![
                RdbValue::Int4(ix.index_oid as i32),
                RdbValue::Int4(ix.table_oid as i32),
                RdbValue::Bool(ix.unique),
                RdbValue::Bool(false),
                RdbValue::Bool(true),
                RdbValue::Array(
                    ix.columns
                        .iter()
                        .map(|name| {
                            let n = by_oid
                                .get(&ix.table_oid)
                                .and_then(|t| t.column_index(name))
                                .map_or(0, |i| i + 1);
                            RdbValue::Int2(n as i16)
                        })
                        .collect(),
                ),
            ],
        })
        .collect::<Vec<_>>();
    rows.extend(
        primary_indexes(&tables, &indexes)
            .into_iter()
            .map(|(pk, index_oid)| RdbRow {
                values: vec![
                    RdbValue::Int4(index_oid as i32),
                    pk.table_oid(),
                    RdbValue::Bool(true),
                    RdbValue::Bool(true),
                    RdbValue::Bool(true),
                    pk.key_numbers(),
                ],
            }),
    );
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_pg_constraint(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("oid", RdbColumnType::Int4),
        col("conname", RdbColumnType::Text),
        col("contype", RdbColumnType::Text),
        col("conrelid", RdbColumnType::Int4),
        col("conindid", RdbColumnType::Int4),
        col("conkey", key_type()),
    ];
    let tables = catalog.list_tables(db.db_id)?;
    let indexes = catalog.list_indexes(db.db_id)?;
    let rows = primary_indexes(&tables, &indexes)
        .into_iter()
        .map(|(pk, index_oid)| RdbRow {
            values: vec![
                pk.table_oid(),
                RdbValue::Text(pk.name.clone()),
                RdbValue::Text("p".into()),
                pk.table_oid(),
                RdbValue::Int4(index_oid as i32),
                pk.key_numbers(),
            ],
        })
        .collect();
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

/// Both information_schema projections share the same constraint identity.
fn build_info_primary_keys(
    catalog: &RdbCatalog,
    db: &DatabaseMeta,
    key_columns: bool,
) -> RdbResult<VirtualTableData> {
    let mut cols = vec![
        col("constraint_catalog", RdbColumnType::Text),
        col("constraint_schema", RdbColumnType::Text),
        col("constraint_name", RdbColumnType::Text),
        col("table_catalog", RdbColumnType::Text),
        col("table_schema", RdbColumnType::Text),
        col("table_name", RdbColumnType::Text),
    ];
    if key_columns {
        cols.push(col("column_name", RdbColumnType::Text));
        cols.push(col("ordinal_position", RdbColumnType::Int4));
        cols.push(col("position_in_unique_constraint", RdbColumnType::Int4));
    } else {
        cols.push(col("constraint_type", RdbColumnType::Text));
    }
    let tables = catalog.list_tables(db.db_id)?;
    let mut rows = Vec::new();
    for pk in tables.iter().filter_map(PrimaryKey::of) {
        let identity = pk.info_identity(db);
        if key_columns {
            for (pos, &index) in pk.table.primary_key_cols.iter().enumerate() {
                let column = pk.table.columns.get(index).ok_or_else(|| {
                    contracts::rdb::RdbError::internal(
                        "primary key column missing from table metadata",
                    )
                })?;
                let mut values = identity.clone();
                values.extend([
                    RdbValue::Text(column.name.clone()),
                    RdbValue::Int4((pos + 1) as i32),
                    RdbValue::Null,
                ]);
                rows.push(RdbRow { values });
            }
        } else {
            let mut values = identity;
            values.push(RdbValue::Text("PRIMARY KEY".into()));
            rows.push(RdbRow { values });
        }
    }
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_pg_database(catalog: &RdbCatalog, cluster_id: &str) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("oid", RdbColumnType::Int4),
        col("datname", RdbColumnType::Text),
        col("datallowconn", RdbColumnType::Bool),
        col("datistemplate", RdbColumnType::Bool),
    ];
    let rows = catalog
        .list_databases(cluster_id)?
        .into_iter()
        .map(|d| RdbRow {
            values: vec![
                RdbValue::Int4(d.db_id as i32),
                RdbValue::Text(d.name),
                RdbValue::Bool(true),
                RdbValue::Bool(false),
            ],
        })
        .collect();
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_pg_roles(catalog: &RdbCatalog, cluster_id: &str) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("oid", RdbColumnType::Int4),
        col("rolname", RdbColumnType::Text),
        col("rolsuper", RdbColumnType::Bool),
        col("rolcanlogin", RdbColumnType::Bool),
        col("rolrdsiam", RdbColumnType::Bool),
    ];
    let rows = catalog
        .list_roles(cluster_id)?
        .into_iter()
        .map(|r| {
            let has_iam = r.has_rds_iam();
            RdbRow {
                values: vec![
                    RdbValue::Int4(r.role_oid as i32),
                    RdbValue::Text(r.name),
                    RdbValue::Bool(r.is_superuser),
                    RdbValue::Bool(r.can_login),
                    RdbValue::Bool(has_iam),
                ],
            }
        })
        .collect();
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_pg_extension(db: &DatabaseMeta) -> VirtualTableData {
    let cols = vec![
        col("extname", RdbColumnType::Text),
        col("extversion", RdbColumnType::Text),
        col("extschema", RdbColumnType::Text),
    ];
    let rows = db
        .extensions
        .iter()
        .map(|ext| RdbRow {
            values: vec![
                RdbValue::Text(ext.name.clone()),
                RdbValue::Text(ext.version.clone()),
                RdbValue::Text(ext.schema.clone()),
            ],
        })
        .collect();
    VirtualTableData {
        columns: cols,
        rows,
    }
}

fn build_pg_settings() -> VirtualTableData {
    let cols = vec![
        col("name", RdbColumnType::Text),
        col("setting", RdbColumnType::Text),
    ];
    let pairs = [
        ("server_version", "16.4"),
        ("server_encoding", "UTF8"),
        ("client_encoding", "UTF8"),
        ("standard_conforming_strings", "on"),
        ("TimeZone", "UTC"),
        ("default_transaction_isolation", "read committed"),
    ];
    let rows = pairs
        .into_iter()
        .map(|(k, v)| RdbRow {
            values: vec![RdbValue::Text(k.into()), RdbValue::Text(v.into())],
        })
        .collect();
    VirtualTableData {
        columns: cols,
        rows,
    }
}

fn build_info_tables(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("table_catalog", RdbColumnType::Text),
        col("table_schema", RdbColumnType::Text),
        col("table_name", RdbColumnType::Text),
        col("table_type", RdbColumnType::Text),
    ];
    let rows = catalog
        .list_tables(db.db_id)?
        .into_iter()
        .map(|t| RdbRow {
            values: vec![
                RdbValue::Text(db.name.clone()),
                RdbValue::Text(t.schema_name),
                RdbValue::Text(t.name),
                RdbValue::Text("BASE TABLE".into()),
            ],
        })
        .collect();
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_info_columns(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("table_catalog", RdbColumnType::Text),
        col("table_schema", RdbColumnType::Text),
        col("table_name", RdbColumnType::Text),
        col("column_name", RdbColumnType::Text),
        col("ordinal_position", RdbColumnType::Int4),
        col("is_nullable", RdbColumnType::Text),
        col("data_type", RdbColumnType::Text),
    ];
    let mut rows = Vec::new();
    for t in catalog.list_tables(db.db_id)? {
        for (idx, c) in t.columns.iter().enumerate() {
            rows.push(RdbRow {
                values: vec![
                    RdbValue::Text(db.name.clone()),
                    RdbValue::Text(t.schema_name.clone()),
                    RdbValue::Text(t.name.clone()),
                    RdbValue::Text(c.name.clone()),
                    RdbValue::Int4((idx + 1) as i32),
                    RdbValue::Text(if c.nullable { "YES" } else { "NO" }.into()),
                    RdbValue::Text(c.col_type.pg_type_name()),
                ],
            });
        }
    }
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}

fn build_info_schemata(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let cols = vec![
        col("catalog_name", RdbColumnType::Text),
        col("schema_name", RdbColumnType::Text),
        col("schema_owner", RdbColumnType::Text),
    ];
    let rows = catalog
        .list_schemas(db.db_id)?
        .into_iter()
        .map(|s| RdbRow {
            values: vec![
                RdbValue::Text(db.name.clone()),
                RdbValue::Text(s.name),
                RdbValue::Text(s.owner),
            ],
        })
        .collect();
    Ok(VirtualTableData {
        columns: cols,
        rows,
    })
}
