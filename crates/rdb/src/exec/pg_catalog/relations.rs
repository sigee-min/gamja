//! Relation, index, constraint, and information-schema primary-key virtual catalog projections.

use super::rows::{VirtualTableData, row, vtable};
use crate::catalog::{DatabaseMeta, IndexMeta, RdbCatalog, TableConstraint, TableMeta};
use contracts::rdb::{RdbColumnType as T, RdbError, RdbResult, RdbValue as V};
use std::collections::{BTreeMap, BTreeSet};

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

    fn key_numbers(&self) -> V {
        attnum_array(self.table.primary_key_cols.iter().map(|&i| i + 1))
    }

    fn info_identity(&self, db: &DatabaseMeta) -> Vec<V> {
        vec![
            V::Text(db.name.clone()),
            V::Text(self.table.schema_name.clone()),
            V::Text(self.name.clone()),
            V::Text(db.name.clone()),
            V::Text(self.table.schema_name.clone()),
            V::Text(self.table.name.clone()),
        ]
    }
}

struct RelationCatalog {
    tables: Vec<TableMeta>,
    indexes: Vec<IndexMeta>,
}

impl RelationCatalog {
    fn load(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<Self> {
        Ok(Self {
            tables: catalog.list_tables(db.db_id)?,
            indexes: catalog.list_indexes(db.db_id)?,
        })
    }

    /// Virtual primary-index relation OIDs derive from the table OID, not a
    /// separately allocated/persisted index. Prefer the opposite end of the u32
    /// space from the ascending catalog allocator; resolve any collision against
    /// the actual relation OIDs in deterministic table-OID order. All three
    /// virtual catalog projections use this same mapping.
    fn primary_indexes(&self) -> Vec<(PrimaryKey<'_>, u32)> {
        let mut occupied: BTreeSet<u32> = self
            .tables
            .iter()
            .map(|t| t.table_oid)
            .chain(self.indexes.iter().map(|ix| ix.index_oid))
            .collect();
        let mut keys: Vec<_> = self.tables.iter().filter_map(PrimaryKey::of).collect();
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
}

fn attnum_array(nums: impl IntoIterator<Item = usize>) -> V {
    V::Array(nums.into_iter().map(|n| V::Int2(n as i16)).collect())
}

fn key_type() -> T {
    T::Array(Box::new(T::Int2))
}

pub(super) fn build_pg_class(
    catalog: &RdbCatalog,
    db: &DatabaseMeta,
) -> RdbResult<VirtualTableData> {
    let schemas = catalog.list_schemas(db.db_id)?;
    let pg_class_row = |oid: u32, name: String, schema: &str, kind: &str| {
        let ns = schemas
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(schema))
            .map_or(2200, |s| s.schema_oid as i32);
        row([
            V::Int4(oid as i32),
            V::Text(name),
            V::Int4(ns),
            V::Text(kind.into()),
            V::Float4(0.0),
        ])
    };
    let rels = RelationCatalog::load(catalog, db)?;
    let mut rows: Vec<_> = rels
        .tables
        .iter()
        .map(|t| pg_class_row(t.table_oid, t.name.clone(), &t.schema_name, "r"))
        .collect();
    rows.extend(
        rels.primary_indexes()
            .into_iter()
            .map(|(pk, oid)| pg_class_row(oid, pk.name, &pk.table.schema_name, "i")),
    );
    rows.extend(
        rels.indexes
            .into_iter()
            .map(|ix| pg_class_row(ix.index_oid, ix.name, &ix.schema_name, "i")),
    );
    Ok(vtable(
        [
            ("oid", T::Int4),
            ("relname", T::Text),
            ("relnamespace", T::Int4),
            ("relkind", T::Text),
            ("reltuples", T::Float4),
        ],
        rows,
    ))
}

pub(super) fn build_pg_index(
    catalog: &RdbCatalog,
    db: &DatabaseMeta,
) -> RdbResult<VirtualTableData> {
    let pg_index_row = |index_oid: u32, table_oid: u32, unique: bool, primary: bool, indkey| {
        row([
            V::Int4(index_oid as i32),
            V::Int4(table_oid as i32),
            V::Bool(unique),
            V::Bool(primary),
            V::Bool(true),
            indkey,
        ])
    };
    let rels = RelationCatalog::load(catalog, db)?;
    let by_oid: BTreeMap<_, _> = rels.tables.iter().map(|t| (t.table_oid, t)).collect();
    let mut rows: Vec<_> = rels
        .indexes
        .iter()
        .map(|ix| {
            let indkey = attnum_array(ix.columns.iter().map(|name| {
                by_oid
                    .get(&ix.table_oid)
                    .and_then(|t| t.column_index(name))
                    .map_or(0, |i| i + 1)
            }));
            pg_index_row(ix.index_oid, ix.table_oid, ix.unique, false, indkey)
        })
        .collect();
    rows.extend(
        rels.primary_indexes()
            .into_iter()
            .map(|(pk, oid)| pg_index_row(oid, pk.table.table_oid, true, true, pk.key_numbers())),
    );
    Ok(vtable(
        [
            ("indexrelid", T::Int4),
            ("indrelid", T::Int4),
            ("indisunique", T::Bool),
            ("indisprimary", T::Bool),
            ("indisvalid", T::Bool),
            ("indkey", key_type()),
        ],
        rows,
    ))
}

pub(super) fn build_pg_constraint(
    catalog: &RdbCatalog,
    db: &DatabaseMeta,
) -> RdbResult<VirtualTableData> {
    let rels = RelationCatalog::load(catalog, db)?;
    let rows = rels
        .primary_indexes()
        .into_iter()
        .map(|(pk, index_oid)| {
            let (rel, conkey) = (pk.table.table_oid as i32, pk.key_numbers());
            row([
                V::Int4(rel),
                V::Text(pk.name),
                V::Text("p".into()),
                V::Int4(rel),
                V::Int4(index_oid as i32),
                conkey,
            ])
        })
        .collect();
    Ok(vtable(
        [
            ("oid", T::Int4),
            ("conname", T::Text),
            ("contype", T::Text),
            ("conrelid", T::Int4),
            ("conindid", T::Int4),
            ("conkey", key_type()),
        ],
        rows,
    ))
}

/// Both information_schema projections share the same constraint identity.
pub(super) fn build_info_primary_keys(
    catalog: &RdbCatalog,
    db: &DatabaseMeta,
    key_columns: bool,
) -> RdbResult<VirtualTableData> {
    let mut cols = vec![
        ("constraint_catalog", T::Text),
        ("constraint_schema", T::Text),
        ("constraint_name", T::Text),
        ("table_catalog", T::Text),
        ("table_schema", T::Text),
        ("table_name", T::Text),
    ];
    if key_columns {
        cols.extend([
            ("column_name", T::Text),
            ("ordinal_position", T::Int4),
            ("position_in_unique_constraint", T::Int4),
        ]);
    } else {
        cols.push(("constraint_type", T::Text));
    }
    let tables = catalog.list_tables(db.db_id)?;
    let mut rows = Vec::new();
    for pk in tables.iter().filter_map(PrimaryKey::of) {
        let identity = pk.info_identity(db);
        if key_columns {
            for (pos, &index) in pk.table.primary_key_cols.iter().enumerate() {
                let column = pk.table.columns.get(index).ok_or_else(|| {
                    RdbError::internal("primary key column missing from table metadata")
                })?;
                let mut values = identity.clone();
                values.extend([
                    V::Text(column.name.clone()),
                    V::Int4((pos + 1) as i32),
                    V::Null,
                ]);
                rows.push(row(values));
            }
        } else {
            let mut values = identity;
            values.push(V::Text("PRIMARY KEY".into()));
            rows.push(row(values));
        }
    }
    Ok(vtable(cols, rows))
}
