//! PostgreSQL `pg_catalog.*` and `information_schema.*` virtual introspection tables
//! supporting `psql`, `sqlx`, `Prisma`, `Drizzle`, `JDBC`, `psycopg3`, and `DBeaver`.

mod relations;
mod rows;

pub use rows::VirtualTableData;

use crate::catalog::{DatabaseMeta, RdbCatalog};
use contracts::rdb::{RdbColumnType as T, RdbResult, RdbValue as V};
use relations::{build_info_primary_keys, build_pg_class, build_pg_constraint, build_pg_index};
use rows::{row, vtable};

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
    let data = match (lschema.as_deref(), lname.as_str()) {
        (None | Some("pg_catalog"), "pg_class") => build_pg_class(catalog, db)?,
        (None | Some("pg_catalog"), "pg_namespace") => build_pg_namespace(catalog, db)?,
        (None | Some("pg_catalog"), "pg_attribute") => build_pg_attribute(catalog, db)?,
        (None | Some("pg_catalog"), "pg_type") => build_pg_type(),
        (None | Some("pg_catalog"), "pg_index") => build_pg_index(catalog, db)?,
        (None | Some("pg_catalog"), "pg_constraint") => build_pg_constraint(catalog, db)?,
        (None | Some("pg_catalog"), "pg_database") => build_pg_database(catalog, cluster_id)?,
        (None | Some("pg_catalog"), "pg_roles") => build_pg_roles(catalog, cluster_id)?,
        (None | Some("pg_catalog"), "pg_extension") => build_pg_extension(db),
        (None | Some("pg_catalog"), "pg_settings") => build_pg_settings(),
        (Some("information_schema"), "tables") => build_info_tables(catalog, db)?,
        (Some("information_schema"), "columns") => build_info_columns(catalog, db)?,
        (Some("information_schema"), "schemata") => build_info_schemata(catalog, db)?,
        (Some("information_schema"), "table_constraints") => {
            build_info_primary_keys(catalog, db, false)?
        }
        (Some("information_schema"), "key_column_usage") => {
            build_info_primary_keys(catalog, db, true)?
        }
        _ => return Ok(None),
    };
    Ok(Some(data))
}

fn build_pg_namespace(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let mut rows = vec![
        row([V::Int4(11), V::Text("pg_catalog".into())]),
        row([V::Int4(13191), V::Text("information_schema".into())]),
    ];
    for s in catalog.list_schemas(db.db_id)? {
        rows.push(row([V::Int4(s.schema_oid as i32), V::Text(s.name)]));
    }
    Ok(vtable([("oid", T::Int4), ("nspname", T::Text)], rows))
}

fn build_pg_attribute(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let mut rows = Vec::new();
    for t in catalog.list_tables(db.db_id)? {
        for (idx, c) in t.columns.iter().enumerate() {
            rows.push(row([
                V::Int4(t.table_oid as i32),
                V::Text(c.name.clone()),
                V::Int4(c.col_type.pg_type_oid() as i32),
                V::Int2((idx + 1) as i16),
                V::Bool(!c.nullable),
                V::Bool(false),
            ]));
        }
    }
    Ok(vtable(
        [
            ("attrelid", T::Int4),
            ("attname", T::Text),
            ("atttypid", T::Int4),
            ("attnum", T::Int2),
            ("attnotnull", T::Bool),
            ("attisdropped", T::Bool),
        ],
        rows,
    ))
}

fn build_pg_type() -> VirtualTableData {
    let rows = T::PG_BUILTINS
        .iter()
        .map(|&(oid, name, len)| {
            row([
                V::Int4(oid as i32),
                V::Text(name.into()),
                V::Int4(11),
                V::Int2(len),
            ])
        })
        .collect();
    vtable(
        [
            ("oid", T::Int4),
            ("typname", T::Text),
            ("typnamespace", T::Int4),
            ("typlen", T::Int2),
        ],
        rows,
    )
}

fn build_pg_database(catalog: &RdbCatalog, cluster_id: &str) -> RdbResult<VirtualTableData> {
    let rows = catalog
        .list_databases(cluster_id)?
        .into_iter()
        .map(|d| {
            row([
                V::Int4(d.db_id as i32),
                V::Text(d.name),
                V::Bool(true),
                V::Bool(false),
            ])
        })
        .collect();
    Ok(vtable(
        [
            ("oid", T::Int4),
            ("datname", T::Text),
            ("datallowconn", T::Bool),
            ("datistemplate", T::Bool),
        ],
        rows,
    ))
}

fn build_pg_roles(catalog: &RdbCatalog, cluster_id: &str) -> RdbResult<VirtualTableData> {
    let rows = catalog
        .list_roles(cluster_id)?
        .into_iter()
        .map(|r| {
            let has_iam = r.has_rds_iam();
            row([
                V::Int4(r.role_oid as i32),
                V::Text(r.name),
                V::Bool(r.is_superuser),
                V::Bool(r.can_login),
                V::Bool(has_iam),
            ])
        })
        .collect();
    Ok(vtable(
        [
            ("oid", T::Int4),
            ("rolname", T::Text),
            ("rolsuper", T::Bool),
            ("rolcanlogin", T::Bool),
            ("rolrdsiam", T::Bool),
        ],
        rows,
    ))
}

fn build_pg_extension(db: &DatabaseMeta) -> VirtualTableData {
    let rows = db
        .extensions
        .iter()
        .map(|ext| {
            row([
                V::Text(ext.name.clone()),
                V::Text(ext.version.clone()),
                V::Text(ext.schema.clone()),
            ])
        })
        .collect();
    vtable(
        [
            ("extname", T::Text),
            ("extversion", T::Text),
            ("extschema", T::Text),
        ],
        rows,
    )
}

fn build_pg_settings() -> VirtualTableData {
    let rows = [
        ("server_version", "16.4"),
        ("server_encoding", "UTF8"),
        ("client_encoding", "UTF8"),
        ("standard_conforming_strings", "on"),
        ("TimeZone", "UTC"),
        ("default_transaction_isolation", "read committed"),
    ]
    .into_iter()
    .map(|(k, v)| row([V::Text(k.into()), V::Text(v.into())]))
    .collect();
    vtable([("name", T::Text), ("setting", T::Text)], rows)
}

fn build_info_tables(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let rows = catalog
        .list_tables(db.db_id)?
        .into_iter()
        .map(|t| {
            row([
                V::Text(db.name.clone()),
                V::Text(t.schema_name),
                V::Text(t.name),
                V::Text("BASE TABLE".into()),
            ])
        })
        .collect();
    Ok(vtable(
        [
            ("table_catalog", T::Text),
            ("table_schema", T::Text),
            ("table_name", T::Text),
            ("table_type", T::Text),
        ],
        rows,
    ))
}

fn build_info_columns(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let mut rows = Vec::new();
    for t in catalog.list_tables(db.db_id)? {
        for (idx, c) in t.columns.iter().enumerate() {
            rows.push(row([
                V::Text(db.name.clone()),
                V::Text(t.schema_name.clone()),
                V::Text(t.name.clone()),
                V::Text(c.name.clone()),
                V::Int4((idx + 1) as i32),
                V::Text(if c.nullable { "YES" } else { "NO" }.into()),
                V::Text(c.col_type.pg_type_name()),
            ]));
        }
    }
    Ok(vtable(
        [
            ("table_catalog", T::Text),
            ("table_schema", T::Text),
            ("table_name", T::Text),
            ("column_name", T::Text),
            ("ordinal_position", T::Int4),
            ("is_nullable", T::Text),
            ("data_type", T::Text),
        ],
        rows,
    ))
}

fn build_info_schemata(catalog: &RdbCatalog, db: &DatabaseMeta) -> RdbResult<VirtualTableData> {
    let rows = catalog
        .list_schemas(db.db_id)?
        .into_iter()
        .map(|s| row([V::Text(db.name.clone()), V::Text(s.name), V::Text(s.owner)]))
        .collect();
    Ok(vtable(
        [
            ("catalog_name", T::Text),
            ("schema_name", T::Text),
            ("schema_owner", T::Text),
        ],
        rows,
    ))
}
