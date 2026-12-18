//! BLAKE3-sealed binary codec (`GJRDC1`) for `_gamja.rdb.*` catalog records.

use super::types::{
    ClusterMeta, ColumnDef, DatabaseMeta, ExtensionMeta, IndexMeta, IndexMethod, RoleMeta,
    SchemaMeta, SnapshotMeta, TableConstraint, TableMeta, VectorOpClass,
};
use contracts::rdb::RdbColumnType;
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic, open_sealed_frame, seal_versioned_frame},
};

pub const RDB_CATALOG_MAGIC: &[u8; 6] = &Magic::RdbCatalogV1.as_6();
const RDB_CATALOG_VERSION: u16 = 1;
const MAX_CATALOG_BYTES: usize = 4 * 1024 * 1024;
const MAX_ITEMS: usize = 4096;

/// Unified catalog record variant stored in `_gamja.rdb.*` binary `payload` attribute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogRecord {
    Cluster(ClusterMeta),
    Database(DatabaseMeta),
    Schema(SchemaMeta),
    Table(TableMeta),
    Index(IndexMeta),
    Role(RoleMeta),
    Snapshot(SnapshotMeta),
}

fn write_str(w: &mut BinaryWriter, s: &str) -> Result<()> {
    w.write_bytes_u32(s.as_bytes(), MAX_CATALOG_BYTES, "rdb_cat_str", Endian::Big)
}

fn read_str(r: &mut BinaryReader<'_>) -> Result<String> {
    let bytes = r.read_bytes_u32(MAX_CATALOG_BYTES, "rdb_cat_str", Endian::Big)?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| Error::corruption("invalid UTF-8 in rdb catalog record"))
}

fn write_opt_str(w: &mut BinaryWriter, s: Option<&str>) -> Result<()> {
    match s {
        Some(v) => {
            w.write_u8(1);
            write_str(w, v)
        }
        None => {
            w.write_u8(0);
            Ok(())
        }
    }
}

fn read_opt_str(r: &mut BinaryReader<'_>) -> Result<Option<String>> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => Ok(Some(read_str(r)?)),
        _ => Err(Error::corruption("invalid option tag in rdb catalog")),
    }
}

fn write_str_vec(w: &mut BinaryWriter, items: &[String]) -> Result<()> {
    w.write_u32_be(items.len() as u32);
    for item in items {
        write_str(w, item)?;
    }
    Ok(())
}

fn read_str_vec(r: &mut BinaryReader<'_>) -> Result<Vec<String>> {
    let len = r.read_u32_be()? as usize;
    if len > MAX_ITEMS {
        return Err(Error::corruption("rdb catalog string list exceeds bound"));
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push(read_str(r)?);
    }
    Ok(out)
}

pub(crate) fn write_col_type(w: &mut BinaryWriter, ty: &RdbColumnType, depth: u8) -> Result<()> {
    if depth > 4 {
        return Err(Error::InvalidArgument(
            "nested array type depth exceeded".into(),
        ));
    }
    match ty {
        RdbColumnType::Bool => w.write_u8(1),
        RdbColumnType::Int2 => w.write_u8(2),
        RdbColumnType::Int4 => w.write_u8(3),
        RdbColumnType::Int8 => w.write_u8(4),
        RdbColumnType::Float4 => w.write_u8(5),
        RdbColumnType::Float8 => w.write_u8(6),
        RdbColumnType::Numeric => w.write_u8(7),
        RdbColumnType::Text => w.write_u8(8),
        RdbColumnType::Bytea => w.write_u8(9),
        RdbColumnType::Jsonb => w.write_u8(10),
        RdbColumnType::Uuid => w.write_u8(11),
        RdbColumnType::Timestamp => w.write_u8(12),
        RdbColumnType::Timestamptz => w.write_u8(13),
        RdbColumnType::Vector(dim) => {
            w.write_u8(14);
            match dim {
                Some(d) => {
                    w.write_u8(1);
                    w.write_u32_be(*d);
                }
                None => w.write_u8(0),
            }
        }
        RdbColumnType::Array(inner) => {
            w.write_u8(15);
            write_col_type(w, inner, depth + 1)?;
        }
    }
    Ok(())
}

pub(crate) fn read_col_type(r: &mut BinaryReader<'_>, depth: u8) -> Result<RdbColumnType> {
    if depth > 4 {
        return Err(Error::corruption("nested array type depth exceeded"));
    }
    match r.read_u8()? {
        1 => Ok(RdbColumnType::Bool),
        2 => Ok(RdbColumnType::Int2),
        3 => Ok(RdbColumnType::Int4),
        4 => Ok(RdbColumnType::Int8),
        5 => Ok(RdbColumnType::Float4),
        6 => Ok(RdbColumnType::Float8),
        7 => Ok(RdbColumnType::Numeric),
        8 => Ok(RdbColumnType::Text),
        9 => Ok(RdbColumnType::Bytea),
        10 => Ok(RdbColumnType::Jsonb),
        11 => Ok(RdbColumnType::Uuid),
        12 => Ok(RdbColumnType::Timestamp),
        13 => Ok(RdbColumnType::Timestamptz),
        14 => {
            let dim = match r.read_u8()? {
                0 => None,
                1 => Some(r.read_u32_be()?),
                _ => return Err(Error::corruption("invalid vector dim option")),
            };
            Ok(RdbColumnType::Vector(dim))
        }
        15 => Ok(RdbColumnType::Array(Box::new(read_col_type(r, depth + 1)?))),
        _ => Err(Error::corruption("unknown RdbColumnType tag")),
    }
}

fn write_constraint(w: &mut BinaryWriter, c: &TableConstraint) -> Result<()> {
    match c {
        TableConstraint::PrimaryKey { name, columns } => {
            w.write_u8(1);
            write_str(w, name)?;
            write_str_vec(w, columns)
        }
        TableConstraint::Unique { name, columns } => {
            w.write_u8(2);
            write_str(w, name)?;
            write_str_vec(w, columns)
        }
        TableConstraint::Check { name, expr_sql } => {
            w.write_u8(3);
            write_str(w, name)?;
            write_str(w, expr_sql)
        }
        TableConstraint::ForeignKey {
            name,
            columns,
            ref_schema,
            ref_table,
            ref_columns,
        } => {
            w.write_u8(4);
            write_str(w, name)?;
            write_str_vec(w, columns)?;
            write_str(w, ref_schema)?;
            write_str(w, ref_table)?;
            write_str_vec(w, ref_columns)
        }
    }
}

fn read_constraint(r: &mut BinaryReader<'_>) -> Result<TableConstraint> {
    match r.read_u8()? {
        1 => Ok(TableConstraint::PrimaryKey {
            name: read_str(r)?,
            columns: read_str_vec(r)?,
        }),
        2 => Ok(TableConstraint::Unique {
            name: read_str(r)?,
            columns: read_str_vec(r)?,
        }),
        3 => Ok(TableConstraint::Check {
            name: read_str(r)?,
            expr_sql: read_str(r)?,
        }),
        4 => Ok(TableConstraint::ForeignKey {
            name: read_str(r)?,
            columns: read_str_vec(r)?,
            ref_schema: read_str(r)?,
            ref_table: read_str(r)?,
            ref_columns: read_str_vec(r)?,
        }),
        _ => Err(Error::corruption("unknown table constraint tag")),
    }
}

/// Encode a [`CatalogRecord`] into a BLAKE3-sealed `GJRDC1` binary frame.
pub fn encode_catalog_record(rec: &CatalogRecord) -> Result<Vec<u8>> {
    seal_versioned_frame(
        RDB_CATALOG_MAGIC,
        RDB_CATALOG_VERSION,
        Endian::Big,
        256,
        |w| {
            match rec {
                CatalogRecord::Cluster(c) => {
                    w.write_u8(1);
                    write_str(w, &c.cluster_id)?;
                    w.write_u64_be(c.schema_epoch);
                    w.write_u32_be(c.next_oid);
                    w.write_u64_be(c.created_at_ms);
                }
                CatalogRecord::Database(d) => {
                    w.write_u8(2);
                    w.write_u32_be(d.db_id);
                    write_str(w, &d.cluster_id)?;
                    write_str(w, &d.name)?;
                    write_str(w, &d.owner)?;
                    match d.parent_db_id {
                        Some(pid) => {
                            w.write_u8(1);
                            w.write_u32_be(pid);
                        }
                        None => w.write_u8(0),
                    }
                    write_opt_str(w, d.branch_id.as_deref())?;
                    w.write_u64_be(d.base_snapshot_seq);
                    w.write_u32_be(d.extensions.len() as u32);
                    for ext in &d.extensions {
                        write_str(w, &ext.name)?;
                        write_str(w, &ext.version)?;
                        write_str(w, &ext.schema)?;
                    }
                    w.write_u64_be(d.created_at_ms);
                }
                CatalogRecord::Schema(s) => {
                    w.write_u8(3);
                    w.write_u32_be(s.schema_oid);
                    w.write_u32_be(s.db_id);
                    write_str(w, &s.name)?;
                    write_str(w, &s.owner)?;
                }
                CatalogRecord::Table(t) => {
                    w.write_u8(4);
                    w.write_u32_be(t.table_oid);
                    w.write_u32_be(t.db_id);
                    write_str(w, &t.schema_name)?;
                    write_str(w, &t.name)?;
                    write_str(w, &t.owner)?;
                    w.write_u32_be(t.columns.len() as u32);
                    for col in &t.columns {
                        write_str(w, &col.name)?;
                        write_col_type(w, &col.col_type, 0)?;
                        let flags = (col.nullable as u8)
                            | ((col.is_serial as u8) << 1)
                            | ((col.is_identity as u8) << 2)
                            | ((col.is_primary_key as u8) << 3)
                            | ((col.is_unique as u8) << 4);
                        w.write_u8(flags);
                        write_opt_str(w, col.default_sql.as_deref())?;
                    }
                    w.write_u32_be(t.constraints.len() as u32);
                    for c in &t.constraints {
                        write_constraint(w, c)?;
                    }
                    w.write_u32_be(t.primary_key_cols.len() as u32);
                    for &idx in &t.primary_key_cols {
                        w.write_u32_be(idx as u32);
                    }
                    w.write_u64_be(t.schema_version);
                    w.write_u64_be(t.created_at_ms);
                }
                CatalogRecord::Index(ix) => {
                    w.write_u8(5);
                    w.write_u32_be(ix.index_oid);
                    w.write_u32_be(ix.db_id);
                    write_str(w, &ix.schema_name)?;
                    w.write_u32_be(ix.table_oid);
                    write_str(w, &ix.table_name)?;
                    write_str(w, &ix.name)?;
                    w.write_u8(ix.unique as u8);
                    w.write_u8(ix.method as u8);
                    write_str_vec(w, &ix.columns)?;
                    match ix.vector_op_class {
                        Some(op) => {
                            w.write_u8(1);
                            w.write_u8(op as u8);
                        }
                        None => w.write_u8(0),
                    }
                    w.write_u64_be(ix.created_at_ms);
                }
                CatalogRecord::Role(role) => {
                    w.write_u8(6);
                    w.write_u32_be(role.role_oid);
                    write_str(w, &role.cluster_id)?;
                    write_str(w, &role.name)?;
                    let flags = (role.can_login as u8) | ((role.is_superuser as u8) << 1);
                    w.write_u8(flags);
                    write_opt_str(w, role.scram_verifier.as_deref())?;
                    write_str_vec(w, &role.member_of)?;
                    w.write_u64_be(role.created_at_ms);
                }
                CatalogRecord::Snapshot(snap) => {
                    w.write_u8(7);
                    write_str(w, &snap.snapshot_id)?;
                    w.write_u32_be(snap.db_id);
                    w.write_u64_be(snap.snapshot_seq);
                    w.write_u64_be(snap.timestamp_ms);
                }
            }
            Ok(())
        },
    )
}

/// Decode and BLAKE3-verify a `GJRDC1` binary frame into [`CatalogRecord`].
pub fn decode_catalog_record(bytes: &[u8]) -> Result<CatalogRecord> {
    if bytes.len() > MAX_CATALOG_BYTES {
        return Err(Error::corruption("rdb catalog record exceeds bound"));
    }
    let mut r = open_sealed_frame(
        bytes,
        RDB_CATALOG_MAGIC,
        RDB_CATALOG_VERSION,
        Endian::Big,
        "rdb_catalog",
    )?;
    let kind = r.read_u8()?;
    let rec = match kind {
        1 => CatalogRecord::Cluster(ClusterMeta {
            cluster_id: read_str(&mut r)?,
            schema_epoch: r.read_u64_be()?,
            next_oid: r.read_u32_be()?,
            created_at_ms: r.read_u64_be()?,
        }),
        2 => {
            let db_id = r.read_u32_be()?;
            let cluster_id = read_str(&mut r)?;
            let name = read_str(&mut r)?;
            let owner = read_str(&mut r)?;
            let parent_db_id = match r.read_u8()? {
                0 => None,
                1 => Some(r.read_u32_be()?),
                _ => return Err(Error::corruption("invalid parent_db_id tag")),
            };
            let branch_id = read_opt_str(&mut r)?;
            let base_snapshot_seq = r.read_u64_be()?;
            let ext_len = r.read_u32_be()? as usize;
            if ext_len > MAX_ITEMS {
                return Err(Error::corruption("extension list exceeds bound"));
            }
            let mut extensions = Vec::with_capacity(ext_len);
            for _ in 0..ext_len {
                extensions.push(ExtensionMeta {
                    name: read_str(&mut r)?,
                    version: read_str(&mut r)?,
                    schema: read_str(&mut r)?,
                });
            }
            let created_at_ms = r.read_u64_be()?;
            CatalogRecord::Database(DatabaseMeta {
                db_id,
                cluster_id,
                name,
                owner,
                parent_db_id,
                branch_id,
                base_snapshot_seq,
                extensions,
                created_at_ms,
            })
        }
        3 => CatalogRecord::Schema(SchemaMeta {
            schema_oid: r.read_u32_be()?,
            db_id: r.read_u32_be()?,
            name: read_str(&mut r)?,
            owner: read_str(&mut r)?,
        }),
        4 => {
            let table_oid = r.read_u32_be()?;
            let db_id = r.read_u32_be()?;
            let schema_name = read_str(&mut r)?;
            let name = read_str(&mut r)?;
            let owner = read_str(&mut r)?;
            let col_len = r.read_u32_be()? as usize;
            if col_len > MAX_ITEMS {
                return Err(Error::corruption("column list exceeds bound"));
            }
            let mut columns = Vec::with_capacity(col_len);
            for _ in 0..col_len {
                let cname = read_str(&mut r)?;
                let col_type = read_col_type(&mut r, 0)?;
                let flags = r.read_u8()?;
                let default_sql = read_opt_str(&mut r)?;
                columns.push(ColumnDef {
                    name: cname,
                    col_type,
                    nullable: (flags & 1) != 0,
                    is_serial: (flags & 2) != 0,
                    is_identity: (flags & 4) != 0,
                    is_primary_key: (flags & 8) != 0,
                    is_unique: (flags & 16) != 0,
                    default_sql,
                });
            }
            let con_len = r.read_u32_be()? as usize;
            if con_len > MAX_ITEMS {
                return Err(Error::corruption("constraint list exceeds bound"));
            }
            let mut constraints = Vec::with_capacity(con_len);
            for _ in 0..con_len {
                constraints.push(read_constraint(&mut r)?);
            }
            let pk_len = r.read_u32_be()? as usize;
            if pk_len > MAX_ITEMS {
                return Err(Error::corruption("pk list exceeds bound"));
            }
            let mut primary_key_cols = Vec::with_capacity(pk_len);
            for _ in 0..pk_len {
                primary_key_cols.push(r.read_u32_be()? as usize);
            }
            let schema_version = r.read_u64_be()?;
            let created_at_ms = r.read_u64_be()?;
            CatalogRecord::Table(TableMeta {
                table_oid,
                db_id,
                schema_name,
                name,
                owner,
                columns,
                constraints,
                primary_key_cols,
                schema_version,
                created_at_ms,
            })
        }
        5 => {
            let index_oid = r.read_u32_be()?;
            let db_id = r.read_u32_be()?;
            let schema_name = read_str(&mut r)?;
            let table_oid = r.read_u32_be()?;
            let table_name = read_str(&mut r)?;
            let name = read_str(&mut r)?;
            let unique = r.read_u8()? != 0;
            let method = IndexMethod::from_u8(r.read_u8()?)
                .ok_or_else(|| Error::corruption("unknown index method"))?;
            let columns = read_str_vec(&mut r)?;
            let vector_op_class = match r.read_u8()? {
                0 => None,
                1 => Some(
                    VectorOpClass::from_u8(r.read_u8()?)
                        .ok_or_else(|| Error::corruption("unknown vector op class"))?,
                ),
                _ => return Err(Error::corruption("invalid vector op class tag")),
            };
            let created_at_ms = r.read_u64_be()?;
            CatalogRecord::Index(IndexMeta {
                index_oid,
                db_id,
                schema_name,
                table_oid,
                table_name,
                name,
                unique,
                method,
                columns,
                vector_op_class,
                created_at_ms,
            })
        }
        6 => {
            let role_oid = r.read_u32_be()?;
            let cluster_id = read_str(&mut r)?;
            let name = read_str(&mut r)?;
            let flags = r.read_u8()?;
            let scram_verifier = read_opt_str(&mut r)?;
            let member_of = read_str_vec(&mut r)?;
            let created_at_ms = r.read_u64_be()?;
            CatalogRecord::Role(RoleMeta {
                role_oid,
                cluster_id,
                name,
                can_login: (flags & 1) != 0,
                is_superuser: (flags & 2) != 0,
                scram_verifier,
                member_of,
                created_at_ms,
            })
        }
        7 => CatalogRecord::Snapshot(SnapshotMeta {
            snapshot_id: read_str(&mut r)?,
            db_id: r.read_u32_be()?,
            snapshot_seq: r.read_u64_be()?,
            timestamp_ms: r.read_u64_be()?,
        }),
        _ => return Err(Error::corruption("unknown rdb catalog record tag")),
    };
    r.finish()?;
    Ok(rec)
}
