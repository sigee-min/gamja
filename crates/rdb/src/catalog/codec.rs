//! BLAKE3-sealed binary codec (`GJRDC1`) for `_gamja.rdb.*` catalog records.

use super::types::{
    ClusterMeta, ColumnDef, DatabaseMeta, ExtensionMeta, IndexMeta, IndexMethod, RoleMeta,
    SchemaMeta, SnapshotMeta, TableConstraint, TableMeta, VectorOpClass,
};
use contracts::{rdb::RdbColumnType, table::MAX_VECTOR_DIMENSION};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic, open_sealed_frame, seal_versioned_frame},
};

pub const RDB_CATALOG_MAGIC: &[u8; 6] = &Magic::RdbCatalogV1.as_6();
const RDB_CATALOG_VERSION: u16 = 1;
const MAX_CATALOG_BYTES: usize = 4 * 1024 * 1024;
const MAX_ITEMS: usize = 4096;
const COL_FLAG_NULLABLE: u8 = 1 << 0;
const COL_FLAG_SERIAL: u8 = 1 << 1;
const COL_FLAG_IDENTITY: u8 = 1 << 2;
const COL_FLAG_PRIMARY_KEY: u8 = 1 << 3;
const COL_FLAG_UNIQUE: u8 = 1 << 4;
const COL_FLAGS_VALID: u8 = COL_FLAG_NULLABLE
    | COL_FLAG_SERIAL
    | COL_FLAG_IDENTITY
    | COL_FLAG_PRIMARY_KEY
    | COL_FLAG_UNIQUE;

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
    w.write_str_u32(s, MAX_CATALOG_BYTES, "rdb_cat_str", Endian::Big)
}

fn read_str(r: &mut BinaryReader<'_>) -> Result<String> {
    r.read_str_u32(MAX_CATALOG_BYTES, "rdb_cat_str", Endian::Big)
        .map(str::to_owned)
}

fn write_str_vec(w: &mut BinaryWriter, items: &[String]) -> Result<()> {
    w.write_len_u32(items.len(), MAX_ITEMS, "rdb_cat_str_list", Endian::Big)?;
    for item in items {
        write_str(w, item)?;
    }
    Ok(())
}

fn read_str_vec(r: &mut BinaryReader<'_>) -> Result<Vec<String>> {
    let len = r.read_len_u32(MAX_ITEMS, "rdb_cat_str_list", Endian::Big)?;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push(read_str(r)?);
    }
    Ok(out)
}

macro_rules! scalar_col_type_tags {
    ($($variant:ident => $tag:literal),* $(,)?) => {
        fn write_col_type(w: &mut BinaryWriter, ty: &RdbColumnType, depth: u8) -> Result<()> {
            if depth > 4 {
                return Err(Error::InvalidArgument(
                    "nested array type depth exceeded".into(),
                ));
            }
            match ty {
                $(RdbColumnType::$variant => w.write_u8($tag),)*
                RdbColumnType::Vector(dim) => {
                    let dim = dim
                        .map(|d| {
                            check_vector_dim(d)
                                .map_err(|msg| Error::invalid_input("vector_dim", msg))
                        })
                        .transpose()?;
                    w.write_u8(14);
                    w.write_opt(dim, |w, d| {
                        w.write_u32_be(d);
                        Ok(())
                    })?;
                }
                RdbColumnType::Array(inner) => {
                    w.write_u8(15);
                    write_col_type(w, inner, depth + 1)?;
                }
            }
            Ok(())
        }

        fn read_col_type(r: &mut BinaryReader<'_>, depth: u8) -> Result<RdbColumnType> {
            if depth > 4 {
                return Err(Error::corruption("nested array type depth exceeded"));
            }
            match r.read_u8()? {
                $($tag => Ok(RdbColumnType::$variant),)*
                14 => {
                    let dim = r
                        .read_opt("vector_dim", BinaryReader::read_u32_be)?
                        .map(|d| check_vector_dim(d).map_err(Error::corruption))
                        .transpose()?;
                    Ok(RdbColumnType::Vector(dim))
                }
                15 => Ok(RdbColumnType::Array(Box::new(read_col_type(r, depth + 1)?))),
                _ => Err(Error::corruption("unknown RdbColumnType tag")),
            }
        }
    };
}

scalar_col_type_tags! {
    Bool => 1,
    Int2 => 2,
    Int4 => 3,
    Int8 => 4,
    Float4 => 5,
    Float8 => 6,
    Numeric => 7,
    Text => 8,
    Bytea => 9,
    Jsonb => 10,
    Uuid => 11,
    Timestamp => 12,
    Timestamptz => 13,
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

fn check_vector_dim(dim: u32) -> std::result::Result<u32, String> {
    if (1..=u32::from(MAX_VECTOR_DIMENSION)).contains(&dim) {
        return Ok(dim);
    }
    Err(format!(
        "vector dimension {dim} out of range 1..={MAX_VECTOR_DIMENSION}"
    ))
}

fn check_pk_col(idx: usize, col_count: usize) -> std::result::Result<u32, String> {
    if idx < col_count
        && let Ok(slot) = u32::try_from(idx)
    {
        return Ok(slot);
    }
    Err(format!(
        "primary key column {idx} out of range for {col_count} columns"
    ))
}

/// Encode a [`CatalogRecord`] into a BLAKE3-sealed `GJRDC1` binary frame.
pub fn encode_catalog_record(rec: &CatalogRecord) -> Result<Vec<u8>> {
    let frame = seal_versioned_frame(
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
                    w.write_opt(d.parent_db_id, |w, pid| {
                        w.write_u32_be(pid);
                        Ok(())
                    })?;
                    w.write_opt_str_u32(
                        d.branch_id.as_deref(),
                        MAX_CATALOG_BYTES,
                        "rdb_cat_str",
                        Endian::Big,
                    )?;
                    w.write_u64_be(d.base_snapshot_seq);
                    w.write_len_u32(d.extensions.len(), MAX_ITEMS, "extensions", Endian::Big)?;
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
                    w.write_len_u32(t.columns.len(), MAX_ITEMS, "columns", Endian::Big)?;
                    for col in &t.columns {
                        write_str(w, &col.name)?;
                        write_col_type(w, &col.col_type, 0)?;
                        let flags = (u8::from(col.nullable) * COL_FLAG_NULLABLE)
                            | (u8::from(col.is_serial) * COL_FLAG_SERIAL)
                            | (u8::from(col.is_identity) * COL_FLAG_IDENTITY)
                            | (u8::from(col.is_primary_key) * COL_FLAG_PRIMARY_KEY)
                            | (u8::from(col.is_unique) * COL_FLAG_UNIQUE);
                        w.write_u8(flags);
                        w.write_opt_str_u32(
                            col.default_sql.as_deref(),
                            MAX_CATALOG_BYTES,
                            "rdb_cat_str",
                            Endian::Big,
                        )?;
                    }
                    w.write_len_u32(t.constraints.len(), MAX_ITEMS, "constraints", Endian::Big)?;
                    for c in &t.constraints {
                        write_constraint(w, c)?;
                    }
                    w.write_len_u32(t.primary_key_cols.len(), MAX_ITEMS, "pk_cols", Endian::Big)?;
                    for &idx in &t.primary_key_cols {
                        w.write_u32_be(
                            check_pk_col(idx, t.columns.len())
                                .map_err(|msg| Error::invalid_input("pk_cols", msg))?,
                        );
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
                    w.write_bool(ix.unique);
                    w.write_u8(ix.method as u8);
                    write_str_vec(w, &ix.columns)?;
                    w.write_opt(ix.vector_op_class, |w, op| {
                        w.write_u8(op as u8);
                        Ok(())
                    })?;
                    w.write_u64_be(ix.created_at_ms);
                }
                CatalogRecord::Role(role) => {
                    w.write_u8(6);
                    w.write_u32_be(role.role_oid);
                    write_str(w, &role.cluster_id)?;
                    write_str(w, &role.name)?;
                    let flags = (role.can_login as u8) | ((role.is_superuser as u8) << 1);
                    w.write_u8(flags);
                    w.write_opt_str_u32(
                        role.scram_verifier.as_deref(),
                        MAX_CATALOG_BYTES,
                        "rdb_cat_str",
                        Endian::Big,
                    )?;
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
    )?;
    if frame.len() > MAX_CATALOG_BYTES {
        return Err(Error::invalid_input(
            "rdb_catalog",
            format!(
                "record size {} exceeds bound {MAX_CATALOG_BYTES}",
                frame.len()
            ),
        ));
    }
    Ok(frame)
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
            let parent_db_id = r.read_opt("parent_db_id", BinaryReader::read_u32_be)?;
            let branch_id = r
                .read_opt_str_u32(MAX_CATALOG_BYTES, "rdb_cat_str", Endian::Big)?
                .map(str::to_owned);
            let base_snapshot_seq = r.read_u64_be()?;
            let ext_len = r.read_len_u32(MAX_ITEMS, "extensions", Endian::Big)?;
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
            let col_len = r.read_len_u32(MAX_ITEMS, "columns", Endian::Big)?;
            let mut columns = Vec::with_capacity(col_len);
            for _ in 0..col_len {
                let cname = read_str(&mut r)?;
                let col_type = read_col_type(&mut r, 0)?;
                let flags = r.read_u8()?;
                if flags & !COL_FLAGS_VALID != 0 {
                    return Err(Error::corruption(format!(
                        "unknown column flag bits: {flags:#04x}"
                    )));
                }
                let default_sql = r
                    .read_opt_str_u32(MAX_CATALOG_BYTES, "rdb_cat_str", Endian::Big)?
                    .map(str::to_owned);
                columns.push(ColumnDef {
                    name: cname,
                    col_type,
                    nullable: (flags & COL_FLAG_NULLABLE) != 0,
                    is_serial: (flags & COL_FLAG_SERIAL) != 0,
                    is_identity: (flags & COL_FLAG_IDENTITY) != 0,
                    is_primary_key: (flags & COL_FLAG_PRIMARY_KEY) != 0,
                    is_unique: (flags & COL_FLAG_UNIQUE) != 0,
                    default_sql,
                });
            }
            let con_len = r.read_len_u32(MAX_ITEMS, "constraints", Endian::Big)?;
            let mut constraints = Vec::with_capacity(con_len);
            for _ in 0..con_len {
                constraints.push(read_constraint(&mut r)?);
            }
            let pk_len = r.read_len_u32(MAX_ITEMS, "pk_cols", Endian::Big)?;
            let mut primary_key_cols = Vec::with_capacity(pk_len);
            for _ in 0..pk_len {
                let idx = r.read_u32_be()? as usize;
                check_pk_col(idx, columns.len()).map_err(Error::corruption)?;
                primary_key_cols.push(idx);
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
            let unique = r.read_bool()?;
            let method = IndexMethod::from_u8(r.read_u8()?)
                .ok_or_else(|| Error::corruption("unknown index method"))?;
            let columns = read_str_vec(&mut r)?;
            let vector_op_class = r.read_opt("vector_op_class", |r| {
                VectorOpClass::from_u8(r.read_u8()?)
                    .ok_or_else(|| Error::corruption("unknown vector op class"))
            })?;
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
            let scram_verifier = r
                .read_opt_str_u32(MAX_CATALOG_BYTES, "rdb_cat_str", Endian::Big)?
                .map(str::to_owned);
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

#[cfg(test)]
mod tests {
    use super::{RdbColumnType::*, *};

    #[test]
    fn col_type_wire_tags() {
        let seal_body = |body: &[u8]| {
            let f = |w: &mut BinaryWriter| {
                w.write_bytes(body);
                Ok(())
            };
            seal_versioned_frame(RDB_CATALOG_MAGIC, RDB_CATALOG_VERSION, Endian::Big, 64, f)
                .unwrap()
        };
        let mut hdr = [0u8; 29];
        (hdr[0], hdr[24]) = (4, 1);
        let seal = |tag: &[u8]| seal_body(&[&hdr[..], tag, &[0u8; 26]].concat());
        let arr = |n| (0..n).fold(Int4, |t, _| Array(Box::new(t)));
        let cases: &[(RdbColumnType, &[u8])] = &[
            (Bool, &[1]),
            (Int2, &[2]),
            (Int4, &[3]),
            (Int8, &[4]),
            (Float4, &[5]),
            (Float8, &[6]),
            (Numeric, &[7]),
            (Text, &[8]),
            (Bytea, &[9]),
            (Jsonb, &[10]),
            (Uuid, &[11]),
            (Timestamp, &[12]),
            (Timestamptz, &[13]),
            (Vector(None), &[14, 0]),
            (Vector(Some(1)), &[14, 1, 0, 0, 0, 1]),
            (Vector(Some(128)), &[14, 1, 0, 0, 0, 128]),
            (Vector(Some(16_384)), &[14, 1, 0, 0, 64, 0]),
            (arr(4), &[15, 15, 15, 15, 3]),
        ];
        for (ty, tag) in cases {
            let f = seal(tag);
            let r = decode_catalog_record(&f).unwrap();
            assert!(matches!(&r, CatalogRecord::Table(t) if &t.columns[0].col_type == ty));
            assert_eq!(encode_catalog_record(&r).unwrap(), f);
        }
        let Ok(CatalogRecord::Table(mut t)) = decode_catalog_record(&seal(&[3])) else {
            unreachable!()
        };
        let bad_enc: Vec<_> = [
            arr(5),
            Vector(Some(0)),
            Vector(Some(16_385)),
            Vector(Some(65_537)),
            Array(Box::new(Vector(Some(0)))),
        ]
        .into_iter()
        .filter(|ty| {
            t.columns[0].col_type = ty.clone();
            !matches!(
                encode_catalog_record(&CatalogRecord::Table(t.clone())),
                Err(Error::InvalidArgument(_))
            )
        })
        .collect();
        let bad_dec: Vec<_> = [
            &[15, 15, 15, 15, 15, 3][..],
            &[0],
            &[16],
            &[255],
            &[14, 1, 0, 0, 0, 0],
            &[14, 1, 0, 0, 64, 1],
            &[14, 1, 0, 1, 0, 1],
            &[15, 14, 1, 0, 0, 0, 0],
        ]
        .into_iter()
        .filter(|b| !matches!(decode_catalog_record(&seal(b)), Err(Error::Corruption(_))))
        .collect();
        assert_eq!((bad_enc, bad_dec), (vec![], vec![]));
        let seal_flags = |flags| {
            let mut tail = [0u8; 26];
            tail[0] = flags;
            seal_body(&[&hdr[..], &[3], &tail].concat())
        };
        for flags in 0..=0x1f {
            let f = seal_flags(flags);
            let r = decode_catalog_record(&f).unwrap();
            assert_eq!(encode_catalog_record(&r).unwrap(), f);
        }
        let seal_unique = |u| {
            let mut body = [0u8; 40];
            (body[0], body[25]) = (5, u);
            seal_body(&body)
        };
        for u in [0, 1] {
            let f = seal_unique(u);
            let r = decode_catalog_record(&f).unwrap();
            assert_eq!(encode_catalog_record(&r).unwrap(), f);
        }
        let is_ok_or_wrong_err =
            |f: Vec<u8>| !matches!(decode_catalog_record(&f), Err(Error::Corruption(_)));
        let bad_flags: Vec<_> = [0x20, 0x21, 0x3f, 0xff]
            .into_iter()
            .filter(|&b| is_ok_or_wrong_err(seal_flags(b)))
            .collect();
        let bad_unique: Vec<_> = [2, 255]
            .into_iter()
            .filter(|&b| is_ok_or_wrong_err(seal_unique(b)))
            .collect();
        assert_eq!((bad_flags, bad_unique), (vec![], vec![]));
    }

    #[test]
    fn encode_enforces_reader_bounds() {
        let bad = |rec| {
            assert!(matches!(
                encode_catalog_record(&rec),
                Err(Error::InvalidArgument(_))
            ));
        };
        let rt = |rec: &CatalogRecord| {
            let bytes = encode_catalog_record(rec).unwrap();
            assert_eq!(decode_catalog_record(&bytes).unwrap(), *rec);
            bytes.len()
        };
        let col = ColumnDef {
            name: "c".into(),
            col_type: Int4,
            nullable: false,
            default_sql: None,
            is_serial: false,
            is_identity: false,
            is_primary_key: false,
            is_unique: false,
        };
        let mut t = TableMeta {
            table_oid: 1,
            db_id: 1,
            schema_name: String::new(),
            name: String::new(),
            owner: String::new(),
            columns: vec![col.clone(); MAX_ITEMS],
            constraints: Vec::new(),
            primary_key_cols: Vec::new(),
            schema_version: 0,
            created_at_ms: 0,
        };
        rt(&CatalogRecord::Table(t.clone()));
        t.columns.push(col);
        bad(CatalogRecord::Table(t.clone()));
        t.columns.truncate(1);
        t.primary_key_cols = vec![0];
        rt(&CatalogRecord::Table(t.clone()));
        t.primary_key_cols.clear();
        rt(&CatalogRecord::Table(t.clone()));
        t.primary_key_cols = vec![1];
        bad(CatalogRecord::Table(t.clone()));
        let seal_pk = |col_len: u8, pk_slot: u32| {
            let mut b = [0u8; 60];
            (b[0], b[24], b[29], b[39]) = (4, col_len, 3, 1);
            b[40..44].copy_from_slice(&pk_slot.to_be_bytes());
            let b = if col_len == 0 {
                [&b[..25], &b[32..]].concat()
            } else {
                b.to_vec()
            };
            seal_versioned_frame(
                RDB_CATALOG_MAGIC,
                RDB_CATALOG_VERSION,
                Endian::Big,
                64,
                |w| {
                    w.write_bytes(&b);
                    Ok(())
                },
            )
            .unwrap()
        };
        assert!(matches!(
            decode_catalog_record(&seal_pk(1, 0)),
            Ok(CatalogRecord::Table(ref m)) if m.primary_key_cols == [0]
        ));
        for (cols, slot) in [(1, 1), (1, u32::MAX), (0, 0)] {
            assert!(matches!(
                decode_catalog_record(&seal_pk(cols, slot)),
                Err(Error::Corruption(_))
            ));
        }
        t.columns.clear();
        t.primary_key_cols = vec![0];
        bad(CatalogRecord::Table(t.clone()));
        t.primary_key_cols.clear();
        t.constraints = vec![
            TableConstraint::Check {
                name: String::new(),
                expr_sql: String::new()
            };
            MAX_ITEMS + 1
        ];
        bad(CatalogRecord::Table(t.clone()));
        t.constraints.clear();
        t.primary_key_cols = vec![0; MAX_ITEMS + 1];
        bad(CatalogRecord::Table(t.clone()));
        #[cfg(target_pointer_width = "64")]
        {
            t.primary_key_cols = vec![usize::try_from(u32::MAX).unwrap() + 1];
            bad(CatalogRecord::Table(t));
        }
        let d = DatabaseMeta {
            db_id: 1,
            cluster_id: String::new(),
            name: String::new(),
            owner: String::new(),
            parent_db_id: None,
            branch_id: None,
            base_snapshot_seq: 0,
            extensions: vec![
                ExtensionMeta {
                    name: String::new(),
                    version: String::new(),
                    schema: String::new()
                };
                MAX_ITEMS + 1
            ],
            created_at_ms: 0,
        };
        bad(CatalogRecord::Database(d));
        let mut r = RoleMeta {
            role_oid: 1,
            cluster_id: String::new(),
            name: String::new(),
            can_login: false,
            is_superuser: false,
            scram_verifier: Some(String::new()),
            member_of: vec![String::new(); MAX_ITEMS],
            created_at_ms: 0,
        };
        rt(&CatalogRecord::Role(r.clone()));
        r.member_of.push(String::new());
        bad(CatalogRecord::Role(r.clone()));
        assert!(super::super::ops::build_role_item(&r).is_err());
        r.member_of.clear();
        let fit = MAX_CATALOG_BYTES - rt(&CatalogRecord::Role(r.clone()));
        r.scram_verifier = Some("a".repeat(fit));
        assert_eq!(rt(&CatalogRecord::Role(r.clone())), MAX_CATALOG_BYTES);
        r.scram_verifier = Some("a".repeat(fit + 1));
        bad(CatalogRecord::Role(r.clone()));
        assert!(super::super::ops::build_role_item(&r).is_err());
    }
}
