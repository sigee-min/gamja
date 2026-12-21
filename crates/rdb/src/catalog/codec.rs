//! BLAKE3-sealed binary codec (`GJRDC1`) for `_gamja.rdb.*` catalog records.

mod fields;

use super::types::{
    ClusterMeta, ColumnDef, DatabaseMeta, ExtensionMeta, IndexMeta, IndexMethod, RoleMeta,
    SchemaMeta, SnapshotMeta, TableMeta, VectorOpClass,
};
use fields::{
    read_col_type, read_constraint, read_list, read_opt_str, read_str, read_str_vec,
    write_col_type, write_constraint, write_list, write_opt_str, write_opt_u32, write_str,
    write_str_vec,
};
use model::{
    Error, Result,
    binary::{BinaryReader, Endian, Magic, open_sealed_frame, seal_versioned_frame},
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
                    write_opt_u32(w, d.parent_db_id)?;
                    write_opt_str(w, d.branch_id.as_deref())?;
                    w.write_u64_be(d.base_snapshot_seq);
                    write_list(w, &d.extensions, "extensions", |w, ext| {
                        write_str(w, &ext.name)?;
                        write_str(w, &ext.version)?;
                        write_str(w, &ext.schema)
                    })?;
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
                    write_list(w, &t.columns, "columns", |w, col| {
                        write_str(w, &col.name)?;
                        write_col_type(w, &col.col_type, 0)?;
                        let flags = (u8::from(col.nullable) * COL_FLAG_NULLABLE)
                            | (u8::from(col.is_serial) * COL_FLAG_SERIAL)
                            | (u8::from(col.is_identity) * COL_FLAG_IDENTITY)
                            | (u8::from(col.is_primary_key) * COL_FLAG_PRIMARY_KEY)
                            | (u8::from(col.is_unique) * COL_FLAG_UNIQUE);
                        w.write_u8(flags);
                        write_opt_str(w, col.default_sql.as_deref())
                    })?;
                    write_list(w, &t.constraints, "constraints", write_constraint)?;
                    write_list(w, &t.primary_key_cols, "pk_cols", |w, &idx| {
                        w.write_u32_be(
                            check_pk_col(idx, t.columns.len())
                                .map_err(|msg| Error::invalid_input("pk_cols", msg))?,
                        );
                        Ok(())
                    })?;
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
        2 => CatalogRecord::Database(DatabaseMeta {
            db_id: r.read_u32_be()?,
            cluster_id: read_str(&mut r)?,
            name: read_str(&mut r)?,
            owner: read_str(&mut r)?,
            parent_db_id: r.read_opt("parent_db_id", BinaryReader::read_u32_be)?,
            branch_id: read_opt_str(&mut r)?,
            base_snapshot_seq: r.read_u64_be()?,
            extensions: read_list(&mut r, "extensions", |r| {
                Ok(ExtensionMeta {
                    name: read_str(r)?,
                    version: read_str(r)?,
                    schema: read_str(r)?,
                })
            })?,
            created_at_ms: r.read_u64_be()?,
        }),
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
            let columns = read_list(&mut r, "columns", |r| {
                let cname = read_str(r)?;
                let col_type = read_col_type(r, 0)?;
                let flags = r.read_u8()?;
                if flags & !COL_FLAGS_VALID != 0 {
                    return Err(Error::corruption(format!(
                        "unknown column flag bits: {flags:#04x}"
                    )));
                }
                Ok(ColumnDef {
                    name: cname,
                    col_type,
                    nullable: (flags & COL_FLAG_NULLABLE) != 0,
                    is_serial: (flags & COL_FLAG_SERIAL) != 0,
                    is_identity: (flags & COL_FLAG_IDENTITY) != 0,
                    is_primary_key: (flags & COL_FLAG_PRIMARY_KEY) != 0,
                    is_unique: (flags & COL_FLAG_UNIQUE) != 0,
                    default_sql: read_opt_str(r)?,
                })
            })?;
            let constraints = read_list(&mut r, "constraints", read_constraint)?;
            let primary_key_cols = read_list(&mut r, "pk_cols", |r| {
                let idx = r.read_u32_be()? as usize;
                check_pk_col(idx, columns.len()).map_err(Error::corruption)?;
                Ok(idx)
            })?;
            CatalogRecord::Table(TableMeta {
                table_oid,
                db_id,
                schema_name,
                name,
                owner,
                columns,
                constraints,
                primary_key_cols,
                schema_version: r.read_u64_be()?,
                created_at_ms: r.read_u64_be()?,
            })
        }
        5 => CatalogRecord::Index(IndexMeta {
            index_oid: r.read_u32_be()?,
            db_id: r.read_u32_be()?,
            schema_name: read_str(&mut r)?,
            table_oid: r.read_u32_be()?,
            table_name: read_str(&mut r)?,
            name: read_str(&mut r)?,
            unique: r.read_bool()?,
            method: IndexMethod::from_u8(r.read_u8()?)
                .ok_or_else(|| Error::corruption("unknown index method"))?,
            columns: read_str_vec(&mut r)?,
            vector_op_class: r.read_opt("vector_op_class", |r| {
                VectorOpClass::from_u8(r.read_u8()?)
                    .ok_or_else(|| Error::corruption("unknown vector op class"))
            })?,
            created_at_ms: r.read_u64_be()?,
        }),
        6 => {
            let role_oid = r.read_u32_be()?;
            let cluster_id = read_str(&mut r)?;
            let name = read_str(&mut r)?;
            let flags = r.read_u8()?;
            CatalogRecord::Role(RoleMeta {
                role_oid,
                cluster_id,
                name,
                can_login: (flags & 1) != 0,
                is_superuser: (flags & 2) != 0,
                scram_verifier: read_opt_str(&mut r)?,
                member_of: read_str_vec(&mut r)?,
                created_at_ms: r.read_u64_be()?,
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
    use super::super::types::TableConstraint;
    use super::*;
    use contracts::rdb::RdbColumnType::{self, *};
    use model::binary::BinaryWriter;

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
