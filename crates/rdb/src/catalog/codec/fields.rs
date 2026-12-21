//! Leaf binary codecs for scalar, vector, column type, and table constraint fields.

use super::super::types::TableConstraint;
use super::{MAX_CATALOG_BYTES, MAX_ITEMS};
use contracts::{rdb::RdbColumnType, table::MAX_VECTOR_DIMENSION};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian},
};

pub(super) fn write_str(w: &mut BinaryWriter, s: &str) -> Result<()> {
    w.write_str_u32(s, MAX_CATALOG_BYTES, "rdb_cat_str", Endian::Big)
}

pub(super) fn read_str(r: &mut BinaryReader<'_>) -> Result<String> {
    r.read_str_u32(MAX_CATALOG_BYTES, "rdb_cat_str", Endian::Big)
        .map(str::to_owned)
}

pub(super) fn write_opt_str(w: &mut BinaryWriter, s: Option<&str>) -> Result<()> {
    w.write_opt_str_u32(s, MAX_CATALOG_BYTES, "rdb_cat_str", Endian::Big)
}

pub(super) fn read_opt_str(r: &mut BinaryReader<'_>) -> Result<Option<String>> {
    r.read_opt_str_u32(MAX_CATALOG_BYTES, "rdb_cat_str", Endian::Big)
        .map(|s| s.map(str::to_owned))
}

pub(super) fn write_opt_u32(w: &mut BinaryWriter, v: Option<u32>) -> Result<()> {
    w.write_opt(v, |w, n| {
        w.write_u32_be(n);
        Ok(())
    })
}

pub(super) fn write_list<T>(
    w: &mut BinaryWriter,
    items: &[T],
    label: &'static str,
    mut f: impl FnMut(&mut BinaryWriter, &T) -> Result<()>,
) -> Result<()> {
    w.write_len_u32(items.len(), MAX_ITEMS, label, Endian::Big)?;
    for item in items {
        f(w, item)?;
    }
    Ok(())
}

pub(super) fn read_list<T>(
    r: &mut BinaryReader<'_>,
    label: &'static str,
    mut f: impl FnMut(&mut BinaryReader<'_>) -> Result<T>,
) -> Result<Vec<T>> {
    let len = r.read_len_u32(MAX_ITEMS, label, Endian::Big)?;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push(f(r)?);
    }
    Ok(out)
}

pub(super) fn write_str_vec(w: &mut BinaryWriter, items: &[String]) -> Result<()> {
    write_list(w, items, "rdb_cat_str_list", |w, s| write_str(w, s))
}

pub(super) fn read_str_vec(r: &mut BinaryReader<'_>) -> Result<Vec<String>> {
    read_list(r, "rdb_cat_str_list", read_str)
}

macro_rules! scalar_col_type_tags {
    ($($variant:ident => $tag:literal),* $(,)?) => {
        pub(super) fn write_col_type(
            w: &mut BinaryWriter,
            ty: &RdbColumnType,
            depth: u8,
        ) -> Result<()> {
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
                    write_opt_u32(w, dim)?;
                }
                RdbColumnType::Array(inner) => {
                    w.write_u8(15);
                    write_col_type(w, inner, depth + 1)?;
                }
            }
            Ok(())
        }

        pub(super) fn read_col_type(r: &mut BinaryReader<'_>, depth: u8) -> Result<RdbColumnType> {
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

pub(super) fn write_constraint(w: &mut BinaryWriter, c: &TableConstraint) -> Result<()> {
    let (tag, name) = match c {
        TableConstraint::PrimaryKey { name, .. } => (1, name),
        TableConstraint::Unique { name, .. } => (2, name),
        TableConstraint::Check { name, .. } => (3, name),
        TableConstraint::ForeignKey { name, .. } => (4, name),
    };
    w.write_u8(tag);
    write_str(w, name)?;
    match c {
        TableConstraint::PrimaryKey { columns, .. } | TableConstraint::Unique { columns, .. } => {
            write_str_vec(w, columns)
        }
        TableConstraint::Check { expr_sql, .. } => write_str(w, expr_sql),
        TableConstraint::ForeignKey {
            columns,
            ref_schema,
            ref_table,
            ref_columns,
            ..
        } => {
            write_str_vec(w, columns)?;
            write_str(w, ref_schema)?;
            write_str(w, ref_table)?;
            write_str_vec(w, ref_columns)
        }
    }
}

pub(super) fn read_constraint(r: &mut BinaryReader<'_>) -> Result<TableConstraint> {
    let tag = r.read_u8()?;
    if !(1..=4).contains(&tag) {
        return Err(Error::corruption("unknown table constraint tag"));
    }
    let name = read_str(r)?;
    Ok(match tag {
        1 => TableConstraint::PrimaryKey {
            name,
            columns: read_str_vec(r)?,
        },
        2 => TableConstraint::Unique {
            name,
            columns: read_str_vec(r)?,
        },
        3 => TableConstraint::Check {
            name,
            expr_sql: read_str(r)?,
        },
        _ => TableConstraint::ForeignKey {
            name,
            columns: read_str_vec(r)?,
            ref_schema: read_str(r)?,
            ref_table: read_str(r)?,
            ref_columns: read_str_vec(r)?,
        },
    })
}

fn check_vector_dim(dim: u32) -> std::result::Result<u32, String> {
    if (1..=u32::from(MAX_VECTOR_DIMENSION)).contains(&dim) {
        return Ok(dim);
    }
    Err(format!(
        "vector dimension {dim} out of range 1..={MAX_VECTOR_DIMENSION}"
    ))
}
