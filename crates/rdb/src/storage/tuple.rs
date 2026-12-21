//! Compact schema-positional binary tuple codec (`GJRDT1`) with automatic `>= 4 KiB`
//! `SlabFabric` TOAST offloading (`ExtentPtr`), `ScopedSlabWrite` RAII rollback safety,
//! and a self-describing header TOAST table for O(1) schema-independent GC & DDL reclamation.

pub(crate) mod toast;
use contracts::{
    rdb::{RdbColumnType, RdbValue},
    slab::{ExtentPtr, MAX_CHUNK_BYTES, ScopedSlabWrite, SlabPort},
};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic, seal_versioned_frame},
};

/// 6-byte magic header prefixing every encoded RDB row tuple (`GJRDT1`).
pub const RDB_TUPLE_MAGIC: &[u8; 6] = &Magic::RdbTupleV1.as_6();
const RDB_TUPLE_VERSION: u16 = 1;

/// Threshold at which large columns (`TEXT`, `BYTEA`, `JSONB`, `vector`) automatically TOAST
/// into `SlabFabric` (`>= 4 KiB`).
pub const TOAST_THRESHOLD_BYTES: usize = 4096;

/// Maximum inline tuple bytes before rejecting corruption (`16 MiB`).
const MAX_TUPLE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum TOAST chunk pointers allowed in a single row tuple.
const MAX_ROW_TOAST_PTRS: usize = 4096;
/// Maximum element count allowed in a single encoded array field (inclusive).
const MAX_ARRAY_LEN: usize = 65_536;

const FIELD_INLINE: u8 = 0;
const FIELD_TOAST_MULTI: u8 = 1;

/// Encoded tuple paired with newly-allocated `SlabFabric` `ExtentPtr`s (for rollback cleanup).
#[derive(Clone, Debug)]
pub struct EncodedTuple {
    pub bytes: Vec<u8>,
    pub allocated_toast_ptrs: Vec<ExtentPtr>,
}

/// Encode positional row `values` according to `col_types` (`0` column-name strings per row),
/// automatically TOASTing any column `>= 4 KiB` into `slab` under a [`ScopedSlabWrite`] guard.
pub fn encode_tuple(
    schema_version: u64,
    col_types: &[RdbColumnType],
    values: &[RdbValue],
    slab: &dyn SlabPort,
) -> Result<EncodedTuple> {
    encode_row(schema_version, col_types, values, slab, None).map(|(e, _)| e)
}

pub(crate) fn encode_row(
    schema_version: u64,
    col_types: &[RdbColumnType],
    values: &[RdbValue],
    slab: &dyn SlabPort,
    context: Option<(
        std::sync::Arc<dyn contracts::storage::KvDurabilityPort>,
        &[u8],
    )>,
) -> Result<(EncodedTuple, Option<toast::Pending>)> {
    if col_types.len() != values.len() {
        return Err(Error::InvalidArgument(
            "tuple value count does not match table schema column count".into(),
        ));
    }
    let col_count = u16::try_from(values.len()).map_err(|_| {
        Error::InvalidArgument(
            format!(
                "tuple column count {} exceeds u16 maximum ({})",
                values.len(),
                u16::MAX
            )
            .into(),
        )
    })?;
    let mut guard = toast::Writer {
        local: ScopedSlabWrite::new(slab),
        pending: None,
        ptrs: Vec::new(),
        context,
        slab,
    };
    let mut fields_writer = BinaryWriter::with_capacity(64 + values.len() * 16);
    for (col_ty, val) in col_types.iter().zip(values.iter()) {
        if val.is_null() {
            continue;
        }
        write_typed_field(&mut fields_writer, col_ty, val, &mut guard)?;
    }
    let field_bytes = fields_writer.into_bytes();
    let toast_ptrs = &guard.ptrs;
    if toast_ptrs.len() > MAX_ROW_TOAST_PTRS {
        return Err(Error::InvalidArgument(
            "row exceeds maximum TOAST chunk pointer count".into(),
        ));
    }

    let bytes = seal_versioned_frame(
        RDB_TUPLE_MAGIC,
        if guard.incarnation().is_some() {
            toast::BOUND
        } else if !toast_ptrs.is_empty() && guard.context.is_some() {
            toast::EMBEDDED
        } else {
            RDB_TUPLE_VERSION
        },
        Endian::Big,
        32 + values.len().div_ceil(8) + field_bytes.len() + toast_ptrs.len() * 64,
        |w| {
            w.write_u64_be(schema_version);
            w.write_u16_be(col_count);
            if let Some(inc) = guard.incarnation() {
                inc.encode(w);
            }
            write_toast_table(w, toast_ptrs)?;
            // Positional NULL bitmap (1 bit per column, LSB-first).
            for chunk in values.chunks(8) {
                let byte = chunk.iter().enumerate().fold(0u8, |acc, (bit, val)| {
                    acc | (u8::from(val.is_null()) << bit)
                });
                w.write_u8(byte);
            }
            w.write_bytes(&field_bytes);
            Ok(())
        },
    )?;

    let allocated_toast_ptrs = guard.local.disarm_after_kv_commit();
    Ok((
        EncodedTuple {
            bytes,
            allocated_toast_ptrs,
        },
        guard.pending,
    ))
}

/// Decode a positional `GJRDT1` tuple, rehydrating any `SlabFabric` TOAST pointers via `slab`.
///
/// Trailing columns physically absent from `bytes` (`idx >= stored_cols`) are filled from
/// `missing_values` (`RdbValue::Null` when absent); physically present fields (including explicit
/// `NULL`s) are never replaced.
pub fn decode_tuple(
    bytes: &[u8],
    col_types: &[RdbColumnType],
    missing_values: &[RdbValue],
    slab: &dyn SlabPort,
) -> Result<Vec<RdbValue>> {
    let (mut r, version) = toast::open(bytes)?;
    let _schema_version = r.read_u64_be()?;
    let stored_cols = r.read_u16_be()? as usize;
    if stored_cols > col_types.len() {
        return Err(Error::corruption(
            "rdb tuple column count exceeds table schema",
        ));
    }
    toast::read(&mut r, version)?;
    let toast_table = read_toast_table(&mut r)?;
    let bitmap_len = stored_cols.div_ceil(8);
    let bitmap = r.read_slice(bitmap_len)?;
    let mut out = Vec::with_capacity(col_types.len());
    for (idx, col_ty) in col_types.iter().enumerate().take(stored_cols) {
        let is_null = (bitmap[idx / 8] & (1u8 << (idx % 8))) != 0;
        if is_null {
            out.push(RdbValue::Null);
        } else {
            out.push(read_typed_field(&mut r, col_ty, &toast_table, slab)?);
        }
    }
    // Support online ADD COLUMN by filling physically absent trailing columns from the
    // schema's once-evaluated immutable defaults (NULL when none).
    while out.len() < col_types.len() {
        let fill = missing_values
            .get(out.len())
            .cloned()
            .unwrap_or(RdbValue::Null);
        out.push(fill);
    }
    r.finish()?;
    Ok(out)
}

/// Recover the original ledger identities from either a live row or the
/// unwrapped history value. No inference from slab location or CAS counts.
pub fn collect_toast_acquisitions(
    bytes: &[u8],
) -> Result<Vec<contracts::slab::acquisition::AcquiredExtent>> {
    let refs = toast::references(bytes)?;
    if refs.incarnation.is_none() && !refs.ptrs.is_empty() {
        return Err(Error::conflict(
            "embedded TOAST has no replicated acquisition",
        ));
    }
    Ok(refs.bound().collect())
}

/// Extract all `SlabFabric` TOAST [`ExtentPtr`]s from an encoded `GJRDT1` tuple without
/// requiring table schema metadata or reading any slab payload (O(toast_count)).
pub fn collect_toast_ptrs_raw(bytes: &[u8]) -> Result<Vec<ExtentPtr>> {
    let (mut r, version) = toast::open(bytes)?;
    let _schema_version = r.read_u64_be()?;
    let _stored_cols = r.read_u16_be()?;
    toast::read(&mut r, version)?;
    read_toast_table(&mut r)
}

fn write_toast_table(w: &mut BinaryWriter, toast_ptrs: &[ExtentPtr]) -> Result<()> {
    w.write_u16_be(toast_ptrs.len() as u16);
    for ptr in toast_ptrs {
        let encoded = ptr.encode()?;
        w.write_bytes_u16(&encoded, 256, "rdb_toast_ptr", Endian::Big)?;
    }
    Ok(())
}

fn read_toast_table(r: &mut BinaryReader<'_>) -> Result<Vec<ExtentPtr>> {
    let toast_count = r.read_u16_be()? as usize;
    if toast_count > MAX_ROW_TOAST_PTRS {
        return Err(Error::corruption(
            "rdb tuple toast pointer count exceeds bound",
        ));
    }
    let mut ptrs = Vec::with_capacity(toast_count);
    for _ in 0..toast_count {
        let raw_ptr = r.read_bytes_u16(256, "rdb_toast_ptr", Endian::Big)?;
        ptrs.push(ExtentPtr::decode(raw_ptr)?);
    }
    Ok(ptrs)
}

fn write_maybe_toasted(
    w: &mut BinaryWriter,
    raw: &[u8],
    guard: &mut toast::Writer<'_>,
) -> Result<()> {
    if raw.len() < TOAST_THRESHOLD_BYTES {
        w.write_u8(FIELD_INLINE);
        return w.write_bytes_u32(raw, MAX_TUPLE_BYTES, "rdb_inline_col", Endian::Big);
    }
    let chunk_cap = MAX_CHUNK_BYTES as usize;
    let start_idx = guard.ptrs.len();
    let mut count = 0usize;
    for chunk in raw.chunks(chunk_cap) {
        guard.put(chunk)?;
        count += 1;
    }
    if start_idx + count > MAX_ROW_TOAST_PTRS {
        return Err(Error::InvalidArgument(
            "row exceeds maximum TOAST chunk pointer count".into(),
        ));
    }
    w.write_u8(FIELD_TOAST_MULTI);
    w.write_u32_be(raw.len() as u32);
    w.write_u16_be(start_idx as u16);
    w.write_u16_be(count as u16);
    Ok(())
}

fn read_maybe_toasted(
    r: &mut BinaryReader<'_>,
    toast_table: &[ExtentPtr],
    slab: &dyn SlabPort,
) -> Result<Vec<u8>> {
    match r.read_u8()? {
        FIELD_INLINE => {
            let bytes = r.read_bytes_u32(MAX_TUPLE_BYTES, "rdb_inline_col", Endian::Big)?;
            Ok(bytes.to_vec())
        }
        FIELD_TOAST_MULTI => {
            let total_len = r.read_u32_be()? as usize;
            if total_len > MAX_TUPLE_BYTES {
                return Err(Error::corruption("toasted column exceeds max tuple bound"));
            }
            let start = r.read_u16_be()? as usize;
            let count = r.read_u16_be()? as usize;
            if count == 0
                || start
                    .checked_add(count)
                    .is_none_or(|end| end > toast_table.len())
            {
                return Err(Error::corruption("invalid toast table slice bounds"));
            }
            let ptrs = &toast_table[start..start + count];
            let chunks = slab.get_batch(ptrs)?;
            let mut assembled = Vec::with_capacity(total_len);
            for chunk in chunks {
                assembled.extend_from_slice(&chunk);
            }
            if assembled.len() != total_len {
                return Err(Error::corruption(
                    "toasted column assembled length mismatch",
                ));
            }
            Ok(assembled)
        }
        _ => Err(Error::corruption("unknown rdb field storage tag")),
    }
}

fn check_vector_dim(
    expected: Option<u32>,
    actual: usize,
    err: impl FnOnce(String) -> Error,
) -> Result<u32> {
    let Ok(dim) = u32::try_from(actual) else {
        return Err(err(format!("vector dimension exceeds u32 bound: {actual}")));
    };
    if dim == 0 {
        return Err(err("vector must have at least 1 dimension".into()));
    }
    if let Some(exp) = expected
        && dim != exp
    {
        return Err(err(format!(
            "vector dimension mismatch: expected {exp}, got {dim}"
        )));
    }
    Ok(dim)
}

fn write_typed_field(
    w: &mut BinaryWriter,
    ty: &RdbColumnType,
    val: &RdbValue,
    guard: &mut toast::Writer<'_>,
) -> Result<()> {
    match (ty, val) {
        (RdbColumnType::Bool, RdbValue::Bool(b)) => w.write_u8(u8::from(*b)),
        (RdbColumnType::Int2, RdbValue::Int2(v)) => w.write_bytes(&v.to_be_bytes()),
        (RdbColumnType::Int4, RdbValue::Int4(v)) => w.write_bytes(&v.to_be_bytes()),
        (RdbColumnType::Int8, RdbValue::Int8(v)) => w.write_bytes(&v.to_be_bytes()),
        (RdbColumnType::Float4, RdbValue::Float4(v)) => w.write_bytes(&v.to_bits().to_be_bytes()),
        (RdbColumnType::Float8, RdbValue::Float8(v)) => w.write_bytes(&v.to_bits().to_be_bytes()),
        (RdbColumnType::Numeric, RdbValue::Numeric(s))
        | (RdbColumnType::Text, RdbValue::Text(s))
        | (RdbColumnType::Jsonb, RdbValue::Jsonb(s)) => {
            write_maybe_toasted(w, s.as_bytes(), guard)?;
        }
        (RdbColumnType::Bytea, RdbValue::Bytea(b)) => {
            write_maybe_toasted(w, b, guard)?;
        }
        (RdbColumnType::Uuid, RdbValue::Uuid(u)) => w.write_bytes(u),
        (RdbColumnType::Timestamp, RdbValue::Timestamp(us))
        | (RdbColumnType::Timestamptz, RdbValue::Timestamptz(us)) => {
            w.write_bytes(&us.to_be_bytes());
        }
        (RdbColumnType::Vector(expected), RdbValue::Vector(vec)) => {
            let dim = check_vector_dim(*expected, vec.len(), |m| Error::InvalidArgument(m.into()))?;
            let byte_len = (dim as usize)
                .checked_mul(4)
                .and_then(|n| n.checked_add(4))
                .ok_or_else(|| Error::InvalidArgument("vector byte length overflow".into()))?;
            let mut raw = Vec::with_capacity(byte_len);
            raw.extend_from_slice(&dim.to_be_bytes());
            for &x in vec {
                if !x.is_finite() {
                    return Err(Error::InvalidArgument(
                        "vector components must be finite".into(),
                    ));
                }
                raw.extend_from_slice(&x.to_bits().to_be_bytes());
            }
            write_maybe_toasted(w, &raw, guard)?;
        }
        (RdbColumnType::Array(inner), RdbValue::Array(elems)) => {
            let len = u32::try_from(elems.len())
                .ok()
                .filter(|&n| n as usize <= MAX_ARRAY_LEN)
                .ok_or_else(|| {
                    Error::InvalidArgument("array field exceeds element bound".into())
                })?;
            w.write_u32_be(len);
            for elem in elems {
                if elem.is_null() {
                    w.write_u8(0);
                } else {
                    w.write_u8(1);
                    write_typed_field(w, inner, elem, guard)?;
                }
            }
        }
        _ => {
            return Err(Error::InvalidArgument(
                format!("tuple value {val:?} does not match column type {ty:?}").into(),
            ));
        }
    }
    Ok(())
}

fn read_typed_field(
    r: &mut BinaryReader<'_>,
    ty: &RdbColumnType,
    toast_table: &[ExtentPtr],
    slab: &dyn SlabPort,
) -> Result<RdbValue> {
    match ty {
        RdbColumnType::Bool => match r.read_u8()? {
            0 => Ok(RdbValue::Bool(false)),
            1 => Ok(RdbValue::Bool(true)),
            _ => Err(Error::corruption("invalid bool tag")),
        },
        RdbColumnType::Int2 => Ok(RdbValue::Int2(i16::from_be_bytes(r.read_bytes::<2>()?))),
        RdbColumnType::Int4 => Ok(RdbValue::Int4(i32::from_be_bytes(r.read_bytes::<4>()?))),
        RdbColumnType::Int8 => Ok(RdbValue::Int8(i64::from_be_bytes(r.read_bytes::<8>()?))),
        RdbColumnType::Float4 => Ok(RdbValue::Float4(f32::from_bits(r.read_u32_be()?))),
        RdbColumnType::Float8 => Ok(RdbValue::Float8(f64::from_bits(r.read_u64_be()?))),
        RdbColumnType::Numeric => {
            let raw = read_maybe_toasted(r, toast_table, slab)?;
            let s = String::from_utf8(raw)
                .map_err(|_| Error::corruption("invalid UTF-8 in numeric field"))?;
            Ok(RdbValue::Numeric(s))
        }
        RdbColumnType::Text => {
            let raw = read_maybe_toasted(r, toast_table, slab)?;
            let s = String::from_utf8(raw)
                .map_err(|_| Error::corruption("invalid UTF-8 in text field"))?;
            Ok(RdbValue::Text(s))
        }
        RdbColumnType::Jsonb => {
            let raw = read_maybe_toasted(r, toast_table, slab)?;
            let s = String::from_utf8(raw)
                .map_err(|_| Error::corruption("invalid UTF-8 in jsonb field"))?;
            Ok(RdbValue::Jsonb(s))
        }
        RdbColumnType::Bytea => Ok(RdbValue::Bytea(read_maybe_toasted(r, toast_table, slab)?)),
        RdbColumnType::Uuid => Ok(RdbValue::Uuid(r.read_bytes::<16>()?)),
        RdbColumnType::Timestamp => Ok(RdbValue::Timestamp(i64::from_be_bytes(
            r.read_bytes::<8>()?,
        ))),
        RdbColumnType::Timestamptz => Ok(RdbValue::Timestamptz(i64::from_be_bytes(
            r.read_bytes::<8>()?,
        ))),
        RdbColumnType::Vector(expected) => {
            let raw = read_maybe_toasted(r, toast_table, slab)?;
            if raw.len() < 4 {
                return Err(Error::corruption("truncated vector field"));
            }
            let dim = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
            if dim
                .checked_mul(4)
                .and_then(|n| n.checked_add(4))
                .is_none_or(|n| n != raw.len())
            {
                return Err(Error::corruption("vector field byte length mismatch"));
            }
            check_vector_dim(*expected, dim, Error::corruption)?;
            let mut vec = Vec::with_capacity(dim);
            for chunk in raw[4..].as_chunks::<4>().0 {
                let x = f32::from_bits(u32::from_be_bytes(*chunk));
                if !x.is_finite() {
                    return Err(Error::corruption("vector components must be finite"));
                }
                vec.push(x);
            }
            Ok(RdbValue::Vector(vec))
        }
        RdbColumnType::Array(inner) => {
            let len = r.read_u32_be()? as usize;
            if len > MAX_ARRAY_LEN {
                return Err(Error::corruption("array field exceeds element bound"));
            }
            let mut elems = Vec::with_capacity(len);
            for _ in 0..len {
                match r.read_u8()? {
                    0 => elems.push(RdbValue::Null),
                    1 => elems.push(read_typed_field(r, inner, toast_table, slab)?),
                    _ => return Err(Error::corruption("invalid array null tag")),
                }
            }
            Ok(RdbValue::Array(elems))
        }
    }
}
