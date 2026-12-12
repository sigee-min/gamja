//! Binary codec for cursor-paginated partition split snapshot frames.

use crate::{engine::codec::decode_item_bytes_with_limit, keys};
use contracts::table::{
    Item, MAX_WIRE_FRAME_BYTES, TableId, TableKey, TableSchema, decode_table_schema,
    encode_item_into_with_limit, encode_table_schema,
};
use model::{Error, Result};

const SPLIT_SNAP_MAGIC: &[u8; 6] = &model::binary::Magic::TableSplitSnapshot.as_6();
pub(super) const MAX_SPLIT_SNAPSHOT_BYTES: usize = MAX_WIRE_FRAME_BYTES;
pub(super) const ROW_MODE_PINNED_SLAB_FLAG: u8 = 0x80;

pub(super) type RowKeyRange = (Vec<u8>, Option<Vec<u8>>);

/// Maps an arbitrary partition-key byte boundary `pk_bound` into the exact raw row-key boundary
/// `B` such that for every valid row key `R = prefix || pk_ord || b'/' || sk_ord`,
/// `R < B` iff `pk_ord < pk_bound` (and `R >= B` iff `pk_ord >= pk_bound`).
///
/// Encoded partition keys are prefix-free (`keys::decode_order_key`). If `pk_bound` has a valid
/// `pk_ord` as a strict prefix (`pk_bound = pk_ord || tail`, `!tail.is_empty()`), then
/// `pk_ord < pk_bound` even when `tail[0] <= b'/'`, while every valid `pk' > pk_ord` differs
/// before `pk_ord.len()`. Advancing the boundary to `prefix || pk_ord || (b'/' + 1)` includes
/// all sort-key rows of `pk_ord` on the `<` side and excludes them from the `>=` side.
fn row_pk_boundary(prefix: &[u8], pk_bound: &[u8]) -> Vec<u8> {
    let mut bound = Vec::with_capacity(prefix.len() + pk_bound.len() + 1);
    bound.extend_from_slice(prefix);
    if let Ok((_, rem)) = keys::decode_order_key(pk_bound)
        && !rem.is_empty()
    {
        let pk_len = pk_bound.len() - rem.len();
        bound.extend_from_slice(&pk_bound[..pk_len]);
        bound.push(b'/' + 1);
    } else {
        bound.extend_from_slice(pk_bound);
    }
    bound
}

pub(super) fn row_pk_bounds(
    table_id: TableId,
    start_pk: &[u8],
    end_pk: Option<&[u8]>,
) -> Result<RowKeyRange> {
    let prefix = keys::row_prefix(table_id)?;
    let start = row_pk_boundary(&prefix, start_pk);
    let end = match end_pk {
        Some(epk) => Some(row_pk_boundary(&prefix, epk)),
        None => keys::prefix_end(&prefix),
    };
    Ok((start, end))
}

pub(super) fn validate_split_range(start: &[u8], end: Option<&[u8]>) -> Result<()> {
    if end.is_some_and(|end| start >= end) {
        return Err(Error::InvalidArgument(
            "split range start_pk must be strictly less than end_pk".into(),
        ));
    }
    Ok(())
}

/// Returns the disjoint ordered KV subranges `[start_inclusive, end_exclusive)` of `table_id`'s
/// row keyspace that fall strictly outside `[keep_start_pk, keep_end_pk)`.
pub(super) fn split_purge_ranges(
    table_id: TableId,
    keep_start_pk: &[u8],
    keep_end_pk: Option<&[u8]>,
) -> Result<Vec<RowKeyRange>> {
    validate_split_range(keep_start_pk, keep_end_pk)?;
    let mut ranges = Vec::with_capacity(2);
    if !keep_start_pk.is_empty() {
        ranges.push(row_pk_bounds(table_id, &[], Some(keep_start_pk))?);
    }
    if let Some(end) = keep_end_pk {
        ranges.push(row_pk_bounds(table_id, end, None)?);
    }
    Ok(ranges)
}

pub(super) enum SplitSnapshotRow {
    InlineItem { key: TableKey, item: Item },
    PinnedSlabRaw { key: TableKey, raw: Vec<u8> },
}

pub(super) struct DecodedSplitSnapshot {
    pub(super) schema: TableSchema,
    pub(super) epoch: u64,
    pub(super) source_owner: u64,
    pub(super) digest: [u8; 32],
    pub(super) start_pk: Vec<u8>,
    pub(super) end_pk: Option<Vec<u8>>,
    pub(super) after_row_key: Option<Vec<u8>>,
    pub(super) is_final_page: bool,
    pub(super) rows: Vec<SplitSnapshotRow>,
}

pub(super) fn begin_split_snapshot(
    schema: &TableSchema,
    epoch: u64,
    start_pk: &[u8],
    end_pk: Option<&[u8]>,
    after_row_key: Option<&[u8]>,
) -> Result<(Vec<u8>, usize, usize)> {
    let schema_bytes = encode_table_schema(schema)?;
    let schema_len = u32::try_from(schema_bytes.len())
        .map_err(|_| Error::InvalidArgument("schema exceeds u32".into()))?;
    let start_len = u16::try_from(start_pk.len())
        .map_err(|_| Error::InvalidArgument("start_pk exceeds u16".into()))?;

    let mut out = Vec::with_capacity(64 + schema_bytes.len());
    out.extend_from_slice(SPLIT_SNAP_MAGIC);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&schema_len.to_be_bytes());
    out.extend_from_slice(&schema_bytes);
    out.extend_from_slice(&start_len.to_be_bytes());
    out.extend_from_slice(start_pk);
    match end_pk {
        None => out.push(0),
        Some(end) => {
            out.push(1);
            let end_len = u16::try_from(end.len())
                .map_err(|_| Error::InvalidArgument("end_pk exceeds u16".into()))?;
            out.extend_from_slice(&end_len.to_be_bytes());
            out.extend_from_slice(end);
        }
    }
    match after_row_key {
        None => out.push(0),
        Some(after) => {
            out.push(1);
            let after_len = u16::try_from(after.len())
                .map_err(|_| Error::InvalidArgument("after_row_key exceeds u16".into()))?;
            out.extend_from_slice(&after_len.to_be_bytes());
            out.extend_from_slice(after);
        }
    }
    let is_final_pos = out.len();
    out.push(0);
    let row_count_pos = out.len();
    out.extend_from_slice(&0u32.to_be_bytes());
    // The source owner follows the count. Zero denotes an unfenced warm page.
    out.extend_from_slice(&0u64.to_be_bytes());
    if out.len() > MAX_SPLIT_SNAPSHOT_BYTES {
        return Err(Error::ResourceExhausted(
            "split range snapshot header exceeds 8 MiB bound".into(),
        ));
    }
    Ok((out, is_final_pos, row_count_pos))
}

fn append_split_snapshot_key(out: &mut Vec<u8>, key: &TableKey, mode_flag: u8) -> Result<()> {
    let pk_ord = key.pk.encode_order_key()?;
    let pk_len =
        u16::try_from(pk_ord.len()).map_err(|_| Error::InvalidArgument("pk exceeds u16".into()))?;
    out.extend_from_slice(&pk_len.to_be_bytes());
    out.extend_from_slice(&pk_ord);
    match &key.sk {
        None => out.push(mode_flag),
        Some(sk) => {
            out.push(1 | mode_flag);
            let sk_ord = sk.encode_order_key()?;
            let sk_len = u16::try_from(sk_ord.len())
                .map_err(|_| Error::InvalidArgument("sk exceeds u16".into()))?;
            out.extend_from_slice(&sk_len.to_be_bytes());
            out.extend_from_slice(&sk_ord);
        }
    }
    Ok(())
}

pub(super) fn append_split_snapshot_row(
    out: &mut Vec<u8>,
    key: &TableKey,
    item: &Item,
    max_item_bytes: usize,
) -> Result<()> {
    append_split_snapshot_key(out, key, 0)?;
    let len_pos = out.len();
    out.extend_from_slice(&[0u8; 4]);
    let item_start = out.len();
    encode_item_into_with_limit(item, max_item_bytes, out)?;
    let item_len = u32::try_from(out.len() - item_start)
        .map_err(|_| Error::InvalidArgument("item exceeds u32".into()))?;
    out[len_pos..len_pos + 4].copy_from_slice(&item_len.to_be_bytes());
    Ok(())
}

pub(super) fn append_split_snapshot_raw_row(
    out: &mut Vec<u8>,
    key: &TableKey,
    raw: &[u8],
) -> Result<()> {
    append_split_snapshot_key(out, key, ROW_MODE_PINNED_SLAB_FLAG)?;
    let raw_len = u32::try_from(raw.len())
        .map_err(|_| Error::InvalidArgument("slab row descriptor exceeds u32".into()))?;
    out.extend_from_slice(&raw_len.to_be_bytes());
    out.extend_from_slice(raw);
    Ok(())
}

/// Validated routing information bound to the unread body of the same frame.
pub struct SplitSnapshotHeader<'a> {
    schema: TableSchema,
    epoch: u64,
    frame: &'a [u8],
    body: model::binary::ByteCursor<'a>,
}

impl<'a> SplitSnapshotHeader<'a> {
    pub fn read(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_SPLIT_SNAPSHOT_BYTES {
            return Err(Error::corruption("split snapshot exceeds 8 MiB limit"));
        }
        let body = bytes
            .strip_prefix(SPLIT_SNAP_MAGIC)
            .ok_or_else(|| Error::corruption("invalid split snapshot magic"))?;
        let mut body = model::binary::ByteCursor::new(body);
        let epoch = body.read_u64_be()?;
        let schema_len = body.read_u32_be()? as usize;
        let schema = decode_table_schema(body.read_slice(schema_len)?)?;
        Ok(Self {
            schema,
            epoch,
            frame: bytes,
            body,
        })
    }

    pub fn table_id(&self) -> TableId {
        self.schema.id
    }
}

pub(super) fn verified_split_key(
    schema: &TableSchema,
    key: &TableKey,
    item: &Item,
) -> Result<TableKey> {
    // Ordered keys normalize numbers (10 can decode as 1e1). Verify row
    // identity, then retain the exact item key required by projection.
    let item_key = TableKey::from_item(item, &schema.key_schema)?;
    if &item_key != key && keys::row_key(schema.id, &item_key)? != keys::row_key(schema.id, key)? {
        return Err(Error::corruption(
            "split snapshot row key mismatches item key",
        ));
    }
    Ok(item_key)
}

pub(super) fn decode_split_snapshot(
    header: SplitSnapshotHeader<'_>,
) -> Result<DecodedSplitSnapshot> {
    let SplitSnapshotHeader {
        schema,
        epoch,
        frame,
        body: mut cur,
    } = header;
    let start_len = cur.read_u16_be()? as usize;
    let start_pk = cur.read_slice(start_len)?.to_vec();
    let end_pk = match cur.read_u8()? {
        0 => None,
        1 => {
            let end_len = cur.read_u16_be()? as usize;
            Some(cur.read_slice(end_len)?.to_vec())
        }
        _ => return Err(Error::corruption("invalid split snapshot end flag")),
    };
    let after_row_key = match cur.read_u8()? {
        0 => None,
        1 => {
            let after_len = cur.read_u16_be()? as usize;
            Some(cur.read_slice(after_len)?.to_vec())
        }
        _ => {
            return Err(Error::corruption(
                "invalid split snapshot after_row_key flag",
            ));
        }
    };
    let is_final_page = match cur.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(Error::corruption("invalid split snapshot is_final flag")),
    };
    let row_count = cur.read_u32_be()? as usize;
    let source_owner = cur.read_u64_be()?;
    let mut rows = Vec::with_capacity(row_count.min(4096));
    for _ in 0..row_count {
        let pk_len = cur.read_u16_be()? as usize;
        let (pk, rem) = keys::decode_order_key(cur.read_slice(pk_len)?)?;
        if !rem.is_empty() {
            return Err(Error::corruption("trailing bytes in split row pk"));
        }
        let flag = cur.read_u8()?;
        let is_pinned_raw = (flag & ROW_MODE_PINNED_SLAB_FLAG) != 0;
        let sk = match flag & !ROW_MODE_PINNED_SLAB_FLAG {
            0 => None,
            1 => {
                let sk_len = cur.read_u16_be()? as usize;
                let (sk_val, rem) = keys::decode_order_key(cur.read_slice(sk_len)?)?;
                if !rem.is_empty() {
                    return Err(Error::corruption("trailing bytes in split row sk"));
                }
                Some(sk_val)
            }
            _ => return Err(Error::corruption("invalid split row sk flag")),
        };
        let payload_len = cur.read_u32_be()? as usize;
        let payload = cur.read_slice(payload_len)?;
        let key = TableKey { pk, sk };
        if is_pinned_raw {
            rows.push(SplitSnapshotRow::PinnedSlabRaw {
                key,
                raw: payload.to_vec(),
            });
        } else {
            let item = decode_item_bytes_with_limit(payload, schema.max_item_bytes())?;
            let item_key = verified_split_key(&schema, &key, &item)?;
            rows.push(SplitSnapshotRow::InlineItem {
                key: item_key,
                item,
            });
        }
    }
    cur.finish()?;
    Ok(DecodedSplitSnapshot {
        digest: *blake3::hash(frame).as_bytes(),
        source_owner,
        schema,
        epoch,
        start_pk,
        end_pk,
        after_row_key,
        is_final_page,
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::table::platform_specs::rdb_schemas_spec;

    #[test]
    fn revisioned_header_routes_and_resumes_at_the_body() -> Result<()> {
        let mut schema = rdb_schemas_spec().to_table_schema(TableId(1704), 1)?;
        schema.schema_version = 7;
        let (mut frame, final_pos, _) =
            begin_split_snapshot(&schema, 42, b"a", Some(b"z"), Some(b"k"))?;
        frame[final_pos] = 1;
        let header = SplitSnapshotHeader::read(&frame)?;
        assert_eq!(header.table_id(), schema.id);
        let decoded = decode_split_snapshot(header)?;
        assert_eq!(decoded.schema, schema);
        assert_eq!(decoded.epoch, 42);
        assert_eq!(decoded.start_pk, b"a");
        assert_eq!(decoded.end_pk.as_deref(), Some(b"z".as_slice()));
        assert_eq!(decoded.after_row_key.as_deref(), Some(b"k".as_slice()));
        assert!(decoded.is_final_page);
        assert!(decoded.rows.is_empty());
        Ok(())
    }

    #[test]
    fn split_header_and_body_fail_closed_at_frame_boundaries() -> Result<()> {
        let schema = rdb_schemas_spec().to_table_schema(TableId(1704), 1)?;
        let (mut frame, _, _) = begin_split_snapshot(&schema, 1, &[], None, None)?;
        let header_len = frame.len() - SplitSnapshotHeader::read(&frame)?.body.len();
        for end in 0..frame.len() {
            let header = SplitSnapshotHeader::read(&frame[..end]);
            if end < header_len {
                assert!(matches!(header, Err(Error::Corruption(_))), "prefix {end}");
            } else {
                assert!(
                    matches!(decode_split_snapshot(header?), Err(Error::Corruption(_))),
                    "prefix {end}"
                );
            }
        }
        let schema_start = header_len - encode_table_schema(&schema)?.len();
        for offset in [0, schema_start] {
            frame[offset] ^= 1;
            assert!(matches!(
                SplitSnapshotHeader::read(&frame),
                Err(Error::Corruption(_))
            ));
            frame[offset] ^= 1;
        }
        frame.resize(MAX_SPLIT_SNAPSHOT_BYTES, 0);
        let header = SplitSnapshotHeader::read(&frame)?;
        assert!(matches!(
            decode_split_snapshot(header),
            Err(Error::Corruption(_))
        ));
        frame.push(0);
        assert!(matches!(
            SplitSnapshotHeader::read(&frame),
            Err(Error::Corruption(_))
        ));
        frame.truncate(header_len);
        frame[schema_start - 4..schema_start].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            SplitSnapshotHeader::read(&frame),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
