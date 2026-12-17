use super::{MetadataStore, format::*};
use ::model::*;
use std::ops::Bound;

impl MetadataStore {
    /// Snapshot enumeration for an externally exclusive maintenance session.
    pub fn scan_roots(
        &self,
        after: Option<(DatasetId, String)>,
        limit: usize,
    ) -> Result<Vec<CommittedObject>> {
        if limit == 0 || limit > 128 {
            return Err(Error::InvalidArgument(
                "root batch must contain 1..=128 entries".into(),
            ));
        }
        let cursor = after
            .as_ref()
            .map(|(dataset, key)| object_key(*dataset, key))
            .transpose()?;
        let lower = cursor.as_deref().map_or(Bound::Unbounded, Bound::Excluded);
        let tx = self.database.begin_read()?;
        let table = tx.open_table(OBJECTS)?;
        let mut result = Vec::with_capacity(limit);
        for row in table.range::<&[u8]>((lower, Bound::Unbounded))?.take(limit) {
            let (k, v) = row?;
            let key = k.value();
            if key.len() < 9 || key.len() > 4104 {
                return Err(Error::corruption("invalid namespace key"));
            }
            let mut cursor = binary::ByteCursor::new(key);
            let dataset = DatasetId(cursor.read_u64_be()?);
            let name = std::str::from_utf8(cursor.remaining())
                .map_err(|_| Error::corruption("invalid namespace key encoding"))?;
            result.push(decode_object(v.value(), dataset, name)?);
        }
        Ok(result)
    }
}

/// Stream current namespace receipts from a caller's fixed root without opening another snapshot.
/// Operation and publication history intentionally does not keep historical bodies alive.
pub fn visit_snapshot_receipts(
    transaction: &volume::kv::ReadTransaction,
    emit: &mut dyn FnMut(PreparedReceipt) -> Result<()>,
) -> Result<()> {
    let system = transaction.open_table(SYSTEM)?;
    if system.get("schema_version")?.map(|value| value.value()) != Some(SCHEMA_VERSION) {
        return Err(Error::corruption("unsupported metadata snapshot schema"));
    }
    if system
        .get("object_publication_version")?
        .map(|value| value.value())
        != Some(1)
    {
        return Err(Error::corruption(
            "unsupported metadata publication feature",
        ));
    }
    let table = transaction.open_table(OBJECTS)?;
    let mut count = 0u64;
    for row in table.iter()? {
        let (key, value) = row?;
        let key = key.value();
        if !is_valid_object_key_len(key.len().saturating_sub(size_of::<u64>())) {
            return Err(Error::corruption("invalid namespace root key"));
        }
        let mut cursor = binary::ByteCursor::new(key);
        let dataset = DatasetId(cursor.read_u64_be()?);
        let name = std::str::from_utf8(cursor.remaining())
            .map_err(|_| Error::corruption("invalid namespace root encoding"))?;
        let object = decode_object(value.value(), dataset, name)?;
        count = count
            .checked_add(1)
            .ok_or_else(|| Error::corruption("namespace root row count overflow"))?;
        emit(object.receipt)?;
    }
    if count != table.len()? {
        return Err(Error::corruption("namespace root row count mismatch"));
    }
    Ok(())
}

/// Visit all distinct [`DatasetId`]s that have live object rows in `OBJECTS`
/// using O(datasets) B-tree seek jumps without truncation.
pub fn visit_snapshot_datasets(
    transaction: &volume::kv::ReadTransaction,
    mut visit: impl FnMut(DatasetId) -> Result<()>,
) -> Result<()> {
    let table = match transaction.open_table(OBJECTS) {
        Ok(table) => table,
        Err(Error::NotFound) => return Ok(()),
        Err(err) => return Err(err),
    };
    let mut next_start: Option<[u8; 8]> = None;
    loop {
        let lower = match next_start.as_ref() {
            Some(buf) => Bound::Included(buf.as_slice()),
            None => Bound::Unbounded,
        };
        let mut iter = table.range::<&[u8]>((lower, Bound::Unbounded))?;
        let Some(row) = iter.next() else {
            break;
        };
        let (key_guard, _) = row?;
        let key = key_guard.value();
        if key.len() < 8 {
            return Err(Error::corruption("invalid namespace dataset key"));
        }
        let id = binary::read_u64_be(&key[..8])?;
        visit(DatasetId(id))?;
        match id.checked_add(1) {
            Some(next) => next_start = Some(next.to_be_bytes()),
            None => break,
        }
    }
    Ok(())
}
