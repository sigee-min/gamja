//! Bounded `volume::Store` range-scan utilities and SPFresh posting-list / directory I/O helpers.

use crate::{
    engine::{
        codec::{
            VecIndexManifest, decode_raw_or_slab, encode_raw_or_slab_owned_tx,
            release_slab_blob_tx, stored_raw_or_slab_bytes,
        },
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::{slab::SlabPort, table::TableId};
use model::Result;
use std::ops::ControlFlow;
use vector::spfresh::{
    CentroidDirectory, NlistTarget, PostingList, PostingListId, codec::DIRECTORY_FORMAT_STAMP,
};
use volume::{PageCursorIter, Snapshot, Transaction, tree::MAX_SCAN};

/// Parameters for a bounded `volume::Snapshot` range scan over `[start_inclusive, end_exclusive)`.
pub struct SnapshotRangeScan<'a> {
    pub prefix: Option<&'a [u8]>,
    pub start_inclusive: &'a [u8],
    pub end_exclusive: Option<&'a [u8]>,
    pub after_exclusive: Option<&'a [u8]>,
    pub forward: bool,
    pub page_limit: usize,
}

/// Scans keys in `[start_inclusive, end_exclusive)` (forward or reverse) across `volume::Snapshot`
/// pages bounded by `volume::tree::MAX_SCAN` (`128`), invoking `visit(key, value) -> Ok(true_to_continue)`.
pub fn scan_snapshot_range(
    snap: &Snapshot,
    start_inclusive: &[u8],
    end_exclusive: Option<&[u8]>,
    after_exclusive: Option<&[u8]>,
    forward: bool,
    visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
) -> Result<()> {
    let _ = scan_snapshot_range_limited(
        snap,
        SnapshotRangeScan {
            prefix: None,
            start_inclusive,
            end_exclusive,
            after_exclusive,
            forward,
            page_limit: MAX_SCAN,
        },
        visit,
    )?;
    Ok(())
}

/// Scans keys in `[opts.start_inclusive, opts.end_exclusive)` (forward or reverse) across
/// `volume::Snapshot` pages bounded by `opts.page_limit.clamp(1, MAX_SCAN)`, invoking
/// `visit(key, value) -> Ok(true_to_continue)`.
///
/// When `opts.forward` is true and `opts.prefix` is `Some(pfx)`, uses
/// `snap.scan_prefix_until(pfx, cursor, opts.end_exclusive, limit)` so storage stops at the
/// prefix or exclusive segment end before materializing values.
/// Returns the total number of raw snapshot entries fetched across all storage calls.
pub fn scan_snapshot_range_limited(
    snap: &Snapshot,
    opts: SnapshotRangeScan<'_>,
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
) -> Result<usize> {
    let SnapshotRangeScan {
        prefix,
        start_inclusive,
        end_exclusive,
        after_exclusive,
        forward,
        page_limit,
    } = opts;
    if forward && prefix.is_some_and(|pfx| !snap.may_contain_prefix(pfx)) {
        return Ok(0);
    }
    if let Some(end) = end_exclusive {
        if start_inclusive >= end {
            return Ok(0);
        }
        if forward && after_exclusive.is_some_and(|a| a >= end) {
            return Ok(0);
        }
    }
    if !forward && after_exclusive.is_some_and(|b| b <= start_inclusive) {
        return Ok(0);
    }

    let limit = page_limit.clamp(1, MAX_SCAN);
    let mut fetched_entries = 0usize;
    let mut cursor_buf = Vec::new();
    let mut has_cursor = true;
    if forward {
        match after_exclusive {
            Some(a) if a >= start_inclusive => cursor_buf.extend_from_slice(a),
            _ => {
                if let Some(cont) = snap.get_with(start_inclusive, |val| {
                    fetched_entries += 1;
                    visit(start_inclusive, val)
                })? && !cont
                {
                    return Ok(fetched_entries);
                }
                cursor_buf.extend_from_slice(start_inclusive);
            }
        }
    } else {
        match after_exclusive {
            Some(b) => cursor_buf.extend_from_slice(b),
            None => match end_exclusive {
                Some(end) => cursor_buf.extend_from_slice(end),
                None => has_cursor = false,
            },
        }
    }

    loop {
        let cursor = has_cursor.then_some(cursor_buf.as_slice());
        let page = if forward {
            if let Some(pfx) = prefix {
                snap.scan_prefix_until(pfx, cursor, end_exclusive, limit)?
            } else {
                snap.scan(cursor, limit)?
            }
        } else {
            snap.scan_reverse(cursor, limit)?
        };
        if page.entries.is_empty() {
            break;
        }
        fetched_entries += page.entries.len();
        let mut stop = false;
        for (k, v) in &page.entries {
            if forward {
                if let Some(end) = end_exclusive
                    && k.as_slice() >= end
                {
                    stop = true;
                    break;
                }
            } else {
                if k.as_slice() < start_inclusive {
                    stop = true;
                    break;
                }
                if let Some(end) = end_exclusive
                    && k.as_slice() >= end
                {
                    continue;
                }
            }
            if !visit(k, v)? {
                stop = true;
                break;
            }
        }
        if stop {
            break;
        }
        match page.next_cursor.as_deref() {
            Some(next) => {
                cursor_buf.clear();
                cursor_buf.extend_from_slice(next);
                has_cursor = true;
            }
            None => break,
        }
    }
    Ok(fetched_entries)
}

/// Scans all `(key, value)` pairs strictly matching `prefix` in a `volume::Snapshot`.
pub fn scan_snapshot_prefix(
    snap: &Snapshot,
    prefix: &[u8],
    after_exclusive: Option<&[u8]>,
    forward: bool,
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
) -> Result<()> {
    if forward {
        if after_exclusive.is_some_and(|a| a >= prefix && !a.starts_with(prefix))
            || !snap.may_contain_prefix(prefix)
        {
            return Ok(());
        }
        if let Some(initial_after) = after_exclusive {
            let _ = PageCursorIter::from_fetcher(
                prefix,
                MAX_SCAN,
                |after: Option<&[u8]>, limit: usize| {
                    snap.scan_prefix(prefix, after.or(Some(initial_after)), limit)
                },
            )
            .visit_until(|k, v| {
                if visit(k, v)? {
                    Ok(ControlFlow::Continue(()))
                } else {
                    Ok(ControlFlow::Break(()))
                }
            })?;
        } else {
            let _ = snap
                .scan_prefix_iter(prefix, MAX_SCAN)
                .visit_until(|k, v| {
                    if visit(k, v)? {
                        Ok(ControlFlow::Continue(()))
                    } else {
                        Ok(ControlFlow::Break(()))
                    }
                })?;
        }
        return Ok(());
    }

    let end = keys::prefix_end(prefix);
    scan_snapshot_range(
        snap,
        prefix,
        end.as_deref(),
        after_exclusive,
        forward,
        visit,
    )
}

/// Scans all `(key, value)` pairs strictly matching `prefix` inside an active `volume::Transaction`.
pub fn scan_tx_prefix(
    tx: &mut Transaction<'_>,
    prefix: &[u8],
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
) -> Result<()> {
    let end = keys::prefix_end(prefix);
    if let Some(val) = tx.get(prefix)?
        && !visit(prefix, &val)?
    {
        return Ok(());
    }
    let mut cursor_buf = Vec::new();
    let mut use_owned_cursor = false;
    loop {
        let cursor = if use_owned_cursor {
            cursor_buf.as_slice()
        } else {
            prefix
        };
        let page = tx.scan(Some(cursor), MAX_SCAN)?;
        if page.entries.is_empty() {
            break;
        }
        let mut stop = false;
        for (k, v) in &page.entries {
            if let Some(end_bound) = end.as_deref()
                && k.as_slice() >= end_bound
            {
                stop = true;
                break;
            }
            if !visit(k, v)? {
                stop = true;
                break;
            }
        }
        if stop {
            break;
        }
        match page.next_cursor.as_deref() {
            Some(next) => {
                cursor_buf.clear();
                cursor_buf.extend_from_slice(next);
                use_owned_cursor = true;
            }
            None => break,
        }
    }
    Ok(())
}

/// Persists an encoded `PostingList` (`GJSPFR01`) under `\x82tbl/<tid>/vec_list/...` and its
/// contiguous raw rerank vectors under `\x82tbl/<tid>/vec_raw/...` via `SlabPort`,
/// returning `(old_logical_bytes, new_logical_bytes)` for incremental manifest byte accounting.
pub fn write_posting_list(
    tx: &mut TableWriteTx,
    table_id: TableId,
    vidx_id: u32,
    list: &PostingList,
) -> Result<(u64, u64)> {
    let encoded = list.encode()?;
    let list_key = keys::vec_list_extent_key(table_id, vidx_id, list.list_id)?;
    let raw_key = keys::vec_raw_extent_key(table_id, vidx_id, list.list_id)?;

    let old_list_raw = tx.get(&list_key)?;
    let old_raw_raw = tx.get(&raw_key)?;
    let old_list_bytes = old_list_raw
        .as_deref()
        .map(stored_raw_or_slab_bytes)
        .transpose()?
        .unwrap_or(0) as u64;
    let old_raw_bytes = old_raw_raw
        .as_deref()
        .map(stored_raw_or_slab_bytes)
        .transpose()?
        .unwrap_or(0) as u64;
    let old_bytes = old_list_bytes.saturating_add(old_raw_bytes);

    let new_bytes = (encoded.len() as u64).saturating_add(list.raw_vecs.len() as u64);
    let stored_list = encode_raw_or_slab_owned_tx(tx, encoded, old_list_raw.as_deref())?;
    tx.put_owned(list_key, stored_list)?;
    if !list.raw_vecs.is_empty() {
        let stored_raw =
            encode_raw_or_slab_owned_tx(tx, list.raw_vecs.clone(), old_raw_raw.as_deref())?;
        tx.put_owned(raw_key, stored_raw)?;
    } else if old_raw_raw.is_some() {
        release_slab_blob_tx(tx, old_raw_raw.as_deref())?;
        tx.delete_owned(raw_key)?;
    }

    Ok((old_bytes, new_bytes))
}

/// Loads and verifies (`GJSPFR01` + BLAKE3) one full `PostingList` via [`SlabPort`].
pub fn load_posting_list(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    table_id: TableId,
    vidx_id: u32,
    list_id: PostingListId,
) -> Result<PostingList> {
    let mut list = load_posting_list_codes_only(snap, slab, table_id, vidx_id, list_id)?;
    if !list.is_empty() {
        let bytes = load_hot_raw(snap, slab, table_id, vidx_id, &list)?;
        list.raw_vecs = bytes.into();
    }
    Ok(list)
}

/// Resolve the companion only when maintenance or a rerank needs exact vectors.
pub(crate) fn load_hot_raw(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    table_id: TableId,
    vidx_id: u32,
    list: &PostingList,
) -> Result<bytes::Bytes> {
    use super::codec::RawOrSlab;
    let key = keys::vec_raw_extent_key(table_id, vidx_id, list.list_id)?;
    snap.get_with(&key, |raw| {
        let payload = decode_raw_or_slab(slab, raw)?;
        list.verify_raw_chunk(0, &payload)?;
        Ok(match payload {
            RawOrSlab::Inline(s) => bytes::Bytes::copy_from_slice(s),
            RawOrSlab::Slab(b) => b,
            RawOrSlab::Owned(v) => bytes::Bytes::from(v),
        })
    })?
    .ok_or_else(|| model::Error::corruption("missing hot posting companion"))
}

pub(crate) fn decode_hot_codes(bytes: &[u8], list_id: PostingListId) -> Result<PostingList> {
    let list = PostingList::decode(bytes)?;
    list.check_binding(
        list_id,
        list.len().max(1) as u32,
        usize::from(!list.is_empty()),
    )?;
    Ok(list)
}

pub fn load_posting_list_codes_only(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    table_id: TableId,
    vidx_id: u32,
    list_id: PostingListId,
) -> Result<PostingList> {
    let key = keys::vec_list_extent_key(table_id, vidx_id, list_id)?;
    snap.get_with(&key, |raw| {
        let bytes = decode_raw_or_slab(slab, raw)?;
        decode_hot_codes(&bytes, list_id)
    })?
    .ok_or(model::Error::NotFound)
}

/// Deletes both `\x82tbl/<tid>/vec_list/...` and `\x82tbl/<tid>/vec_raw/...` keys inside `tx`,
/// scheduling post-commit [`SlabPort::release_extent`] calls and returning `old_logical_bytes`.
pub fn delete_posting_list(
    tx: &mut TableWriteTx,
    table_id: TableId,
    vidx_id: u32,
    list_id: PostingListId,
) -> Result<u64> {
    let list_key = keys::vec_list_extent_key(table_id, vidx_id, list_id)?;
    let raw_key = keys::vec_raw_extent_key(table_id, vidx_id, list_id)?;
    let mut old_bytes = 0u64;
    for key in [list_key, raw_key] {
        if let Some(old_raw) = tx.get(&key)? {
            old_bytes = old_bytes.saturating_add(stored_raw_or_slab_bytes(&old_raw)? as u64);
            release_slab_blob_tx(tx, Some(&old_raw))?;
            tx.delete_owned(key)?;
        }
    }
    Ok(old_bytes)
}

/// Persists `CentroidDirectory` (`GJSPCD01`) under `\x82tbl/<tid>/meta/spfresh_dir/<vidx>`,
/// returning `(old_logical_bytes, new_logical_bytes)`.
pub fn write_centroid_directory_tx(
    tx: &mut TableWriteTx,
    table_id: TableId,
    vidx_id: u32,
    dir: &CentroidDirectory,
) -> Result<(u64, u64)> {
    let key = keys::spfresh_dir_key(table_id, vidx_id)?;
    let stamp_key = keys::spfresh_dir_format_key(table_id, vidx_id)?;
    let encoded = dir.encode()?;
    let new_bytes = encoded.len() as u64;
    let old_raw = tx.get(&key)?;
    let old_bytes = old_raw
        .as_deref()
        .map(stored_raw_or_slab_bytes)
        .transpose()?
        .unwrap_or(0) as u64;
    if let Some(raw) = old_raw {
        tx.retire_blob(table_id, &key, &raw)?;
    }
    let stored = encode_raw_or_slab_owned_tx(tx, encoded, None)?;
    tx.put_owned(key, stored)?;
    tx.put(&stamp_key, &DIRECTORY_FORMAT_STAMP)?;
    Ok((old_bytes, new_bytes))
}

/// Loads and verifies (`GJSPCD01` + BLAKE3) the `CentroidDirectory` from `snap`, if present.
pub fn load_centroid_directory(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    table_id: TableId,
    vidx_id: u32,
) -> Result<Option<CentroidDirectory>> {
    let key = keys::spfresh_dir_key(table_id, vidx_id)?;
    snap.get_with(&key, |raw| {
        let stamp_key = keys::spfresh_dir_format_key(table_id, vidx_id)?;
        if !snap
            .get_with(&stamp_key, |raw| Ok(raw == DIRECTORY_FORMAT_STAMP))?
            .unwrap_or(false)
        {
            return Err(model::Error::corruption(
                "SPFresh directory format has not been activated",
            ));
        }
        let bytes = decode_raw_or_slab(slab, raw)?;
        let directory = CentroidDirectory::decode(&bytes)?;
        if directory.config.nlist_target == NlistTarget::Unconfigured {
            return Err(model::Error::corruption(
                "table SPFresh directory has no configured nlist",
            ));
        }
        Ok(directory)
    })
}

pub(crate) fn update_vector_total(
    tx: &mut TableWriteTx,
    table_id: TableId,
    index_id: u32,
    old_bytes: u64,
    new_bytes: u64,
) -> Result<()> {
    let manifest_key = VecIndexManifest::meta_key(table_id, index_id)?;
    if let Some(raw) = tx.get(&manifest_key)? {
        let mut manifest = VecIndexManifest::decode(&raw)?;
        manifest.total_bytes = manifest
            .total_bytes
            .saturating_sub(old_bytes)
            .saturating_add(new_bytes);
        tx.put(&manifest_key, &manifest.encode())?;
    }
    Ok(())
}
