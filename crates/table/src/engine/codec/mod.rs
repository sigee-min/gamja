//! Compact deterministic binary encodings for table rows, LSI entries, and `SlabPort` extents.

pub(crate) mod cold_manifest;
mod meta;
#[cfg(test)]
mod row_frame_tests;
pub mod tx_cdc;

use crate::engine::write_tx::TableWriteTx;
use bytes::Bytes;
use contracts::slab::acquisition::row;
use contracts::{
    slab::{Codec, ExtentPtr, MAX_CHUNK_BYTES, PTR_DELTA_BYTES, PTR_INLINE_BYTES, SlabPort},
    table::{
        AttributeValue, Item, MAX_ITEM_BYTES,
        codec::{decode_attribute_chunks_with_limit, frame_cap_for_item_limit},
        decode_attribute_value_with_limit, encode_item_into_with_limit,
    },
};
pub(crate) use meta::{ImportProgress, SplitImport};
pub use meta::{
    SpfreshMapEntry, SplitFenceState, TableCounters, VecIndexManifest, decode_spfresh_table_key,
    decode_vec_delta, decode_vec_delta_into, encode_spfresh_table_key, encode_vec_delta_live,
    encode_vec_delta_tombstone, pk_hash_u64,
};
use model::Error;
use model::Result;
use std::ops::Deref;
pub use tx_cdc::{
    PreparedTxRecord, decode_cdc_from_snapshot, decode_cdc_from_snapshot_with_limit,
    decode_cdc_record, decode_lock_holder, encode_cdc_for_write_tx,
    encode_cdc_for_write_tx_with_limit, encode_cdc_record, encode_lock_holder, hash_opt_item,
    key_scalar_from_attr, parse_pk_ord_from_row_key,
};
use volume::Snapshot;

/// Inline B+Tree payload ceiling (`4 KiB`): payloads at or above this size spill through `SlabPort`.
pub const SLAB_SPILL_THRESHOLD_BYTES: usize = 4096;
/// Multi-extent threshold (`256 KiB`): payloads exceeding this split across `ROW_TAG_SLAB_MULTI`.
const SLAB_MULTI_CHUNK_BYTES: usize = 256 * 1024;
// One tag and a u16 count precede the encoded pointers in a hot KV value.
pub(super) const MAX_SLAB_PAYLOAD_BYTES: usize =
    ((volume::tree::MAX_VALUE_BYTES - 3) / PTR_INLINE_BYTES) * SLAB_MULTI_CHUNK_BYTES;

const ROW_TAG_INLINE: u8 = 0x00;
pub(crate) const ROW_TAG_SLAB: u8 = 0x03;
pub(crate) const ROW_TAG_SLAB_MULTI: u8 = 0x04;
const ROW_EXPIRED: u8 = row::EXPIRED;

pub(crate) fn row_is_expired(raw: &[u8]) -> bool {
    raw.first().is_some_and(|&tag| {
        matches!(
            tag & !ROW_EXPIRED,
            ROW_TAG_INLINE | ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI | row::TAG
        ) && tag & ROW_EXPIRED != 0
    })
}

pub(crate) fn snapshot_row_is_visible(snap: &Snapshot, row_key: &[u8]) -> Result<bool> {
    Ok(snap
        .get_with(row_key, |raw| Ok(!row_is_expired(raw)))?
        .unwrap_or(false))
}

pub(crate) fn mark_row_expired(raw: &mut [u8]) -> Result<()> {
    match raw.first_mut() {
        Some(tag)
            if matches!(
                *tag,
                ROW_TAG_INLINE | ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI | row::TAG
            ) =>
        {
            *tag |= ROW_EXPIRED;
            Ok(())
        }
        _ => Err(Error::corruption(
            "invalid row tag while marking TTL expiration",
        )),
    }
}

fn row_payload_tag(tag: u8) -> u8 {
    tag & !ROW_EXPIRED
}

const LSI_TAG_INLINE: u8 = 0x00;
const LSI_TAG_BASE_PTR: u8 = 0x02;

/// Zero-copy return wrapper for inline, single-extent `SlabPort`, or multi-extent reassembled payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawOrSlab<'a> {
    Inline(&'a [u8]),
    Slab(Bytes),
    Owned(Vec<u8>),
}

impl AsRef<[u8]> for RawOrSlab<'_> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Inline(slice) => slice,
            Self::Slab(bytes) => bytes.as_ref(),
            Self::Owned(vec) => vec.as_slice(),
        }
    }
}

impl Deref for RawOrSlab<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_ref()
    }
}

/// Encodes an `Item` using `contracts::table` `GJTB01` binary codec without cloning the map.
pub fn encode_item_bytes(item: &Item) -> Result<Vec<u8>> {
    encode_item_bytes_with_limit(item, MAX_ITEM_BYTES)
}

/// Encodes an `Item` using `contracts::table` `GJTB01` binary codec enforcing `max_item_bytes`.
pub fn encode_item_bytes_with_limit(item: &Item, max_item_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(128);
    encode_item_into_with_limit(item, max_item_bytes, &mut out)?;
    Ok(out)
}

/// Decodes a `GJTB01`-encoded `Item` under the default 400 KiB limit.
pub fn decode_item_bytes(bytes: &[u8]) -> Result<Item> {
    decode_item_bytes_with_limit(bytes, MAX_ITEM_BYTES)
}

/// Decodes a `GJTB01`-encoded `Item` enforcing `max_item_bytes`.
pub fn decode_item_bytes_with_limit(bytes: &[u8], max_item_bytes: usize) -> Result<Item> {
    as_item(decode_attribute_value_with_limit(bytes, max_item_bytes)?)
}

fn as_item(value: AttributeValue) -> Result<Item> {
    match value {
        AttributeValue::M(map) => Ok(map),
        _ => Err(Error::corruption(
            "expected map attribute for encoded table item",
        )),
    }
}

/// Decodes a `ROW_TAG_SLAB` or `ROW_TAG_SLAB_MULTI` value into its [`ExtentPtr`] list.
pub(crate) fn decode_slab_row_ptrs(raw: &[u8]) -> Result<Vec<ExtentPtr>> {
    let Some((&tag, rest)) = raw.split_first() else {
        return Ok(Vec::new());
    };
    match row_payload_tag(tag) {
        row::TAG => Ok(row::references(raw)?
            .into_iter()
            .map(|(_, ptr)| ptr)
            .collect()),
        ROW_TAG_SLAB => Ok(vec![ExtentPtr::decode(rest)?]),
        ROW_TAG_SLAB_MULTI => decode_slab_multi_ptrs(rest),
        _ => Ok(Vec::new()),
    }
}

fn decode_slab_multi_ptrs(rest: &[u8]) -> Result<Vec<ExtentPtr>> {
    let (count, mut rest) = slab_multi_header(rest)?;
    let mut ptrs = Vec::with_capacity(count);
    for _ in 0..count {
        let (ptr, tail) = take_slab_multi_ptr(rest)?;
        ptrs.push(ptr);
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(Error::corruption("trailing bytes in ROW_TAG_SLAB_MULTI"));
    }
    Ok(ptrs)
}

fn slab_multi_header(rest: &[u8]) -> Result<(usize, &[u8])> {
    let (header, rest) = rest
        .split_first_chunk::<2>()
        .ok_or_else(|| Error::corruption("truncated ROW_TAG_SLAB_MULTI header"))?;
    let count = usize::from(u16::from_be_bytes(*header));
    if count == 0 || !(count * PTR_INLINE_BYTES..=count * PTR_DELTA_BYTES).contains(&rest.len()) {
        return Err(Error::corruption(
            "invalid ROW_TAG_SLAB_MULTI pointer list length",
        ));
    }
    Ok((count, rest))
}

fn take_slab_multi_ptr(rest: &[u8]) -> Result<(ExtentPtr, &[u8])> {
    let ptr_len = if rest.get(4) == Some(&(Codec::Delta as u8)) {
        PTR_DELTA_BYTES
    } else {
        PTR_INLINE_BYTES
    };
    let (ptr, tail) = rest
        .split_at_checked(ptr_len)
        .ok_or_else(|| Error::corruption("truncated ExtentPtr in ROW_TAG_SLAB_MULTI"))?;
    Ok((ExtentPtr::decode(ptr)?, tail))
}

/// Schedules post-commit [`SlabPort::release_batch`] calls for `ROW_TAG_SLAB` / `ROW_TAG_SLAB_MULTI`.
pub(crate) fn release_slab_blob_tx(tx: &mut TableWriteTx, old_raw: Option<&[u8]>) -> Result<()> {
    let Some(raw) = old_raw else {
        return Ok(());
    };
    let Some((&tag, rest)) = raw.split_first() else {
        return Ok(());
    };
    release_tagged_slab_tx(tx, tag, rest)
}

pub(super) fn release_slab_row_tx(tx: &mut TableWriteTx, old_raw: Option<&[u8]>) -> Result<()> {
    if let Some((&tag, rest)) = old_raw.and_then(<[u8]>::split_first) {
        release_tagged_slab_tx(tx, row_payload_tag(tag), rest)?;
    }
    Ok(())
}

fn release_tagged_slab_tx(tx: &mut TableWriteTx, tag: u8, rest: &[u8]) -> Result<()> {
    match tag {
        ROW_TAG_SLAB => {
            tx.schedule_slab_release(ExtentPtr::decode(rest)?);
        }
        ROW_TAG_SLAB_MULTI => {
            for ptr in decode_slab_multi_ptrs(rest)? {
                tx.schedule_slab_release(ptr);
            }
        }
        _ => {}
    }
    Ok(())
}

fn checked_total(mut lengths: impl Iterator<Item = usize>) -> Result<usize> {
    lengths
        .try_fold(0usize, usize::checked_add)
        .ok_or_else(|| Error::corruption("slab payload size overflow"))
}

pub(super) fn declared_bytes(ptrs: &[ExtentPtr]) -> Result<usize> {
    checked_total(ptrs.iter().map(|ptr| ptr.raw_len as usize))
}

fn check_frame_size(size: usize, cap: usize) -> Result<()> {
    if size > cap {
        return Err(Error::corruption("invalid table wire frame size"));
    }
    Ok(())
}

fn verified_chunk(ptr: &ExtentPtr, chunk: Bytes) -> Result<Bytes> {
    if chunk.len() != ptr.raw_len as usize {
        return Err(Error::corruption("slab chunk length mismatch"));
    }
    Ok(chunk)
}

fn read_single(slab: &dyn SlabPort, ptr: &ExtentPtr) -> Result<Bytes> {
    verified_chunk(ptr, slab.get(ptr)?)
}

// At most 4 MiB of full-size writer chunks per batch.
const READ_BATCH_PTRS: usize = 16;

pub(super) fn read_chunks(
    slab: &dyn SlabPort,
    ptrs: &[ExtentPtr],
    mut consume: impl FnMut(Bytes) -> Result<()>,
) -> Result<()> {
    for batch in ptrs.chunks(READ_BATCH_PTRS) {
        let chunks = slab.get_batch(batch)?;
        if chunks.len() != batch.len() {
            return Err(Error::corruption("slab chunk count mismatch"));
        }
        for (ptr, chunk) in batch.iter().zip(chunks) {
            consume(verified_chunk(ptr, chunk)?)?;
        }
    }
    Ok(())
}

pub(super) fn read_slab_sequence(slab: &dyn SlabPort, ptrs: &[ExtentPtr]) -> Result<Vec<u8>> {
    let total = declared_bytes(ptrs)?;
    let mut out = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| Error::corruption("slab payload too large"))?;
    read_chunks(slab, ptrs, |chunk| {
        out.extend_from_slice(&chunk);
        Ok(())
    })?;
    Ok(out)
}

fn decode_slab_payload(slab: &dyn SlabPort, tag: u8, rest: &[u8]) -> Result<RawOrSlab<'static>> {
    match tag {
        ROW_TAG_SLAB => Ok(RawOrSlab::Slab(read_single(
            slab,
            &ExtentPtr::decode(rest)?,
        )?)),
        ROW_TAG_SLAB_MULTI => {
            let ptrs = decode_slab_multi_ptrs(rest)?;
            Ok(RawOrSlab::Owned(read_slab_sequence(slab, &ptrs)?))
        }
        _ => Err(Error::corruption("unknown slab payload tag")),
    }
}

fn encode_slab_payload_into_tx(
    tx: &mut TableWriteTx,
    payload_start: usize,
    old_raw: Option<&[u8]>,
    out: &mut Vec<u8>,
) -> Result<()> {
    let payload_len = out.len().saturating_sub(payload_start);
    let chunk_cap = SLAB_MULTI_CHUNK_BYTES.min(MAX_CHUNK_BYTES as usize);
    if payload_len <= chunk_cap {
        let ptr = tx.slab_put_chunk(&out[payload_start..])?;
        release_slab_blob_tx(tx, old_raw)?;
        // Owned staging retains the entire allocation until commit. Drop the payload here.
        *out = Vec::with_capacity(1 + ptr.encoded_len());
        out.push(ROW_TAG_SLAB);
        ptr.encode_into(out)?;
        return Ok(());
    }
    let ptrs = {
        let slices: Vec<&[u8]> = out[payload_start..].chunks(chunk_cap).collect();
        tx.slab_put_chunks(&slices)?
    };
    let count = u16::try_from(ptrs.len())
        .map_err(|_| Error::InvalidArgument("multi-slab chunk count exceeds u16::MAX".into()))?;
    release_slab_blob_tx(tx, old_raw)?;
    let pointer_bytes: usize = ptrs.iter().map(ExtentPtr::encoded_len).sum();
    *out = Vec::with_capacity(3 + pointer_bytes);
    out.push(ROW_TAG_SLAB_MULTI);
    out.extend_from_slice(&count.to_be_bytes());
    for ptr in &ptrs {
        ptr.encode_into(out)?;
    }
    Ok(())
}

pub(super) fn encode_inline_or_slab_tx(
    tx: &mut TableWriteTx,
    old_raw: Option<&[u8]>,
    write_payload: impl FnOnce(&mut Vec<u8>) -> Result<()>,
) -> Result<Vec<u8>> {
    TaggedPayload::encode(|prefix| {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(prefix);
        write_payload(&mut out)?;
        Ok(out)
    })?
    .store_tx(tx, old_raw)
}

/// An inline-tagged payload ready for the slab spill decision.
pub(crate) struct TaggedPayload(Vec<u8>);

impl TaggedPayload {
    /// Let a metadata encoder emit the inline tag and body in the same allocation.
    pub(crate) fn encode(
        encode_with_prefix: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        let out = encode_with_prefix(&[ROW_TAG_INLINE])?;
        if out.first() != Some(&ROW_TAG_INLINE) {
            return Err(Error::InvalidArgument(
                "payload encoder omitted the inline tag".into(),
            ));
        }
        Ok(Self(out))
    }

    pub(crate) fn store_tx(self, tx: &mut TableWriteTx, old_raw: Option<&[u8]>) -> Result<Vec<u8>> {
        let Self(mut out) = self;
        if out.len() - 1 < SLAB_SPILL_THRESHOLD_BYTES {
            release_slab_blob_tx(tx, old_raw)?;
        } else {
            encode_slab_payload_into_tx(tx, 1, old_raw, &mut out)?;
        }
        Ok(out)
    }
}

/// Serializes an `Item` for B+Tree storage under the default 400 KiB limit, spilling payloads
/// `>= 4 KiB` to `SlabPort`.
pub fn encode_row_for_write_tx(
    tx: &mut TableWriteTx,
    item: &Item,
    old_raw: Option<&[u8]>,
) -> Result<Vec<u8>> {
    encode_row_for_write_tx_with_limit(tx, item, old_raw, MAX_ITEM_BYTES)
}

/// Serializes an `Item` for B+Tree storage enforcing `max_item_bytes`, spilling payloads
/// `>= 4 KiB` to `SlabPort` (`ROW_TAG_SLAB` or `ROW_TAG_SLAB_MULTI` when exceeding `MAX_CHUNK_BYTES`).
pub fn encode_row_for_write_tx_with_limit(
    tx: &mut TableWriteTx,
    item: &Item,
    old_raw: Option<&[u8]>,
    max_item_bytes: usize,
) -> Result<Vec<u8>> {
    let old_raw = if old_raw.is_some_and(row_is_expired) {
        release_slab_row_tx(tx, old_raw)?;
        None
    } else {
        old_raw
    };
    let raw = encode_inline_or_slab_tx(tx, old_raw, |out| {
        encode_item_into_with_limit(item, max_item_bytes, out)
    })?;
    tx.bind_row(raw)
}

/// Reads and decodes a stored row value from a read-only `volume::Snapshot` + `SlabPort`.
pub fn decode_row_from_snapshot(_snap: &Snapshot, slab: &dyn SlabPort, raw: &[u8]) -> Result<Item> {
    decode_row_with(raw, slab, MAX_ITEM_BYTES)
}

/// Reads and decodes a stored row value from a `volume::Snapshot` + `SlabPort` enforcing `max_item_bytes`.
pub fn decode_row_from_snapshot_with_limit(
    _snap: &Snapshot,
    slab: &dyn SlabPort,
    raw: &[u8],
    max_item_bytes: usize,
) -> Result<Item> {
    decode_row_with(raw, slab, max_item_bytes)
}

/// Reads and decodes a stored row value from an active `TableWriteTx`.
pub fn decode_row_from_write_tx(tx: &TableWriteTx, raw: &[u8]) -> Result<Item> {
    decode_row_with(raw, tx.slab_port(), MAX_ITEM_BYTES)
}

/// Reads and decodes a stored row value from an active `TableWriteTx` enforcing `max_item_bytes`.
pub fn decode_row_from_write_tx_with_limit(
    tx: &TableWriteTx,
    raw: &[u8],
    max_item_bytes: usize,
) -> Result<Item> {
    decode_row_with(raw, tx.slab_port(), max_item_bytes)
}

pub(super) fn decode_row_with(
    raw: &[u8],
    slab: &dyn SlabPort,
    max_item_bytes: usize,
) -> Result<Item> {
    let (&tag, body) = raw
        .split_first()
        .ok_or_else(|| Error::corruption("empty stored row value"))?;
    match row_payload_tag(tag) {
        ROW_TAG_INLINE => decode_item_bytes_with_limit(body, max_item_bytes),
        ROW_TAG_SLAB => decode_slab_item(slab, tag, &[ExtentPtr::decode(body)?], max_item_bytes),
        ROW_TAG_SLAB_MULTI | row::TAG => {
            decode_slab_item(slab, tag, &decode_slab_row_ptrs(raw)?, max_item_bytes)
        }
        _ => Err(Error::corruption("unknown stored row tag")),
    }
}

pub(super) fn decode_slab_item(
    slab: &dyn SlabPort,
    tag: u8,
    ptrs: &[ExtentPtr],
    max_item_bytes: usize,
) -> Result<Item> {
    check_frame_size(
        declared_bytes(ptrs)?,
        frame_cap_for_item_limit(max_item_bytes),
    )?;
    if let [ptr] = ptrs
        && row_payload_tag(tag) == ROW_TAG_SLAB
    {
        return decode_item_bytes_with_limit(&read_single(slab, ptr)?, max_item_bytes);
    }
    let mut chunks = Vec::with_capacity(ptrs.len());
    read_chunks(slab, ptrs, |chunk| {
        chunks.push(chunk);
        Ok(())
    })?;
    as_item(decode_attribute_chunks_with_limit(&chunks, max_item_bytes)?)
}

/// Decodes a strict tagged envelope, borrowing the inline body and rejecting empty/unknown tags.
/// Raw metadata must instead use [`decode_raw_or_slab`].
pub(crate) fn decode_tagged_or_slab<'a>(
    slab: &dyn SlabPort,
    raw: &'a [u8],
) -> Result<RawOrSlab<'a>> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| Error::corruption("empty tagged payload"))?;
    decode_tagged_payload(slab, tag, rest)
}

fn decode_tagged_payload<'a>(
    slab: &dyn SlabPort,
    tag: u8,
    rest: &'a [u8],
) -> Result<RawOrSlab<'a>> {
    match tag {
        ROW_TAG_INLINE => Ok(RawOrSlab::Inline(rest)),
        ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI => decode_slab_payload(slab, tag, rest),
        _ => Err(Error::corruption("unknown tag in stored payload")),
    }
}

/// Open the first verified extent of a tagged payload and report whether it is the whole frame.
pub(crate) fn decode_tagged_payload_prefix<'a>(
    slab: &dyn SlabPort,
    raw: &'a [u8],
) -> Result<(RawOrSlab<'a>, bool)> {
    if let Some((&ROW_TAG_SLAB_MULTI, rest)) = raw.split_first() {
        let (count, rest) = slab_multi_header(rest)?;
        let (first, _) = take_slab_multi_ptr(rest)?;
        return Ok((RawOrSlab::Slab(read_single(slab, &first)?), count == 1));
    }
    Ok((decode_tagged_or_slab(slab, raw)?, true))
}

/// Returns the logical item byte size from a stored row value without loading external payloads.
pub fn stored_row_logical_bytes(raw: &[u8]) -> Result<usize> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| Error::corruption("empty stored row value"))?;
    match row_payload_tag(tag) {
        ROW_TAG_INLINE => Ok(rest.len()),
        ROW_TAG_SLAB => Ok(ExtentPtr::decode(rest)?.raw_len as usize),
        ROW_TAG_SLAB_MULTI | row::TAG => declared_bytes(&decode_slab_row_ptrs(raw)?),
        _ => Err(Error::corruption("unknown stored row tag")),
    }
}

/// Returns the logical payload byte size for metadata written by [`encode_raw_or_slab_owned_tx`].
pub(crate) fn stored_raw_or_slab_bytes(raw: &[u8]) -> Result<usize> {
    match raw.first().copied() {
        Some(ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI) => stored_row_logical_bytes(raw),
        _ => Ok(raw.len()),
    }
}

/// Encodes a projected LSI entry (`0x00 || item` if <= 4 KiB, else `0x02` pointer marker).
pub fn encode_lsi_value(projected: &Item) -> Result<Vec<u8>> {
    encode_lsi_value_with_limit(projected, MAX_ITEM_BYTES)
}

/// Encodes a projected LSI entry enforcing `max_item_bytes` before deciding pointer-only fallback.
pub fn encode_lsi_value_with_limit(projected: &Item, max_item_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    out.push(LSI_TAG_INLINE);
    encode_item_into_with_limit(projected, max_item_bytes, &mut out)?;
    if out.len() - 1 <= SLAB_SPILL_THRESHOLD_BYTES {
        Ok(out)
    } else {
        Ok(vec![LSI_TAG_BASE_PTR])
    }
}

/// Decodes a stored LSI entry; `Ok(None)` indicates a base-row pointer fallback is required.
pub fn decode_lsi_value(raw: &[u8]) -> Result<Option<Item>> {
    decode_lsi_value_with_limit(raw, MAX_ITEM_BYTES)
}

/// Decodes a stored LSI entry enforcing `max_item_bytes`.
pub fn decode_lsi_value_with_limit(raw: &[u8], max_item_bytes: usize) -> Result<Option<Item>> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| Error::corruption("empty LSI entry value"))?;
    match tag {
        LSI_TAG_INLINE => Ok(Some(decode_item_bytes_with_limit(rest, max_item_bytes)?)),
        LSI_TAG_BASE_PTR if rest.is_empty() => Ok(None),
        _ => Err(Error::corruption("unknown LSI entry value tag")),
    }
}

/// Stores raw metadata bytes directly when `< 4 KiB` (and not `ROW_TAG_SLAB*`), spilling larger
/// payloads into `SlabPort` via `ROW_TAG_SLAB` or `ROW_TAG_SLAB_MULTI`.
pub(crate) fn encode_raw_or_slab_owned_tx(
    tx: &mut TableWriteTx,
    mut bytes: Vec<u8>,
    old_raw: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if bytes.len() < SLAB_SPILL_THRESHOLD_BYTES
        && !matches!(
            bytes.first().copied(),
            Some(ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI)
        )
    {
        release_slab_blob_tx(tx, old_raw)?;
        return Ok(bytes);
    }
    encode_slab_payload_into_tx(tx, 0, old_raw, &mut bytes)?;
    Ok(bytes)
}

/// Decodes raw metadata or `ROW_TAG_SLAB*`-spilled bytes via [`SlabPort`], zero-copy for inline & single chunks.
pub fn decode_raw_or_slab<'a>(slab: &dyn SlabPort, raw: &'a [u8]) -> Result<RawOrSlab<'a>> {
    match raw.first().copied() {
        Some(tag @ (ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI)) => {
            decode_slab_payload(slab, tag, &raw[1..])
        }
        _ => Ok(RawOrSlab::Inline(raw)),
    }
}

/// Decodes raw metadata or `ROW_TAG_SLAB*`-spilled bytes from an active [`TableWriteTx`].
pub(crate) fn decode_raw_or_slab_tx<'a>(tx: &TableWriteTx, raw: &'a [u8]) -> Result<RawOrSlab<'a>> {
    decode_raw_or_slab(tx.slab_port(), raw)
}

#[cfg(test)]
mod spill_capacity_tests;
