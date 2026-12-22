#![forbid(unsafe_code)]
//! `volume::Store` keyspace encoding and `SlabPort`-backed overflow persistence for Auto-RAG.

use crate::{
    engine::codec::{TaggedPayload, decode_tagged_or_slab, decode_tagged_payload_prefix},
    keys::prefix_end,
};
use contracts::{
    auto_rag::{
        AUTO_RAG_CREATION_PREFIX, AUTO_RAG_DLQ_PREFIX, AUTO_RAG_DOC_PREFIX, AUTO_RAG_IDX_PREFIX,
        AUTO_RAG_JOB_PREFIX, AUTO_RAG_POLICY_PREFIX, AUTO_RAG_PUBLICATION_PREFIX,
        AUTO_RAG_STATS_PREFIX, AutoRagDlqEntry, AutoRagDlqPage, AutoRagDocMeta, AutoRagPolicy,
        AutoRagPolicyDlqPage, AutoRagStats, BucketAutoIndexJobRecord, DLQ_PAGE_SIZE,
        DocChunkIndexRecord,
        bucket::AUTO_RAG_DISABLED_RESERVATION_PREFIX,
        codec::{
            AutoRagDlqRecord, decode_bucket_job, decode_chunk_index, decode_dlq_record,
            decode_doc_meta, decode_policy, decode_stats, encode_bucket_job,
            encode_chunk_index_with_prefix, encode_dlq_record_with_prefix, encode_doc_meta,
            encode_policy, encode_stats, project_dlq_record_entry,
        },
        validate_policy_id,
    },
    slab::SlabPort,
};
use model::{Error, Result};
use volume::{Snapshot, tree::MAX_VALUE_BYTES};

fn build_prefixed_key(prefix: &[u8], a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + a.len() + 1 + b.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(a);
    if !b.is_empty() {
        out.push(b'/');
        out.extend_from_slice(b);
    }
    out
}

fn policy_prefix(prefix: &[u8], policy_id: &str) -> Vec<u8> {
    [prefix, policy_id.as_bytes(), b"/"].concat()
}

fn generation_prefix(prefix: &[u8], policy_id: &str, generation: u64) -> Vec<u8> {
    use std::io::Write;
    let mut out = Vec::with_capacity(prefix.len() + policy_id.len() + 23);
    out.extend_from_slice(prefix);
    out.extend_from_slice(policy_id.as_bytes());
    let _ = write!(out, "/g{generation}/");
    out
}

fn append_object_digest_hex(out: &mut Vec<u8>, bucket: &str, object_key: &str) {
    let mut hasher = blake3::Hasher::new();
    hasher.update(bucket.as_bytes());
    hasher.update(b"\0");
    hasher.update(object_key.as_bytes());
    out.extend_from_slice(hasher.finalize().to_hex().as_bytes());
}

pub(crate) fn policy_key(policy_id: &str) -> Vec<u8> {
    build_prefixed_key(AUTO_RAG_POLICY_PREFIX, policy_id.as_bytes(), b"")
}

pub(crate) fn stats_key(policy_id: &str) -> Vec<u8> {
    build_prefixed_key(AUTO_RAG_STATS_PREFIX, policy_id.as_bytes(), b"")
}

pub(crate) fn idx_policy_prefix(policy_id: &str) -> Vec<u8> {
    policy_prefix(AUTO_RAG_IDX_PREFIX, policy_id)
}

/// Generation-aware chunk manifest key under `\x82rag_idx/<policy_id>/g<gen>/<digest>`.
pub(crate) fn idx_key_for_generation(
    policy_id: &str,
    generation: u64,
    bucket: &str,
    object_key: &str,
) -> Vec<u8> {
    let mut out = idx_generation_prefix(policy_id, generation);
    out.reserve(blake3::OUT_LEN * 2);
    append_object_digest_hex(&mut out, bucket, object_key);
    out
}

pub(crate) fn idx_generation_prefix(policy_id: &str, generation: u64) -> Vec<u8> {
    generation_prefix(AUTO_RAG_IDX_PREFIX, policy_id, generation)
}

/// Returns `true` when `key` belongs specifically to `(policy_id, generation)`.
pub(crate) fn is_idx_key_for_generation(policy_id: &str, generation: u64, key: &[u8]) -> bool {
    let pfx = idx_generation_prefix(policy_id, generation);
    key.strip_prefix(pfx.as_slice())
        .is_some_and(|rest| !rest.is_empty() && !rest.contains(&b'/'))
}

pub(crate) fn doc_policy_prefix(policy_id: &str) -> Vec<u8> {
    policy_prefix(AUTO_RAG_DOC_PREFIX, policy_id)
}

pub(crate) fn doc_generation_prefix(policy_id: &str, generation: u64) -> Vec<u8> {
    generation_prefix(AUTO_RAG_DOC_PREFIX, policy_id, generation)
}

pub(crate) fn doc_key(policy_id: &str, generation: u64, object_key: &str) -> Vec<u8> {
    let mut out = doc_generation_prefix(policy_id, generation);
    out.extend_from_slice(object_key.as_bytes());
    out
}

pub(crate) fn disabled_reservation_key(policy_id: &str) -> Vec<u8> {
    build_prefixed_key(
        AUTO_RAG_DISABLED_RESERVATION_PREFIX,
        policy_id.as_bytes(),
        b"",
    )
}

pub(crate) fn bucket_creation_key(bucket: &str) -> Vec<u8> {
    build_prefixed_key(AUTO_RAG_CREATION_PREFIX, bucket.as_bytes(), b"")
}

pub(crate) fn job_key(bucket: &str) -> Vec<u8> {
    build_prefixed_key(AUTO_RAG_JOB_PREFIX, bucket.as_bytes(), b"")
}

pub(crate) fn dlq_policy_prefix(policy_id: &str) -> Vec<u8> {
    policy_prefix(AUTO_RAG_DLQ_PREFIX, policy_id)
}

pub(crate) fn dlq_key(policy_id: &str, entry_id: &str) -> Vec<u8> {
    build_prefixed_key(
        AUTO_RAG_DLQ_PREFIX,
        policy_id.as_bytes(),
        entry_id.as_bytes(),
    )
}

pub(crate) fn dlq_prefix(policy_id: Option<&str>) -> Vec<u8> {
    policy_id.map_or_else(|| AUTO_RAG_DLQ_PREFIX.to_vec(), dlq_policy_prefix)
}

pub(crate) fn dlq_identity(key: &[u8]) -> Result<(&str, &str)> {
    key.strip_prefix(AUTO_RAG_DLQ_PREFIX)
        .and_then(|suffix| std::str::from_utf8(suffix).ok())
        .and_then(|suffix| suffix.split_once('/'))
        .filter(|(policy, entry)| !policy.is_empty() && !entry.is_empty())
        .ok_or_else(|| Error::corruption("invalid Auto-RAG DLQ key"))
}

pub(crate) fn validate_dlq_entry_key(key: &[u8], entry: &AutoRagDlqEntry) -> Result<()> {
    let (policy_id, entry_id) = dlq_identity(key)?;
    if entry.policy_id != policy_id || entry.entry_id != entry_id {
        return Err(Error::corruption("Auto-RAG DLQ entry does not match key"));
    }
    Ok(())
}

pub(crate) fn next_dlq_policy(
    snap: &Snapshot,
    after_policy: Option<&str>,
) -> Result<Option<String>> {
    let after = after_policy.and_then(|policy| prefix_end(&dlq_policy_prefix(policy)));
    let page = snap.scan_prefix(AUTO_RAG_DLQ_PREFIX, after.as_deref(), 1)?;
    page.entries
        .first()
        .map(|(key, _)| dlq_identity(key).map(|(policy, _)| policy.to_owned()))
        .transpose()
}

pub(crate) fn list_dlq_page(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    policy_id: Option<&str>,
    limit: usize,
    after: Option<&str>,
) -> Result<AutoRagDlqPage> {
    if !(1..=DLQ_PAGE_SIZE).contains(&limit) {
        return Err(Error::InvalidArgument(
            format!("Auto-RAG DLQ limit must be in 1..={DLQ_PAGE_SIZE}").into(),
        ));
    }
    let after_key = after
        .map(|cursor| {
            let (policy, entry) = cursor
                .split_once('/')
                .ok_or_else(|| Error::InvalidArgument("invalid Auto-RAG DLQ cursor".into()))?;
            validate_policy_id(policy)?;
            validate_policy_id(entry)?;
            if policy_id.is_some_and(|id| id != policy) {
                return Err(Error::InvalidArgument(
                    "Auto-RAG DLQ cursor does not match policy".into(),
                ));
            }
            Ok(dlq_key(policy, entry))
        })
        .transpose()?;
    let page = snap.scan_prefix(&dlq_prefix(policy_id), after_key.as_deref(), limit)?;
    let mut entries = Vec::with_capacity(page.entries.len());
    for (key, raw) in &page.entries {
        let (bytes, complete) = decode_tagged_payload_prefix(slab, raw)?;
        let entry = project_dlq_record_entry(&bytes, complete)?;
        validate_dlq_entry_key(key, &entry)?;
        entries.push(entry);
    }
    let next_cursor = page
        .next_cursor
        .as_ref()
        .and_then(|_| entries.last())
        .map(AutoRagDlqEntry::cursor);
    Ok(AutoRagDlqPage {
        entries,
        next_cursor,
    })
}

pub(crate) fn list_policy_dlq_page(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    policy_id: &str,
    limit: usize,
    after: Option<&str>,
) -> Result<AutoRagPolicyDlqPage> {
    let policy = load_policy_snap(snap, policy_id)?.ok_or(Error::NotFound)?;
    let page = list_dlq_page(snap, slab, Some(policy_id), limit, after)?;
    Ok(AutoRagPolicyDlqPage {
        policy: (&policy).into(),
        page,
    })
}

fn check_inline_bound(bytes: Vec<u8>) -> Result<Vec<u8>> {
    if bytes.len() > MAX_VALUE_BYTES {
        return Err(Error::InvalidArgument(
            "serialized Auto-RAG metadata exceeds Store max value bytes".into(),
        ));
    }
    Ok(bytes)
}

pub(crate) fn encode_policy_inline(policy: &AutoRagPolicy) -> Result<Vec<u8>> {
    check_inline_bound(encode_policy(policy)?)
}

pub(crate) fn encode_stats_inline(stats: &AutoRagStats) -> Result<Vec<u8>> {
    check_inline_bound(encode_stats(stats)?)
}

pub(crate) fn encode_job_inline(job: &BucketAutoIndexJobRecord) -> Result<Vec<u8>> {
    check_inline_bound(encode_bucket_job(job)?)
}

pub(crate) fn encode_doc_meta_inline(meta: &AutoRagDocMeta) -> Result<Vec<u8>> {
    check_inline_bound(encode_doc_meta(meta)?)
}

pub(crate) fn load_idx_snap_with_key(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    key_buf: &mut Vec<u8>,
    prefix_len: usize,
    bucket: &str,
    object_key: &str,
) -> Result<Option<DocChunkIndexRecord>> {
    key_buf.truncate(prefix_len);
    append_object_digest_hex(key_buf, bucket, object_key);
    snap.get_with(key_buf, |raw| read_tagged_index_snap(slab, raw))
}

pub(crate) fn load_idx_snap_for_generation(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    policy_id: &str,
    generation: u64,
    bucket: &str,
    object_key: &str,
) -> Result<Option<DocChunkIndexRecord>> {
    let mut key_buf = idx_generation_prefix(policy_id, generation);
    let prefix_len = key_buf.len();
    key_buf.reserve(blake3::OUT_LEN * 2);
    load_idx_snap_with_key(snap, slab, &mut key_buf, prefix_len, bucket, object_key)
}

pub(crate) fn load_job_snap(
    snap: &Snapshot,
    bucket: &str,
) -> Result<Option<BucketAutoIndexJobRecord>> {
    let job = snap.get_with(&job_key(bucket), decode_bucket_job)?;
    if let Some(j) = &job {
        require_visible(snap, &j.policy_id)?;
    }
    Ok(job)
}

pub(crate) fn decode_doc_meta_inline(raw: &[u8]) -> Result<AutoRagDocMeta> {
    decode_doc_meta(raw)
}

pub(crate) fn encode_tagged_dlq(record: &AutoRagDlqRecord) -> Result<TaggedPayload> {
    TaggedPayload::encode(|prefix| encode_dlq_record_with_prefix(record, prefix))
}

pub(crate) fn encode_tagged_index(record: &DocChunkIndexRecord) -> Result<TaggedPayload> {
    TaggedPayload::encode(|prefix| encode_chunk_index_with_prefix(record, prefix))
}

pub(crate) fn read_tagged_index_snap(
    slab: &dyn SlabPort,
    raw: &[u8],
) -> Result<DocChunkIndexRecord> {
    decode_chunk_index(&decode_tagged_or_slab(slab, raw)?)
}

pub(crate) fn read_tagged_dlq_snap(slab: &dyn SlabPort, raw: &[u8]) -> Result<AutoRagDlqRecord> {
    decode_dlq_record(&decode_tagged_or_slab(slab, raw)?)
}

pub(crate) fn load_idx_snap(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    policy_id: &str,
    bucket: &str,
    object_key: &str,
) -> Result<Option<DocChunkIndexRecord>> {
    load_idx_snap_for_generation(snap, slab, policy_id, 0, bucket, object_key)
}

pub(crate) fn load_stats_snap(snap: &Snapshot, policy_id: &str) -> Result<AutoRagStats> {
    Ok(snap
        .get_with(&stats_key(policy_id), decode_stats)?
        .unwrap_or_else(|| AutoRagStats {
            policy_id: policy_id.to_owned(),
            ..AutoRagStats::default()
        }))
}

pub(crate) fn load_policy_snap(snap: &Snapshot, policy_id: &str) -> Result<Option<AutoRagPolicy>> {
    let policy = snap.get_with(&policy_key(policy_id), decode_policy)?;
    if policy.is_some() {
        require_visible(snap, policy_id)?;
    }
    Ok(policy)
}

/// Bounded physical-key page of visible Auto-RAG metadata entries.
/// `raw_scanned` counts raw entries read before staged filtering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VisiblePage<T> {
    pub entries: Vec<(Vec<u8>, T)>,
    pub raw_scanned: usize,
    pub next_after: Option<Vec<u8>>,
}

/// Decode one entry and invoke `visit` only when it is visible (non-staged) in `snap`.
pub(super) fn visit_visible_entry<K, T>(
    snap: &Snapshot,
    key: K,
    raw: &[u8],
    decode: fn(&[u8]) -> Result<T>,
    policy_id: fn(&T) -> &str,
    mut visit: impl FnMut(K, T) -> Result<()>,
) -> Result<()> {
    let entry = decode(raw)?;
    if !staged(snap, policy_id(&entry))? {
        visit(key, entry)?;
    }
    Ok(())
}

/// Scans at most `limit` physical rows under `prefix` strictly after `after`,
/// invoking `visit` only for visible rows. Returns `(raw_scanned, next_after)`.
fn visit_visible_page<T>(
    snap: &Snapshot,
    prefix: &[u8],
    after: Option<&[u8]>,
    limit: usize,
    decode: fn(&[u8]) -> Result<T>,
    policy_id: fn(&T) -> &str,
    mut visit: impl FnMut(Vec<u8>, T),
) -> Result<(usize, Option<Vec<u8>>)> {
    let page = snap.scan_prefix(prefix, after, limit.clamp(1, volume::tree::MAX_SCAN))?;
    let raw_scanned = page.entries.len();
    let next_after = page.next_cursor.clone();
    for (key, raw) in page.into_entries() {
        visit_visible_entry(snap, key, &raw, decode, policy_id, |k, v| {
            visit(k, v);
            Ok(())
        })?;
    }
    Ok((raw_scanned, next_after))
}

/// Scans at most `limit` raw entries under `prefix` strictly after `after`,
/// filtering out staged bucket records from the same snapshot while preserving
/// physical-key pagination and propagating decoding and storage errors.
pub(super) fn scan_visible_page<T>(
    snap: &Snapshot,
    prefix: &[u8],
    after: Option<&[u8]>,
    limit: usize,
    decode: fn(&[u8]) -> Result<T>,
    policy_id: fn(&T) -> &str,
) -> Result<VisiblePage<T>> {
    if limit == 0 {
        return Ok(VisiblePage {
            entries: Vec::new(),
            raw_scanned: 0,
            next_after: after.map(<[u8]>::to_vec),
        });
    }
    let mut entries = Vec::new();
    let (raw_scanned, next_after) =
        visit_visible_page(snap, prefix, after, limit, decode, policy_id, |k, v| {
            entries.push((k, v));
        })?;
    Ok(VisiblePage {
        entries,
        raw_scanned,
        next_after,
    })
}

pub(crate) const BOUNDED_SCAN_PAGE_LIMIT: usize = 16;
pub(crate) const AUTO_RAG_ROOT_PREFIX: &[u8] = b"\x82rag_";

pub(crate) fn before_slash_prefix(prefix: &[u8]) -> Vec<u8> {
    let mut out = prefix.to_vec();
    if let Some(last) = out.last_mut() {
        debug_assert_eq!(*last, b'/');
        *last = b'.';
    }
    out
}

pub(crate) fn has_disabled_reservation_snap(snap: &Snapshot, policy_id: &str) -> Result<bool> {
    Ok(snap
        .get_with(&disabled_reservation_key(policy_id), |_| Ok(()))?
        .is_some())
}

pub(super) enum ScanStep {
    Continue,
    Jump(Vec<u8>),
    Stop,
}

/// Stream at most `BOUNDED_SCAN_PAGE_LIMIT` physical rows per page (including
/// invisible staged rows) from one pinned `PrefixPageCursor`, reusing the
/// active B+Tree leaf cursor across pages.
pub(super) fn stream_bounded_pages(
    cursor: &mut volume::PrefixPageCursor,
    mut after: Option<Vec<u8>>,
    mut visit: impl FnMut(&Snapshot, &[u8], &[u8]) -> Result<ScanStep>,
) -> Result<()> {
    loop {
        let mut next_step = ScanStep::Continue;
        let (_, next_after) = cursor.visit_page(
            after.as_deref(),
            BOUNDED_SCAN_PAGE_LIMIT,
            |snap, key, raw| {
                if matches!(next_step, ScanStep::Continue) {
                    next_step = visit(snap, key, raw)?;
                }
                Ok(())
            },
        )?;
        match next_step {
            ScanStep::Stop => return Ok(()),
            ScanStep::Jump(target) => after = Some(target),
            ScanStep::Continue => match next_after {
                Some(next) => after = Some(next),
                None => return Ok(()),
            },
        }
    }
}

/// A point read must report the fence. A scan omits just the staged bucket
/// from the same snapshot and still propagates decoding and storage errors.
pub(super) fn scan_visible<T>(
    snap: &Snapshot,
    prefix: &[u8],
    decode: fn(&[u8]) -> Result<T>,
    policy_id: fn(&T) -> &str,
) -> Result<Vec<T>> {
    let mut out = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let (_, next_after) = visit_visible_page(
            snap,
            prefix,
            after.as_deref(),
            volume::tree::MAX_SCAN,
            decode,
            policy_id,
            |_, v| out.push(v),
        )?;
        after = next_after;
        if after.is_none() {
            return Ok(out);
        }
    }
}

pub(super) fn staged(snap: &Snapshot, id: &str) -> Result<bool> {
    Ok(contracts::auto_rag::is_bucket_auto_index_policy_id(id)
        && snap
            .get_with(&super::publication::stage_key(id), |_| Ok(()))?
            .is_some())
}

fn require_visible(snap: &Snapshot, id: &str) -> Result<()> {
    if staged(snap, id)? {
        return Err(Error::conflict("Auto-Index publication pending"));
    }
    Ok(())
}

pub(super) fn require_idle_snap(snap: &Snapshot, id: &str) -> Result<()> {
    require_visible(snap, id)?;
    let pfx = [AUTO_RAG_PUBLICATION_PREFIX, b"policy/", id.as_bytes(), b"/"].concat();
    if !snap.scan_prefix(&pfx, None, 1)?.entries.is_empty() {
        return Err(Error::conflict("Auto-RAG publication pending"));
    }
    Ok(())
}
