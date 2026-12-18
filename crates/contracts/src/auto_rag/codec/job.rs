#![forbid(unsafe_code)]
//! Sealed binary codecs for [`BucketAutoIndexJobRecord`] (`\x82rag_job/`) and
//! [`AutoRagDocMeta`] (`\x82rag_doc/`).

use super::{
    AUTO_RAG_WIRE_CONFIG, CODEC_VERSION, ENDIAN, MAX_BUCKET_BYTES, MAX_ETAG_BYTES,
    MAX_TABLE_OR_INDEX_BYTES, check_len, check_lens, decode_sealed, encode_sealed,
};
use crate::{
    auto_rag::{
        AutoRagDocMeta, BucketAutoIndexCreationIntent, BucketAutoIndexJobRecord,
        GenerationRetirement, MAX_AUTO_RAG_ID_BYTES, MAX_BUCKET_GENERATION_HISTORY,
        PendingGeneration, RetiringGeneration,
    },
    binary_serde::{WireInput, decode_prefix, encode_into},
    table::{MAX_GENERATION_FINGERPRINT_BYTES, TableGeneration, TableId, TableName},
    validation::MAX_OBJECT_KEY_BYTES,
};
use model::{
    Error, Result,
    binary::{Magic, open_sealed_frame, seal_versioned_frame},
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

pub const AUTO_RAG_JOB_MAGIC: &[u8; 8] = &Magic::AutoRagJob.as_8();
pub const AUTO_RAG_DOC_MAGIC: &[u8; 8] = &Magic::AutoRagDoc.as_8();
const AUTO_RAG_CREATION_MAGIC: &[u8; 8] = &Magic::AutoRagCreation.as_8();

type RetiringHead = (u64, TableId, u64, u64);
type RetiringTail = (Option<u64>, bool, GenerationRetirement);

#[derive(Serialize, Deserialize)]
struct JobHead<'a> {
    bucket: Cow<'a, str>,
    policy_id: Cow<'a, str>,
    target_table: Cow<'a, str>,
    active_generation: u64,
    active_table_id: TableId,
    active_provider_fingerprint: Cow<'a, str>,
    backfill_cursor_after_key: Option<Cow<'a, str>>,
    backfill_done: bool,
    backfill_indexed: u64,
    backfill_pending: u64,
    backfill_failed: u64,
    pending_generation: Option<Cow<'a, PendingGeneration>>,
    retiring_heads: Vec<RetiringHead>,
    last_reconciled_ms: Option<u64>,
    updated_at_ms: u64,
    owned: bool,
    activated_at: u64,
}

fn check_job(j: &BucketAutoIndexJobRecord, decode: bool) -> Result<()> {
    check_lens(
        decode,
        &[
            (j.bucket.len(), MAX_BUCKET_BYTES, "bucket"),
            (j.policy_id.len(), MAX_AUTO_RAG_ID_BYTES, "policy_id"),
            (
                j.target_table.len(),
                MAX_TABLE_OR_INDEX_BYTES,
                "target_table",
            ),
            (
                j.active_provider_fingerprint.len(),
                MAX_GENERATION_FINGERPRINT_BYTES,
                "active_provider_fingerprint",
            ),
            (
                j.backfill_cursor_after_key.as_deref().map_or(0, str::len),
                MAX_OBJECT_KEY_BYTES,
                "backfill_cursor_after_key",
            ),
            (
                j.retiring_generations.len(),
                MAX_BUCKET_GENERATION_HISTORY,
                "retiring_generations",
            ),
        ],
    )?;
    if let Some(p) = &j.pending_generation {
        check_lens(
            decode,
            &[
                (
                    p.provider_fingerprint.len(),
                    MAX_GENERATION_FINGERPRINT_BYTES,
                    "pending_provider_fingerprint",
                ),
                (
                    p.cursor_after_key.as_deref().map_or(0, str::len),
                    MAX_OBJECT_KEY_BYTES,
                    "pending_cursor_after_key",
                ),
            ],
        )?;
    }
    Ok(())
}

/// Encode [`BucketAutoIndexJobRecord`] into a compact BLAKE3-sealed binary frame.
pub fn encode_bucket_job(job: &BucketAutoIndexJobRecord) -> Result<Vec<u8>> {
    check_job(job, false)?;
    let head = JobHead {
        bucket: Cow::Borrowed(&job.bucket),
        policy_id: Cow::Borrowed(&job.policy_id),
        target_table: Cow::Borrowed(&job.target_table),
        active_generation: job.active_generation,
        active_table_id: job.active_table_id,
        active_provider_fingerprint: Cow::Borrowed(&job.active_provider_fingerprint),
        backfill_cursor_after_key: job.backfill_cursor_after_key.as_deref().map(Cow::Borrowed),
        backfill_done: job.backfill_done,
        backfill_indexed: job.backfill_indexed,
        backfill_pending: job.backfill_pending,
        backfill_failed: job.backfill_failed,
        pending_generation: job.pending_generation.as_ref().map(Cow::Borrowed),
        retiring_heads: job
            .retiring_generations
            .iter()
            .map(|r| (r.generation, r.table_id, r.swapped_at_ms, r.drain_until_ms))
            .collect(),
        last_reconciled_ms: job.last_reconciled_ms,
        updated_at_ms: job.updated_at_ms,
        owned: job.owned,
        activated_at: job.activated_at,
    };
    seal_versioned_frame(AUTO_RAG_JOB_MAGIC, CODEC_VERSION, ENDIAN, 256, |w| {
        encode_into(w.as_mut_vec(), &head, AUTO_RAG_WIRE_CONFIG)?;
        for r in &job.retiring_generations {
            encode_into(
                w.as_mut_vec(),
                &(r.activated_at, r.owned, r.state),
                AUTO_RAG_WIRE_CONFIG,
            )?;
        }
        Ok(())
    })
}

/// Decode a BLAKE3-sealed binary [`BucketAutoIndexJobRecord`] frame.
pub fn decode_bucket_job(bytes: &[u8]) -> Result<BucketAutoIndexJobRecord> {
    let reader = open_sealed_frame(
        bytes,
        AUTO_RAG_JOB_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        "auto_rag bucket job",
    )?;
    let mut input = WireInput::from_slice(reader.remaining());
    let h: JobHead<'_> = decode_prefix(&mut input, AUTO_RAG_WIRE_CONFIG)?;
    check_len(
        h.retiring_heads.len(),
        MAX_BUCKET_GENERATION_HISTORY,
        "retiring_generations",
        true,
    )?;
    let mut retiring_generations = Vec::with_capacity(h.retiring_heads.len());
    for (generation, table_id, swapped_at_ms, drain_until_ms) in h.retiring_heads {
        let (activated_at, owned, state): RetiringTail =
            decode_prefix(&mut input, AUTO_RAG_WIRE_CONFIG)?;
        retiring_generations.push(RetiringGeneration {
            generation,
            table_id,
            activated_at,
            state,
            owned,
            swapped_at_ms,
            drain_until_ms,
        });
    }
    if !input.is_empty() {
        return Err(Error::corruption(
            "corrupt auto_rag bucket job: trailing bytes",
        ));
    }
    let job = BucketAutoIndexJobRecord {
        bucket: h.bucket.into_owned(),
        policy_id: h.policy_id.into_owned(),
        target_table: h.target_table.into_owned(),
        active_generation: h.active_generation,
        active_table_id: h.active_table_id,
        owned: h.owned,
        activated_at: h.activated_at,
        active_provider_fingerprint: h.active_provider_fingerprint.into_owned(),
        backfill_cursor_after_key: h.backfill_cursor_after_key.map(Cow::into_owned),
        backfill_done: h.backfill_done,
        backfill_indexed: h.backfill_indexed,
        backfill_pending: h.backfill_pending,
        backfill_failed: h.backfill_failed,
        pending_generation: h.pending_generation.map(Cow::into_owned),
        retiring_generations,
        last_reconciled_ms: h.last_reconciled_ms,
        updated_at_ms: h.updated_at_ms,
    };
    check_job(&job, true)?;
    Ok(job)
}

pub fn encode_doc_meta(meta: &AutoRagDocMeta) -> Result<Vec<u8>> {
    check_len(
        meta.etag.as_deref().map_or(0, str::len),
        MAX_ETAG_BYTES,
        "etag",
        false,
    )?;
    encode_sealed(AUTO_RAG_DOC_MAGIC, CODEC_VERSION, 64, meta)
}

pub fn decode_doc_meta(bytes: &[u8]) -> Result<AutoRagDocMeta> {
    let meta: AutoRagDocMeta = decode_sealed(
        bytes,
        AUTO_RAG_DOC_MAGIC,
        CODEC_VERSION,
        "auto_rag doc meta",
    )?;
    check_len(
        meta.etag.as_deref().map_or(0, str::len),
        MAX_ETAG_BYTES,
        "etag",
        true,
    )?;
    Ok(meta)
}

fn validate_creation_intent(intent: &BucketAutoIndexCreationIntent) -> Result<()> {
    TableName::validate_str(&intent.target_table)?;
    if intent.incarnation == 0 {
        return Err(Error::InvalidArgument(
            "bucket table intent requires an incarnation".into(),
        ));
    }
    TableGeneration {
        n: 0,
        provider_fingerprint: intent.provider_fingerprint.clone(),
        activated_at_ms: None,
    }
    .validate()
}

pub fn encode_bucket_creation_intent(intent: &BucketAutoIndexCreationIntent) -> Result<Vec<u8>> {
    validate_creation_intent(intent)?;
    encode_sealed(AUTO_RAG_CREATION_MAGIC, CODEC_VERSION, 128, intent)
}

pub fn decode_bucket_creation_intent(bytes: &[u8]) -> Result<BucketAutoIndexCreationIntent> {
    let intent: BucketAutoIndexCreationIntent = decode_sealed(
        bytes,
        AUTO_RAG_CREATION_MAGIC,
        CODEC_VERSION,
        "bucket table creation intent",
    )?;
    validate_creation_intent(&intent).map_err(|err| Error::Corruption(err.to_string().into()))?;
    Ok(intent)
}
