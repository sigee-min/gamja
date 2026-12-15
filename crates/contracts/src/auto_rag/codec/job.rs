#![forbid(unsafe_code)]
//! Sealed binary codecs for [`BucketAutoIndexJobRecord`] (`\x82rag_job/`) and
//! [`AutoRagDocMeta`] (`\x82rag_doc/`).

use super::{CODEC_VERSION, ENDIAN, MAX_BUCKET_BYTES, MAX_ETAG_BYTES, MAX_TABLE_OR_INDEX_BYTES};
use crate::{
    auto_rag::{
        AutoRagDocMeta, BucketAutoIndexCreationIntent, BucketAutoIndexJobRecord,
        GenerationRetirement, MAX_AUTO_RAG_ID_BYTES, MAX_BUCKET_GENERATION_HISTORY,
        PendingGeneration, RetiringGeneration,
    },
    table::{MAX_GENERATION_FINGERPRINT_BYTES, TableGeneration, TableId, TableName},
    validation::MAX_OBJECT_KEY_BYTES,
};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Magic, open_sealed_frame, seal_versioned_frame},
};

/// Sealed frame magic for [`BucketAutoIndexJobRecord`] under `\x82rag_job/`.
pub const AUTO_RAG_JOB_MAGIC: &[u8; 8] = &Magic::AutoRagJob.as_8();

/// Sealed frame magic for [`AutoRagDocMeta`] under `\x82rag_doc/`.
pub const AUTO_RAG_DOC_MAGIC: &[u8; 8] = &Magic::AutoRagDoc.as_8();

fn write_pending_generation(w: &mut BinaryWriter, pending: &PendingGeneration) -> Result<()> {
    w.write_u64(pending.generation, ENDIAN);
    w.write_u64(pending.table_id.get(), ENDIAN);
    w.write_str_u16(
        &pending.provider_fingerprint,
        MAX_GENERATION_FINGERPRINT_BYTES,
        "pending_provider_fingerprint",
        ENDIAN,
    )?;
    w.write_opt_str_u16(
        pending.cursor_after_key.as_deref(),
        MAX_OBJECT_KEY_BYTES,
        "pending_cursor_after_key",
        ENDIAN,
    )?;
    w.write_u64(pending.indexed, ENDIAN);
    w.write_u64(pending.pending, ENDIAN);
    w.write_u64(pending.failed, ENDIAN);
    Ok(())
}

fn read_pending_generation(r: &mut BinaryReader<'_>) -> Result<PendingGeneration> {
    let generation = r.read_u64(ENDIAN)?;
    let table_id = TableId(r.read_u64(ENDIAN)?);
    let provider_fingerprint = r
        .read_str_u16(
            MAX_GENERATION_FINGERPRINT_BYTES,
            "pending_provider_fingerprint",
            ENDIAN,
        )?
        .to_owned();
    let cursor_after_key = r
        .read_opt_str_u16(MAX_OBJECT_KEY_BYTES, "pending_cursor_after_key", ENDIAN)?
        .map(str::to_owned);
    let indexed = r.read_u64(ENDIAN)?;
    let pending = r.read_u64(ENDIAN)?;
    let failed = r.read_u64(ENDIAN)?;
    Ok(PendingGeneration {
        generation,
        table_id,
        provider_fingerprint,
        cursor_after_key,
        indexed,
        pending,
        failed,
    })
}

/// Encode [`BucketAutoIndexJobRecord`] into a compact BLAKE3-sealed binary frame.
pub fn encode_bucket_job(job: &BucketAutoIndexJobRecord) -> Result<Vec<u8>> {
    seal_versioned_frame(AUTO_RAG_JOB_MAGIC, CODEC_VERSION, ENDIAN, 256, |w| {
        w.write_str_u16(&job.bucket, MAX_BUCKET_BYTES, "bucket", ENDIAN)?;
        w.write_str_u16(&job.policy_id, MAX_AUTO_RAG_ID_BYTES, "policy_id", ENDIAN)?;
        w.write_str_u16(
            &job.target_table,
            MAX_TABLE_OR_INDEX_BYTES,
            "target_table",
            ENDIAN,
        )?;
        w.write_u64(job.active_generation, ENDIAN);
        w.write_u64(job.active_table_id.get(), ENDIAN);
        w.write_str_u16(
            &job.active_provider_fingerprint,
            MAX_GENERATION_FINGERPRINT_BYTES,
            "active_provider_fingerprint",
            ENDIAN,
        )?;
        w.write_opt_str_u16(
            job.backfill_cursor_after_key.as_deref(),
            MAX_OBJECT_KEY_BYTES,
            "backfill_cursor_after_key",
            ENDIAN,
        )?;
        w.write_bool(job.backfill_done);
        w.write_u64(job.backfill_indexed, ENDIAN);
        w.write_u64(job.backfill_pending, ENDIAN);
        w.write_u64(job.backfill_failed, ENDIAN);
        match &job.pending_generation {
            None => w.write_u8(0),
            Some(pending) => {
                w.write_u8(1);
                write_pending_generation(w, pending)?;
            }
        }
        w.write_len_u32(
            job.retiring_generations.len(),
            MAX_BUCKET_GENERATION_HISTORY,
            "retiring_generations",
            ENDIAN,
        )?;
        for ret in &job.retiring_generations {
            w.write_u64(ret.generation, ENDIAN);
            w.write_u64(ret.table_id.get(), ENDIAN);
            w.write_u64(ret.swapped_at_ms, ENDIAN);
            w.write_u64(ret.drain_until_ms, ENDIAN);
        }
        match job.last_reconciled_ms {
            None => w.write_u8(0),
            Some(ts) => {
                w.write_u8(1);
                w.write_u64(ts, ENDIAN);
            }
        }
        w.write_u64(job.updated_at_ms, ENDIAN);
        w.write_bool(job.owned);
        w.write_u64(job.activated_at, ENDIAN);
        for ret in &job.retiring_generations {
            w.write_bool(ret.activated_at.is_some());
            if let Some(timestamp) = ret.activated_at {
                w.write_u64(timestamp, ENDIAN);
            }
            w.write_bool(ret.owned);
            w.write_u8(match ret.state {
                GenerationRetirement::Pending => 0,
                GenerationRetirement::Retiring => 1,
                GenerationRetirement::Dropped => 2,
            });
        }
        Ok(())
    })
}

/// Decode a BLAKE3-sealed binary [`BucketAutoIndexJobRecord`] frame.
pub fn decode_bucket_job(bytes: &[u8]) -> Result<BucketAutoIndexJobRecord> {
    let mut r = open_sealed_frame(
        bytes,
        AUTO_RAG_JOB_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        "auto_rag bucket job",
    )?;
    let bucket = r
        .read_str_u16(MAX_BUCKET_BYTES, "bucket", ENDIAN)?
        .to_owned();
    let policy_id = r
        .read_str_u16(MAX_AUTO_RAG_ID_BYTES, "policy_id", ENDIAN)?
        .to_owned();
    let target_table = r
        .read_str_u16(MAX_TABLE_OR_INDEX_BYTES, "target_table", ENDIAN)?
        .to_owned();
    let active_generation = r.read_u64(ENDIAN)?;
    let active_table_id = TableId(r.read_u64(ENDIAN)?);
    let active_provider_fingerprint = r
        .read_str_u16(
            MAX_GENERATION_FINGERPRINT_BYTES,
            "active_provider_fingerprint",
            ENDIAN,
        )?
        .to_owned();
    let backfill_cursor_after_key = r
        .read_opt_str_u16(MAX_OBJECT_KEY_BYTES, "backfill_cursor_after_key", ENDIAN)?
        .map(str::to_owned);
    let backfill_done = r.read_bool()?;
    let backfill_indexed = r.read_u64(ENDIAN)?;
    let backfill_pending = r.read_u64(ENDIAN)?;
    let backfill_failed = r.read_u64(ENDIAN)?;
    let pending_generation = match r.read_u8()? {
        0 => None,
        1 => Some(read_pending_generation(&mut r)?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt auto_rag job: invalid pending_generation tag {other}").into(),
            ));
        }
    };
    let ret_len = r.read_len_u32(
        MAX_BUCKET_GENERATION_HISTORY,
        "retiring_generations",
        ENDIAN,
    )?;
    let mut retiring_generations = Vec::with_capacity(ret_len);
    for _ in 0..ret_len {
        retiring_generations.push(RetiringGeneration {
            generation: r.read_u64(ENDIAN)?,
            table_id: TableId(r.read_u64(ENDIAN)?),
            activated_at: None,
            state: GenerationRetirement::Pending,
            owned: false,
            swapped_at_ms: r.read_u64(ENDIAN)?,
            drain_until_ms: r.read_u64(ENDIAN)?,
        });
    }
    let last_reconciled_ms = match r.read_u8()? {
        0 => None,
        1 => Some(r.read_u64(ENDIAN)?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt auto_rag job: invalid last_reconciled_ms tag {other}").into(),
            ));
        }
    };
    let updated_at_ms = r.read_u64(ENDIAN)?;
    let owned = r.read_bool()?;
    let activated_at = r.read_u64(ENDIAN)?;
    for ret in &mut retiring_generations {
        if r.read_bool()? {
            ret.activated_at = Some(r.read_u64(ENDIAN)?);
        }
        ret.owned = r.read_bool()?;
        ret.state = match r.read_u8()? {
            0 => GenerationRetirement::Pending,
            1 => GenerationRetirement::Retiring,
            2 => GenerationRetirement::Dropped,
            _ => {
                return Err(Error::corruption(
                    "invalid auto-index generation retirement state",
                ));
            }
        };
    }
    r.finish()?;
    Ok(BucketAutoIndexJobRecord {
        bucket,
        policy_id,
        target_table,
        active_generation,
        active_table_id,
        owned,
        activated_at,
        active_provider_fingerprint,
        backfill_cursor_after_key,
        backfill_done,
        backfill_indexed,
        backfill_pending,
        backfill_failed,
        pending_generation,
        retiring_generations,
        last_reconciled_ms,
        updated_at_ms,
    })
}

/// Encode [`AutoRagDocMeta`] into a compact BLAKE3-sealed binary frame.
pub fn encode_doc_meta(meta: &AutoRagDocMeta) -> Result<Vec<u8>> {
    seal_versioned_frame(AUTO_RAG_DOC_MAGIC, CODEC_VERSION, ENDIAN, 64, |w| {
        w.write_opt_str_u16(meta.etag.as_deref(), MAX_ETAG_BYTES, "etag", ENDIAN)?;
        w.write_u64(meta.indexed_at_ms, ENDIAN);
        Ok(())
    })
}

/// Decode a BLAKE3-sealed binary [`AutoRagDocMeta`] frame.
pub fn decode_doc_meta(bytes: &[u8]) -> Result<AutoRagDocMeta> {
    let mut r = open_sealed_frame(
        bytes,
        AUTO_RAG_DOC_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        "auto_rag doc meta",
    )?;
    let etag = r
        .read_opt_str_u16(MAX_ETAG_BYTES, "etag", ENDIAN)?
        .map(str::to_owned);
    let indexed_at_ms = r.read_u64(ENDIAN)?;
    r.finish()?;
    Ok(AutoRagDocMeta {
        etag,
        indexed_at_ms,
    })
}

const AUTO_RAG_CREATION_MAGIC: &[u8; 8] = &Magic::AutoRagCreation.as_8();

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
    seal_versioned_frame(AUTO_RAG_CREATION_MAGIC, CODEC_VERSION, ENDIAN, 128, |w| {
        w.write_str_u16(
            &intent.target_table,
            MAX_TABLE_OR_INDEX_BYTES,
            "target_table",
            ENDIAN,
        )?;
        w.write_u64(intent.incarnation, ENDIAN);
        w.write_str_u16(
            &intent.provider_fingerprint,
            MAX_GENERATION_FINGERPRINT_BYTES,
            "provider_fingerprint",
            ENDIAN,
        )
    })
}

pub fn decode_bucket_creation_intent(bytes: &[u8]) -> Result<BucketAutoIndexCreationIntent> {
    let mut r = open_sealed_frame(
        bytes,
        AUTO_RAG_CREATION_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        "bucket table creation intent",
    )?;
    let intent = BucketAutoIndexCreationIntent {
        target_table: r
            .read_str_u16(MAX_TABLE_OR_INDEX_BYTES, "target_table", ENDIAN)?
            .to_owned(),
        incarnation: r.read_u64(ENDIAN)?,
        provider_fingerprint: r
            .read_str_u16(
                MAX_GENERATION_FINGERPRINT_BYTES,
                "provider_fingerprint",
                ENDIAN,
            )?
            .to_owned(),
    };
    r.finish()?;
    validate_creation_intent(&intent).map_err(|err| Error::Corruption(err.to_string().into()))?;
    Ok(intent)
}
