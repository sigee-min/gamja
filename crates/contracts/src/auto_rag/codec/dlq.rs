#![forbid(unsafe_code)]

use super::{
    CODEC_VERSION, ENDIAN, MAX_BUCKET_BYTES, MAX_ERROR_BYTES, MAX_ETAG_BYTES,
    MAX_MODEL_OR_TYPE_BYTES, MAX_PREALLOC,
};
use crate::{
    auto_rag::{
        AutoRagDlqEntry, AutoRagEventKind, AutoRagObjectEvent, MAX_AUTO_RAG_ID_BYTES,
        MAX_AUTO_RAG_OBJECT_BYTES, MAX_AUTO_RAG_SOURCE_CHUNKS,
    },
    validation::MAX_OBJECT_KEY_BYTES,
};
use model::{
    Error, Result,
    binary::{
        BinaryReader, BinaryWriter, Magic, open_sealed_frame, seal_versioned_frame,
        seal_versioned_frame_with_prefix,
    },
};

/// Sealed frame magic for standalone [`AutoRagDlqEntry`] records.
pub const AUTO_RAG_DLQ_ENTRY_MAGIC: &[u8; 8] = &Magic::AutoRagDlqEntry.as_8();
/// Sealed frame magic for [`AutoRagDlqRecord`] entries persisted under `\x82rag_dlq/`.
pub const AUTO_RAG_DLQ_RECORD_MAGIC: &[u8; 8] = &Magic::AutoRagDlqRecord.as_8();
const RECORD_LABEL: &str = "auto_rag dlq record";

/// Only an explicitly offline producer can replay a payload without an authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DlqSource {
    Unbound,
    Offline,
    Catalog {
        dataset: model::DatasetId,
        revision: u64,
    },
}

/// Combined dead-letter queue record persisted under `\x82rag_dlq/`, pairing the
/// operator-visible [`AutoRagDlqEntry`] with the replayable [`AutoRagObjectEvent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoRagDlqRecord {
    pub entry: AutoRagDlqEntry,
    pub event: AutoRagObjectEvent,
    /// Catalog dataset and last observed source revision. Legacy records lack this proof.
    pub source: DlqSource,
}

impl AutoRagDlqRecord {
    /// Construct a codec-bounded durable DLQ record that preserves event identity
    /// (`entry_id`, `policy_id`, `event_id`, `bucket`, `object_key`) and replayable
    /// event data (`payload`, `source_chunks`) while bounding oversized non-essential
    /// metadata (`content_type`, `etag`) and diagnostic `error` fields to the sealed
    /// DLQ codec limits.
    ///
    /// Fails closed if `event` violates [`AutoRagObjectEvent::validate`], ensuring
    /// accepted replay data is never silently discarded.
    pub fn bounded(mut entry: AutoRagDlqEntry, mut event: AutoRagObjectEvent) -> Result<Self> {
        event.validate()?;
        if let Some(ct) = event.content_type.as_mut() {
            model::text::truncate_utf8_in_place(ct, MAX_MODEL_OR_TYPE_BYTES);
        }
        if let Some(etag) = event.etag.as_mut() {
            model::text::truncate_utf8_in_place(etag, MAX_ETAG_BYTES);
        }
        entry.error = super::bound_dlq_error(&entry.error);
        Ok(Self {
            entry,
            event,
            source: DlqSource::Unbound,
        })
    }
}

fn write_dlq_entry_body(writer: &mut BinaryWriter, entry: &AutoRagDlqEntry) -> Result<()> {
    writer.write_str_u16(&entry.entry_id, MAX_AUTO_RAG_ID_BYTES, "entry_id", ENDIAN)?;
    writer.write_str_u16(&entry.policy_id, MAX_AUTO_RAG_ID_BYTES, "policy_id", ENDIAN)?;
    writer.write_str_u16(
        &entry.event_type,
        MAX_MODEL_OR_TYPE_BYTES,
        "event_type",
        ENDIAN,
    )?;
    writer.write_str_u16(&entry.bucket, MAX_BUCKET_BYTES, "bucket", ENDIAN)?;
    writer.write_str_u16(
        &entry.object_key,
        MAX_OBJECT_KEY_BYTES,
        "object_key",
        ENDIAN,
    )?;
    writer.write_str_u32(&entry.error, MAX_ERROR_BYTES, "error", ENDIAN)?;
    writer.write_u32(entry.retry_count, ENDIAN);
    writer.write_u64(entry.failed_at_ms, ENDIAN);
    Ok(())
}

fn read_dlq_entry_body(reader: &mut BinaryReader<'_>) -> Result<AutoRagDlqEntry> {
    let entry_id = reader
        .read_str_u16(MAX_AUTO_RAG_ID_BYTES, "entry_id", ENDIAN)?
        .to_owned();
    let policy_id = reader
        .read_str_u16(MAX_AUTO_RAG_ID_BYTES, "policy_id", ENDIAN)?
        .to_owned();
    let event_type = reader
        .read_str_u16(MAX_MODEL_OR_TYPE_BYTES, "event_type", ENDIAN)?
        .to_owned();
    let bucket = reader
        .read_str_u16(MAX_BUCKET_BYTES, "bucket", ENDIAN)?
        .to_owned();
    let object_key = reader
        .read_str_u16(MAX_OBJECT_KEY_BYTES, "object_key", ENDIAN)?
        .to_owned();
    let error = reader
        .read_str_u32(MAX_ERROR_BYTES, "error", ENDIAN)?
        .to_owned();
    let retry_count = reader.read_u32(ENDIAN)?;
    let failed_at_ms = reader.read_u64(ENDIAN)?;
    Ok(AutoRagDlqEntry {
        entry_id,
        policy_id,
        event_type,
        bucket,
        object_key,
        error,
        retry_count,
        failed_at_ms,
    })
}

fn write_object_event_body(writer: &mut BinaryWriter, event: &AutoRagObjectEvent) -> Result<()> {
    writer.write_str_u16(&event.event_id, MAX_AUTO_RAG_ID_BYTES, "event_id", ENDIAN)?;
    writer.write_u8(match event.kind {
        AutoRagEventKind::Put => 0,
        AutoRagEventKind::Delete => 1,
    });
    writer.write_str_u16(&event.bucket, MAX_BUCKET_BYTES, "bucket", ENDIAN)?;
    writer.write_str_u16(
        &event.object_key,
        MAX_OBJECT_KEY_BYTES,
        "object_key",
        ENDIAN,
    )?;
    writer.write_opt_str_u16(event.etag.as_deref(), MAX_ETAG_BYTES, "etag", ENDIAN)?;
    writer.write_opt_str_u16(
        event.content_type.as_deref(),
        MAX_MODEL_OR_TYPE_BYTES,
        "content_type",
        ENDIAN,
    )?;
    writer.write_u64(event.timestamp_ms, ENDIAN);

    let max_payload = MAX_AUTO_RAG_OBJECT_BYTES as usize;
    match &event.payload {
        None => writer.write_u8(0),
        Some(bytes) => {
            writer.write_u8(1);
            writer.write_bytes_u32(bytes, max_payload, "event_payload", ENDIAN)?;
        }
    }
    match &event.source_chunks {
        None => writer.write_u8(0),
        Some(chunks) => {
            writer.write_u8(1);
            writer.write_len_u32(
                chunks.len(),
                MAX_AUTO_RAG_SOURCE_CHUNKS,
                "source_chunks",
                ENDIAN,
            )?;
            let mut total_bytes = 0u64;
            for chunk in chunks {
                total_bytes = total_bytes.saturating_add(chunk.len() as u64);
                if total_bytes > MAX_AUTO_RAG_OBJECT_BYTES {
                    return Err(Error::InvalidArgument(
                        "Auto-RAG event source_chunks total size exceeds MAX_AUTO_RAG_OBJECT_BYTES"
                            .into(),
                    ));
                }
                writer.write_bytes_u32(chunk, max_payload, "source_chunk", ENDIAN)?;
            }
        }
    }
    Ok(())
}

fn read_object_event_body(reader: &mut BinaryReader<'_>) -> Result<AutoRagObjectEvent> {
    let event_id = reader
        .read_str_u16(MAX_AUTO_RAG_ID_BYTES, "event_id", ENDIAN)?
        .to_owned();
    let kind = match reader.read_u8()? {
        0 => AutoRagEventKind::Put,
        1 => AutoRagEventKind::Delete,
        other => {
            return Err(Error::Corruption(
                format!("corrupt auto_rag event kind tag {other}").into(),
            ));
        }
    };
    let bucket = reader
        .read_str_u16(MAX_BUCKET_BYTES, "bucket", ENDIAN)?
        .to_owned();
    let object_key = reader
        .read_str_u16(MAX_OBJECT_KEY_BYTES, "object_key", ENDIAN)?
        .to_owned();
    let etag = reader
        .read_opt_str_u16(MAX_ETAG_BYTES, "etag", ENDIAN)?
        .map(str::to_owned);
    let content_type = reader
        .read_opt_str_u16(MAX_MODEL_OR_TYPE_BYTES, "content_type", ENDIAN)?
        .map(str::to_owned);
    let timestamp_ms = reader.read_u64(ENDIAN)?;

    let max_payload = MAX_AUTO_RAG_OBJECT_BYTES as usize;
    let payload = match reader.read_u8()? {
        0 => None,
        1 => Some(
            reader
                .read_bytes_u32(max_payload, "event_payload", ENDIAN)?
                .to_vec(),
        ),
        other => {
            return Err(Error::Corruption(
                format!("corrupt auto_rag event_payload tag {other}").into(),
            ));
        }
    };
    let source_chunks = match reader.read_u8()? {
        0 => None,
        1 => {
            let count = reader.read_len_u32(MAX_AUTO_RAG_SOURCE_CHUNKS, "source_chunks", ENDIAN)?;
            let mut chunks = Vec::with_capacity(count.min(MAX_PREALLOC));
            let mut total_bytes = 0u64;
            for _ in 0..count {
                let chunk = reader.read_bytes_u32(max_payload, "source_chunk", ENDIAN)?;
                total_bytes = total_bytes.saturating_add(chunk.len() as u64);
                if total_bytes > MAX_AUTO_RAG_OBJECT_BYTES {
                    return Err(Error::Corruption(
                        "corrupt auto_rag source_chunks exceeds MAX_AUTO_RAG_OBJECT_BYTES".into(),
                    ));
                }
                chunks.push(chunk.to_vec());
            }
            Some(chunks)
        }
        other => {
            return Err(Error::Corruption(
                format!("corrupt auto_rag source_chunks tag {other}").into(),
            ));
        }
    };
    Ok(AutoRagObjectEvent {
        event_id,
        kind,
        bucket,
        object_key,
        etag,
        content_type,
        timestamp_ms,
        payload,
        source_chunks,
    })
}

/// Encode a standalone [`AutoRagDlqEntry`] into a compact BLAKE3-sealed binary frame.
pub fn encode_dlq_entry(entry: &AutoRagDlqEntry) -> Result<Vec<u8>> {
    seal_versioned_frame(AUTO_RAG_DLQ_ENTRY_MAGIC, CODEC_VERSION, ENDIAN, 256, |w| {
        write_dlq_entry_body(w, entry)
    })
}

/// Decode a BLAKE3-sealed binary [`AutoRagDlqEntry`] frame. Rejects legacy JSON fail-closed.
pub fn decode_dlq_entry(bytes: &[u8]) -> Result<AutoRagDlqEntry> {
    let mut r = open_sealed_frame(
        bytes,
        AUTO_RAG_DLQ_ENTRY_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        "auto_rag dlq entry",
    )?;
    let entry = read_dlq_entry_body(&mut r)?;
    r.finish()?;
    Ok(entry)
}

/// Encode a persisted [`AutoRagDlqRecord`] into a compact BLAKE3-sealed binary frame.
pub fn encode_dlq_record(record: &AutoRagDlqRecord) -> Result<Vec<u8>> {
    encode_dlq_record_with_prefix(record, &[])
}

/// Encode a caller-owned prefix and a persisted DLQ frame in the same buffer.
pub fn encode_dlq_record_with_prefix(record: &AutoRagDlqRecord, prefix: &[u8]) -> Result<Vec<u8>> {
    let payload_hint = record
        .event
        .payload
        .as_ref()
        .map_or(0, Vec::len)
        .saturating_add(
            record
                .event
                .source_chunks
                .as_ref()
                .map_or(0, |chunks| chunks.iter().map(Vec::len).sum()),
        );
    seal_versioned_frame_with_prefix(
        prefix,
        AUTO_RAG_DLQ_RECORD_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        512usize.saturating_add(payload_hint),
        |w| {
            write_dlq_entry_body(w, &record.entry)?;
            write_object_event_body(w, &record.event)?;
            match record.source {
                DlqSource::Unbound => {}
                DlqSource::Offline => w.write_u8(1),
                DlqSource::Catalog { dataset, revision } => {
                    w.write_u8(2);
                    w.write_u64_be(dataset.0);
                    w.write_u64_be(revision);
                }
            }
            Ok(())
        },
    )
}

fn open_dlq_record(bytes: &[u8]) -> Result<BinaryReader<'_>> {
    open_sealed_frame(
        bytes,
        AUTO_RAG_DLQ_RECORD_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        RECORD_LABEL,
    )
}

/// Read the summary without decoding the event. A complete frame is seal-verified.
/// A partial frame must come from an independently verified first extent.
pub fn project_dlq_record_entry(bytes: &[u8], complete: bool) -> Result<AutoRagDlqEntry> {
    let mut reader = if complete {
        open_dlq_record(bytes)?
    } else {
        let mut reader = BinaryReader::new(bytes, RECORD_LABEL);
        if reader.read_header(AUTO_RAG_DLQ_RECORD_MAGIC, ENDIAN)? != CODEC_VERSION {
            return Err(Error::corruption("unsupported Auto-RAG DLQ record version"));
        }
        reader
    };
    read_dlq_entry_body(&mut reader)
}

/// Decode a BLAKE3-sealed binary [`AutoRagDlqRecord`] frame. Rejects legacy JSON fail-closed.
pub fn decode_dlq_record(bytes: &[u8]) -> Result<AutoRagDlqRecord> {
    let mut r = open_dlq_record(bytes)?;
    let entry = read_dlq_entry_body(&mut r)?;
    let event = read_object_event_body(&mut r)?;
    let source = if r.is_empty() {
        DlqSource::Unbound
    } else {
        match r.read_u8()? {
            1 => DlqSource::Offline,
            2 => DlqSource::Catalog {
                dataset: model::DatasetId(r.read_u64_be()?),
                revision: r.read_u64_be()?,
            },
            _ => return Err(Error::corruption("invalid Auto-RAG DLQ source")),
        }
    };
    r.finish()?;
    Ok(AutoRagDlqRecord {
        entry,
        event,
        source,
    })
}
