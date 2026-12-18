#![forbid(unsafe_code)]

use super::{
    AUTO_RAG_WIRE_CONFIG, CODEC_VERSION, ENDIAN, MAX_BUCKET_BYTES, MAX_ERROR_BYTES, MAX_ETAG_BYTES,
    MAX_MODEL_OR_TYPE_BYTES, check_len, check_lens, decode_sealed, encode_sealed,
};
use crate::{
    auto_rag::{
        AutoRagDlqEntry, AutoRagObjectEvent, MAX_AUTO_RAG_ID_BYTES, MAX_AUTO_RAG_OBJECT_BYTES,
        MAX_AUTO_RAG_SOURCE_CHUNKS,
    },
    binary_serde::{WireInput, decode_prefix, encode_into},
    validation::MAX_OBJECT_KEY_BYTES,
};
use model::{
    Error, Result,
    binary::{BinaryReader, Magic, open_sealed_frame, seal_versioned_frame_with_prefix},
};

pub const AUTO_RAG_DLQ_ENTRY_MAGIC: &[u8; 8] = &Magic::AutoRagDlqEntry.as_8();
pub const AUTO_RAG_DLQ_RECORD_MAGIC: &[u8; 8] = &Magic::AutoRagDlqRecord.as_8();
const RECORD_LABEL: &str = "auto_rag dlq record";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DlqSource {
    Unbound,
    Offline,
    Catalog {
        dataset: model::DatasetId,
        revision: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoRagDlqRecord {
    pub entry: AutoRagDlqEntry,
    pub event: AutoRagObjectEvent,
    pub source: DlqSource,
}

impl AutoRagDlqRecord {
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

fn check_entry(e: &AutoRagDlqEntry, decode: bool) -> Result<()> {
    check_lens(
        decode,
        &[
            (e.entry_id.len(), MAX_AUTO_RAG_ID_BYTES, "entry_id"),
            (e.policy_id.len(), MAX_AUTO_RAG_ID_BYTES, "policy_id"),
            (e.event_type.len(), MAX_MODEL_OR_TYPE_BYTES, "event_type"),
            (e.bucket.len(), MAX_BUCKET_BYTES, "bucket"),
            (e.object_key.len(), MAX_OBJECT_KEY_BYTES, "object_key"),
            (e.error.len(), MAX_ERROR_BYTES, "error"),
        ],
    )
}

fn check_event(e: &AutoRagObjectEvent, decode: bool) -> Result<()> {
    let max_payload = MAX_AUTO_RAG_OBJECT_BYTES as usize;
    check_lens(
        decode,
        &[
            (e.event_id.len(), MAX_AUTO_RAG_ID_BYTES, "event_id"),
            (e.bucket.len(), MAX_BUCKET_BYTES, "bucket"),
            (e.object_key.len(), MAX_OBJECT_KEY_BYTES, "object_key"),
            (
                e.etag.as_deref().map_or(0, str::len),
                MAX_ETAG_BYTES,
                "etag",
            ),
            (
                e.content_type.as_deref().map_or(0, str::len),
                MAX_MODEL_OR_TYPE_BYTES,
                "content_type",
            ),
            (
                e.payload.as_ref().map_or(0, Vec::len),
                max_payload,
                "event_payload",
            ),
        ],
    )?;
    if let Some(chunks) = &e.source_chunks {
        check_len(
            chunks.len(),
            MAX_AUTO_RAG_SOURCE_CHUNKS,
            "source_chunks",
            decode,
        )?;
        let mut total = 0u64;
        for chunk in chunks {
            check_len(chunk.len(), max_payload, "source_chunk", decode)?;
            total = total.saturating_add(chunk.len() as u64);
            if total > MAX_AUTO_RAG_OBJECT_BYTES {
                return Err(if decode {
                    Error::Corruption(
                        "corrupt auto_rag source_chunks exceeds MAX_AUTO_RAG_OBJECT_BYTES".into(),
                    )
                } else {
                    Error::InvalidArgument(
                        "Auto-RAG event source_chunks total size exceeds MAX_AUTO_RAG_OBJECT_BYTES"
                            .into(),
                    )
                });
            }
        }
    }
    Ok(())
}

pub fn encode_dlq_entry(entry: &AutoRagDlqEntry) -> Result<Vec<u8>> {
    check_entry(entry, false)?;
    encode_sealed(AUTO_RAG_DLQ_ENTRY_MAGIC, CODEC_VERSION, 256, entry)
}

pub fn decode_dlq_entry(bytes: &[u8]) -> Result<AutoRagDlqEntry> {
    let entry: AutoRagDlqEntry = decode_sealed(
        bytes,
        AUTO_RAG_DLQ_ENTRY_MAGIC,
        CODEC_VERSION,
        "auto_rag dlq entry",
    )?;
    check_entry(&entry, true)?;
    Ok(entry)
}

pub fn encode_dlq_record(record: &AutoRagDlqRecord) -> Result<Vec<u8>> {
    encode_dlq_record_with_prefix(record, &[])
}

pub fn encode_dlq_record_with_prefix(record: &AutoRagDlqRecord, prefix: &[u8]) -> Result<Vec<u8>> {
    check_entry(&record.entry, false)?;
    check_event(&record.event, false)?;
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
                .map_or(0, |cs| cs.iter().map(Vec::len).sum()),
        );
    seal_versioned_frame_with_prefix(
        prefix,
        AUTO_RAG_DLQ_RECORD_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        512usize.saturating_add(payload_hint),
        |w| {
            encode_into(
                w.as_mut_vec(),
                &(&record.entry, &record.event),
                AUTO_RAG_WIRE_CONFIG,
            )?;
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

pub fn project_dlq_record_entry(bytes: &[u8], complete: bool) -> Result<AutoRagDlqEntry> {
    let reader = if complete {
        open_sealed_frame(
            bytes,
            AUTO_RAG_DLQ_RECORD_MAGIC,
            CODEC_VERSION,
            ENDIAN,
            RECORD_LABEL,
        )?
    } else {
        let mut reader = BinaryReader::new(bytes, RECORD_LABEL);
        if reader.read_header(AUTO_RAG_DLQ_RECORD_MAGIC, ENDIAN)? != CODEC_VERSION {
            return Err(Error::corruption("unsupported Auto-RAG DLQ record version"));
        }
        reader
    };
    let mut input = WireInput::from_slice(reader.remaining());
    let entry: AutoRagDlqEntry = decode_prefix(&mut input, AUTO_RAG_WIRE_CONFIG)?;
    check_entry(&entry, true)?;
    Ok(entry)
}

pub fn decode_dlq_record(bytes: &[u8]) -> Result<AutoRagDlqRecord> {
    let reader = open_sealed_frame(
        bytes,
        AUTO_RAG_DLQ_RECORD_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        RECORD_LABEL,
    )?;
    let mut input = WireInput::from_slice(reader.remaining());
    let (entry, event): (AutoRagDlqEntry, AutoRagObjectEvent) =
        decode_prefix(&mut input, AUTO_RAG_WIRE_CONFIG)?;
    check_entry(&entry, true)?;
    check_event(&event, true)?;
    let source = if input.is_empty() {
        DlqSource::Unbound
    } else {
        match input.take::<1>()?[0] {
            1 => DlqSource::Offline,
            2 => DlqSource::Catalog {
                dataset: model::DatasetId(u64::from_be_bytes(input.take::<8>()?)),
                revision: u64::from_be_bytes(input.take::<8>()?),
            },
            _ => return Err(Error::corruption("invalid Auto-RAG DLQ source")),
        }
    };
    if !input.is_empty() {
        return Err(Error::corruption(
            "corrupt auto_rag dlq record: trailing bytes",
        ));
    }
    Ok(AutoRagDlqRecord {
        entry,
        event,
        source,
    })
}
