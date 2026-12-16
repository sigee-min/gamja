//! Sealed binary codec (`GJSQC1`) for SQS queue cell WAL/overlay records and FIFO dedup state.

use contracts::{
    slab::ExtentPtr,
    sqs::{SendMessageBatchEntry, SendMessageReq, SendMessageResp, SqsMessageAttributeValue},
};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic, open_sealed_frame, seal_versioned_frame},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SQS_CELL_RECORD_MAGIC: &[u8; 6] = &Magic::SqsCellRecord.as_6();
const SQS_CELL_RECORD_VERSION: u16 = 1;
const MAX_CELL_RECORD_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PayloadStorage {
    Inline(Vec<u8>),
    Slab(ExtentPtr),
}

/// Durable ownership classification for an inflight move reservation on a message record.
///
/// Persisted together with `receipt_gen` so a promoted source leader recovers active move claims
/// (with exact fencing generation, visibility expiry timer, and move-claim wait accounting)
/// instead of misclassifying them as delayed messages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MoveClaim {
    #[default]
    None,
    /// In-process `StartMessageMoveTask` claim (timerless while task runs; recovers as timed claim
    /// if the owning leader restarts).
    Internal,
    /// External cross-owner `ClaimMessageByCursor` claim (timed recovery lease; spill-preserving
    /// release).
    ExternalExact,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessageRecord {
    pub seq: u64,
    pub cell: u16,
    pub message_id: String,
    pub sent_ts_ms: u64,
    pub visible_at_ms: u64,
    pub receive_count: u32,
    pub first_receive_ts_ms: Option<u64>,
    pub last_receive_ts_ms: Option<u64>,
    pub receipt_gen: u64,
    pub move_claim: MoveClaim,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution: Option<contracts::sqs::ExecutionAdmission>,
    pub group_id: Option<String>,
    pub dedup_id: Option<String>,
    pub sequence_number: Option<String>,
    pub md5_of_body: String,
    pub md5_of_attributes: Option<String>,
    pub md5_of_system_attributes: Option<String>,
    pub message_attributes: BTreeMap<String, SqsMessageAttributeValue>,
    pub message_system_attributes: BTreeMap<String, SqsMessageAttributeValue>,
    pub payload: PayloadStorage,
}

pub(super) const fn initial_receipt_gen() -> u64 {
    1
}

impl StoredMessageRecord {
    /// Returns `true` when this record currently holds an active inflight delivery or move claim.
    pub fn is_active_inflight(&self, now_ms: u64) -> bool {
        self.visible_at_ms > now_ms
            && (self.receive_count > 0 || self.move_claim != MoveClaim::None)
    }

    /// Returns `true` when this record is delayed (never received and no active move claim).
    pub fn is_delayed(&self, now_ms: u64) -> bool {
        self.visible_at_ms > now_ms && self.receive_count == 0 && self.move_claim == MoveClaim::None
    }

    /// Recovered fencing generation when loading a non-inflight (`visible_at_ms <= now`) record:
    /// advances past any prior delivery or expired move claim so stale receipts stay fenced across
    /// leader changes and refills.
    pub fn recovered_ready_gen(&self) -> u64 {
        let base = self.receipt_gen.max(1);
        if self.receive_count > 0 || self.move_claim != MoveClaim::None {
            base.saturating_add(1)
        } else {
            base
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredDedupRecord {
    pub expires_at_ms: u64,
    pub message_id: String,
    pub sequence_number: Option<String>,
    pub md5_of_body: String,
    pub md5_of_attributes: Option<String>,
    pub md5_of_system_attributes: Option<String>,
}

impl From<StoredDedupRecord> for SendMessageResp {
    fn from(record: StoredDedupRecord) -> Self {
        Self {
            message_id: record.message_id,
            md5_of_message_body: record.md5_of_body,
            md5_of_message_attributes: record.md5_of_attributes,
            md5_of_message_system_attributes: record.md5_of_system_attributes,
            sequence_number: record.sequence_number,
        }
    }
}

/// Durable per-`MessageGroupId` FIFO ordering head: the highest committed message `seq` of the
/// group and the [`crate::cell::QueueRuntime`] writer that committed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredGroupHeadRecord {
    pub last_seq: u64,
    pub writer_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CellKvRecord {
    Message(Box<StoredMessageRecord>),
    Dedup(StoredDedupRecord),
    GroupHead(StoredGroupHeadRecord),
}

/// Borrowed view of a single or batch SQS send request avoiding per-entry deep clones.
#[derive(Clone, Copy, Debug)]
pub struct SendMessageInput<'a> {
    pub message_body: &'a str,
    pub delay_seconds: Option<u32>,
    pub message_attributes: &'a BTreeMap<String, SqsMessageAttributeValue>,
    pub message_system_attributes: &'a BTreeMap<String, SqsMessageAttributeValue>,
    pub message_deduplication_id: Option<&'a str>,
    pub message_group_id: Option<&'a str>,
}

impl<'a> SendMessageInput<'a> {
    pub fn from_req(req: &'a SendMessageReq) -> Self {
        Self {
            message_body: &req.message_body,
            delay_seconds: req.delay_seconds,
            message_attributes: &req.message_attributes,
            message_system_attributes: &req.message_system_attributes,
            message_deduplication_id: req.message_deduplication_id.as_deref(),
            message_group_id: req.message_group_id.as_deref(),
        }
    }

    pub fn from_batch_entry(entry: &'a SendMessageBatchEntry) -> Self {
        Self {
            message_body: &entry.message_body,
            delay_seconds: entry.delay_seconds,
            message_attributes: &entry.message_attributes,
            message_system_attributes: &entry.message_system_attributes,
            message_deduplication_id: entry.message_deduplication_id.as_deref(),
            message_group_id: entry.message_group_id.as_deref(),
        }
    }
}

impl<'a> From<&'a SendMessageReq> for SendMessageInput<'a> {
    fn from(req: &'a SendMessageReq) -> Self {
        Self::from_req(req)
    }
}

impl<'a> From<&'a SendMessageBatchEntry> for SendMessageInput<'a> {
    fn from(entry: &'a SendMessageBatchEntry) -> Self {
        Self::from_batch_entry(entry)
    }
}

#[derive(Serialize)]
pub struct StoredMessageRecordRef<'a> {
    pub seq: u64,
    pub cell: u16,
    pub message_id: &'a str,
    pub sent_ts_ms: u64,
    pub visible_at_ms: u64,
    pub receive_count: u32,
    pub first_receive_ts_ms: Option<u64>,
    pub last_receive_ts_ms: Option<u64>,
    pub receipt_gen: u64,
    pub move_claim: MoveClaim,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution: Option<contracts::sqs::ExecutionAdmission>,
    pub group_id: Option<&'a str>,
    pub dedup_id: Option<&'a str>,
    pub sequence_number: Option<&'a str>,
    pub md5_of_body: &'a str,
    pub md5_of_attributes: Option<&'a str>,
    pub md5_of_system_attributes: Option<&'a str>,
    pub message_attributes: &'a BTreeMap<String, SqsMessageAttributeValue>,
    pub message_system_attributes: &'a BTreeMap<String, SqsMessageAttributeValue>,
    pub payload: &'a PayloadStorage,
}

impl<'a> From<&'a StoredMessageRecord> for StoredMessageRecordRef<'a> {
    fn from(r: &'a StoredMessageRecord) -> Self {
        Self {
            seq: r.seq,
            cell: r.cell,
            message_id: &r.message_id,
            sent_ts_ms: r.sent_ts_ms,
            visible_at_ms: r.visible_at_ms,
            receive_count: r.receive_count,
            first_receive_ts_ms: r.first_receive_ts_ms,
            last_receive_ts_ms: r.last_receive_ts_ms,
            receipt_gen: r.receipt_gen,
            move_claim: r.move_claim,
            execution: r.execution,
            group_id: r.group_id.as_deref(),
            dedup_id: r.dedup_id.as_deref(),
            sequence_number: r.sequence_number.as_deref(),
            md5_of_body: &r.md5_of_body,
            md5_of_attributes: r.md5_of_attributes.as_deref(),
            md5_of_system_attributes: r.md5_of_system_attributes.as_deref(),
            message_attributes: &r.message_attributes,
            message_system_attributes: &r.message_system_attributes,
            payload: &r.payload,
        }
    }
}

#[derive(Serialize)]
pub struct StoredDedupRecordRef<'a> {
    pub expires_at_ms: u64,
    pub message_id: &'a str,
    pub sequence_number: Option<&'a str>,
    pub md5_of_body: &'a str,
    pub md5_of_attributes: Option<&'a str>,
    pub md5_of_system_attributes: Option<&'a str>,
}

impl<'a> From<&'a StoredDedupRecord> for StoredDedupRecordRef<'a> {
    fn from(r: &'a StoredDedupRecord) -> Self {
        Self {
            expires_at_ms: r.expires_at_ms,
            message_id: &r.message_id,
            sequence_number: r.sequence_number.as_deref(),
            md5_of_body: &r.md5_of_body,
            md5_of_attributes: r.md5_of_attributes.as_deref(),
            md5_of_system_attributes: r.md5_of_system_attributes.as_deref(),
        }
    }
}

#[derive(Serialize)]
pub enum CellKvRecordRef<'a> {
    Message(&'a StoredMessageRecordRef<'a>),
    Dedup(&'a StoredDedupRecordRef<'a>),
    GroupHead(&'a StoredGroupHeadRecord),
}

fn seal_cell_record_json<T: Serialize>(rec: &T) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(rec)
        .map_err(|e| Error::InvalidArgument(format!("sqs cell encode error: {e}").into()))?;
    seal_versioned_frame(
        SQS_CELL_RECORD_MAGIC,
        SQS_CELL_RECORD_VERSION,
        Endian::Big,
        payload.len() + 4,
        |w: &mut BinaryWriter| {
            w.write_bytes_u32(&payload, MAX_CELL_RECORD_BYTES, "sqs_cell", Endian::Big)
        },
    )
}

pub fn encode_cell_record(rec: &CellKvRecord) -> Result<Vec<u8>> {
    seal_cell_record_json(rec)
}

pub fn encode_cell_record_ref(rec: &CellKvRecordRef<'_>) -> Result<Vec<u8>> {
    seal_cell_record_json(rec)
}

pub fn decode_cell_record(bytes: &[u8]) -> Result<CellKvRecord> {
    let mut r: BinaryReader<'_> = open_sealed_frame(
        bytes,
        SQS_CELL_RECORD_MAGIC,
        SQS_CELL_RECORD_VERSION,
        Endian::Big,
        "sqs_cell",
    )?;
    let payload = r.read_bytes_u32(MAX_CELL_RECORD_BYTES, "sqs_cell", Endian::Big)?;
    r.finish()?;
    serde_json::from_slice(payload)
        .map_err(|e| Error::Corruption(format!("corrupt sqs cell record: {e}").into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_rejects_legacy_json, assert_sealed_codec_contract};

    #[test]
    fn cell_record_codec_satisfies_sealed_contract_and_rejects_json() {
        let msg = CellKvRecord::Message(Box::new(StoredMessageRecord {
            seq: 42,
            cell: 3,
            message_id: "msg-1".into(),
            sent_ts_ms: 1_700_000_000_000,
            visible_at_ms: 1_700_000_000_000,
            receive_count: 1,
            first_receive_ts_ms: Some(1_700_000_001_000),
            last_receive_ts_ms: Some(1_700_000_002_000),
            receipt_gen: 3,
            execution: Some(contracts::sqs::ExecutionAdmission {
                ordinal: 1,
                first_ms: 42,
                last_ms: 42,
                receipt_gen: 3,
            }),
            move_claim: MoveClaim::ExternalExact,
            group_id: Some("g1".into()),
            dedup_id: Some("d1".into()),
            sequence_number: Some("00000000000000000001".into()),
            md5_of_body: "d41d8cd98f00b204e9800998ecf8427e".into(),
            md5_of_attributes: None,
            md5_of_system_attributes: None,
            message_attributes: BTreeMap::new(),
            message_system_attributes: BTreeMap::new(),
            payload: PayloadStorage::Inline(b"hello".to_vec()),
        }));
        assert_sealed_codec_contract(
            &msg,
            Magic::SqsCellRecord,
            encode_cell_record,
            decode_cell_record,
        );
        assert_rejects_legacy_json(decode_cell_record);
        for field in ["receipt_gen", "move_claim"] {
            let mut incomplete = serde_json::to_value(&msg).unwrap();
            incomplete["Message"]
                .as_object_mut()
                .unwrap()
                .remove(field)
                .unwrap();
            let frame = seal_cell_record_json(&incomplete).unwrap();
            assert!(decode_cell_record(&frame).is_err(), "{field}");
        }

        let dedup = CellKvRecord::Dedup(StoredDedupRecord {
            expires_at_ms: 1_700_000_300_000,
            message_id: "msg-1".into(),
            sequence_number: Some("00000000000000000001".into()),
            md5_of_body: "d41d8cd98f00b204e9800998ecf8427e".into(),
            md5_of_attributes: None,
            md5_of_system_attributes: None,
        });
        assert_sealed_codec_contract(
            &dedup,
            Magic::SqsCellRecord,
            encode_cell_record,
            decode_cell_record,
        );

        let head = CellKvRecord::GroupHead(StoredGroupHeadRecord {
            last_seq: 7,
            writer_id: 0xfeed,
        });
        assert_sealed_codec_contract(
            &head,
            Magic::SqsCellRecord,
            encode_cell_record,
            decode_cell_record,
        );
        if let CellKvRecord::GroupHead(ref h) = head {
            assert_eq!(
                encode_cell_record_ref(&CellKvRecordRef::GroupHead(h)).unwrap(),
                encode_cell_record(&head).unwrap()
            );
        }

        // Borrowed zero-clone encoder must produce byte-for-byte identical sealed frames.
        if let CellKvRecord::Message(ref m) = msg {
            let mref = StoredMessageRecordRef::from(m.as_ref());
            assert_eq!(
                encode_cell_record_ref(&CellKvRecordRef::Message(&mref)).unwrap(),
                encode_cell_record(&msg).unwrap()
            );
        }
        if let CellKvRecord::Dedup(ref d) = dedup {
            let dref = StoredDedupRecordRef::from(d);
            assert_eq!(
                encode_cell_record_ref(&CellKvRecordRef::Dedup(&dref)).unwrap(),
                encode_cell_record(&dedup).unwrap()
            );
        }
    }
}
