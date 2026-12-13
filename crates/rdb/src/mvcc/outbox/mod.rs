//! Durable BLAKE3-sealed (`GJRDO1`) transactional `aws_sqs` outbox persistence.
//!
//! Staged [`RdbOutboxMessage`] records are written atomically inside the same
//! `volume::Store::commit_kv_ops` WAL batch as the transaction's row mutations. Delivery is owned
//! by [`OutboxDelivery::claim_and_dispatch`], the single claim-gated dispatch authority (#899).

mod delivery;

pub use delivery::{
    DEFAULT_OUTBOX_LEASE_MS, OUTBOX_ENTRY_ID_ATTRIBUTE, OutboxDelivery, RDB_OUTBOX_CLAIM_PREFIX,
    outbox_entry_id,
};

use contracts::{
    rdb::{RdbError, RdbOutboxMessage, RdbResult},
    sqs::parse_queue_arn,
};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic, open_sealed_frame, seal_versioned_frame},
};
use volume::Store;

/// Only delivery remains asynchronous once store and reservation guards are released.
pub(crate) struct Committed {
    pub(super) seq: u64,
    pub(super) store: std::sync::Arc<Store>,
    pub(super) durability: std::sync::Arc<dyn contracts::storage::KvDurabilityPort>,
    pub(super) keys: Vec<Vec<u8>>,
}

impl Committed {
    pub(crate) async fn dispatch(self, outbox: Option<&OutboxDelivery>) {
        if let Some(delivery) = outbox
            && !self.keys.is_empty()
        {
            // Delivery failures leave the durable entries for the periodic drain.
            let _ = delivery
                .claim_and_dispatch(&self.store, self.durability.as_ref(), &self.keys)
                .await;
        }
    }
}

/// Reserved shard KV prefix for committed, pending-delivery RDB SQS outbox records.
pub const RDB_OUTBOX_PREFIX: &[u8] = b"\x83rdb_ob/";
const RDB_OUTBOX_MAGIC: &[u8; 6] = &Magic::RdbOutboxV1.as_6();
const RDB_OUTBOX_VERSION: u16 = 1;
const MAX_OUTBOX_BYTES: usize = 512 * 1024;

/// Encode a deterministic, commit-ordered KV key for one outbox record.
pub fn encode_outbox_key(commit_seq: u64, tx_id: u64, index: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_OUTBOX_PREFIX.len() + 20);
    out.extend_from_slice(RDB_OUTBOX_PREFIX);
    out.extend_from_slice(&commit_seq.to_be_bytes());
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&index.to_be_bytes());
    out
}

fn write_str(w: &mut BinaryWriter, s: &str) -> Result<()> {
    w.write_bytes_u32(
        s.as_bytes(),
        MAX_OUTBOX_BYTES,
        "rdb_outbox_str",
        Endian::Big,
    )
}

fn read_str(r: &mut BinaryReader<'_>) -> Result<String> {
    let bytes = r.read_bytes_u32(MAX_OUTBOX_BYTES, "rdb_outbox_str", Endian::Big)?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| Error::corruption("invalid UTF-8 in rdb outbox record"))
}

fn write_opt_str(w: &mut BinaryWriter, s: Option<&str>) -> Result<()> {
    match s {
        Some(v) => {
            w.write_u8(1);
            write_str(w, v)
        }
        None => {
            w.write_u8(0);
            Ok(())
        }
    }
}

fn read_opt_str(r: &mut BinaryReader<'_>) -> Result<Option<String>> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => Ok(Some(read_str(r)?)),
        _ => Err(Error::corruption("invalid option tag in rdb outbox record")),
    }
}

/// Encode an [`RdbOutboxMessage`] into a BLAKE3-sealed `GJRDO1` binary frame.
pub fn encode_outbox_record(msg: &RdbOutboxMessage) -> Result<Vec<u8>> {
    seal_versioned_frame(
        RDB_OUTBOX_MAGIC,
        RDB_OUTBOX_VERSION,
        Endian::Big,
        256,
        |w| {
            write_str(w, &msg.queue_url_or_arn)?;
            write_str(w, &msg.body)?;
            write_opt_str(w, msg.message_group_id.as_deref())?;
            write_opt_str(w, msg.message_deduplication_id.as_deref())
        },
    )
}

/// Decode and BLAKE3-verify a `GJRDO1` binary frame into [`RdbOutboxMessage`].
pub fn decode_outbox_record(bytes: &[u8]) -> Result<RdbOutboxMessage> {
    if bytes.len() > MAX_OUTBOX_BYTES {
        return Err(Error::corruption("rdb outbox record exceeds bound"));
    }
    let mut r = open_sealed_frame(
        bytes,
        RDB_OUTBOX_MAGIC,
        RDB_OUTBOX_VERSION,
        Endian::Big,
        "rdb_outbox",
    )?;
    let queue_url_or_arn = read_str(&mut r)?;
    let body = read_str(&mut r)?;
    let message_group_id = read_opt_str(&mut r)?;
    let message_deduplication_id = read_opt_str(&mut r)?;
    r.finish()?;
    Ok(RdbOutboxMessage {
        queue_url_or_arn,
        body,
        message_group_id,
        message_deduplication_id,
    })
}

/// List all persisted undelivered (pending or claimed) outbox records in `store` in commit order.
pub fn list_persisted_outbox(store: &Store) -> Result<Vec<(Vec<u8>, RdbOutboxMessage)>> {
    let snap = store.snapshot()?;
    let mut out = Vec::new();
    snap.scan_prefix_iter(RDB_OUTBOX_PREFIX, volume::SCAN_PAGE)
        .visit(|key, raw| {
            let msg = decode_outbox_record(raw)?;
            out.push((key.to_vec(), msg));
            Ok(())
        })?;
    Ok(out)
}

/// Validate an SQS queue destination (`https://...` URL or canonical `arn:{aws,gamja}:sqs:...`)
/// before staging a transactional outbox message.
pub fn validate_outbox_destination(queue_url_or_arn: &str) -> RdbResult<()> {
    if queue_url_or_arn.starts_with("arn:") {
        parse_queue_arn(queue_url_or_arn)
            .map_err(|e| RdbError::invalid_text_rep(format!("invalid SQS queue ARN: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_rejects_legacy_json, assert_sealed_codec_contract};

    #[test]
    fn rdb_outbox_codec_satisfies_sealed_contract() {
        let sample = RdbOutboxMessage {
            queue_url_or_arn: "arn:aws:sqs:us-east-1:root:orders.fifo".into(),
            body: r#"{"order_id":42}"#.into(),
            message_group_id: Some("grp-1".into()),
            message_deduplication_id: Some("dedup-1".into()),
        };
        assert_sealed_codec_contract(
            &sample,
            Magic::RdbOutboxV1,
            encode_outbox_record,
            decode_outbox_record,
        );
        assert_rejects_legacy_json(decode_outbox_record);
    }
}
