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
    binary::{Endian, Magic, open_sealed_frame, seal_versioned_frame},
};
use volume::Store;

/// Only delivery remains asynchronous once store and reservation guards are released.
/// Delivery failures leave the durable entries for the periodic drain.
pub(crate) struct Committed {
    pub(crate) seq: u64,
    pub(super) store: std::sync::Arc<Store>,
    pub(super) durability: std::sync::Arc<dyn contracts::storage::KvDurabilityPort>,
    pub(super) keys: Vec<Vec<u8>>,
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

/// Encode an [`RdbOutboxMessage`] into a BLAKE3-sealed `GJRDO1` binary frame.
pub fn encode_outbox_record(msg: &RdbOutboxMessage) -> Result<Vec<u8>> {
    seal_versioned_frame(
        RDB_OUTBOX_MAGIC,
        RDB_OUTBOX_VERSION,
        Endian::Big,
        256,
        |w| {
            w.write_str_u32(
                &msg.queue_url_or_arn,
                MAX_OUTBOX_BYTES,
                "rdb_outbox_str",
                Endian::Big,
            )?;
            w.write_str_u32(&msg.body, MAX_OUTBOX_BYTES, "rdb_outbox_str", Endian::Big)?;
            w.write_opt_str_u32(
                msg.message_group_id.as_deref(),
                MAX_OUTBOX_BYTES,
                "rdb_outbox_str",
                Endian::Big,
            )?;
            w.write_opt_str_u32(
                msg.message_deduplication_id.as_deref(),
                MAX_OUTBOX_BYTES,
                "rdb_outbox_str",
                Endian::Big,
            )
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
    let queue_url_or_arn = r
        .read_str_u32(MAX_OUTBOX_BYTES, "rdb_outbox_str", Endian::Big)?
        .to_owned();
    let body = r
        .read_str_u32(MAX_OUTBOX_BYTES, "rdb_outbox_str", Endian::Big)?
        .to_owned();
    let message_group_id = r
        .read_opt_str_u32(MAX_OUTBOX_BYTES, "rdb_outbox_str", Endian::Big)?
        .map(str::to_owned);
    let message_deduplication_id = r
        .read_opt_str_u32(MAX_OUTBOX_BYTES, "rdb_outbox_str", Endian::Big)?
        .map(str::to_owned);
    r.finish()?;
    Ok(RdbOutboxMessage {
        queue_url_or_arn,
        body,
        message_group_id,
        message_deduplication_id,
    })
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
    use model::binary::assert_sealed_codec_contract;

    #[test]
    fn outbox_opt_str_and_bounds_contract() {
        let msg = |grp: Option<&str>, dedup: Option<&str>| RdbOutboxMessage {
            queue_url_or_arn: "https://sqs.example/q".into(),
            body: "가🥔".into(),
            message_group_id: grp.map(str::to_owned),
            message_deduplication_id: dedup.map(str::to_owned),
        };
        let none_frame = encode_outbox_record(&msg(None, None)).unwrap();
        let empty_frame = encode_outbox_record(&msg(Some(""), None)).unwrap();
        assert_ne!(none_frame, empty_frame);
        assert_sealed_codec_contract(
            &msg(Some("가🥔"), Some("")),
            Magic::RdbOutboxV1,
            encode_outbox_record,
            decode_outbox_record,
        );
        let seal = |tag: u8, bytes: &[u8]| {
            seal_versioned_frame(RDB_OUTBOX_MAGIC, RDB_OUTBOX_VERSION, Endian::Big, 64, |w| {
                w.write_str_u32("q", MAX_OUTBOX_BYTES, "rdb_outbox_str", Endian::Big)?;
                w.write_str_u32("b", MAX_OUTBOX_BYTES, "rdb_outbox_str", Endian::Big)?;
                w.write_u8(tag);
                w.write_bytes(bytes);
                w.write_u8(0);
                Ok(())
            })
            .unwrap()
        };
        for frame in [
            seal(2, &[]),
            seal(1, &[0, 0, 0, 1, 0xFF]),
            seal(1, &((MAX_OUTBOX_BYTES as u32) + 1).to_be_bytes()),
            vec![0u8; MAX_OUTBOX_BYTES + 1],
        ] {
            assert!(matches!(
                decode_outbox_record(&frame),
                Err(Error::Corruption(_))
            ));
        }
        let mut big = msg(None, None);
        big.body = "a".repeat(MAX_OUTBOX_BYTES + 1);
        assert!(matches!(
            encode_outbox_record(&big),
            Err(Error::InvalidArgument(_))
        ));
    }
}
