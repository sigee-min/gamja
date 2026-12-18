//! Binary wire framing for Tier 1 Quorum replication RPCs.

mod batch;
mod stream;

pub(crate) use batch::{BatchRequestReader, read_batch_body};
pub(crate) use stream::read_fetch_log_reply_stream;

use crate::wire::{Decoder, Encoder, MAX_MESSAGE, REQUEST_MAGIC, VERSION};
use contracts::{
    binary_serde::{LenWidth, WireConfig, WireInput, decode_exact, encode_into},
    replication::{
        AuthorityTerm, FetchLogReply, MAX_BATCH_ENTRIES, MAX_ENTRY_BYTES, MAX_FETCH_LOG_BYTES,
        MAX_FETCH_LOG_ENTRIES, ReadFenceReply, ReplicateReply,
    },
};
use model::{
    Error, Result,
    binary::{Endian, read_u16_le},
};
use serde::{Deserialize, Serialize};
use std::io::Write;

pub(crate) const PATH_QUORUM_REPLICATE: &str = "/v1/repl/quorum/replicate";
pub(crate) const PATH_QUORUM_FENCE: &str = "/v1/repl/quorum/fence";
pub(crate) const PATH_QUORUM_FETCH: &str = "/v1/repl/quorum/fetch";
pub(crate) const PATH_QUORUM_VOTE: &str = "/v1/repl/quorum/vote";

pub(crate) const CMD_REPLICATE_BATCH: u8 = 40;
pub(crate) const CMD_READ_FENCE: u8 = 41;
pub(crate) const CMD_FETCH_LOG: u8 = 42;
pub(crate) const CMD_REQUEST_VOTE: u8 = 48;

pub(crate) const REQUEST_HEADER_BYTES: usize = 11;
pub(crate) const BATCH_BODY_HEADER_BYTES: usize = 74;
pub(crate) const REPLICATE_PREFIX_BYTES: usize = REQUEST_HEADER_BYTES + BATCH_BODY_HEADER_BYTES;
pub(crate) const ENTRY_META_HEADER_BYTES: usize = 48;
pub(crate) const ENTRY_PAYLOAD_HEADER_BYTES: usize = 40;
pub(crate) const REPLICATE_ENVELOPE_OVERHEAD: usize = REPLICATE_PREFIX_BYTES
    + MAX_BATCH_ENTRIES * (ENTRY_META_HEADER_BYTES + MAX_ENTRY_BYTES + ENTRY_PAYLOAD_HEADER_BYTES);

pub(crate) const FETCH_LOG_REPLY_HEADER_BYTES: usize = 29;
pub(crate) const MAX_FETCH_LOG_WIRE_BYTES: u64 = FETCH_LOG_REPLY_HEADER_BYTES as u64
    + (MAX_FETCH_LOG_ENTRIES as u64)
        * (BATCH_BODY_HEADER_BYTES as u64
            + (MAX_BATCH_ENTRIES as u64)
                * ((ENTRY_META_HEADER_BYTES + MAX_ENTRY_BYTES + ENTRY_PAYLOAD_HEADER_BYTES)
                    as u64))
    + MAX_FETCH_LOG_BYTES as u64;

pub(crate) fn encode_request_header(cmd: u8) -> [u8; REQUEST_HEADER_BYTES] {
    let mut header = [0u8; REQUEST_HEADER_BYTES];
    header[..8].copy_from_slice(REQUEST_MAGIC);
    header[8..10].copy_from_slice(&VERSION.to_le_bytes());
    header[10] = cmd;
    header
}

pub(crate) fn verify_request_header(
    header: &[u8; REQUEST_HEADER_BYTES],
    expected_cmd: u8,
) -> Result<()> {
    if &header[..8] != REQUEST_MAGIC || read_u16_le(&header[8..10])? != VERSION {
        return Err(Error::InvalidArgument(
            "unsupported RPC request version".into(),
        ));
    }
    if header[10] != expected_cmd {
        return Err(Error::InvalidArgument(
            "unexpected replication RPC command".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tier 1 ReplicateReply / ReadFence / FetchLog / Vote codecs (via binary_serde)
// ---------------------------------------------------------------------------

const REPL_WIRE_CONFIG: WireConfig = WireConfig {
    endian: Endian::Little,
    str_len: LenWidth::U32,
    seq_len: LenWidth::U32,
    max_str_bytes: MAX_MESSAGE,
    max_bytes: MAX_MESSAGE,
    max_seq_len: MAX_MESSAGE,
    max_depth: 8,
    reject_non_finite_floats: false,
    label: "replication wire",
};

pub(crate) fn encode_req<T: Serialize>(cmd: u8, req: &T) -> Result<Encoder> {
    let mut e = Encoder::request(cmd);
    encode_into(e.as_mut_vec(), req, REPL_WIRE_CONFIG)?;
    Ok(e)
}

pub(crate) fn encode_resp<T: Serialize>(resp: &T) -> Result<Vec<u8>> {
    let mut e = Encoder::response();
    encode_into(e.as_mut_vec(), resp, REPL_WIRE_CONFIG)?;
    e.finish()
}

pub(crate) fn decode_wire<T: for<'de> Deserialize<'de>>(d: &mut Decoder<'_>) -> Result<T> {
    decode_exact(WireInput::from_slice(d.take_remaining()), REPL_WIRE_CONFIG)
}

pub(crate) fn encode_replicate_reply(reply: ReplicateReply) -> Result<Vec<u8>> {
    let mut e = Encoder::response();
    match reply {
        ReplicateReply::Accepted {
            term,
            durable_order,
        } => {
            e.u8(0);
            e.u64(term.0);
            e.u64(durable_order);
        }
        ReplicateReply::StaleTerm { current_term } => {
            e.u8(1);
            e.u64(current_term.0);
        }
        ReplicateReply::LogGap {
            term,
            last_durable_order,
            last_durable_term,
        } => {
            e.u8(2);
            e.u64(term.0);
            e.u64(last_durable_order);
            e.u64(last_durable_term.0);
        }
    }
    e.finish()
}

pub(crate) fn decode_replicate_reply(d: &mut Decoder<'_>) -> Result<ReplicateReply> {
    match d.u8()? {
        0 => Ok(ReplicateReply::Accepted {
            term: AuthorityTerm(d.u64()?),
            durable_order: d.u64()?,
        }),
        1 => Ok(ReplicateReply::StaleTerm {
            current_term: AuthorityTerm(d.u64()?),
        }),
        2 => Ok(ReplicateReply::LogGap {
            term: AuthorityTerm(d.u64()?),
            last_durable_order: d.u64()?,
            last_durable_term: AuthorityTerm(d.u64()?),
        }),
        _ => Err(Error::Corruption("invalid ReplicateReply tag".into())),
    }
}

pub(crate) fn encode_read_fence_reply(reply: ReadFenceReply) -> Result<Vec<u8>> {
    let mut e = Encoder::response();
    match reply {
        ReadFenceReply::Confirmed {
            term,
            durable_order,
            durable_term,
        } => {
            e.u8(0);
            e.u64(term.0);
            e.u64(durable_order);
            e.u64(durable_term.0);
        }
        ReadFenceReply::StaleTerm { current_term } => {
            e.u8(1);
            e.u64(current_term.0);
        }
    }
    e.finish()
}

pub(crate) fn decode_read_fence_reply(d: &mut Decoder<'_>) -> Result<ReadFenceReply> {
    match d.u8()? {
        0 => Ok(ReadFenceReply::Confirmed {
            term: AuthorityTerm(d.u64()?),
            durable_order: d.u64()?,
            durable_term: AuthorityTerm(d.u64()?),
        }),
        1 => Ok(ReadFenceReply::StaleTerm {
            current_term: AuthorityTerm(d.u64()?),
        }),
        _ => Err(Error::Corruption("invalid ReadFenceReply tag".into())),
    }
}

pub(crate) fn decode_cmd_req<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    expected_cmd: u8,
) -> Result<T> {
    let (cmd, mut d) = Decoder::request(bytes)?;
    if cmd != expected_cmd {
        return Err(Error::InvalidArgument(
            "unexpected replication RPC command".into(),
        ));
    }
    let req = decode_wire(&mut d)?;
    d.finish()?;
    Ok(req)
}

pub(crate) fn fetch_log_reply_wire_len(reply: &FetchLogReply) -> Result<(u64, u64)> {
    if reply.batches.len() > MAX_FETCH_LOG_ENTRIES {
        return Err(Error::Corruption(
            "FetchLog reply exceeds MAX_FETCH_LOG_ENTRIES".into(),
        ));
    }
    let mut wire_len = FETCH_LOG_REPLY_HEADER_BYTES as u64;
    let mut payload_bytes = 0u64;
    for batch in &reply.batches {
        batch.validate()?;
        wire_len = wire_len
            .checked_add(batch::batch_body_wire_len(batch)?)
            .ok_or_else(|| Error::Corruption("FetchLog reply wire length overflow".into()))?;
        payload_bytes = payload_bytes
            .checked_add(batch.total_payload_bytes() as u64)
            .ok_or_else(|| Error::Corruption("FetchLog reply payload length overflow".into()))?;
    }
    if payload_bytes > MAX_FETCH_LOG_BYTES as u64 || wire_len > MAX_FETCH_LOG_WIRE_BYTES {
        return Err(Error::Corruption(
            "FetchLog reply exceeds MAX_FETCH_LOG_BYTES".into(),
        ));
    }
    Ok((wire_len, payload_bytes))
}

pub(crate) fn write_fetch_log_reply(reply: &FetchLogReply, output: &mut dyn Write) -> Result<()> {
    let mut header = [0u8; FETCH_LOG_REPLY_HEADER_BYTES];
    header[..8].copy_from_slice(&reply.term.0.to_le_bytes());
    header[8..16].copy_from_slice(&reply.leader_commit.to_le_bytes());
    header[16..24].copy_from_slice(&reply.earliest_retained_order.to_le_bytes());
    header[24] = u8::from(reply.has_more);
    let batch_count = model::binary::checked_u32_len(reply.batches.len(), "fetch log batch count")?;
    header[25..29].copy_from_slice(&batch_count.to_le_bytes());
    output.write_all(&header)?;
    for batch in &reply.batches {
        batch::write_batch_body(batch, output)?;
    }
    Ok(())
}
