//! Binary wire framing (`GJTBS1`) for `:7000` Table partition-split maintenance RPCs
//! and helper constants for `/v1/table/*` routes.

use contracts::{
    binary_serde::{LenWidth, WireConfig, WireInput, decode_exact, decode_prefix, encode_into},
    table::{
        MAX_BOUNDARY_BYTES, MAX_WIRE_FRAME_BYTES, SplitPurgePage, SplitPurgeReq, SplitSealReq,
        TableId, TableSchema, decode_table_schema, encode_table_schema,
    },
};
use model::{Error, Result, binary::Endian};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

pub(crate) const PATH_OP: &str = "/v1/table/op";
pub(crate) const PATH_ADMIN: &str = "/v1/table/admin";
pub(crate) const PATH_SPLIT: &str = "/v1/table/split";
pub(crate) const PATH_PLATFORM_RPC: &str = "/v1/platform-table/rpc";
pub(crate) const PATH_PLATFORM_ENSURE: &str = "/v1/platform-table/ensure";

/// Maximum split maintenance frame accepted by `/v1/table/split` (64 MiB).
pub(crate) const MAX_SPLIT_FRAME_BYTES: usize = 64 * 1024 * 1024;

const SPLIT_WIRE_MAGIC: &[u8; 6] = &model::binary::Magic::TransportTableSplitWire.as_6();
const KIND_REQ: u8 = 3;
const KIND_RESP: u8 = 2;

const CMD_FIND_MEDIAN: u8 = 1;
const CMD_EXPORT_SNAPSHOT: u8 = 2;
const CMD_IMPORT_SNAPSHOT: u8 = 3;
const CMD_SEAL_RANGE: u8 = 4;
const CMD_SYNC_SCHEMA: u8 = 5;
const CMD_DROP_SCHEMA: u8 = 6;
const CMD_EXPORT_SNAPSHOT_PAGE: u8 = 7;
const CMD_PURGE_SPLIT_RANGE: u8 = 8;
const CMD_PUBLICATION: u8 = 9;
const CMD_GSI: u8 = 10;
const CMD_ACK: u8 = 5;

const SPLIT_WIRE_CONFIG: WireConfig = WireConfig {
    endian: Endian::Big,
    str_len: LenWidth::U32,
    seq_len: LenWidth::U32,
    max_str_bytes: MAX_SPLIT_FRAME_BYTES,
    max_bytes: MAX_SPLIT_FRAME_BYTES,
    max_seq_len: MAX_SPLIT_FRAME_BYTES,
    max_depth: 16,
    reject_non_finite_floats: false,
    label: "table split wire",
};

const BOUNDARY_WIRE_CONFIG: WireConfig = WireConfig {
    max_bytes: MAX_BOUNDARY_BYTES,
    ..SPLIT_WIRE_CONFIG
};

const CURSOR_WIRE_CONFIG: WireConfig = WireConfig {
    max_bytes: MAX_BOUNDARY_BYTES * 2,
    ..SPLIT_WIRE_CONFIG
};

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) struct SplitPrimary {
    pub group: contracts::replication::ReplicaGroupId,
    pub leader: contracts::replication::ReplicaId,
    pub term: contracts::replication::AuthorityTerm,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum TableSplitRequest {
    Publication(Vec<u8>),
    Gsi(contracts::table::SplitGsiRequest),
    FindMedianSplitKey {
        table_id: TableId,
        start_pk: Vec<u8>,
        end_pk: Option<Vec<u8>>,
    },
    ExportRangeSnapshot {
        table_id: TableId,
        start_pk: Vec<u8>,
        end_pk: Option<Vec<u8>>,
    },
    ExportRangeSnapshotPage {
        table_id: TableId,
        start_pk: Vec<u8>,
        end_pk: Option<Vec<u8>>,
        after_key: Option<Vec<u8>>,
        max_page_bytes: u32,
    },
    ImportRangeSnapshot {
        bytes: Vec<u8>,
        op_id: u64,
    },
    SealSplitRange(SplitSealReq),
    PurgeFencedOutSplitRange(SplitPurgeReq),
    SyncTableSchema {
        schema: Box<TableSchema>,
    },
    DropTableSchema {
        table_id: TableId,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TableSplitResponse {
    Publication(Vec<u8>),
    Gsi(contracts::table::SplitGsiReply),
    MedianSplitKey(Option<Vec<u8>>),
    RangeSnapshot(Vec<u8>),
    RangeSnapshotPage {
        bytes: Vec<u8>,
        next_after_key: Option<Vec<u8>>,
    },
    ImportedRows(u64),
    SealedEpoch(u64),
    PurgedPage(SplitPurgePage),
    Ack,
}

#[derive(Serialize, Deserialize)]
struct Blob<'a>(
    #[serde(
        serialize_with = "contracts::binary_serde::raw_bytes::serialize",
        deserialize_with = "de_cow_bytes"
    )]
    Cow<'a, [u8]>,
);

fn de_cow_bytes<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Cow<'static, [u8]>, D::Error> {
    contracts::binary_serde::raw_bytes::deserialize(d).map(Cow::Owned)
}

#[derive(Serialize, Deserialize)]
struct KeyRange<'a>(TableId, Blob<'a>, Option<Blob<'a>>);

fn key_range_ref<'a>(
    id: TableId,
    start: &'a [u8],
    end: &'a Option<Vec<u8>>,
) -> Result<KeyRange<'a>> {
    validate_range(id, start, end.as_deref())?;
    Ok(KeyRange(
        id,
        Blob(Cow::Borrowed(start)),
        end.as_deref().map(|b| Blob(Cow::Borrowed(b))),
    ))
}

fn decode_key_range(input: &mut WireInput<'_>) -> Result<(TableId, Vec<u8>, Option<Vec<u8>>)> {
    let KeyRange(table_id, s, e) = decode_prefix(input, BOUNDARY_WIRE_CONFIG)?;
    validate_range(table_id, &s.0, e.as_ref().map(|b| b.0.as_ref()))?;
    Ok((table_id, s.0.into_owned(), e.map(|b| b.0.into_owned())))
}

fn validate_range(table_id: TableId, start_pk: &[u8], end_pk: Option<&[u8]>) -> Result<()> {
    table_id.validate()?;
    validate_boundary(start_pk)?;
    if let Some(end) = end_pk {
        validate_boundary(end)?;
        if start_pk >= end {
            return Err(Error::InvalidArgument(
                "split range start_pk must be strictly less than end_pk".into(),
            ));
        }
    }
    Ok(())
}

fn validate_boundary(key: &[u8]) -> Result<()> {
    if key.len() > MAX_BOUNDARY_BYTES {
        return Err(Error::InvalidArgument(
            "partition boundary exceeds 2048 bytes".into(),
        ));
    }
    Ok(())
}

fn enc(out: &mut Vec<u8>, v: &impl Serialize) -> Result<()> {
    encode_into(out, v, SPLIT_WIRE_CONFIG)
}

fn dec<'a, T: Deserialize<'a>>(input: WireInput<'a>) -> Result<T> {
    decode_exact(input, SPLIT_WIRE_CONFIG)
}

fn dec_json<T: serde::de::DeserializeOwned>(input: WireInput<'_>) -> Result<T> {
    let slice = input
        .remaining_slice()
        .ok_or_else(|| Error::corruption("split GSI must be contiguous"))?;
    serde_json::from_slice(slice).map_err(|_| Error::corruption("invalid split GSI frame"))
}

pub(crate) fn encode_split_request(
    req: &TableSplitRequest,
    primary: Option<SplitPrimary>,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(SPLIT_WIRE_MAGIC);
    out.push(KIND_REQ);
    enc(&mut out, &primary)?;
    match req {
        TableSplitRequest::Publication(b) => {
            enc(&mut out, &(CMD_PUBLICATION, Blob(Cow::Borrowed(b))))?
        }
        TableSplitRequest::FindMedianSplitKey {
            table_id,
            start_pk,
            end_pk,
        } => enc(
            &mut out,
            &(CMD_FIND_MEDIAN, key_range_ref(*table_id, start_pk, end_pk)?),
        )?,
        TableSplitRequest::ExportRangeSnapshot {
            table_id,
            start_pk,
            end_pk,
        } => enc(
            &mut out,
            &(
                CMD_EXPORT_SNAPSHOT,
                key_range_ref(*table_id, start_pk, end_pk)?,
            ),
        )?,
        TableSplitRequest::ExportRangeSnapshotPage {
            table_id,
            start_pk,
            end_pk,
            after_key,
            max_page_bytes,
        } => {
            let after = after_key.as_deref().map(|b| Blob(Cow::Borrowed(b)));
            enc(
                &mut out,
                &(
                    CMD_EXPORT_SNAPSHOT_PAGE,
                    key_range_ref(*table_id, start_pk, end_pk)?,
                    after,
                    *max_page_bytes,
                ),
            )?
        }
        TableSplitRequest::ImportRangeSnapshot { bytes, op_id } => {
            if bytes.is_empty() || bytes.len() > MAX_SPLIT_FRAME_BYTES - 24 {
                return Err(Error::InvalidArgument(
                    "split snapshot payload exceeds size limit".into(),
                ));
            }
            enc(
                &mut out,
                &(CMD_IMPORT_SNAPSHOT, *op_id, Blob(Cow::Borrowed(bytes))),
            )?;
        }
        TableSplitRequest::Gsi(msg) => {
            out.push(CMD_GSI);
            serde_json::to_writer(&mut out, msg)
                .map_err(|_| Error::corruption("invalid split GSI frame"))?;
        }
        TableSplitRequest::SealSplitRange(req) => {
            validate_range(req.table_id, &req.start_pk, req.end_pk.as_deref())?;
            enc(&mut out, &(CMD_SEAL_RANGE, req))?;
        }
        TableSplitRequest::PurgeFencedOutSplitRange(req) => {
            validate_range(req.table_id, &req.keep_start_pk, req.keep_end_pk.as_deref())?;
            enc(&mut out, &(CMD_PURGE_SPLIT_RANGE, req))?;
        }
        TableSplitRequest::SyncTableSchema { schema } => {
            let encoded = encode_table_schema(schema)?;
            enc(&mut out, &(CMD_SYNC_SCHEMA, Blob(Cow::Borrowed(&encoded))))?;
        }
        TableSplitRequest::DropTableSchema { table_id } => {
            table_id.validate()?;
            enc(&mut out, &(CMD_DROP_SCHEMA, *table_id))?;
        }
    }
    if out.len() > MAX_SPLIT_FRAME_BYTES {
        return Err(Error::InvalidArgument("oversized split request".into()));
    }
    Ok(out)
}

pub(crate) fn decode_split_request(
    bytes: &[u8],
) -> Result<(Option<SplitPrimary>, TableSplitRequest)> {
    let mut input = WireInput::from_slice(parse_header(bytes, KIND_REQ, MAX_SPLIT_FRAME_BYTES)?);
    let primary: Option<SplitPrimary> = decode_prefix(&mut input, SPLIT_WIRE_CONFIG)?;
    let req = match input.take::<1>()?[0] {
        CMD_PUBLICATION => TableSplitRequest::Publication(dec::<Blob<'_>>(input)?.0.into_owned()),
        CMD_FIND_MEDIAN => {
            let (table_id, start_pk, end_pk) = decode_key_range(&mut input)?;
            ensure_eof(input)?;
            TableSplitRequest::FindMedianSplitKey {
                table_id,
                start_pk,
                end_pk,
            }
        }
        CMD_EXPORT_SNAPSHOT => {
            let (table_id, start_pk, end_pk) = decode_key_range(&mut input)?;
            ensure_eof(input)?;
            TableSplitRequest::ExportRangeSnapshot {
                table_id,
                start_pk,
                end_pk,
            }
        }
        CMD_EXPORT_SNAPSHOT_PAGE => {
            let (table_id, start_pk, end_pk) = decode_key_range(&mut input)?;
            let (after, max_page_bytes): (Option<Blob<'_>>, u32) =
                decode_exact(input, CURSOR_WIRE_CONFIG)?;
            TableSplitRequest::ExportRangeSnapshotPage {
                table_id,
                start_pk,
                end_pk,
                after_key: after.map(|b| b.0.into_owned()),
                max_page_bytes,
            }
        }
        CMD_IMPORT_SNAPSHOT => {
            let (op_id, Blob(snap)): (u64, Blob<'_>) = dec(input)?;
            if snap.is_empty() {
                return Err(Error::InvalidArgument(
                    "split snapshot payload is empty".into(),
                ));
            }
            TableSplitRequest::ImportRangeSnapshot {
                bytes: snap.into_owned(),
                op_id,
            }
        }
        CMD_GSI => TableSplitRequest::Gsi(dec_json(input)?),
        CMD_SEAL_RANGE => {
            let req: SplitSealReq = decode_exact(input, BOUNDARY_WIRE_CONFIG)?;
            validate_range(req.table_id, &req.start_pk, req.end_pk.as_deref())?;
            TableSplitRequest::SealSplitRange(req)
        }
        CMD_PURGE_SPLIT_RANGE => {
            let (table_id, keep_start_pk, keep_end_pk) = decode_key_range(&mut input)?;
            let (after_row_key, op_id): (Option<Blob<'_>>, u64) =
                decode_exact(input, CURSOR_WIRE_CONFIG)?;
            TableSplitRequest::PurgeFencedOutSplitRange(SplitPurgeReq {
                table_id,
                keep_start_pk,
                keep_end_pk,
                after_row_key: after_row_key.map(|b| b.0.into_owned()),
                op_id,
            })
        }
        CMD_SYNC_SCHEMA => {
            let Blob(enc) = decode_exact(
                input,
                WireConfig {
                    max_bytes: MAX_WIRE_FRAME_BYTES,
                    ..SPLIT_WIRE_CONFIG
                },
            )?;
            TableSplitRequest::SyncTableSchema {
                schema: Box::new(decode_table_schema(&enc)?),
            }
        }
        CMD_DROP_SCHEMA => {
            let table_id: TableId = dec(input)?;
            table_id.validate()?;
            TableSplitRequest::DropTableSchema { table_id }
        }
        _ => return Err(Error::Corruption("unknown table split RPC command".into())),
    };
    Ok((primary, req))
}

pub(crate) fn encode_split_response(resp: &TableSplitResponse) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(SPLIT_WIRE_MAGIC);
    out.push(KIND_RESP);
    match resp {
        TableSplitResponse::Publication(b) => {
            enc(&mut out, &(CMD_PUBLICATION, Blob(Cow::Borrowed(b))))?
        }
        TableSplitResponse::MedianSplitKey(k) => {
            if let Some(key) = k {
                validate_boundary(key)?;
            }
            enc(
                &mut out,
                &(
                    CMD_FIND_MEDIAN,
                    k.as_deref().map(|b| Blob(Cow::Borrowed(b))),
                ),
            )?;
        }
        TableSplitResponse::RangeSnapshot(b) => {
            if b.len() > MAX_SPLIT_FRAME_BYTES - 16 {
                return Err(Error::InvalidArgument(
                    "exported split snapshot exceeds frame limit".into(),
                ));
            }
            enc(&mut out, &(CMD_EXPORT_SNAPSHOT, Blob(Cow::Borrowed(b))))?;
        }
        TableSplitResponse::RangeSnapshotPage {
            bytes,
            next_after_key,
        } => {
            if bytes.len() > MAX_SPLIT_FRAME_BYTES - 16 {
                return Err(Error::InvalidArgument(
                    "exported split snapshot page exceeds frame limit".into(),
                ));
            }
            let next = next_after_key.as_deref().map(|b| Blob(Cow::Borrowed(b)));
            enc(
                &mut out,
                &(CMD_EXPORT_SNAPSHOT_PAGE, Blob(Cow::Borrowed(bytes)), next),
            )?;
        }
        TableSplitResponse::ImportedRows(rows) => enc(&mut out, &(CMD_IMPORT_SNAPSHOT, *rows))?,
        TableSplitResponse::Gsi(msg) => {
            out.push(CMD_GSI);
            serde_json::to_writer(&mut out, msg)
                .map_err(|_| Error::corruption("invalid split GSI frame"))?;
        }
        TableSplitResponse::SealedEpoch(epoch) => enc(&mut out, &(CMD_SEAL_RANGE, *epoch))?,
        TableSplitResponse::PurgedPage(page) => enc(&mut out, &(CMD_PURGE_SPLIT_RANGE, page))?,
        TableSplitResponse::Ack => out.push(CMD_ACK),
    }
    Ok(out)
}

pub(crate) fn decode_split_response(bytes: &[u8]) -> Result<TableSplitResponse> {
    let mut input = WireInput::from_slice(parse_header(bytes, KIND_RESP, MAX_SPLIT_FRAME_BYTES)?);
    Ok(match input.take::<1>()?[0] {
        CMD_PUBLICATION => TableSplitResponse::Publication(dec::<Blob<'_>>(input)?.0.into_owned()),
        CMD_FIND_MEDIAN => {
            let opt: Option<Blob<'_>> = decode_exact(input, BOUNDARY_WIRE_CONFIG)?;
            TableSplitResponse::MedianSplitKey(opt.map(|b| b.0.into_owned()))
        }
        CMD_EXPORT_SNAPSHOT => {
            TableSplitResponse::RangeSnapshot(dec::<Blob<'_>>(input)?.0.into_owned())
        }
        CMD_EXPORT_SNAPSHOT_PAGE => {
            let Blob(snap) = decode_prefix(&mut input, SPLIT_WIRE_CONFIG)?;
            let next: Option<Blob<'_>> = decode_exact(input, CURSOR_WIRE_CONFIG)?;
            TableSplitResponse::RangeSnapshotPage {
                bytes: snap.into_owned(),
                next_after_key: next.map(|b| b.0.into_owned()),
            }
        }
        CMD_IMPORT_SNAPSHOT => TableSplitResponse::ImportedRows(dec(input)?),
        CMD_GSI => TableSplitResponse::Gsi(dec_json(input)?),
        CMD_SEAL_RANGE => TableSplitResponse::SealedEpoch(dec(input)?),
        CMD_PURGE_SPLIT_RANGE => {
            let page: SplitPurgePage = decode_exact(input, CURSOR_WIRE_CONFIG)?;
            TableSplitResponse::PurgedPage(page)
        }
        CMD_ACK => {
            ensure_eof(input)?;
            TableSplitResponse::Ack
        }
        _ => return Err(Error::Corruption("unknown table split RPC response".into())),
    })
}

fn ensure_eof(input: WireInput<'_>) -> Result<()> {
    if !input.is_empty() {
        return Err(Error::Corruption(
            "trailing bytes in table split RPC frame".into(),
        ));
    }
    Ok(())
}

fn parse_header(bytes: &[u8], expected_kind: u8, max_len: usize) -> Result<&[u8]> {
    if bytes.len() > max_len || bytes.len() < SPLIT_WIRE_MAGIC.len() + 2 {
        return Err(Error::Corruption(
            "invalid table split wire frame size".into(),
        ));
    }
    if &bytes[..6] != SPLIT_WIRE_MAGIC {
        return Err(Error::Corruption("invalid table split wire magic".into()));
    }
    if bytes[6] != expected_kind {
        return Err(Error::Corruption(
            "unexpected table split wire frame kind".into(),
        ));
    }
    Ok(&bytes[7..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forge_split_req(cmd: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + payload.len());
        out.extend_from_slice(SPLIT_WIRE_MAGIC);
        out.push(KIND_REQ);
        out.push(0); // primary = None
        out.push(cmd);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn decode_split_request_enforces_boundary_and_cursor_bounds_before_allocation() {
        let tid = TableId(7).0.to_be_bytes();
        let over_boundary = (MAX_BOUNDARY_BYTES as u32 + 1).to_be_bytes();
        let over_cursor = ((MAX_BOUNDARY_BYTES * 2) as u32 + 1).to_be_bytes();

        // 1) Huge declared length (4 GiB) in tiny frame rejected before allocation.
        let mut huge = tid.to_vec();
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            decode_split_request(&forge_split_req(CMD_FIND_MEDIAN, &huge)),
            Err(Error::Corruption(_))
        ));

        // 2) Full 2049-byte start_pk rejected with Corruption (BOUNDARY_WIRE_CONFIG) before
        //    validate_range (which would return InvalidArgument post-allocation).
        let mut over_start = tid.to_vec();
        over_start.extend_from_slice(&over_boundary);
        over_start.extend_from_slice(&[0x41; MAX_BOUNDARY_BYTES + 1]);
        over_start.push(0); // end_pk = None
        for cmd in [CMD_FIND_MEDIAN, CMD_SEAL_RANGE, CMD_PURGE_SPLIT_RANGE] {
            let mut body = over_start.clone();
            if cmd == CMD_SEAL_RANGE {
                body.extend_from_slice(&[0; 1 + 8 + 8 + 1]);
            } else if cmd == CMD_PURGE_SPLIT_RANGE {
                body.extend_from_slice(&[0; 1 + 8]);
            }
            assert!(
                matches!(
                    decode_split_request(&forge_split_req(cmd, &body)),
                    Err(Error::Corruption(_))
                ),
                "cmd {cmd} must reject >MAX_BOUNDARY_BYTES before allocation"
            );
        }

        // 3) Oversized cursor (> 2 * MAX_BOUNDARY_BYTES) rejected before allocation.
        let mut over_after = tid.to_vec();
        over_after.extend_from_slice(&0u32.to_be_bytes()); // keep_start_pk = empty
        over_after.push(0); // keep_end_pk = None
        over_after.push(1); // after_row_key = Some(...)
        over_after.extend_from_slice(&over_cursor);
        over_after.extend_from_slice(&[0x42; MAX_BOUNDARY_BYTES * 2 + 1]);
        over_after.extend_from_slice(&0u64.to_be_bytes());
        assert!(matches!(
            decode_split_request(&forge_split_req(CMD_PURGE_SPLIT_RANGE, &over_after)),
            Err(Error::Corruption(_))
        ));

        // 4) Valid SplitPurgeReq round-trips cleanly.
        let req = TableSplitRequest::PurgeFencedOutSplitRange(SplitPurgeReq {
            table_id: TableId(7),
            keep_start_pk: vec![1, 2],
            keep_end_pk: Some(vec![3, 4]),
            after_row_key: Some(vec![2, 0]),
            op_id: 99,
        });
        let encoded = encode_split_request(&req, None).unwrap();
        let (primary, decoded) = decode_split_request(&encoded).unwrap();
        assert!(primary.is_none());
        assert_eq!(decoded, req);
    }
}
