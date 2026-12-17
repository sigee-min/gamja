//! Binary wire framing (`GJTBS1`) for `:7000` Table partition-split maintenance RPCs
//! and helper constants for `/v1/table/*` routes.

use contracts::table::{
    MAX_BOUNDARY_BYTES, SplitGsiReply, SplitGsiRequest, SplitPurgePage, SplitPurgeReq,
    SplitSealReq, TableId, TableSchema,
};
use model::{
    Error, Result,
    binary::{Endian, Magic, open_sealed_frame, seal_versioned_frame},
};
use serde::{Deserialize, Serialize};

pub(crate) const PATH_OP: &str = "/v1/table/op";
pub(crate) const PATH_ADMIN: &str = "/v1/table/admin";
pub(crate) const PATH_SPLIT: &str = "/v1/table/split";
pub(crate) const PATH_PLATFORM_RPC: &str = "/v1/platform-table/rpc";
pub(crate) const PATH_PLATFORM_ENSURE: &str = "/v1/platform-table/ensure";

/// Maximum split maintenance frame accepted by `/v1/table/split` (64 MiB).
pub(crate) const MAX_SPLIT_FRAME_BYTES: usize = 64 * 1024 * 1024;

const SPLIT_WIRE_MAGIC: &[u8; 6] = &Magic::TransportTableSplitWire.as_6();
const SPLIT_WIRE_VERSION: u16 = 2;
const KIND_REQ: u8 = 1;
const KIND_RESP: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SplitPrimary {
    pub group: contracts::replication::ReplicaGroupId,
    pub leader: contracts::replication::ReplicaId,
    pub term: contracts::replication::AuthorityTerm,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) enum TableSplitRequest {
    Publication(#[serde(skip)] Vec<u8>),
    Gsi(SplitGsiRequest),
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
        #[serde(skip)]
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum TableSplitResponse {
    Publication(#[serde(skip)] Vec<u8>),
    Gsi(SplitGsiReply),
    MedianSplitKey(Option<Vec<u8>>),
    RangeSnapshot(#[serde(skip)] Vec<u8>),
    RangeSnapshotPage {
        #[serde(skip)]
        bytes: Vec<u8>,
        next_after_key: Option<Vec<u8>>,
    },
    ImportedRows(u64),
    SealedEpoch(u64),
    PurgedPage(SplitPurgePage),
    Ack,
}

#[derive(Serialize, Deserialize)]
struct SplitRequestEnvelope<'a> {
    primary: Option<SplitPrimary>,
    req: std::borrow::Cow<'a, TableSplitRequest>,
}

fn validate_range(table_id: TableId, start_pk: &[u8], end_pk: Option<&[u8]>) -> Result<()> {
    table_id.validate()?;
    if start_pk.len() > MAX_BOUNDARY_BYTES
        || end_pk.is_some_and(|end| end.len() > MAX_BOUNDARY_BYTES)
    {
        return Err(Error::InvalidArgument(
            "partition boundary exceeds 2048 bytes".into(),
        ));
    }
    if let Some(end) = end_pk
        && start_pk >= end
    {
        return Err(Error::InvalidArgument(
            "split range start_pk must be strictly less than end_pk".into(),
        ));
    }
    Ok(())
}

fn validate_request(req: &TableSplitRequest) -> Result<()> {
    match req {
        TableSplitRequest::FindMedianSplitKey {
            table_id,
            start_pk,
            end_pk,
        }
        | TableSplitRequest::ExportRangeSnapshot {
            table_id,
            start_pk,
            end_pk,
        }
        | TableSplitRequest::ExportRangeSnapshotPage {
            table_id,
            start_pk,
            end_pk,
            ..
        } => validate_range(*table_id, start_pk, end_pk.as_deref()),
        TableSplitRequest::SealSplitRange(r) => {
            validate_range(r.table_id, &r.start_pk, r.end_pk.as_deref())
        }
        TableSplitRequest::PurgeFencedOutSplitRange(r) => {
            validate_range(r.table_id, &r.keep_start_pk, r.keep_end_pk.as_deref())
        }
        TableSplitRequest::DropTableSchema { table_id } => table_id.validate(),
        _ => Ok(()),
    }
}

fn seal_split<T: Serialize>(kind: u8, meta: &T, blob: &[u8]) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(meta)
        .map_err(|e| Error::InvalidArgument(format!("table split encode failed: {e}").into()))?;
    let body_len = 1usize
        .saturating_add(4)
        .saturating_add(json.len())
        .saturating_add(4)
        .saturating_add(blob.len());
    if body_len + 64 > MAX_SPLIT_FRAME_BYTES {
        return Err(Error::InvalidArgument(
            "table split frame exceeds limit".into(),
        ));
    }
    seal_versioned_frame(
        SPLIT_WIRE_MAGIC,
        SPLIT_WIRE_VERSION,
        Endian::Big,
        body_len,
        |w| {
            w.write_u8(kind);
            w.write_bytes_u32(
                &json,
                MAX_SPLIT_FRAME_BYTES,
                "table_split_meta",
                Endian::Big,
            )?;
            w.write_bytes_u32(blob, MAX_SPLIT_FRAME_BYTES, "table_split_blob", Endian::Big)
        },
    )
}

fn open_split<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    expected_kind: u8,
) -> Result<(T, Vec<u8>)> {
    if bytes.len() > MAX_SPLIT_FRAME_BYTES {
        return Err(Error::Corruption("table split frame exceeds limit".into()));
    }
    let mut r = open_sealed_frame(
        bytes,
        SPLIT_WIRE_MAGIC,
        SPLIT_WIRE_VERSION,
        Endian::Big,
        "table_split",
    )?;
    if r.read_u8()? != expected_kind {
        return Err(Error::Corruption(
            "unexpected table split wire frame kind".into(),
        ));
    }
    let meta_bytes = r.read_bytes_u32(MAX_SPLIT_FRAME_BYTES, "table_split_meta", Endian::Big)?;
    let blob = r
        .read_bytes_u32(MAX_SPLIT_FRAME_BYTES, "table_split_blob", Endian::Big)?
        .to_vec();
    r.finish()?;
    let meta = serde_json::from_slice(meta_bytes)
        .map_err(|e| Error::Corruption(format!("corrupt table split payload: {e}").into()))?;
    Ok((meta, blob))
}

pub(crate) fn encode_split_request(
    req: &TableSplitRequest,
    primary: Option<SplitPrimary>,
) -> Result<Vec<u8>> {
    validate_request(req)?;
    let blob = match req {
        TableSplitRequest::Publication(b)
        | TableSplitRequest::ImportRangeSnapshot { bytes: b, .. } => b.as_slice(),
        _ => &[],
    };
    let env = SplitRequestEnvelope {
        primary,
        req: std::borrow::Cow::Borrowed(req),
    };
    seal_split(KIND_REQ, &env, blob)
}

pub(crate) fn decode_split_request(
    bytes: &[u8],
) -> Result<(Option<SplitPrimary>, TableSplitRequest)> {
    let (env, blob): (SplitRequestEnvelope<'_>, Vec<u8>) = open_split(bytes, KIND_REQ)?;
    let mut req = env.req.into_owned();
    match &mut req {
        TableSplitRequest::Publication(b)
        | TableSplitRequest::ImportRangeSnapshot { bytes: b, .. } => {
            *b = blob;
        }
        _ if !blob.is_empty() => {
            return Err(Error::Corruption(
                "unexpected trailing blob in table split request".into(),
            ));
        }
        _ => {}
    }
    validate_request(&req)?;
    Ok((env.primary, req))
}

pub(crate) fn encode_split_response(resp: &TableSplitResponse) -> Result<Vec<u8>> {
    let blob = match resp {
        TableSplitResponse::Publication(b)
        | TableSplitResponse::RangeSnapshot(b)
        | TableSplitResponse::RangeSnapshotPage { bytes: b, .. } => b.as_slice(),
        _ => &[],
    };
    seal_split(KIND_RESP, resp, blob)
}

pub(crate) fn decode_split_response(bytes: &[u8]) -> Result<TableSplitResponse> {
    let (mut resp, blob): (TableSplitResponse, Vec<u8>) = open_split(bytes, KIND_RESP)?;
    match &mut resp {
        TableSplitResponse::Publication(b)
        | TableSplitResponse::RangeSnapshot(b)
        | TableSplitResponse::RangeSnapshotPage { bytes: b, .. } => *b = blob,
        _ if !blob.is_empty() => {
            return Err(Error::Corruption(
                "unexpected trailing blob in table split response".into(),
            ));
        }
        _ => {}
    }
    Ok(resp)
}
