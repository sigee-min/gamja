#![forbid(unsafe_code)]
//! Request parsers shared by the admin (`/console/api/admin/{branches,projections,autorag}`) and
//! user (`/console/api/user/{projections,autorag}`) catalog routes.

#[cfg(feature = "admin")]
use super::codec::parse_json;
use super::codec::query_param;
#[cfg(feature = "admin")]
use contracts::branch::{AsOfPoint, BranchId, DiffBranchReq};
use model::Error;
use serde::Deserialize;
use std::collections::BTreeMap;

#[cfg(feature = "admin")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveAsOfBody {
    #[serde(default)]
    as_of: Option<AsOfPoint>,
    #[serde(default)]
    ts_ms: Option<u64>,
    #[serde(default)]
    generation: Option<u64>,
}

#[cfg(feature = "admin")]
pub(super) fn parse_as_of_from_query(
    params: &BTreeMap<String, String>,
) -> model::Result<AsOfPoint> {
    match (params.get("ts_ms"), params.get("generation")) {
        (None, None) => Ok(AsOfPoint::Latest),
        (Some(raw), None) => raw
            .parse::<u64>()
            .map(AsOfPoint::TimestampMs)
            .map_err(|_| Error::InvalidArgument("ts_ms must be an unsigned integer".into())),
        (None, Some(raw)) => raw
            .parse::<u64>()
            .map(AsOfPoint::Generation)
            .map_err(|_| Error::InvalidArgument("generation must be an unsigned integer".into())),
        (Some(_), Some(_)) => Err(Error::InvalidArgument(
            "resolve-as-of accepts at most one of ts_ms or generation".into(),
        )),
    }
}

#[cfg(feature = "admin")]
pub(super) fn parse_as_of_from_body(body_bytes: &[u8]) -> model::Result<AsOfPoint> {
    if body_bytes.is_empty() {
        return Ok(AsOfPoint::Latest);
    }
    let body: ResolveAsOfBody = parse_json(body_bytes)?;
    match (body.as_of, body.ts_ms, body.generation) {
        (None, None, None) => Ok(AsOfPoint::Latest),
        (Some(pt), None, None) => Ok(pt),
        (None, Some(ts), None) => Ok(AsOfPoint::TimestampMs(ts)),
        (None, None, Some(g)) => Ok(AsOfPoint::Generation(g)),
        _ => Err(Error::InvalidArgument(
            "resolve-as-of accepts at most one of as_of, ts_ms, or generation".into(),
        )),
    }
}

#[cfg(feature = "admin")]
pub(super) fn parse_diff_from_query(
    params: &BTreeMap<String, String>,
) -> model::Result<DiffBranchReq> {
    let source = query_param(params, "source")
        .or_else(|| query_param(params, "source_branch"))
        .ok_or(Error::InvalidArgument("diff requires source branch".into()))?;
    let target = query_param(params, "target")
        .or_else(|| query_param(params, "target_branch"))
        .unwrap_or("main");
    let cursor = query_param(params, "cursor").map(str::to_owned);
    let limit = query_param(params, "limit")
        .map(|s| {
            s.parse::<usize>()
                .map_err(|_| Error::InvalidArgument("diff limit must be an integer".into()))
        })
        .transpose()?;
    Ok(DiffBranchReq {
        source_branch: BranchId::parse(source)?,
        target_branch: BranchId::parse(target)?,
        cursor,
        limit,
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReplayAutoRagDlqBody {
    #[serde(default)]
    pub(super) entry_id: Option<String>,
}

pub(super) fn parse_dlq_limit(params: &BTreeMap<String, String>) -> model::Result<Option<usize>> {
    query_param(params, "limit")
        .map(|raw| {
            raw.parse()
                .map_err(|_| Error::InvalidArgument("invalid Auto-RAG DLQ limit".into()))
        })
        .transpose()
}
