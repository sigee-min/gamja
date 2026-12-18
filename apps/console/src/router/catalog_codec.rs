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
    if let Some(raw) = query_param(params, "ts_ms") {
        let ts = raw
            .parse::<u64>()
            .map_err(|_| Error::InvalidArgument("ts_ms must be an unsigned integer".into()))?;
        return Ok(AsOfPoint::TimestampMs(ts));
    }
    if let Some(raw) = query_param(params, "generation") {
        let g = raw
            .parse::<u64>()
            .map_err(|_| Error::InvalidArgument("generation must be an unsigned integer".into()))?;
        return Ok(AsOfPoint::Generation(g));
    }
    Ok(AsOfPoint::Latest)
}

#[cfg(feature = "admin")]
pub(super) fn parse_as_of_from_body(body_bytes: &[u8]) -> model::Result<AsOfPoint> {
    if body_bytes.is_empty() {
        return Ok(AsOfPoint::Latest);
    }
    let body: ResolveAsOfBody = parse_json(body_bytes)?;
    if let Some(pt) = body.as_of {
        return Ok(pt);
    }
    if let Some(ts) = body.ts_ms {
        return Ok(AsOfPoint::TimestampMs(ts));
    }
    if let Some(g) = body.generation {
        return Ok(AsOfPoint::Generation(g));
    }
    Ok(AsOfPoint::Latest)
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
    let req = DiffBranchReq {
        source_branch: BranchId::parse(source)?,
        target_branch: BranchId::parse(target)?,
        cursor,
        limit,
    };
    req.validate()?;
    Ok(req)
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
