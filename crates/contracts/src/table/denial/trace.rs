//! Gzip compression and 64 KiB cap enforcement for stored [`EvalTrace`] payloads.

use crate::authz::{Effect, EvalTrace, PolicySourceTrace, StageOutcome};
use flate2::{Compression, bufread::GzDecoder, write::GzEncoder};
use model::{Error, Result};
use std::io::{Read, Write};

/// Hard maximum byte size of a compressed `EvalTrace` stored in `_gamja.auth.denials` (`64 KiB`).
pub const MAX_DENIAL_TRACE_BYTES: usize = 64 * 1024;

/// Hard upper bound on decompressed `EvalTrace` JSON size (`2 MiB`) to prevent decompression bombs.
const MAX_DECOMPRESSED_TRACE_BYTES: usize = 2 * 1024 * 1024;

/// Compressed [`EvalTrace`] ready for persistence in `_gamja.auth.denials`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct EncodedTrace {
    pub(super) bytes: Vec<u8>,
    pub(super) truncated: bool,
}

fn compress_json(json: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(json).map_err(Error::backend)?;
    encoder.finish().map_err(Error::backend)
}

fn compress_if_fits(trace: &EvalTrace, max_bytes: usize) -> Result<Option<Vec<u8>>> {
    let json = serde_json::to_vec(trace).map_err(Error::backend)?;
    if json.len() > MAX_DECOMPRESSED_TRACE_BYTES {
        return Ok(None);
    }
    let bytes = compress_json(&json)?;
    Ok((bytes.len() <= max_bytes).then_some(bytes))
}

fn max_fitting_prefix(
    mut lo: usize,
    mut hi: usize,
    max_bytes: usize,
    mut best: Option<Vec<u8>>,
    build: impl Fn(usize) -> EvalTrace,
) -> Result<Option<Vec<u8>>> {
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        if let Some(bytes) = compress_if_fits(&build(mid), max_bytes)? {
            best = Some(bytes);
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    Ok(best)
}

/// Compress `trace` with gzip and enforce the compressed and decoded caps.
///
/// When the compressed payload exceeds [`MAX_DENIAL_TRACE_BYTES`], statements and (if needed)
/// sources are pruned deterministically while prioritizing deciding deny statements, setting
/// `truncated = true` on both the stored [`EvalTrace`] and [`EncodedTrace`].
pub(super) fn encode_trace(trace: &EvalTrace) -> Result<EncodedTrace> {
    let max_bytes = MAX_DENIAL_TRACE_BYTES;
    if let Some(bytes) = compress_if_fits(trace, max_bytes)? {
        return Ok(EncodedTrace {
            bytes,
            truncated: trace.truncated,
        });
    }

    let (mut deciding_total, mut other_total) = (0usize, 0usize);
    for stmt in trace.sources.iter().flat_map(|src| &src.statements) {
        if is_deciding_statement(stmt.effect, stmt.outcome) {
            deciding_total += 1;
        } else {
            other_total += 1;
        }
    }

    let bytes = if let Some(deciding_only) =
        compress_if_fits(&build_pruned_trace(trace, deciding_total, 0), max_bytes)?
    {
        max_fitting_prefix(1, other_total, max_bytes, Some(deciding_only), |n| {
            build_pruned_trace(trace, deciding_total, n)
        })?
    } else if let Some(deciding) = max_fitting_prefix(0, deciding_total, max_bytes, None, |n| {
        build_pruned_trace(trace, n, 0)
    })? {
        Some(deciding)
    } else {
        max_fitting_prefix(0, trace.sources.len(), max_bytes, None, |n| {
            build_sources_only_trace(trace, n)
        })?
    }
    .ok_or_else(|| {
        Error::InvalidArgument("minimal denial trace exceeds configured byte cap".into())
    })?;
    Ok(EncodedTrace {
        bytes,
        truncated: true,
    })
}

/// Decompress a gzip-encoded [`EvalTrace`] with strict bounded-memory enforcement.
pub(super) fn decode_trace(mut compressed: &[u8]) -> Result<EvalTrace> {
    if compressed.len() > MAX_DENIAL_TRACE_BYTES {
        return Err(Error::Corruption(
            "stored denial trace exceeds 64 KiB compressed cap".into(),
        ));
    }
    let mut json = Vec::new();
    GzDecoder::new(&mut compressed)
        .take((MAX_DECOMPRESSED_TRACE_BYTES as u64) + 1)
        .read_to_end(&mut json)
        .map_err(|e| Error::Corruption(format!("invalid compressed denial trace: {e}").into()))?;
    if json.len() > MAX_DECOMPRESSED_TRACE_BYTES {
        return Err(Error::Corruption(
            "decompressed denial trace exceeds 2 MiB bound".into(),
        ));
    }
    if !compressed.is_empty() {
        return Err(Error::Corruption("trailing bytes in denial trace".into()));
    }
    serde_json::from_slice(&json)
        .map_err(|e| Error::Corruption(format!("invalid denial trace JSON: {e}").into()))
}

fn is_deciding_statement(effect: Effect, outcome: StageOutcome) -> bool {
    matches!(outcome, StageOutcome::Denied | StageOutcome::Blocked)
        || (effect == Effect::Deny && outcome == StageOutcome::Matched)
}

fn build_pruned_trace(base: &EvalTrace, max_deciding: usize, max_other: usize) -> EvalTrace {
    let mut deciding_kept = 0usize;
    let mut other_kept = 0usize;
    let mut sources = Vec::with_capacity(base.sources.len());
    for src in &base.sources {
        let mut statements = Vec::new();
        for stmt in &src.statements {
            if is_deciding_statement(stmt.effect, stmt.outcome) {
                if deciding_kept < max_deciding {
                    statements.push(stmt.clone());
                    deciding_kept += 1;
                }
            } else if other_kept < max_other {
                statements.push(stmt.clone());
                other_kept += 1;
            }
        }
        sources.push(PolicySourceTrace {
            source: src.source,
            policy_arn: src.policy_arn.clone(),
            hidden: src.hidden,
            statements,
        });
    }
    EvalTrace {
        decision: base.decision.clone(),
        deciding_stage: base.deciding_stage,
        sources,
        truncated: true,
    }
}

fn build_sources_only_trace(base: &EvalTrace, max_sources: usize) -> EvalTrace {
    let sources = base
        .sources
        .iter()
        .take(max_sources)
        .map(|src| PolicySourceTrace {
            source: src.source,
            policy_arn: src.policy_arn.clone(),
            hidden: src.hidden,
            statements: Vec::new(),
        })
        .collect();
    EvalTrace {
        decision: base.decision.clone(),
        deciding_stage: base.deciding_stage,
        sources,
        truncated: true,
    }
}
