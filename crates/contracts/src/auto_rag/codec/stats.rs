#![forbid(unsafe_code)]

use super::{CODEC_VERSION, MAX_ERROR_BYTES, check_len, decode_sealed, encode_sealed};
use crate::auto_rag::{AutoRagStats, MAX_AUTO_RAG_ID_BYTES};
use model::{Result, binary::Magic};

/// Sealed frame magic for [`AutoRagStats`] records under `\x82rag_stats/`.
pub const AUTO_RAG_STATS_MAGIC: &[u8; 8] = &Magic::AutoRagStats.as_8();

fn check_stats(stats: &AutoRagStats, decode: bool) -> Result<()> {
    check_len(
        stats.policy_id.len(),
        MAX_AUTO_RAG_ID_BYTES,
        "policy_id",
        decode,
    )?;
    if let Some(err) = &stats.last_error {
        check_len(err.len(), MAX_ERROR_BYTES, "last_error", decode)?;
    }
    Ok(())
}

/// Encode [`AutoRagStats`] into a compact BLAKE3-sealed binary frame.
pub fn encode_stats(stats: &AutoRagStats) -> Result<Vec<u8>> {
    check_stats(stats, false)?;
    encode_sealed(AUTO_RAG_STATS_MAGIC, CODEC_VERSION, 128, stats)
}

/// Decode a BLAKE3-sealed binary [`AutoRagStats`] frame. Rejects legacy JSON fail-closed.
pub fn decode_stats(bytes: &[u8]) -> Result<AutoRagStats> {
    let stats: AutoRagStats =
        decode_sealed(bytes, AUTO_RAG_STATS_MAGIC, CODEC_VERSION, "auto_rag stats")?;
    check_stats(&stats, true)?;
    Ok(stats)
}
