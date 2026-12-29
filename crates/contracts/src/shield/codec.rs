#![forbid(unsafe_code)]
//! Sealed binary codec and `_gamja.shield.quarantine` key/item builders for [`QuarantinedPrincipal`].

use super::types::{MAX_SHIELD_TEXT_BYTES, QuarantineTarget, QuarantinedPrincipal};
use crate::binary_serde::{LenWidth, WireConfig, decode_sealed};
use model::{
    Result,
    binary::{Endian, Magic},
};

/// Partition key value in `_gamja.shield.quarantine` (`(scope, principal_id)`).
pub const SHIELD_QUARANTINE_SCOPE: &str = "active";

/// Sealed frame magic for [`QuarantinedPrincipal`] rows in `_gamja.shield.quarantine`.
const SHIELD_QUARANTINE_MAGIC: &[u8; 6] = &Magic::ShieldQuarantineRecord.as_6();

const CODEC_VERSION: u16 = 1;
const QUARANTINE_WIRE: WireConfig = WireConfig {
    endian: Endian::Little,
    str_len: LenWidth::U16,
    seq_len: LenWidth::U16,
    max_str_bytes: MAX_SHIELD_TEXT_BYTES,
    max_bytes: MAX_SHIELD_TEXT_BYTES,
    max_seq_len: 0,
    max_depth: 4,
    reject_non_finite_floats: false,
    label: "shield quarantine record",
};

/// Decode and validate a BLAKE3-sealed [`QuarantinedPrincipal`] binary frame (`GJSHQ1`).
pub fn decode_quarantined_principal(bytes: &[u8]) -> Result<QuarantinedPrincipal> {
    let (principal_id, reason, worm_lock_id, incident_id, quarantined_at_ms, quarantined_by) =
        decode_sealed(
            bytes,
            SHIELD_QUARANTINE_MAGIC,
            CODEC_VERSION,
            QUARANTINE_WIRE,
        )?;
    let record = QuarantinedPrincipal {
        target: QuarantineTarget {
            principal_id,
            reason,
            worm_lock_id,
        },
        incident_id,
        quarantined_at_ms,
        quarantined_by,
    };
    record.validate()?;
    Ok(record)
}

#[cfg(feature = "table")]
#[path = "table.rs"]
mod table;
#[cfg(feature = "table")]
pub use table::*;
