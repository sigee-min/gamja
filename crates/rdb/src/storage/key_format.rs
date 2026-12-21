//! Read-only persisted `NUMERIC` (`0x04`) order-key format validation and marker contract.
//!
//! Legacy pre-#4126 stores encoded `RdbValue::Numeric` key components with escaped ASCII bytes;
//! canonical stores encode them via [`contracts::rdb::decimal_text::encode_decimal_order_key`].
//! Both initial recovery and late-attached shard admission call [`check_store_numeric_key_format`]
//! before serving any read or write. Marker presence alone never clears a store: actual key data
//! across rows, indexes, vector record PKs, and branch overlay/history keys is always validated.

use super::keys::RDB_NS_PREFIX;
use branch::keys as bkeys;
use contracts::{
    rdb::{RdbError, decimal_text::parse_decimal},
    slab::release_intent::RDB_VECTOR_PREFIX,
};
use model::{Error, Result};
use std::fmt;
use volume::Snapshot;

/// Store-level marker key recording canonical `NUMERIC` order-key provenance (separate from
/// `RDB_COMMIT_SEQ_KEY` and global catalog version).
pub const RDB_NUMERIC_KEY_FORMAT_KEY: &[u8] = b"\x83rdb_sys/numeric_key_format";
/// Current canonical `NUMERIC` order-key format version.
pub const RDB_NUMERIC_KEY_FORMAT_VERSION: u16 = 1;
/// Canonical big-endian value stored at [`RDB_NUMERIC_KEY_FORMAT_KEY`].
pub const RDB_NUMERIC_KEY_FORMAT_VALUE: [u8; 2] = RDB_NUMERIC_KEY_FORMAT_VERSION.to_be_bytes();

const MAX_ORDER_KEY_DEPTH: u8 = 8;

/// Typed failure returned when a store's `NUMERIC` key format cannot be safely admitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NumericKeyFormatError {
    Legacy(String),
    Mixed(String),
    Undeterminable(String),
    Storage(String),
}

impl NumericKeyFormatError {
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Legacy(_) => "legacy",
            Self::Mixed(_) => "mixed",
            Self::Undeterminable(_) => "undeterminable",
            Self::Storage(_) => "storage",
        }
    }
}

impl fmt::Display for NumericKeyFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let detail = match self {
            Self::Legacy(d) | Self::Mixed(d) | Self::Undeterminable(d) | Self::Storage(d) => d,
        };
        write!(
            f,
            "refusing to open store: {} NUMERIC key format ({detail})",
            self.reason()
        )
    }
}

impl std::error::Error for NumericKeyFormatError {}

impl From<NumericKeyFormatError> for RdbError {
    fn from(err: NumericKeyFormatError) -> Self {
        let msg = err.to_string();
        if matches!(err, NumericKeyFormatError::Storage(_)) {
            RdbError::internal(msg)
        } else {
            RdbError::internal(msg).with_hint(
                "preserve original store bytes; offline conversion requires separate owner approval",
            )
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NumericEncoding {
    Canonical,
    Legacy,
}

#[derive(Default)]
struct ScanState {
    saw_canonical: bool,
    saw_legacy: bool,
    buf: Vec<u8>,
}

impl ScanState {
    fn record(
        &mut self,
        kind: NumericEncoding,
        ctx: &str,
    ) -> std::result::Result<(), NumericKeyFormatError> {
        match kind {
            NumericEncoding::Canonical => self.saw_canonical = true,
            NumericEncoding::Legacy => self.saw_legacy = true,
        }
        if self.saw_canonical && self.saw_legacy {
            return Err(NumericKeyFormatError::Mixed(format!(
                "both legacy and canonical NUMERIC keys found (at {ctx})"
            )));
        }
        Ok(())
    }
}

/// Validate the optional marker bytes at [`RDB_NUMERIC_KEY_FORMAT_KEY`].
/// Absent (`None`) is allowed for unmarked stores; malformed or unknown values fail closed.
pub fn validate_numeric_key_format_marker(
    raw: Option<&[u8]>,
) -> std::result::Result<(), NumericKeyFormatError> {
    match raw {
        None => Ok(()),
        Some(bytes) if bytes == RDB_NUMERIC_KEY_FORMAT_VALUE => Ok(()),
        Some(bytes) => Err(NumericKeyFormatError::Undeterminable(format!(
            "unknown or malformed format marker (len={}, value=0x{})",
            bytes.len(),
            model::hex::encode(&bytes[..bytes.len().min(8)])
        ))),
    }
}

/// Return `true` when `snap` lacks [`RDB_NUMERIC_KEY_FORMAT_KEY`] and should be stamped atomically
/// on a proven-safe mutation. Fails closed if an existing marker is malformed or unknown.
pub(crate) fn should_stamp_numeric_key_format(snap: &Snapshot) -> Result<bool> {
    let valid = snap.get_with(RDB_NUMERIC_KEY_FORMAT_KEY, |raw| {
        validate_numeric_key_format_marker(Some(raw)).map_err(|e| Error::corruption(e.to_string()))
    })?;
    Ok(valid.is_none())
}

/// Validate `snap` read-only across marker, primary rows, secondary/unique indexes, persisted
/// vector record PKs, and branch overlay/history entries.
pub fn check_store_numeric_key_format(
    snap: &Snapshot,
) -> std::result::Result<(), NumericKeyFormatError> {
    snap.get_with(RDB_NUMERIC_KEY_FORMAT_KEY, |raw| {
        validate_numeric_key_format_marker(Some(raw)).map_err(|e| Error::corruption(e.to_string()))
    })
    .map_err(|e| match e {
        Error::Corruption(msg) => NumericKeyFormatError::Undeterminable(msg.to_string()),
        other => NumericKeyFormatError::Storage(other.to_string()),
    })?;

    let mut state = ScanState::default();
    let prefixes: [(&[u8], &str); 7] = [
        (b"\x83rdb/r", "row"),
        (b"\x83rdb/i", "index"),
        (RDB_VECTOR_PREFIX, "vector_record"),
        (bkeys::OVERLAY, "branch_overlay"),
        (bkeys::HIST, "branch_hist"),
        (bkeys::OHIST, "branch_ohist"),
        (bkeys::HIST_GEN, "branch_hist_gen"),
    ];
    for (prefix, ctx) in prefixes {
        if !snap.may_contain_prefix(prefix) {
            continue;
        }
        let cloned = snap
            .try_clone()
            .map_err(|e| NumericKeyFormatError::Storage(e.to_string()))?;
        let mut cursor = volume::PrefixPageCursor::new(cloned, prefix)
            .map_err(|e| NumericKeyFormatError::Storage(e.to_string()))?;
        let mut after: Option<Vec<u8>> = None;
        loop {
            let mut format_err: Option<NumericKeyFormatError> = None;
            let (visited, next_after) = cursor
                .visit_page(after.as_deref(), volume::tree::MAX_SCAN, |_snap, k, v| {
                    if let Err(err) = inspect_entry(&mut state, prefix, k, v, ctx) {
                        format_err = Some(err);
                        return Err(Error::corruption("numeric_key_format_rejected"));
                    }
                    Ok(())
                })
                .map_err(|err| {
                    format_err
                        .take()
                        .unwrap_or_else(|| NumericKeyFormatError::Storage(err.to_string()))
                })?;
            if let Some(err) = format_err {
                return Err(err);
            }
            if visited == 0 || next_after.is_none() {
                break;
            }
            after = next_after;
        }
    }

    if state.saw_legacy {
        return Err(NumericKeyFormatError::Legacy(
            "legacy ASCII NUMERIC keys present".into(),
        ));
    }
    Ok(())
}

/// Consume and strictly validate a single canonical `0x04` (`NUMERIC`) order-key component
/// (after the `0x04` tag byte has already been consumed). Single shared authority with the
/// offline vector inspector (`maintenance::vector_key_rebuild::inspect::provenance`).
pub(crate) fn consume_canonical_numeric_component(
    cur: &mut &[u8],
) -> std::result::Result<(), NumericKeyFormatError> {
    let mut buf = Vec::new();
    match classify_numeric_component(cur, &mut buf)? {
        NumericEncoding::Canonical => Ok(()),
        NumericEncoding::Legacy => Err(NumericKeyFormatError::Legacy(
            "legacy ASCII NUMERIC key component".into(),
        )),
    }
}

fn inspect_entry(
    state: &mut ScanState,
    prefix: &[u8],
    k: &[u8],
    v: &[u8],
    ctx: &str,
) -> std::result::Result<(), NumericKeyFormatError> {
    if prefix == RDB_VECTOR_PREFIX {
        let Some(rest) = k.strip_prefix(RDB_VECTOR_PREFIX) else {
            return Ok(());
        };
        if rest.get(8) != Some(&b'k') {
            return Ok(());
        }
        if rest.len() != 17 {
            return Err(NumericKeyFormatError::Undeterminable(
                "corrupt vector record key length".into(),
            ));
        }
        let pk = decode_vector_record_pk(v)?;
        return walk_order_key(pk, state, ctx);
    }

    if prefix == bkeys::OVERLAY {
        let (_, uk) = bkeys::decode_branch_overlay_key(k)
            .map_err(|e| NumericKeyFormatError::Undeterminable(format!("{ctx}: {e}")))?;
        return inspect_user_key(uk, state, ctx);
    }
    if prefix == bkeys::HIST {
        let (uk, _) = bkeys::decode_branch_hist_key(k)
            .map_err(|e| NumericKeyFormatError::Undeterminable(format!("{ctx}: {e}")))?;
        return inspect_user_key(&uk, state, ctx);
    }
    if prefix == bkeys::OHIST {
        let (_, uk, _) = bkeys::decode_branch_ohist_key(k)
            .map_err(|e| NumericKeyFormatError::Undeterminable(format!("{ctx}: {e}")))?;
        return inspect_user_key(&uk, state, ctx);
    }
    if prefix == bkeys::HIST_GEN {
        let (_, uk) = bkeys::decode_branch_hist_gen_key(k)
            .map_err(|e| NumericKeyFormatError::Undeterminable(format!("{ctx}: {e}")))?;
        return inspect_user_key(uk, state, ctx);
    }
    inspect_user_key(k, state, ctx)
}

fn inspect_user_key(
    key: &[u8],
    state: &mut ScanState,
    ctx: &str,
) -> std::result::Result<(), NumericKeyFormatError> {
    let Some(rest) = key.strip_prefix(RDB_NS_PREFIX) else {
        return Ok(());
    };
    let Some((&tag, tail)) = rest.split_first() else {
        return Err(NumericKeyFormatError::Undeterminable(format!(
            "{ctx}: truncated RDB namespace key"
        )));
    };
    let order_bytes = match tag {
        b'r' if tail.len() >= 8 => &tail[8..],
        b'i' if tail.len() >= 12 => &tail[12..],
        b'r' | b'i' => {
            return Err(NumericKeyFormatError::Undeterminable(format!(
                "{ctx}: corrupt RDB key header length"
            )));
        }
        _ => return Ok(()),
    };
    walk_order_key(order_bytes, state, ctx)
}

fn decode_vector_record_pk(bytes: &[u8]) -> std::result::Result<&[u8], NumericKeyFormatError> {
    let bad = |msg: &str| NumericKeyFormatError::Undeterminable(format!("vector_record: {msg}"));
    if bytes.len() < 14 || bytes[0] != 1 {
        return Err(bad("invalid record version or truncated header"));
    }
    let off = match bytes[1] {
        0 => 2,
        1 if bytes.len() >= 18 => 6,
        _ => return Err(bad("invalid record list flag")),
    };
    let pk_len = u32::from_be_bytes(
        bytes[off + 8..off + 12]
            .try_into()
            .map_err(|_| bad("bad pk length"))?,
    ) as usize;
    let pk_start = off + 12;
    let pk_end = pk_start
        .checked_add(pk_len)
        .filter(|&end| end == bytes.len())
        .ok_or_else(|| bad("pk length mismatch"))?;
    Ok(&bytes[pk_start..pk_end])
}

fn walk_order_key(
    mut cur: &[u8],
    state: &mut ScanState,
    ctx: &str,
) -> std::result::Result<(), NumericKeyFormatError> {
    while !cur.is_empty() {
        walk_order_value(&mut cur, 0, state, ctx)?;
    }
    Ok(())
}

fn take<'a>(cur: &mut &'a [u8], n: usize) -> std::result::Result<&'a [u8], NumericKeyFormatError> {
    if cur.len() < n {
        return Err(NumericKeyFormatError::Undeterminable(
            "truncated order key payload".into(),
        ));
    }
    let (head, tail) = cur.split_at(n);
    *cur = tail;
    Ok(head)
}

fn walk_order_value(
    cur: &mut &[u8],
    depth: u8,
    state: &mut ScanState,
    ctx: &str,
) -> std::result::Result<(), NumericKeyFormatError> {
    if depth > MAX_ORDER_KEY_DEPTH {
        return Err(NumericKeyFormatError::Undeterminable(
            "order key nesting depth exceeded".into(),
        ));
    }
    let tag = take(cur, 1)?[0];
    match tag {
        0x00 => Ok(()),
        0x01 => take(cur, 1).map(|_| ()),
        0x02 | 0x03 | 0x08 => take(cur, 8).map(|_| ()),
        0x04 => {
            let kind = classify_numeric_component(cur, &mut state.buf)?;
            state.record(kind, ctx)
        }
        0x05 | 0x06 => skip_escaped(cur),
        0x07 => take(cur, 16).map(|_| ()),
        0x09 => {
            let dim = u32::from_be_bytes(
                take(cur, 4)?
                    .try_into()
                    .map_err(|_| NumericKeyFormatError::Undeterminable("bad vector dim".into()))?,
            ) as usize;
            let bytes = dim.checked_mul(8).ok_or_else(|| {
                NumericKeyFormatError::Undeterminable("vector dim overflow".into())
            })?;
            take(cur, bytes).map(|_| ())
        }
        0x0A => {
            let len = u32::from_be_bytes(
                take(cur, 4)?
                    .try_into()
                    .map_err(|_| NumericKeyFormatError::Undeterminable("bad array len".into()))?,
            ) as usize;
            for _ in 0..len {
                walk_order_value(cur, depth + 1, state, ctx)?;
            }
            Ok(())
        }
        _ => Err(NumericKeyFormatError::Undeterminable(format!(
            "unknown order key value tag 0x{tag:02x}"
        ))),
    }
}

fn skip_escaped(cur: &mut &[u8]) -> std::result::Result<(), NumericKeyFormatError> {
    loop {
        let b = take(cur, 1)?[0];
        if b == 0x00 {
            let next = take(cur, 1)?[0];
            if next == 0x00 {
                return Ok(());
            }
            if next != 0xFF {
                return Err(NumericKeyFormatError::Undeterminable(
                    "invalid escaped byte sequence in order key".into(),
                ));
            }
        }
    }
}

fn read_escaped(
    cur: &mut &[u8],
    out: &mut Vec<u8>,
) -> std::result::Result<(), NumericKeyFormatError> {
    out.clear();
    loop {
        let b = take(cur, 1)?[0];
        if b == 0x00 {
            let next = take(cur, 1)?[0];
            if next == 0x00 {
                return Ok(());
            }
            if next != 0xFF {
                return Err(NumericKeyFormatError::Undeterminable(
                    "invalid escaped byte sequence in NUMERIC key".into(),
                ));
            }
            out.push(0x00);
        } else {
            out.push(b);
        }
    }
}

fn is_non_finite_numeric_text(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "nan" | "+nan" | "-nan" | "inf" | "+inf" | "-inf" | "infinity" | "+infinity" | "-infinity"
    )
}

fn classify_numeric_component(
    cur: &mut &[u8],
    buf: &mut Vec<u8>,
) -> std::result::Result<NumericEncoding, NumericKeyFormatError> {
    read_escaped(cur, buf)?;
    let bad = |msg: &str| NumericKeyFormatError::Undeterminable(msg.into());
    let Some(&lead) = buf.first() else {
        return Err(bad("empty NUMERIC order key component"));
    };
    match lead {
        0x02 => {
            if buf.len() == 1 {
                Ok(NumericEncoding::Canonical)
            } else {
                Err(bad("malformed canonical zero NUMERIC component"))
            }
        }
        0x01 | 0x03 => {
            let neg = lead == 0x01;
            let unesc = |b: u8| if neg { !b } else { b };
            let &raw_hdr = buf
                .get(1)
                .ok_or_else(|| bad("truncated NUMERIC exponent header"))?;
            let hdr = unesc(raw_hdr);
            let (exp_len, e_pos) = match hdr {
                0x80 => (0usize, true),
                0x81..=0x90 => ((hdr - 0x80) as usize, true),
                0x70..=0x7F => ((0x80 - hdr) as usize, false),
                _ => return Err(bad("invalid NUMERIC exponent header")),
            };
            let digits_start = 2 + exp_len;
            if buf.len() <= digits_start {
                return Err(bad("truncated NUMERIC mantissa"));
            }
            if exp_len > 0 {
                let exp_byte = |i: usize| {
                    let b = unesc(buf[2 + i]);
                    if e_pos { b } else { !b }
                };
                let first = exp_byte(0);
                if first == 0 {
                    return Err(bad("non-minimal NUMERIC exponent width"));
                }
                if exp_len == 16 {
                    let fits = if e_pos {
                        first <= 0x7F
                    } else {
                        first < 0x80 || (first == 0x80 && (1..16).all(|i| exp_byte(i) == 0))
                    };
                    if !fits {
                        return Err(bad("out-of-range NUMERIC exponent"));
                    }
                }
            }
            let digits = &buf[digits_start..];
            let ok = if neg {
                digits.last() == Some(&0xFF) && {
                    let d = &digits[..digits.len() - 1];
                    !d.is_empty()
                        && d.iter().all(|&b| (0xF5..=0xFE).contains(&b))
                        && d[0] != 0xFE
                        && d[d.len() - 1] != 0xFE
                }
            } else {
                !digits.is_empty()
                    && digits.iter().all(|&b| b.is_ascii_digit())
                    && digits[0] != b'0'
                    && digits[digits.len() - 1] != b'0'
            };
            if ok {
                Ok(NumericEncoding::Canonical)
            } else {
                Err(bad("malformed canonical NUMERIC mantissa"))
            }
        }
        0x04 => {
            let ok = std::str::from_utf8(&buf[1..]).ok().is_some_and(|s| {
                !s.is_empty() && parse_decimal(s).is_none() && is_non_finite_numeric_text(s)
            });
            if ok {
                Ok(NumericEncoding::Canonical)
            } else {
                Err(bad("malformed non-finite NUMERIC component"))
            }
        }
        _ => {
            let text = std::str::from_utf8(buf).map_err(|_| bad("non-UTF-8 NUMERIC component"))?;
            if parse_decimal(text).is_some() || is_non_finite_numeric_text(text) {
                Ok(NumericEncoding::Legacy)
            } else {
                Err(bad("unrecognized NUMERIC order key payload"))
            }
        }
    }
}
