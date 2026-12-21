//! Bounded Parse (`'P'`) and Bind (`'B'`) payload decoders for PostgreSQL v3 extended query.

use super::{FrontendMessage, format_arity_matches, read_cstr_slice, read_i32};
use contracts::rdb::{RdbError, RdbResult};

pub(super) fn parse_parse_message_with_budget<G, F>(
    body: &[u8],
    reserve: F,
) -> RdbResult<(FrontendMessage, G)>
where
    F: FnOnce(usize, usize) -> RdbResult<G>,
{
    let (name, pos) = read_cstr_slice(body, 0)?;
    let (sql, mut pos) = read_cstr_slice(body, pos)?;
    let (_, oids_bytes) = read_counted_slice(body, &mut pos, 4, "Parse parameter")?;
    let heap_bytes = name
        .len()
        .saturating_add(sql.len())
        .saturating_add(oids_bytes.len());
    let guard = reserve(pos, heap_bytes)?;
    let param_oids = oids_bytes
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_be_bytes)
        .collect();
    Ok((
        FrontendMessage::Parse {
            name: name.to_owned(),
            sql: sql.to_owned(),
            param_oids,
        },
        guard,
    ))
}

pub(super) fn parse_bind_message_with_budget<G, F>(
    body: &[u8],
    reserve: F,
) -> RdbResult<(FrontendMessage, G)>
where
    F: FnOnce(usize, usize) -> RdbResult<G>,
{
    let (portal, pos) = read_cstr_slice(body, 0)?;
    let (statement, mut pos) = read_cstr_slice(body, pos)?;
    let (nfmt, fmt_bytes) = read_format_bytes(body, &mut pos, "Bind format")?;
    let nparams = read_nonneg_count(body, &mut pos, 4, "Bind parameter")?;
    if !format_arity_matches(nfmt, nparams) {
        return Err(RdbError::syntax(
            "Bind format code count must be 0, 1, or parameter count",
        ));
    }
    let params_start = pos;
    let mut param_payload_bytes = 0usize;
    for _ in 0..nparams {
        let len = read_i32(body, &mut pos)?;
        if len == -1 {
            continue;
        }
        let len =
            usize::try_from(len).map_err(|_| RdbError::syntax("invalid Bind parameter length"))?;
        let end = pos
            .checked_add(len)
            .filter(|&e| e <= body.len())
            .ok_or_else(|| RdbError::syntax("truncated Bind parameter value"))?;
        param_payload_bytes = param_payload_bytes.saturating_add(len);
        pos = end;
    }
    let (_, res_bytes) = read_format_bytes(body, &mut pos, "Bind result format")?;

    let heap_bytes = portal
        .len()
        .saturating_add(statement.len())
        .saturating_add(fmt_bytes.len())
        .saturating_add(nparams.saturating_mul(size_of::<Option<Vec<u8>>>()))
        .saturating_add(param_payload_bytes)
        .saturating_add(res_bytes.len());
    let guard = reserve(pos, heap_bytes)?;

    let mut params = Vec::with_capacity(nparams);
    let mut param_pos = params_start;
    for _ in 0..nparams {
        let len = read_i32(body, &mut param_pos)?;
        if len == -1 {
            params.push(None);
        } else {
            let end = param_pos + len as usize;
            params.push(Some(body[param_pos..end].to_vec()));
            param_pos = end;
        }
    }
    Ok((
        FrontendMessage::Bind {
            portal: portal.to_owned(),
            statement: statement.to_owned(),
            param_formats: decode_format_codes(fmt_bytes),
            params,
            result_formats: decode_format_codes(res_bytes),
        },
        guard,
    ))
}

fn read_format_bytes<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    label: &str,
) -> RdbResult<(usize, &'a [u8])> {
    let (count, bytes) = read_counted_slice(buf, pos, 2, label)?;
    for &chunk in bytes.as_chunks::<2>().0 {
        if !matches!(i16::from_be_bytes(chunk), 0 | 1) {
            return Err(RdbError::syntax(format!("invalid {label} code")));
        }
    }
    Ok((count, bytes))
}

fn decode_format_codes(bytes: &[u8]) -> Vec<i16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(i16::from_be_bytes)
        .collect()
}

fn read_counted_slice<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    item_wire_bytes: usize,
    label: &str,
) -> RdbResult<(usize, &'a [u8])> {
    let count = read_nonneg_count(buf, pos, item_wire_bytes, label)?;
    let end = *pos + count * item_wire_bytes;
    let slice = &buf[*pos..end];
    *pos = end;
    Ok((count, slice))
}

fn read_nonneg_count(
    buf: &[u8],
    pos: &mut usize,
    item_wire_bytes: usize,
    label: &str,
) -> RdbResult<usize> {
    let end = pos.saturating_add(2);
    if end > buf.len() {
        return Err(RdbError::syntax("truncated i16 in PostgreSQL message"));
    }
    let count = i16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos = end;
    if count < 0 {
        return Err(RdbError::syntax(format!("negative {label} count")));
    }
    let count = count as usize;
    let remaining = buf.len().saturating_sub(*pos);
    if count.saturating_mul(item_wire_bytes) > remaining {
        return Err(RdbError::syntax(format!("truncated {label} list")));
    }
    Ok(count)
}
