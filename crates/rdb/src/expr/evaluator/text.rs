//! Pure SQL text casing, trimming, and length evaluation on already-evaluated operands.

use contracts::rdb::RdbValue;
use std::borrow::Cow;

#[derive(Clone, Copy)]
pub(super) enum TextOp {
    Lower,
    Upper,
    Trim,
    CharLength,
    Length,
    OctetLength,
}

pub(super) fn eval_text<'o>(op: TextOp, val: Cow<'o, RdbValue>) -> Cow<'o, RdbValue> {
    if matches!(
        op,
        TextOp::CharLength | TextOp::Length | TextOp::OctetLength
    ) {
        let len = match &*val {
            RdbValue::Bytea(b) if matches!(op, TextOp::Length | TextOp::OctetLength) => b.len(),
            v => match v.to_pg_text_cow() {
                Some(s) if matches!(op, TextOp::OctetLength) => s.len(),
                Some(s) => s.chars().count(),
                None => return val,
            },
        };
        return Cow::Owned(RdbValue::Int4(len as i32));
    }
    let out = match val {
        Cow::Borrowed(RdbValue::Text(s)) => match transform(op, Cow::Borrowed(s)) {
            Ok(t) => t,
            Err(_) => return val,
        },
        Cow::Owned(RdbValue::Text(t)) => {
            transform(op, Cow::Owned(t)).unwrap_or_else(Cow::into_owned)
        }
        v => match v.to_pg_text_cow() {
            Some(s) => transform(op, s).unwrap_or_else(Cow::into_owned),
            None => return v,
        },
    };
    Cow::Owned(RdbValue::Text(out))
}

fn transform(op: TextOp, s: Cow<'_, str>) -> Result<String, Cow<'_, str>> {
    match op {
        TextOp::Trim => {
            let bytes = s.as_bytes();
            let end = bytes.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1);
            let start = bytes[..end].iter().position(|&b| b != b' ').unwrap_or(0);
            if start == 0 && end == s.len() {
                return Err(s);
            }
            Ok(match s {
                Cow::Owned(mut t) => {
                    t.truncate(end);
                    if start > 0 {
                        t.drain(..start);
                    }
                    t
                }
                Cow::Borrowed(b) => b[start..end].to_owned(),
            })
        }
        TextOp::Lower | TextOp::Upper => {
            let lower = matches!(op, TextOp::Lower);
            let Some(pos) = ascii_case_change_offset(s.as_bytes(), lower) else {
                return Err(s);
            };
            Ok(
                if (matches!(s, Cow::Owned(_)) || (pos > 0 && pos >= s.len().div_ceil(2)))
                    && s.as_bytes()[pos..].is_ascii()
                {
                    let mut out = s.into_owned();
                    if lower {
                        out[pos..].make_ascii_lowercase();
                    } else {
                        out[pos..].make_ascii_uppercase();
                    }
                    out
                } else if lower {
                    s.to_lowercase()
                } else {
                    s.to_uppercase()
                },
            )
        }
        TextOp::CharLength | TextOp::Length | TextOp::OctetLength => unreachable!(),
    }
}

fn ascii_case_change_offset(bytes: &[u8], lower: bool) -> Option<usize> {
    const HIGH: u64 = 0x8080_8080_8080_8080;
    let base = if lower { b'A' } else { b'a' };
    // Per-byte adds stay <= 190 for ASCII (< 128), so lane carries only occur when HIGH is already set.
    let lo_add = u64::from_ne_bytes([128 - base; 8]);
    let hi_add = u64::from_ne_bytes([128 - (base + 26); 8]);
    let (chunks, rem) = bytes.as_chunks::<64>();
    for (i, chunk) in chunks.iter().enumerate() {
        let (words, _) = chunk.as_chunks::<8>();
        let mut hit = 0u64;
        for &word in words {
            let w = u64::from_ne_bytes(word);
            hit |= w | (w.wrapping_add(lo_add) & !w.wrapping_add(hi_add));
        }
        if (hit & HIGH) != 0 {
            return Some(i * 64);
        }
    }
    rem.iter()
        .any(|&b| !b.is_ascii() || b.wrapping_sub(base) < 26)
        .then_some(chunks.len() * 64)
}
