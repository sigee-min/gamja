//! SQL `LIKE`/`ILIKE` text pattern matching and bytea matcher re-export.

mod byte_like;

use byte_like::invalid_like_escape;
pub(super) use byte_like::like_match_bytes;
use contracts::rdb::RdbResult;

trait LikeSegment {
    type Text: AsRef<[u8]> + ?Sized;
    type Ctx: Copy;

    fn is_empty(&self) -> bool;
    fn strip<'t>(&self, text: &'t Self::Text, ctx: Self::Ctx, rev: bool) -> Option<&'t Self::Text>;
    fn find_and_strip<'t>(&self, text: &'t Self::Text, ctx: Self::Ctx) -> Option<&'t Self::Text>;
}

fn match_like_segs<S: LikeSegment>(text: &S::Text, segs: &[S], ctx: S::Ctx) -> bool {
    segs.split_first()
        .and_then(|(first, rest)| Some((first.strip(text, ctx, false)?, rest)))
        .is_some_and(|(rest, rest_segs)| match rest_segs.split_last() {
            None => rest.as_ref().is_empty(),
            Some((last, mid)) => last.strip(rest, ctx, true).is_some_and(|m| {
                mid.iter()
                    .filter(|s| !s.is_empty())
                    .try_fold(m, |m, seg| seg.find_and_strip(m, ctx))
                    .is_some()
            }),
        })
}

const PLAIN: u8 = 0;
const ESCAPED: u8 = 1;
const WILD: u8 = 2;

/// SQL `LIKE` / `ILIKE` matcher supporting `%`, `_`, and default `\` escaping.
pub fn like_match(text: &str, pattern: &str, case_insensitive: bool) -> RdbResult<bool> {
    let t_low = (case_insensitive && !text.is_ascii()).then(|| text.to_lowercase());
    let p_low = (case_insensitive && !pattern.is_ascii()).then(|| pattern.to_lowercase());
    let fold = case_insensitive && (t_low.is_none() || p_low.is_none());
    let pat = p_low.as_deref().unwrap_or(pattern);
    let t = t_low.as_deref().unwrap_or(text);
    let mut pos = 0;
    let (first, first_kind, has_pct) = next_seg(pat, &mut pos)?;
    if !has_pct {
        return Ok(if first_kind == PLAIN && !fold {
            t == first
        } else {
            strip_seg_slow(first, t, fold, false).is_some_and(str::is_empty)
        });
    }
    let mid_start = pos;
    let (last, last_kind, mid_end) = loop {
        let seg_start = pos;
        let (seg, kind, more) = next_seg(pat, &mut pos)?;
        if !more {
            break (seg, kind, seg_start.saturating_sub(1));
        }
    };
    let Some(mut mid_text) = strip_seg(first, first_kind, t, fold, false)
        .and_then(|rest| strip_seg(last, last_kind, rest, fold, true))
    else {
        return Ok(false);
    };
    pos = mid_start;
    while pos < mid_end {
        let (seg, kind, _) = next_seg(&pat[..mid_end], &mut pos)?;
        if !seg.is_empty() {
            let Some(next) = find_seg(seg, kind, mid_text, fold) else {
                return Ok(false);
            };
            mid_text = next;
        }
    }
    Ok(true)
}

fn next_seg<'a>(pat: &'a str, pos: &mut usize) -> RdbResult<(&'a str, u8, bool)> {
    let (bytes, start, mut i, mut kind) = (pat.as_bytes(), *pos, *pos, PLAIN);
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                *pos = i + 1;
                return Ok((&pat[start..i], kind, true));
            }
            b'\\' if i + 1 >= bytes.len() => return Err(invalid_like_escape()),
            b'\\' => (kind, i) = (kind.max(ESCAPED), i + 2),
            b'_' => (kind, i) = (WILD, i + 1),
            _ => i += 1,
        }
    }
    *pos = bytes.len();
    Ok((&pat[start..], kind, false))
}

fn strip_seg<'t>(raw: &str, kind: u8, t: &'t str, fold: bool, rev: bool) -> Option<&'t str> {
    match (kind == PLAIN && !fold, rev) {
        (true, true) => t.strip_suffix(raw),
        (true, false) => t.strip_prefix(raw),
        (false, _) => strip_seg_slow(raw, t, fold, rev),
    }
}

fn strip_seg_slow<'t>(raw: &str, t: &'t str, fold: bool, rev: bool) -> Option<&'t str> {
    let (mut tc, mut sc, mut rem, mut bs_left) = (t.chars(), raw.chars(), raw, 0usize);
    while let Some(p) = if !rev {
        match sc.next() {
            Some('\\') => Some(Some(sc.next()?)),
            Some('_') => Some(None),
            Some(c) => Some(Some(c)),
            None => None,
        }
    } else if bs_left > 0 {
        bs_left -= 1;
        Some(Some('\\'))
    } else {
        rem.chars().next_back().map(|ch| {
            rem = &rem[..rem.len() - ch.len_utf8()];
            let bs = rem.len() - rem.trim_end_matches('\\').len();
            rem = &rem[..rem.len() - bs];
            bs_left = bs / 2;
            (!(ch == '_' && bs.is_multiple_of(2))).then_some(ch)
        })
    } {
        let c = if rev { tc.next_back()? } else { tc.next()? };
        if !p.is_none_or(|p| p == c || (fold && p.eq_ignore_ascii_case(&c))) {
            return None;
        }
    }
    Some(tc.as_str())
}

fn find_seg<'t>(raw: &str, kind: u8, mid: &'t str, fold: bool) -> Option<&'t str> {
    if !fold && kind != WILD {
        let (mut buf, mut owned, mut n) = ([0u8; 64], String::new(), 0);
        let lit = if kind == PLAIN {
            raw
        } else {
            let (mut sc, inline) = (raw.chars(), raw.len() <= buf.len());
            while let Some(ch) = sc.next() {
                let c = if ch == '\\' { sc.next()? } else { ch };
                if inline {
                    n += c.encode_utf8(&mut buf[n..]).len();
                } else {
                    owned.push(c);
                }
            }
            if inline {
                std::str::from_utf8(&buf[..n]).ok()?
            } else {
                &owned
            }
        };
        return mid.find(lit).map(|i| &mid[i + lit.len()..]);
    }
    let mut chars = mid.chars();
    loop {
        if let Some(next) = strip_seg_slow(raw, chars.as_str(), fold, false) {
            return Some(next);
        }
        chars.next()?;
    }
}
