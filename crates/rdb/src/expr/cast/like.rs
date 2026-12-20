//! SQL `LIKE`/`ILIKE` text pattern matching and bytea matcher re-export.

mod byte_like;

use byte_like::invalid_like_escape;
pub(super) use byte_like::like_match_bytes;
use contracts::rdb::RdbResult;
use std::borrow::Cow;

enum LikeSeg<'a> {
    Literal(Cow<'a, str>),
    Pattern(Vec<Option<char>>),
}

/// SQL `LIKE` / `ILIKE` matcher supporting `%`, `_`, and default `\` escaping.
pub fn like_match(text: &str, pattern: &str, case_insensitive: bool) -> RdbResult<bool> {
    let t_low = (case_insensitive && !text.is_ascii()).then(|| text.to_lowercase());
    let p_low = (case_insensitive && !pattern.is_ascii()).then(|| pattern.to_lowercase());
    let fold = case_insensitive && (t_low.is_none() || p_low.is_none());
    let segs = parse_like_segs(p_low.as_deref().unwrap_or(pattern))?;
    let Some((first, rest_segs)) = segs.split_first() else {
        return Ok(false);
    };
    let Some(rest) = strip_like_seg(t_low.as_deref().unwrap_or(text), first, fold, false) else {
        return Ok(false);
    };
    let Some((last, mid_segs)) = rest_segs.split_last() else {
        return Ok(rest.is_empty());
    };
    let Some(mut mid) = strip_like_seg(rest, last, fold, true) else {
        return Ok(false);
    };
    Ok(mid_segs
        .iter()
        .filter(|s| !matches!(s, LikeSeg::Literal(l) if l.is_empty()))
        .all(|seg| {
            if let LikeSeg::Literal(lit) = seg
                && !fold
            {
                let Some(i) = mid.find(lit.as_ref()) else {
                    return false;
                };
                mid = &mid[i + lit.len()..];
                return true;
            }
            loop {
                if let Some(next) = strip_like_seg(mid, seg, fold, false) {
                    mid = next;
                    return true;
                }
                let mut chars = mid.chars();
                if chars.next().is_none() {
                    return false;
                }
                mid = chars.as_str();
            }
        }))
}

fn parse_like_segs(pat: &str) -> RdbResult<Vec<LikeSeg<'_>>> {
    let mut segs = Vec::new();
    let mut chars = pat.char_indices();
    let mut start = 0;
    let mut lit: Option<String> = None;
    let mut wild: Option<Vec<Option<char>>> = None;
    let flush = |start: usize,
                 end: usize,
                 lit: &mut Option<String>,
                 wild: &mut Option<Vec<Option<char>>>| {
        match (wild.take(), lit.take()) {
            (Some(p), _) => LikeSeg::Pattern(p),
            (None, Some(s)) => LikeSeg::Literal(Cow::Owned(s)),
            (None, None) => LikeSeg::Literal(Cow::Borrowed(&pat[start..end])),
        }
    };
    while let Some((i, ch)) = chars.next() {
        if ch == '%' {
            segs.push(flush(start, i, &mut lit, &mut wild));
            start = i + 1;
            continue;
        }
        let tok = match ch {
            '\\' => Some(chars.next().ok_or_else(invalid_like_escape)?.1),
            '_' => None,
            c => Some(c),
        };
        match (&mut wild, tok) {
            (Some(p), t) => p.push(t),
            (None, None) => {
                let mut p: Vec<Option<char>> = lit
                    .take()
                    .as_deref()
                    .unwrap_or(&pat[start..i])
                    .chars()
                    .map(Some)
                    .collect();
                p.push(None);
                wild = Some(p);
            }
            (None, Some(c)) => match &mut lit {
                Some(s) => s.push(c),
                None if ch == '\\' => {
                    let mut s = pat[start..i].to_owned();
                    s.push(c);
                    lit = Some(s);
                }
                None => {}
            },
        }
    }
    segs.push(flush(start, pat.len(), &mut lit, &mut wild));
    Ok(segs)
}

fn strip_like_seg<'a>(t: &'a str, seg: &LikeSeg<'_>, fold: bool, rev: bool) -> Option<&'a str> {
    if let LikeSeg::Literal(lit) = seg
        && !fold
    {
        return if rev {
            t.strip_suffix(lit.as_ref())
        } else {
            t.strip_prefix(lit.as_ref())
        };
    }
    let mut tc = t.chars();
    let mut step = |p: Option<char>| {
        let c = if rev { tc.next_back()? } else { tc.next()? };
        p.is_none_or(|p| p == c || (fold && p.eq_ignore_ascii_case(&c)))
            .then_some(())
    };
    match seg {
        LikeSeg::Literal(lit) => {
            let mut sc = lit.chars();
            while let Some(p) = if rev { sc.next_back() } else { sc.next() } {
                step(Some(p))?;
            }
        }
        LikeSeg::Pattern(pat) => {
            let mut sc = pat.iter().copied();
            while let Some(p) = if rev { sc.next_back() } else { sc.next() } {
                step(p)?;
            }
        }
    }
    Some(tc.as_str())
}
