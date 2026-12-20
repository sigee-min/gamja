//! SQL `LIKE`/`ILIKE` text pattern matching and bytea matcher re-export.

mod byte_like;

use byte_like::invalid_like_escape;
pub(super) use byte_like::like_match_bytes;
use contracts::rdb::RdbResult;
use std::borrow::Cow;

trait LikeSegment {
    type Text: AsRef<[u8]> + ?Sized;
    type Ctx: Copy;

    fn is_empty(&self) -> bool;
    fn strip<'t>(&self, text: &'t Self::Text, ctx: Self::Ctx, rev: bool) -> Option<&'t Self::Text>;
    fn find_and_strip<'t>(&self, text: &'t Self::Text, ctx: Self::Ctx) -> Option<&'t Self::Text>;
}

fn match_like_segs<S: LikeSegment>(text: &S::Text, segs: &[S], ctx: S::Ctx) -> bool {
    let Some((first, rest_segs)) = segs.split_first() else {
        return false;
    };
    let Some(rest) = first.strip(text, ctx, false) else {
        return false;
    };
    let Some((last, mid_segs)) = rest_segs.split_last() else {
        return rest.as_ref().is_empty();
    };
    last.strip(rest, ctx, true).is_some_and(|mid| {
        mid_segs
            .iter()
            .filter(|s| !s.is_empty())
            .try_fold(mid, |m, seg| seg.find_and_strip(m, ctx))
            .is_some()
    })
}

enum LikeSeg<'a> {
    Literal(Cow<'a, str>),
    Pattern(Vec<Option<char>>),
}

impl LikeSegment for LikeSeg<'_> {
    type Text = str;
    type Ctx = bool;

    fn is_empty(&self) -> bool {
        matches!(self, Self::Literal(lit) if lit.is_empty())
    }

    fn strip<'t>(&self, t: &'t str, fold: bool, rev: bool) -> Option<&'t str> {
        if let Self::Literal(lit) = self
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
        match self {
            Self::Literal(lit) => {
                let mut sc = lit.chars();
                while let Some(p) = if rev { sc.next_back() } else { sc.next() } {
                    step(Some(p))?;
                }
            }
            Self::Pattern(pat) => {
                let mut sc = pat.iter().copied();
                while let Some(p) = if rev { sc.next_back() } else { sc.next() } {
                    step(p)?;
                }
            }
        }
        Some(tc.as_str())
    }

    fn find_and_strip<'t>(&self, mut mid: &'t str, fold: bool) -> Option<&'t str> {
        if let Self::Literal(lit) = self
            && !fold
        {
            return mid.find(lit.as_ref()).map(|i| &mid[i + lit.len()..]);
        }
        loop {
            if let Some(next) = self.strip(mid, fold, false) {
                return Some(next);
            }
            let mut chars = mid.chars();
            chars.next()?;
            mid = chars.as_str();
        }
    }
}

/// SQL `LIKE` / `ILIKE` matcher supporting `%`, `_`, and default `\` escaping.
pub fn like_match(text: &str, pattern: &str, case_insensitive: bool) -> RdbResult<bool> {
    let t_low = (case_insensitive && !text.is_ascii()).then(|| text.to_lowercase());
    let p_low = (case_insensitive && !pattern.is_ascii()).then(|| pattern.to_lowercase());
    let fold = case_insensitive && (t_low.is_none() || p_low.is_none());
    let segs = parse_like_segs(p_low.as_deref().unwrap_or(pattern))?;
    Ok(match_like_segs(
        t_low.as_deref().unwrap_or(text),
        &segs,
        fold,
    ))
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
