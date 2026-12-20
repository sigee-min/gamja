use super::invalid_like_escape;
use contracts::rdb::RdbResult;
use std::borrow::Cow;

/// One `%`-delimited bytea `LIKE` segment parsed once with escapes resolved.
enum ByteSeg<'a> {
    Lit(Cow<'a, [u8]>),
    Runs {
        len: usize,
        runs: Vec<(usize, Cow<'a, [u8]>)>,
    },
}

impl ByteSeg<'_> {
    fn is_empty(&self) -> bool {
        matches!(self, Self::Lit(b) if b.is_empty())
    }

    fn matches_at(&self, slice: &[u8]) -> bool {
        match self {
            Self::Lit(b) => slice == b.as_ref(),
            Self::Runs { runs, .. } => runs
                .iter()
                .all(|(off, b)| slice[*off..*off + b.len()] == **b),
        }
    }

    fn strip_front<'t>(&self, text: &'t [u8]) -> Option<&'t [u8]> {
        match self {
            Self::Lit(b) => text.strip_prefix(b.as_ref()),
            Self::Runs { len, .. } => text
                .get(..*len)
                .filter(|s| self.matches_at(s))
                .map(|_| &text[*len..]),
        }
    }

    fn strip_back<'t>(&self, text: &'t [u8]) -> Option<&'t [u8]> {
        match self {
            Self::Lit(b) => text.strip_suffix(b.as_ref()),
            Self::Runs { len, .. } => text
                .len()
                .checked_sub(*len)
                .filter(|&s| self.matches_at(&text[s..]))
                .map(|s| &text[..s]),
        }
    }

    fn find_and_strip<'t>(&self, text: &'t [u8]) -> Option<&'t [u8]> {
        match self {
            Self::Lit(b) => find_bytes(text, b).map(|i| &text[i + b.len()..]),
            Self::Runs { len, runs } => {
                if text.len() < *len {
                    return None;
                }
                let Some((off, anchor)) = runs.iter().max_by_key(|(_, b)| b.len()) else {
                    return Some(&text[*len..]);
                };
                let tail = len - off - anchor.len();
                let mut cursor = 0;
                while cursor + *len <= text.len() {
                    let hay = &text[cursor + off..text.len() - tail];
                    let rel = find_bytes(hay, anchor)?;
                    let start = cursor + rel;
                    if runs
                        .iter()
                        .all(|(r_off, b)| text[start + r_off..start + r_off + b.len()] == **b)
                    {
                        return Some(&text[start + len..]);
                    }
                    cursor = start + 1;
                }
                None
            }
        }
    }
}

const EMPTY_LIT: ByteSeg<'static> = ByteSeg::Lit(Cow::Borrowed(&[]));

struct SegList<'a> {
    inline: [ByteSeg<'a>; 3],
    len: usize,
    overflow: Vec<ByteSeg<'a>>,
}

impl<'a> SegList<'a> {
    fn push(&mut self, seg: ByteSeg<'a>) {
        if self.overflow.is_empty() && self.len < 3 {
            self.inline[self.len] = seg;
            self.len += 1;
            return;
        }
        if self.overflow.is_empty() {
            self.overflow.reserve(5);
            for slot in &mut self.inline {
                self.overflow.push(std::mem::replace(slot, EMPTY_LIT));
            }
        }
        self.overflow.push(seg);
    }

    fn as_slice(&self) -> &[ByteSeg<'a>] {
        if self.overflow.is_empty() {
            &self.inline[..self.len]
        } else {
            &self.overflow
        }
    }
}

pub(super) fn like_match_bytes(text: &[u8], pattern: &[u8]) -> RdbResult<bool> {
    let mut segs = SegList {
        inline: [EMPTY_LIT, EMPTY_LIT, EMPTY_LIT],
        len: 0,
        overflow: Vec::new(),
    };
    parse_byte_segs(pattern, &mut segs)?;
    let Some((first, rest_segs)) = segs.as_slice().split_first() else {
        return Ok(false);
    };
    let Some(rest) = first.strip_front(text) else {
        return Ok(false);
    };
    let Some((last, mid_segs)) = rest_segs.split_last() else {
        return Ok(rest.is_empty());
    };
    let Some(mut mid) = last.strip_back(rest) else {
        return Ok(false);
    };
    Ok(mid_segs.iter().filter(|s| !s.is_empty()).all(|seg| {
        let Some(next) = seg.find_and_strip(mid) else {
            return false;
        };
        mid = next;
        true
    }))
}

fn parse_byte_segs<'a>(pattern: &'a [u8], segs: &mut SegList<'a>) -> RdbResult<()> {
    let mut runs: Option<Vec<(usize, Cow<'a, [u8]>)>> = None;
    let mut seg_len = 0usize;
    let mut run_off = 0usize;
    let mut run_start = 0usize;
    let mut esc_buf: Option<Vec<u8>> = None;
    let mut i = 0usize;

    let take_run = |esc: &mut Option<Vec<u8>>, start: usize, end: usize| {
        esc.take()
            .map_or_else(|| Cow::Borrowed(&pattern[start..end]), Cow::Owned)
    };
    while i <= pattern.len() {
        match pattern.get(i).copied() {
            Some(b'%') | None => {
                let lit = take_run(&mut esc_buf, run_start, i);
                segs.push(match runs.take() {
                    Some(mut list) => {
                        if !lit.is_empty() {
                            list.push((run_off, lit));
                        }
                        ByteSeg::Runs {
                            len: seg_len,
                            runs: list,
                        }
                    }
                    None => ByteSeg::Lit(lit),
                });
                if i == pattern.len() {
                    break;
                }
                seg_len = 0;
                run_off = 0;
                i += 1;
                run_start = i;
            }
            Some(b'_') => {
                let lit = take_run(&mut esc_buf, run_start, i);
                let list = runs.get_or_insert_with(|| Vec::with_capacity(2));
                if !lit.is_empty() {
                    list.push((run_off, lit));
                }
                seg_len += 1;
                run_off = seg_len;
                i += 1;
                run_start = i;
            }
            Some(b'\\') => {
                let next = *pattern.get(i + 1).ok_or_else(invalid_like_escape)?;
                esc_buf
                    .get_or_insert_with(|| {
                        let mut v = Vec::with_capacity(i - run_start + (pattern.len() - i).min(16));
                        v.extend_from_slice(&pattern[run_start..i]);
                        v
                    })
                    .push(next);
                seg_len += 1;
                i += 2;
            }
            Some(other) => {
                if let Some(buf) = &mut esc_buf {
                    buf.push(other);
                }
                seg_len += 1;
                i += 1;
            }
        }
    }
    Ok(())
}

/// Zero-allocation Two-Way (Crochemore-Perrin) byte substring search with `O(n + m)` worst case.
fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let m = needle.len();
    if m == 0 {
        return Some(0);
    }
    if m == 1 {
        let b = needle[0];
        return hay.iter().position(|&x| x == b);
    }
    if m > hay.len() {
        return None;
    }
    if hay[..m] == *needle {
        return Some(0);
    }
    let (s1, p1) = max_suffix(needle, false);
    let (s2, p2) = max_suffix(needle, true);
    let (split, period) = if s1 >= s2 { (s1, p1) } else { (s2, p2) };
    let periodic = period
        .checked_add(split)
        .and_then(|end| needle.get(period..end))
        == Some(&needle[..split]);
    let step = if periodic {
        period
    } else {
        split.max(m - split) + 1
    };
    let (mut pos, mut mem, end) = (0usize, 0usize, hay.len() - m);
    while pos <= end {
        let mut i = split.max(mem);
        while i < m && needle[i] == hay[pos + i] {
            i += 1;
        }
        if i < m {
            pos += i - split + 1;
            mem = 0;
            continue;
        }
        let mut j = split;
        while j > mem && needle[j - 1] == hay[pos + j - 1] {
            j -= 1;
        }
        if j <= mem {
            return Some(pos);
        }
        pos += step;
        mem = if periodic { m - period } else { 0 };
    }
    None
}

fn max_suffix(pat: &[u8], rev: bool) -> (usize, usize) {
    let (mut ms, mut j, mut k, mut p) = (usize::MAX, 0usize, 1usize, 1usize);
    while j + k < pat.len() {
        let (a, b) = (pat[j + k], pat[ms.wrapping_add(k)]);
        let (lt, gt) = if rev { (a > b, a < b) } else { (a < b, a > b) };
        if lt {
            j += k;
            k = 1;
            p = j.wrapping_sub(ms);
        } else if gt {
            ms = j;
            j = ms + 1;
            k = 1;
            p = 1;
        } else if k == p {
            j += p;
            k = 1;
        } else {
            k += 1;
        }
    }
    (ms.wrapping_add(1), p)
}
