#![forbid(unsafe_code)]
//! Canonical token-unit iterator, window flushing, and budget-aware overlap retention.

use std::str::CharIndices;
use vector::sparse::is_cjk;

const WORD_CHARS_PER_TOKEN: usize = 4;

/// Single canonical token unit spanning a non-empty UTF-8 byte range in the source text.
/// Every yielded unit carries weight 1, so window token counts equal slice length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TokenUnit {
    pub(super) start: usize,
    pub(super) end: usize,
}

/// Canonical token-unit iterator governing both token estimation and chunk splitting.
///
/// Every yielded [`TokenUnit`] counts as one token and covers:
/// - one CJK character,
/// - up to 4 contiguous non-CJK alphanumeric/underscore characters, or
/// - one punctuation/symbol/emoji character.
///
/// Whitespace delimits word runs and yields no token units.
pub(super) struct TokenUnits<'a> {
    chars: CharIndices<'a>,
    base_offset: usize,
    pending: Option<(usize, char)>,
}

impl<'a> TokenUnits<'a> {
    pub(super) fn new(text: &'a str, base_offset: usize) -> Self {
        Self {
            chars: text.char_indices(),
            base_offset,
            pending: None,
        }
    }
}

#[inline]
fn is_word_char(ch: char) -> bool {
    !is_cjk(ch) && (ch.is_alphanumeric() || ch == '_')
}

impl Iterator for TokenUnits<'_> {
    type Item = TokenUnit;

    fn next(&mut self) -> Option<Self::Item> {
        let (rel_idx, ch) = loop {
            let next = self.pending.take().or_else(|| self.chars.next())?;
            if !next.1.is_whitespace() {
                break next;
            }
        };

        let start = self.base_offset + rel_idx;
        let mut end = start + ch.len_utf8();

        if is_word_char(ch) {
            let mut word_chars = 1usize;
            while word_chars < WORD_CHARS_PER_TOKEN {
                match self.chars.next() {
                    Some((next_rel, next_ch)) if is_word_char(next_ch) => {
                        end = self.base_offset + next_rel + next_ch.len_utf8();
                        word_chars += 1;
                    }
                    Some(other) => {
                        self.pending = Some(other);
                        break;
                    }
                    None => break,
                }
            }
        }

        Some(TokenUnit { start, end })
    }
}

pub(super) fn token_units(text: &str, base_offset: usize) -> TokenUnits<'_> {
    TokenUnits::new(text, base_offset)
}

pub(super) fn flush_unit_window<'a>(
    text: &'a str,
    units: &[TokenUnit],
    last_range: &mut Option<(usize, usize)>,
    next_index: &mut usize,
    on_chunk: &mut impl FnMut(usize, &'a str, usize, usize),
) {
    let (Some(first), Some(last)) = (units.first(), units.last()) else {
        return;
    };
    let window = &text[first.start..last.end];
    let left_trimmed = window.trim_start();
    let slice = left_trimmed.trim_end();
    if slice.is_empty() {
        return;
    }
    let byte_start = first.start + (window.len() - left_trimmed.len());
    let byte_end = byte_start + slice.len();
    if *last_range == Some((byte_start, byte_end)) {
        return;
    }
    let index = *next_index;
    *last_range = Some((byte_start, byte_end));
    *next_index += 1;
    on_chunk(index, slice, byte_start, byte_end);
}

/// Retain trailing units from a flushed window in place without exceeding either `overlap`
/// or `max_retained` (the remaining budget after incoming units and any gap).
pub(super) fn retain_overlap_units(
    units: &mut Vec<TokenUnit>,
    overlap: usize,
    max_retained: usize,
) {
    let keep = overlap.min(max_retained);
    let keep_from = units.len().saturating_sub(keep);
    units.drain(..keep_from);
}
