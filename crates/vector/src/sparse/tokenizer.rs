//! Pure-Rust Unicode word and CJK 2-gram tokenizer producing deterministic `u32` term IDs.

#![forbid(unsafe_code)]

use std::collections::HashMap;

/// Returns `true` if `ch` belongs to Han, Hangul, or Kana Unicode blocks.
#[inline]
pub fn is_cjk(ch: char) -> bool {
    matches!(
        ch,
        '\u{3040}'..='\u{309F}' // Hiragana
            | '\u{30A0}'..='\u{30FF}' // Katakana
            | '\u{3130}'..='\u{318F}' // Hangul Compatibility Jamo
            | '\u{31F0}'..='\u{31FF}' // Katakana Phonetic Extensions
            | '\u{3400}'..='\u{4DBF}' // CJK Unified Ideographs Extension A
            | '\u{4E00}'..='\u{9FFF}' // CJK Unified Ideographs
            | '\u{1100}'..='\u{11FF}' // Hangul Jamo
            | '\u{A960}'..='\u{A97F}' // Hangul Jamo Extended-A
            | '\u{AC00}'..='\u{D7AF}' // Hangul Syllables
            | '\u{D7B0}'..='\u{D7FF}' // Hangul Jamo Extended-B
            | '\u{F900}'..='\u{FAFF}' // CJK Compatibility Ideographs
            | '\u{FF65}'..='\u{FF9F}' // Halfwidth Katakana
            | '\u{20000}'..='\u{2A6DF}' // CJK Extension B
            | '\u{2A700}'..='\u{2B73F}' // CJK Extension C
            | '\u{2B740}'..='\u{2B81F}' // CJK Extension D
            | '\u{2B820}'..='\u{2CEAF}' // CJK Extension E
            | '\u{2F800}'..='\u{2FA1F}' // CJK Compatibility Supplement
    )
}

#[inline]
fn normalize_fullwidth(ch: char) -> char {
    match ch {
        '\u{3000}' => ' ',
        '\u{FF01}'..='\u{FF5E}' => char::from_u32((ch as u32) - 0xFEE0).unwrap_or(ch),
        _ => ch,
    }
}

/// Computes a deterministic platform-independent `u32` term ID for a normalized token.
#[inline]
pub fn term_id(token: &str) -> u32 {
    let hash = blake3::hash(token.as_bytes());
    let b = hash.as_bytes();
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[derive(Default)]
enum CjkTail {
    #[default]
    Empty,
    Singleton(char),
    Continued(char),
}

fn flush_word(buf: &mut String, emit: &mut impl FnMut(&str)) {
    if !buf.is_empty() {
        emit(buf);
        buf.clear();
    }
}

fn flush_cjk(tail: &mut CjkTail, emit: &mut impl FnMut(&str)) {
    // A singleton is emitted only once its run ends. Longer runs have already
    // emitted every overlapping bigram, so their final character is not a token.
    if let CjkTail::Singleton(ch) = std::mem::take(tail) {
        emit(ch.encode_utf8(&mut [0; 4]));
    }
}

fn emit_tokens(text: &str, mut emit: impl FnMut(&str)) {
    let mut word_buf = String::new();
    let mut cjk_tail = CjkTail::Empty;
    let mut scratch = String::new();

    for ch in text.chars().map(normalize_fullwidth) {
        if is_cjk(ch) {
            flush_word(&mut word_buf, &mut emit);
            cjk_tail = match cjk_tail {
                CjkTail::Empty => CjkTail::Singleton(ch),
                CjkTail::Singleton(prev) | CjkTail::Continued(prev) => {
                    scratch.clear();
                    scratch.push(prev);
                    scratch.push(ch);
                    emit(&scratch);
                    CjkTail::Continued(ch)
                }
            };
        } else {
            flush_cjk(&mut cjk_tail, &mut emit);
            if ch.is_alphanumeric() {
                word_buf.extend(ch.to_lowercase());
            } else {
                flush_word(&mut word_buf, &mut emit);
            }
        }
    }
    flush_word(&mut word_buf, &mut emit);
    flush_cjk(&mut cjk_tail, &mut emit);
}

/// Extracts normalized lowercase Unicode word tokens and CJK 2-grams (with unigram fallback
/// for single-character CJK spans) in document order.
pub fn tokenize_unicode_cjk_tokens(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    emit_tokens(text, |token| tokens.push(token.to_owned()));
    tokens
}

/// Tokenizes `text` into sorted `(term_id, term_frequency)` pairs suitable for BM25 indexing
/// and querying.
pub fn tokenize_unicode_cjk(text: &str) -> Vec<(u32, u32)> {
    tokenize_for_bm25(text).0
}

/// Tokenizes `text` into `(sorted (term_id, tf) pairs, total_token_count)` for BM25 indexing.
pub fn tokenize_for_bm25(text: &str) -> (Vec<(u32, u32)>, u32) {
    let mut counts: HashMap<u32, u32> = HashMap::with_capacity(text.len() / 8);
    let mut total_tokens = 0u32;

    emit_tokens(text, |tok| {
        let tid = term_id(tok);
        let entry = counts.entry(tid).or_insert(0);
        *entry = entry.saturating_add(1);
        total_tokens = total_tokens.saturating_add(1);
    });

    let mut pairs: Vec<(u32, u32)> = counts.into_iter().collect();
    pairs.sort_unstable_by_key(|&(tid, _)| tid);
    (pairs, total_tokens)
}

