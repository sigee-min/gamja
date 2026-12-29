#![forbid(unsafe_code)]
//! Pure-Rust format-aware streaming UTF-8 text chunker.

mod markdown;
mod split;

use contracts::auto_rag::AutoRagPolicy;
use markdown::for_each_segment;
use model::{Error, Result};
use split::{TokenUnit, flush_unit_window, retain_overlap_units, token_units};

/// Detected document format guiding logical boundary splitting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// Stable tags feed the persisted document derivation fingerprint.
#[repr(u8)]
pub enum ContentFormat {
    Markdown = 0,
    Json = 1,
    Code = 2,
    PlainText = 3,
}

impl ContentFormat {
    /// Infer [`ContentFormat`] from optional MIME `content_type` and `object_key` extension.
    pub fn detect(content_type: Option<&str>, object_key: &str) -> Self {
        if let Some(ct) = content_type {
            let mime = ct.split(';').next().unwrap_or("").trim();
            if mime.eq_ignore_ascii_case("text/markdown")
                || mime.eq_ignore_ascii_case("text/x-markdown")
            {
                return Self::Markdown;
            }
            if any_eq_ignore_ascii_case(
                mime,
                &[
                    "application/json",
                    "application/x-ndjson",
                    "application/ld+json",
                ],
            ) || (mime.len() >= 5
                && mime.as_bytes()[mime.len() - 5..].eq_ignore_ascii_case(b"+json"))
            {
                return Self::Json;
            }
            if any_eq_ignore_ascii_case(
                mime,
                &[
                    "application/javascript",
                    "application/typescript",
                    "text/javascript",
                    "text/x-python",
                    "text/x-rust",
                    "text/x-go",
                    "text/x-sql",
                    "application/x-yaml",
                    "text/yaml",
                ],
            ) {
                return Self::Code;
            }
        }
        if let Some((_, ext)) = object_key.rsplit_once('.') {
            if any_eq_ignore_ascii_case(ext, &["md", "mdx", "markdown"]) {
                return Self::Markdown;
            }
            if any_eq_ignore_ascii_case(ext, &["json", "jsonl", "ndjson"]) {
                return Self::Json;
            }
            if any_eq_ignore_ascii_case(
                ext,
                &[
                    "rs", "ts", "tsx", "js", "jsx", "py", "go", "java", "c", "cpp", "cc", "h",
                    "hpp", "sql", "yaml", "yml", "toml", "sh", "bash",
                ],
            ) {
                return Self::Code;
            }
        }
        Self::PlainText
    }
}

#[inline]
fn any_eq_ignore_ascii_case(candidate: &str, patterns: &[&str]) -> bool {
    patterns
        .iter()
        .any(|pattern| candidate.eq_ignore_ascii_case(pattern))
}

/// Single UTF-8-safe text chunk produced by the Auto-RAG chunker.
///
/// The half-open byte range in the original source selects exactly `text`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextChunk {
    pub index: usize,
    pub text: String,
    pub byte_start: usize,
    pub byte_end: usize,
}

/// Estimate approximate token count for English, CJK/Korean, code, and emoji text.
pub fn approx_token_count(text: &str) -> usize {
    token_units(text, 0).count()
}

/// Check if raw bytes look like binary (NUL bytes or invalid UTF-8) rather than indexable text.
pub(crate) fn is_likely_binary(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if bytes.iter().take(8192).any(|&b| b == 0) {
        return true;
    }
    std::str::from_utf8(bytes).is_err()
}

/// Validate `max_object_bytes`, skip binary/empty payloads safely, and chunk UTF-8 text.
pub fn chunk_bytes(
    bytes: &[u8],
    content_type: Option<&str>,
    object_key: &str,
    policy: &AutoRagPolicy,
) -> Result<Vec<TextChunk>> {
    policy.validate()?;
    if (bytes.len() as u64) > policy.max_object_bytes {
        return Err(Error::InvalidArgument(
            "object payload exceeds policy max_object_bytes".into(),
        ));
    }
    if bytes.is_empty() || is_likely_binary(bytes) {
        return Ok(Vec::new());
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Ok(Vec::new());
    };
    let format = ContentFormat::detect(content_type, object_key);
    Ok(chunk_text(
        text,
        format,
        policy.chunk_tokens,
        policy.chunk_overlap,
    ))
}

fn fill_gap_units(
    text: &str,
    cur_units: &[TokenUnit],
    next_start: usize,
    chunk_tokens: usize,
    gap_buf: &mut Vec<TokenUnit>,
) -> usize {
    gap_buf.clear();
    let Some(last) = cur_units.last() else {
        return 0;
    };
    if next_start <= last.end {
        return 0;
    }
    for unit in token_units(&text[last.end..next_start], last.end) {
        gap_buf.push(unit);
        if gap_buf.len() > chunk_tokens {
            let overflow = gap_buf.len();
            gap_buf.clear();
            return overflow;
        }
    }
    gap_buf.len()
}

/// Walk UTF-8 `text` in format-aware overlapping chunks strictly on UTF-8 char boundaries,
/// emitting borrowed slices as `on_chunk(index, slice, byte_start, byte_end)`.
pub(crate) fn for_each_chunk<'a>(
    text: &'a str,
    format: ContentFormat,
    chunk_tokens: usize,
    chunk_overlap: usize,
    mut on_chunk: impl FnMut(usize, &'a str, usize, usize),
) {
    if text.trim().is_empty() || chunk_tokens == 0 {
        return;
    }
    let overlap = chunk_overlap.min(chunk_tokens.saturating_sub(1));
    let mut last_range = None;
    let mut next_index = 0usize;
    let mut cur_units: Vec<TokenUnit> = Vec::with_capacity(chunk_tokens.min(4096));
    let mut seg_buf: Vec<TokenUnit> = Vec::with_capacity(chunk_tokens.saturating_add(1).min(4096));
    let mut gap_buf: Vec<TokenUnit> = Vec::new();
    let mut emit = |units: &[TokenUnit]| {
        flush_unit_window(text, units, &mut last_range, &mut next_index, &mut on_chunk);
    };

    for_each_segment(text, format, &mut |seg_start, seg_end| {
        let mut seg_iter = token_units(&text[seg_start..seg_end], seg_start);
        seg_buf.clear();
        let mut oversized = false;
        for unit in seg_iter.by_ref() {
            seg_buf.push(unit);
            if seg_buf.len() > chunk_tokens {
                oversized = true;
                break;
            }
        }
        if seg_buf.is_empty() {
            return;
        }

        if oversized {
            if !cur_units.is_empty() {
                emit(&cur_units);
                let first_unit = seg_buf[0];
                let gap_toks = fill_gap_units(
                    text,
                    &cur_units,
                    first_unit.start,
                    chunk_tokens,
                    &mut gap_buf,
                );
                let max_retained = chunk_tokens.saturating_sub(1usize.saturating_add(gap_toks));
                retain_overlap_units(&mut cur_units, overlap, max_retained);
                if !cur_units.is_empty() && !gap_buf.is_empty() {
                    cur_units.append(&mut gap_buf);
                }
            }
            for unit in seg_buf.drain(..).chain(seg_iter) {
                if cur_units.len() >= chunk_tokens && !cur_units.is_empty() {
                    emit(&cur_units);
                    retain_overlap_units(&mut cur_units, overlap, chunk_tokens.saturating_sub(1));
                }
                cur_units.push(unit);
            }
            return;
        }

        let gap_toks = fill_gap_units(
            text,
            &cur_units,
            seg_buf[0].start,
            chunk_tokens,
            &mut gap_buf,
        );
        if cur_units
            .len()
            .saturating_add(gap_toks)
            .saturating_add(seg_buf.len())
            > chunk_tokens
            && !cur_units.is_empty()
        {
            emit(&cur_units);
            let max_retained = chunk_tokens.saturating_sub(seg_buf.len().saturating_add(gap_toks));
            retain_overlap_units(&mut cur_units, overlap, max_retained);
        }
        if !cur_units.is_empty() && !gap_buf.is_empty() {
            cur_units.append(&mut gap_buf);
        }
        cur_units.append(&mut seg_buf);
    });

    if !cur_units.is_empty() {
        emit(&cur_units);
    }
}

/// Split UTF-8 `text` into format-aware overlapping chunks strictly on UTF-8 char boundaries.
pub fn chunk_text(
    text: &str,
    format: ContentFormat,
    chunk_tokens: usize,
    chunk_overlap: usize,
) -> Vec<TextChunk> {
    let mut chunks = Vec::new();
    for_each_chunk(
        text,
        format,
        chunk_tokens,
        chunk_overlap,
        |index, slice, byte_start, byte_end| {
            chunks.push(TextChunk {
                index,
                text: slice.to_owned(),
                byte_start,
                byte_end,
            });
        },
    );
    chunks
}
