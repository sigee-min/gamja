#![forbid(unsafe_code)]
//! Format-specific logical segmentation (Markdown, JSON, code, and plain text).

use super::ContentFormat;

pub(super) fn for_each_segment(
    text: &str,
    format: ContentFormat,
    emit: &mut impl FnMut(usize, usize),
) {
    match format {
        ContentFormat::Markdown => for_each_markdown(text, emit),
        ContentFormat::Json => for_each_json(text, emit),
        ContentFormat::Code => for_each_code(text, emit),
        ContentFormat::PlainText => for_each_plain(text, emit),
    }
}

const MAX_FENCE_INDENT_COLS: usize = 3;

/// Measure leading indentation columns (`' '` = 1, `'\t'` = tab stop 4) and return
/// `(columns, first_non_ws_byte_idx)`.
fn leading_indent(line: &str) -> (usize, usize) {
    let mut cols = 0usize;
    for (idx, byte) in line.bytes().enumerate() {
        match byte {
            b' ' => cols += 1,
            b'\t' => cols += 4 - (cols % 4),
            _ => return (cols, idx),
        }
    }
    (cols, line.len())
}

/// Parse a CommonMark list item marker starting at `start_col` (`&line[start_idx..]`).
/// Returns `(content_col, next_col, next_idx)` for the item's content column and
/// the first non-whitespace byte after the marker (if any).
fn parse_list_marker(
    line: &str,
    start_col: usize,
    start_idx: usize,
) -> Option<(usize, usize, usize)> {
    let rest = &line[start_idx..];
    let bytes = rest.as_bytes();
    let first = *bytes.first()?;
    let marker_len = if matches!(first, b'-' | b'+' | b'*') {
        1
    } else if first.is_ascii_digit() {
        let digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits > 9 || !matches!(bytes.get(digits), Some(b'.' | b')')) {
            return None;
        }
        digits + 1
    } else {
        return None;
    };

    let marker_end_col = start_col + marker_len;
    let after = &rest[marker_len..];
    if after.is_empty() {
        return Some((marker_end_col + 1, marker_end_col + 1, line.len()));
    }
    if !matches!(after.as_bytes().first(), Some(b' ' | b'\t')) {
        return None;
    }

    let mut col = marker_end_col;
    let mut ws_bytes = after.len();
    for (i, byte) in after.bytes().enumerate() {
        match byte {
            b' ' => col += 1,
            b'\t' => col += 4 - (col % 4),
            _ => {
                ws_bytes = i;
                break;
            }
        }
    }
    let is_blank_after = ws_bytes == after.len();
    let ws_cols = col - marker_end_col;
    let content_col = if is_blank_after || ws_cols >= 5 {
        marker_end_col + 1
    } else {
        col
    };
    Some((content_col, col, start_idx + marker_len + ws_bytes))
}

fn is_thematic_break(rest: &str) -> bool {
    let Some(&marker) = rest.as_bytes().first() else {
        return false;
    };
    if !matches!(marker, b'-' | b'_' | b'*') {
        return false;
    }
    let mut count = 0usize;
    for &byte in rest.as_bytes() {
        if byte == marker {
            count += 1;
        } else if byte != b' ' && byte != b'\t' {
            return false;
        }
    }
    count >= 3
}

fn parse_fence_run(rest: &str) -> Option<(u8, usize, &str)> {
    let first = *rest.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let len = rest.bytes().take_while(|&b| b == first).count();
    if len < 3 {
        return None;
    }
    Some((first, len, &rest[len..]))
}

struct ActiveFence {
    marker: u8,
    len: usize,
    base_col: usize,
}

#[derive(Default)]
struct MarkdownFenceState {
    active_fence: Option<ActiveFence>,
    list_indents: Vec<usize>,
}

impl MarkdownFenceState {
    /// Advance container and fence state for `line`, returning whether `line`
    /// belongs to a fenced code block (opening, body, or closing fence).
    fn step(&mut self, line: &str) -> bool {
        let (leading_cols, content_idx) = leading_indent(line);
        if content_idx == line.len() {
            return self.active_fence.is_some();
        }

        if let Some(ref fence) = self.active_fence {
            if leading_cols < fence.base_col {
                self.active_fence = None;
            } else {
                if leading_cols - fence.base_col <= MAX_FENCE_INDENT_COLS
                    && let Some((marker, len, rest)) = parse_fence_run(&line[content_idx..])
                    && marker == fence.marker
                    && len >= fence.len
                    && rest.bytes().all(|b| b == b' ' || b == b'\t')
                {
                    self.active_fence = None;
                }
                return true;
            }
        }

        while self
            .list_indents
            .last()
            .is_some_and(|&indent| leading_cols < indent)
        {
            self.list_indents.pop();
        }

        let mut cur_col = leading_cols;
        let mut cur_idx = content_idx;
        loop {
            let base_col = self.list_indents.last().copied().unwrap_or(0);
            if cur_col < base_col || cur_col - base_col > MAX_FENCE_INDENT_COLS {
                return false;
            }
            if is_thematic_break(&line[cur_idx..]) {
                return false;
            }
            if let Some((content_col, next_col, next_idx)) =
                parse_list_marker(line, cur_col, cur_idx)
            {
                self.list_indents.push(content_col);
                if next_idx == line.len() {
                    return false;
                }
                cur_col = next_col;
                cur_idx = next_idx;
                continue;
            }
            if let Some((marker, len, rest)) = parse_fence_run(&line[cur_idx..])
                && (marker == b'~' || !rest.as_bytes().contains(&b'`'))
            {
                self.active_fence = Some(ActiveFence {
                    marker,
                    len,
                    base_col,
                });
                return true;
            }
            return false;
        }
    }
}

fn for_each_markdown(text: &str, emit: &mut impl FnMut(usize, usize)) {
    let mut seg_start = 0usize;
    let mut offset = 0usize;
    let mut fence_state = MarkdownFenceState::default();

    for raw_line in text.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim_start();
        let in_fence = fence_state.step(line);
        let is_heading = !in_fence
            && trimmed.starts_with('#')
            && trimmed.trim_start_matches('#').starts_with(' ');

        if is_heading && offset > seg_start {
            emit(seg_start, offset);
            seg_start = offset;
        } else if !in_fence && trimmed.is_empty() && offset > seg_start {
            emit(seg_start, offset);
            seg_start = offset + raw_line.len();
        }
        offset += raw_line.len();
    }
    if seg_start < text.len() {
        emit(seg_start, text.len());
    }
}

#[derive(Default)]
struct JsonScanState {
    depth: usize,
    in_string: bool,
    escaped: bool,
    item_start: Option<usize>,
    item_end: usize,
    empty_container_start: Option<usize>,
}

impl JsonScanState {
    fn flush(&mut self, emit: &mut impl FnMut(usize, usize)) {
        if let Some(st) = self.item_start.take()
            && self.item_end > st
        {
            emit(st, self.item_end);
            self.empty_container_start = None;
        }
    }

    fn step(&mut self, abs_idx: usize, ch: char, emit: &mut impl FnMut(usize, usize)) {
        let end = abs_idx + ch.len_utf8();
        if self.in_string {
            if self.item_start.is_some() {
                self.item_end = end;
            }
            if self.escaped {
                self.escaped = false;
            } else if ch == '\\' {
                self.escaped = true;
            } else if ch == '"' {
                self.in_string = false;
                if self.depth == 0 {
                    self.flush(emit);
                }
            }
            return;
        }
        match ch {
            '"' => {
                if self.depth == 0 {
                    self.flush(emit);
                    self.item_start = Some(abs_idx);
                } else if self.depth == 1 && self.item_start.is_none() {
                    self.item_start = Some(abs_idx);
                }
                self.item_end = end;
                self.in_string = true;
            }
            '{' | '[' => {
                if self.depth == 0 {
                    self.flush(emit);
                    self.empty_container_start = Some(abs_idx);
                } else if self.depth == 1 && self.item_start.is_none() {
                    self.item_start = Some(abs_idx);
                }
                if self.depth >= 1 {
                    self.item_end = end;
                }
                self.depth += 1;
            }
            '}' | ']' => {
                if self.depth <= 1 {
                    self.flush(emit);
                    if let Some(start) = self.empty_container_start.take() {
                        emit(start, end);
                    }
                    self.depth = 0;
                } else {
                    self.item_end = end;
                    self.depth -= 1;
                }
            }
            ',' => {
                if self.depth <= 1 {
                    self.flush(emit);
                } else {
                    self.item_end = end;
                }
            }
            c if c.is_whitespace() => {
                if self.depth == 0 {
                    self.flush(emit);
                }
            }
            _ => {
                if self.depth <= 1 && self.item_start.is_none() {
                    self.item_start = Some(abs_idx);
                }
                self.item_end = end;
            }
        }
    }
}

fn for_each_json(text: &str, emit: &mut impl FnMut(usize, usize)) {
    let mut emitted = false;
    let mut state = JsonScanState::default();
    let mut emit_one = |s, e| {
        emitted = true;
        emit(s, e);
    };
    for (idx, ch) in text.char_indices() {
        state.step(idx, ch, &mut emit_one);
    }
    state.flush(&mut emit_one);
    if !emitted {
        for_each_plain(text, emit);
    }
}

fn for_each_code(text: &str, emit: &mut impl FnMut(usize, usize)) {
    let mut seg_start = 0usize;
    let mut offset = 0usize;

    for raw_line in text.split_inclusive('\n') {
        let trimmed = raw_line.trim_start();
        let is_decl = trimmed.starts_with("fn ")
            || trimmed.starts_with("pub fn ")
            || trimmed.starts_with("pub async fn ")
            || trimmed.starts_with("async fn ")
            || trimmed.starts_with("struct ")
            || trimmed.starts_with("pub struct ")
            || trimmed.starts_with("enum ")
            || trimmed.starts_with("impl ")
            || trimmed.starts_with("def ")
            || trimmed.starts_with("class ")
            || trimmed.starts_with("func ")
            || trimmed.starts_with("export ")
            || trimmed.starts_with("function ");

        if is_decl && offset > seg_start {
            emit(seg_start, offset);
            seg_start = offset;
        } else if trimmed.is_empty() && offset > seg_start {
            emit(seg_start, offset);
            seg_start = offset + raw_line.len();
        }
        offset += raw_line.len();
    }
    if seg_start < text.len() {
        emit(seg_start, text.len());
    }
}

fn for_each_plain(text: &str, emit: &mut impl FnMut(usize, usize)) {
    let mut seg_start = 0usize;
    let mut offset = 0usize;
    let mut saw_newline = false;
    let mut first_span: Option<(usize, usize)> = None;
    let mut multi_para = false;

    for raw_line in text.split_inclusive('\n') {
        saw_newline |= raw_line.ends_with('\n');
        if raw_line.trim_start().is_empty() {
            if offset > seg_start {
                if multi_para {
                    emit(seg_start, offset);
                } else {
                    first_span = Some((seg_start, offset));
                }
            }
            seg_start = offset + raw_line.len();
        } else if let Some((s, e)) = first_span.take() {
            emit(s, e);
            multi_para = true;
        }
        offset += raw_line.len();
    }
    if seg_start < text.len() {
        if multi_para {
            emit(seg_start, text.len());
        } else {
            first_span = Some((seg_start, text.len()));
        }
    }
    if !multi_para && let Some((s, e)) = first_span {
        if saw_newline {
            let mut off = s;
            for raw_line in text[s..e].split_inclusive('\n') {
                let end = off + raw_line.len();
                emit(off, end);
                off = end;
            }
        } else {
            emit(s, e);
        }
    }
}
