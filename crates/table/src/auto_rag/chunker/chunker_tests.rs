use super::{BufferSnapshot, ContentFormat, chunk_text, chunk_text_inner};

#[test]
fn padded_chunk_offsets_match_returned_text() {
    let expected = "café 한";
    for (leading, trailing) in [
        (" \t", "\r\n"),
        ("\u{2003}", "\u{00a0}"),
        (" \u{2003}", "\u{00a0}\t"),
        ("", "\u{00a0}"),
        ("\u{2003}", ""),
        ("", ""),
    ] {
        let source = format!("{leading}{expected}{trailing}");
        let chunks = chunk_text(&source, ContentFormat::PlainText, 16, 0);
        assert_eq!(chunks.len(), 1);
        let chunk = &chunks[0];
        assert_eq!(chunk.text, expected);
        let start = leading.len();
        let end = start + expected.len();
        assert_eq!(
            (chunk.byte_start, chunk.byte_end),
            (start, end),
            "{source:?}"
        );
        assert_eq!(&source[chunk.byte_start..chunk.byte_end], chunk.text);
    }
}

#[test]
fn separate_chunk_offsets_are_absolute_after_trimming() {
    let first = "café 한";
    let second = "東京";
    let leading = "\t";
    let between = "\u{2003}\n\n\u{00a0} ";
    let source = format!("{leading}{first}{between}{second}\t");
    let chunks = chunk_text(&source, ContentFormat::PlainText, 2, 0);
    assert_eq!(chunks.len(), 2);
    let second_start = leading.len() + first.len() + between.len();
    for (chunk, (start, expected)) in chunks
        .iter()
        .zip([(leading.len(), first), (second_start, second)])
    {
        assert_eq!(chunk.text, expected);
        assert_eq!(
            (chunk.byte_start, chunk.byte_end),
            (start, start + expected.len())
        );
        assert_eq!(&source[chunk.byte_start..chunk.byte_end], chunk.text);
    }
}

#[test]
fn whitespace_only_input_produces_no_chunk() {
    assert!(chunk_text(" \t\u{2003}\u{00a0}\n", ContentFormat::PlainText, 16, 0).is_empty());
}

#[test]
fn detect_content_format_is_case_insensitive_for_mime_and_extensions() {
    assert_eq!(
        ContentFormat::detect(Some("TEXT/MARKDOWN"), "docs/readme.txt"),
        ContentFormat::Markdown
    );
    assert_eq!(
        ContentFormat::detect(Some(" Text/X-Markdown ; charset=UTF-8 "), "docs/readme"),
        ContentFormat::Markdown
    );
    assert_eq!(
        ContentFormat::detect(Some("APPLICATION/JSON"), "docs/data"),
        ContentFormat::Json
    );
    assert_eq!(
        ContentFormat::detect(Some("Application/Problem+JSON; charset=utf-8"), "docs/err"),
        ContentFormat::Json
    );
    assert_eq!(
        ContentFormat::detect(Some("Application/Ld+JsOn"), "docs/meta"),
        ContentFormat::Json
    );
    assert_eq!(
        ContentFormat::detect(Some("TEXT/X-RUST; charset=utf-8"), "docs/snippet"),
        ContentFormat::Code
    );
    assert_eq!(
        ContentFormat::detect(Some("Application/TypeScript"), "docs/app"),
        ContentFormat::Code
    );

    // Extension detection is case-insensitive, including fallback from text/plain.
    assert_eq!(
        ContentFormat::detect(None, "docs/README.MD"),
        ContentFormat::Markdown
    );
    assert_eq!(
        ContentFormat::detect(Some("TEXT/PLAIN"), "docs/guide.MdX"),
        ContentFormat::Markdown
    );
    assert_eq!(
        ContentFormat::detect(None, "docs/notes.Markdown"),
        ContentFormat::Markdown
    );
    assert_eq!(
        ContentFormat::detect(Some("application/octet-stream"), "data/payload.JSON"),
        ContentFormat::Json
    );
    assert_eq!(
        ContentFormat::detect(None, "data/events.NdJson"),
        ContentFormat::Json
    );
    assert_eq!(
        ContentFormat::detect(None, "src/LIB.RS"),
        ContentFormat::Code
    );
    assert_eq!(
        ContentFormat::detect(None, "web/App.TSX"),
        ContentFormat::Code
    );
    assert_eq!(
        ContentFormat::detect(None, "tools/deploy/Values.YAML"),
        ContentFormat::Code
    );
    assert_eq!(
        ContentFormat::detect(None, "tools/Run.SH"),
        ContentFormat::Code
    );
    assert_eq!(
        ContentFormat::detect(Some("TEXT/PLAIN"), "notes/plain.TXT"),
        ContentFormat::PlainText
    );
    assert_eq!(
        ContentFormat::detect(None, "notes/no_extension"),
        ContentFormat::PlainText
    );
}

#[test]
fn detect_content_format_handles_short_and_non_ascii_mime_safely() {
    assert_eq!(
        ContentFormat::detect(Some(""), "a.txt"),
        ContentFormat::PlainText
    );
    assert_eq!(
        ContentFormat::detect(Some("   ; charset=utf-8"), "a.txt"),
        ContentFormat::PlainText
    );
    assert_eq!(
        ContentFormat::detect(Some("+JSON"), "a.txt"),
        ContentFormat::Json
    );
    assert_eq!(
        ContentFormat::detect(Some("한글+JSON"), "a.txt"),
        ContentFormat::Json
    );
    assert_eq!(
        ContentFormat::detect(Some("한글"), "a.txt"),
        ContentFormat::PlainText
    );
}

fn assert_chunk_budget_invariants(
    source: &str,
    format: ContentFormat,
    chunk_tokens: usize,
    chunk_overlap: usize,
) -> Vec<super::TextChunk> {
    let chunks = chunk_text(source, format, chunk_tokens, chunk_overlap);
    let max_overlap = chunk_overlap.min(chunk_tokens.saturating_sub(1));
    assert!(!chunks.is_empty(), "expected non-empty chunks");
    for (i, chunk) in chunks.iter().enumerate() {
        assert_eq!(chunk.index, i);
        assert!(source.is_char_boundary(chunk.byte_start));
        assert!(source.is_char_boundary(chunk.byte_end));
        assert_eq!(&source[chunk.byte_start..chunk.byte_end], chunk.text);
        let toks = super::approx_token_count(&chunk.text);
        assert!(
            (1..=chunk_tokens).contains(&toks),
            "chunk {i} ({:?}) has {toks} tokens > budget {chunk_tokens}",
            chunk.text
        );
        if i > 0 {
            let prev = &chunks[i - 1];
            assert!(
                prev.byte_end < chunk.byte_end,
                "chunk {i} failed forward progress: prev={prev:?}, curr={chunk:?}"
            );
            assert!(prev.byte_start <= chunk.byte_start);
            if chunk.byte_start < prev.byte_end {
                let overlap_toks =
                    super::approx_token_count(&source[chunk.byte_start..prev.byte_end]);
                assert!(
                    overlap_toks <= max_overlap,
                    "overlap between chunks {} and {} is {overlap_toks} > cap {max_overlap}",
                    i - 1,
                    i
                );
            }
        }
    }
    chunks
}

#[test]
fn token_units_and_approx_token_count_share_single_authority() {
    let samples = [
        "a bb ccc dddd eeeee ffffffff_gggg",
        "fn main() -> Result<(), Error> { x += 1; /* !@#$%^&*() */ }",
        "감자(Gamja) 스토리지 🚀 東京タワー12345!!!",
        "   \t\n  ",
    ];
    for sample in samples {
        let units: Vec<_> = super::token_units(sample, 0).collect();
        assert_eq!(super::approx_token_count(sample), units.len());
        for unit in units {
            assert_eq!(unit.tokens, 1);
            assert!(sample.is_char_boundary(unit.start));
            assert!(sample.is_char_boundary(unit.end));
            assert_eq!(super::approx_token_count(&sample[unit.start..unit.end]), 1);
        }
    }
}

#[test]
fn chunk_text_respects_token_and_overlap_budgets_across_scripts() {
    let cases = [
        (
            ContentFormat::PlainText,
            "alpha beta gamma delta epsilon zeta eta theta.\n\n\
             iota kappa lambda mu nu xi omicron pi rho sigma.\n\n\
             tau upsilon phi chi psi omega supercalifragilisticexpialidocious.",
        ),
        (
            ContentFormat::Code,
            "fn parse(a: &str, b: &[u8]) -> Result<Vec<(usize, usize)>, Err> {\n\
             let x = \"a!b@c#d$e%f^g&h*i(j)k-l+m=n[o]{p};:,'\\\",.<>/?\";\n\
             Ok(vec![(0, 1), (2, 3), (4, 5), (6, 7)])\n\
             }\n\n\
             fn next_step(v: usize) -> usize { v.saturating_add(1) ^ 0xff }",
        ),
        (
            ContentFormat::Markdown,
            "# 감자 스토리지 아키텍처 🚀\n\n\
             감자(Gamja)는 Rust 기반 분산 스토리지 엔진입니다. 서울역과 부산역 데이터를 안전하게 저장합니다.\n\n\
             ## 東京とソウル\n\n\
             日本語と한국어とEnglish!!!???:::;;;混在テストです。",
        ),
        (
            ContentFormat::Json,
            r#"["alpha","beta","gamma",{"k":"v!@#$%^&*()","cjk":"가나다라마바사"},1234567890]"#,
        ),
    ];

    for (format, text) in cases {
        for (chunk_tokens, chunk_overlap) in [(1, 0), (2, 1), (5, 2), (8, 3), (12, 4), (16, 16)] {
            let chunks = assert_chunk_budget_invariants(text, format, chunk_tokens, chunk_overlap);
            if super::approx_token_count(text) > chunk_tokens {
                assert!(chunks.len() >= 2);
            }
        }
    }
}

#[test]
fn overlap_retention_budgets_against_next_segment_and_cap() {
    // Three adjacent paragraphs: 12 tokens, 10 tokens, and 12 tokens under budget=12, overlap=4.
    let p1 = "aa bb cc dd ee ff gg hh ii jj kk ll";
    let p2 = "mm nn oo pp qq rr ss tt uu vv";
    let p3 = "w1 w2 w3 w4 w5 w6 w7 w8 w9 w0 x1 x2";
    assert_eq!(super::approx_token_count(p1), 12);
    assert_eq!(super::approx_token_count(p2), 10);
    assert_eq!(super::approx_token_count(p3), 12);

    let doc = format!("{p1}\n\n{p2}\n\n{p3}");
    let chunks = assert_chunk_budget_invariants(&doc, ContentFormat::PlainText, 12, 4);
    assert_eq!(chunks.len(), 3);
    // Chunk 1 can retain at most 12 - 10 = 2 tokens of p1, even though overlap cap is 4.
    assert_eq!(
        super::approx_token_count(&doc[chunks[1].byte_start..chunks[0].byte_end]),
        2
    );
    // Chunk 2 takes a full 12-token paragraph, so retained overlap must drop to 0.
    assert!(chunks[2].byte_start >= chunks[1].byte_end);
}

#[test]
fn oversized_punctuation_segment_streams_with_bounded_token_buffers() {
    let chunk_tokens = 64usize;
    let chunk_overlap = 16usize;
    let total_tokens = 16_400usize;
    let pattern = b"!@#$;:,.";
    let oversized: String = (0..total_tokens)
        .map(|i| pattern[i % pattern.len()] as char)
        .collect();

    let mut peak = BufferSnapshot {
        seg_len: 0,
        seg_cap: 0,
        cur_len: 0,
        cur_cap: 0,
        gap_len: 0,
        gap_cap: 0,
    };
    let chunks = chunk_text_inner(
        &oversized,
        ContentFormat::PlainText,
        chunk_tokens,
        chunk_overlap,
        |snap| {
            peak.seg_len = peak.seg_len.max(snap.seg_len);
            peak.seg_cap = peak.seg_cap.max(snap.seg_cap);
            peak.cur_len = peak.cur_len.max(snap.cur_len);
            peak.cur_cap = peak.cur_cap.max(snap.cur_cap);
            peak.gap_len = peak.gap_len.max(snap.gap_len);
            peak.gap_cap = peak.gap_cap.max(snap.gap_cap);
        },
    );

    assert_eq!(peak.seg_len, chunk_tokens + 1);
    assert_eq!(peak.seg_cap, chunk_tokens + 1);
    assert_eq!(peak.cur_len, chunk_tokens);
    assert_eq!(peak.cur_cap, chunk_tokens);
    assert_eq!(peak.gap_len, 0);
    assert_eq!(peak.gap_cap, 0);

    let step = chunk_tokens - chunk_overlap;
    let expected_chunks = 1 + (total_tokens - chunk_tokens).div_ceil(step);
    assert_eq!(chunks.len(), expected_chunks);
    for (i, chunk) in chunks.iter().enumerate() {
        let start = i * step;
        let end = (start + chunk_tokens).min(total_tokens);
        assert_eq!(chunk.index, i);
        assert_eq!((chunk.byte_start, chunk.byte_end), (start, end));
        assert_eq!(chunk.text, &oversized[start..end]);
        if i > 0 {
            let prev = &chunks[i - 1];
            assert_eq!(prev.byte_end - chunk.byte_start, chunk_overlap);
        }
    }

    // Verify fitting -> oversized -> fitting transitions preserve overlap/budget invariants
    // while keeping every token buffer bounded.
    let mixed = format!("alpha beta gamma delta\n\n{oversized}\n\nepsilon zeta eta theta");
    let mut mixed_peak_seg_cap = 0usize;
    let mut mixed_peak_cur_cap = 0usize;
    let mixed_chunks = chunk_text_inner(
        &mixed,
        ContentFormat::PlainText,
        chunk_tokens,
        chunk_overlap,
        |snap| {
            mixed_peak_seg_cap = mixed_peak_seg_cap.max(snap.seg_cap);
            mixed_peak_cur_cap = mixed_peak_cur_cap.max(snap.cur_cap);
        },
    );
    assert_eq!(mixed_peak_seg_cap, chunk_tokens + 1);
    assert_eq!(mixed_peak_cur_cap, chunk_tokens);
    let checked = assert_chunk_budget_invariants(
        &mixed,
        ContentFormat::PlainText,
        chunk_tokens,
        chunk_overlap,
    );
    assert_eq!(mixed_chunks, checked);
}
