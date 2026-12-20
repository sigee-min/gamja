use super::super::{csv, text, wire};
use contracts::rdb::{RdbErrorCode, RdbResult, RdbValue};

fn encode<S: AsRef<str>>(
    spec: &wire::FormatSpec,
    delimiter: char,
    fields: impl IntoIterator<Item = Option<S>>,
    max_bytes: usize,
) -> RdbResult<Vec<u8>> {
    let mut out = Vec::new();
    wire::BoundedWriter::new(&mut out, delimiter, max_bytes, spec).write_record(fields)?;
    Ok(out)
}

fn decode(
    spec: &wire::FormatSpec,
    input: &str,
    delimiter: char,
) -> RdbResult<Vec<Vec<Option<String>>>> {
    let mut rows = Vec::new();
    wire::decode_records(input, delimiter, spec, |r| {
        rows.push(r);
        Ok(())
    })?;
    Ok(rows)
}

fn own(row: &[Option<&str>]) -> Vec<Option<String>> {
    row.iter().map(|v| v.map(str::to_owned)).collect()
}

#[test]
fn csv_codec_round_trips_special_markers_and_rejects_malformed() {
    let row = [None, Some("\\N"), Some("\\."), Some("")];
    let out = encode(&csv::SPEC, ',', row, 1024).unwrap();
    assert_eq!(out, b"\\N,\"\\N\",\"\\.\",\"\"\n");
    let wire = std::str::from_utf8(&out).unwrap();
    assert_eq!(decode(&csv::SPEC, wire, ',').unwrap(), [own(&row)]);

    let empty = encode(&csv::SPEC, ',', [Some("")], 1024).unwrap();
    assert_eq!(
        decode(&csv::SPEC, std::str::from_utf8(&empty).unwrap(), ',').unwrap(),
        vec![vec![Some(String::new())]]
    );

    for (input, exp) in [
        ("1\n\\.\n2\n", &[&[Some("1")][..]][..]),
        ("1\r\n\\.\r\n2\r\n", &[&[Some("1")]]),
        (
            "1\n\n2\r\n\r\n3\n",
            &[&[Some("1")], &[Some("2")], &[Some("3")]],
        ),
        ("1\n\\.\n\"unterminated", &[&[Some("1")]]),
        ("1\r\n\\.\r\n\"unterminated", &[&[Some("1")]]),
        ("1\n\\.", &[&[Some("1")]]),
        ("\"\\.\"\n1\n", &[&[Some("\\.")], &[Some("1")]]),
        ("\"a\n\\.\nb\"\n\\.\n2\n", &[&[Some("a\n\\.\nb")]]),
        ("\\.,a\n\\.\n2\n", &[&[Some("\\."), Some("a")]]),
    ] {
        let got = decode(&csv::SPEC, input, ',').unwrap();
        let exp: Vec<_> = exp.iter().map(|r| own(r)).collect();
        assert_eq!(got, exp, "input: {input:?}");
    }

    for bad in ["\"unterminated", "a\"b,c\n", "\"a\"x,c\n"] {
        let err = decode(&csv::SPEC, bad, ',').unwrap_err();
        assert_eq!(
            err.code,
            RdbErrorCode::InvalidTextRepresentation,
            "input: {bad:?}"
        );
    }
}

#[test]
fn csv_encoder_enforces_byte_cap_on_escaped_output() {
    // Raw "a\"b\n" is 4 bytes, but escaped "\"a\"\"b\"\n" is 7 bytes.
    assert_eq!(
        encode(&csv::SPEC, ',', [Some("a\"b")], 6).unwrap_err().code,
        RdbErrorCode::OutOfMemory
    );
    assert_eq!(
        encode(&csv::SPEC, ',', [Some("a\"b")], 7).unwrap(),
        b"\"a\"\"b\"\n"
    );

    // Resident strings borrow without allocating; Text format honors cap and NULL marker.
    let vals = [
        RdbValue::Bool(true),
        RdbValue::Text("a\"b".into()),
        RdbValue::Numeric("42.5".into()),
        RdbValue::Jsonb("{\"k\":1}".into()),
        RdbValue::Null,
    ];
    for v in &vals[..4] {
        assert!(matches!(
            v.to_pg_text_cow(),
            Some(std::borrow::Cow::Borrowed(_))
        ));
        assert_eq!(v.to_pg_text_cow().as_deref(), v.to_pg_text().as_deref());
    }
    let expected = b"t\ta\"b\t42.5\t{\"k\":1}\t\\N\n";
    let fields = || vals.iter().map(RdbValue::to_pg_text_cow);
    assert_eq!(
        encode(&text::SPEC, '\t', fields(), expected.len() - 1)
            .unwrap_err()
            .code,
        RdbErrorCode::OutOfMemory
    );
    assert_eq!(
        encode(&text::SPEC, '\t', fields(), expected.len()).unwrap(),
        expected
    );
}

#[test]
fn text_codec_round_trips_markers_escapes_and_byte_cap() {
    let dec = |s: &str, d| decode(&text::SPEC, s, d);
    let t_row = [
        None,
        Some("\\N"),
        Some("\\."),
        Some(""),
        Some("a\tb\nc\rd\\e"),
    ];
    let c_row = [Some("a§b"), Some("\\§"), Some("x\ty\nz\rw"), None];
    for (d, r, wire) in [
        (
            '\t',
            &t_row[..],
            "\\N\t\\\\N\t\\\\.\t\ta\\tb\\nc\\rd\\\\e\n",
        ),
        ('§', &c_row[..], "a\\§b§\\\\\\§§x\\ty\\nz\\rw§\\N\n"),
    ] {
        assert_eq!(
            encode(&text::SPEC, d, r.iter().copied(), 1024).unwrap(),
            wire.as_bytes()
        );
        assert_eq!(dec(wire, d).unwrap(), [own(r)]);
    }
    assert_eq!(encode(&text::SPEC, '\t', [Some("")], 1024).unwrap(), b"\n");
    assert_eq!(dec("\n\n", '\t').unwrap(), vec![own(&[Some("")]); 2]);
    assert_eq!(
        dec("a\tb\n\\.\nc\td\n", '\t').unwrap(),
        [own(&[Some("a"), Some("b")])]
    );
    assert_eq!(
        dec("\\N\r\n\\\\N\r\n\\.\r\nignored\r\n", '\t').unwrap(),
        [own(&[None]), own(&[Some("\\N")])]
    );
    for (v, d, exp) in [("a\nb", '\t', "a\\nb\n"), ("a§b", '§', "a\\§b\n")] {
        assert_eq!(
            encode(&text::SPEC, d, [Some(v)], exp.len() - 1)
                .unwrap_err()
                .code,
            RdbErrorCode::OutOfMemory
        );
        assert_eq!(
            encode(&text::SPEC, d, [Some(v)], exp.len()).unwrap(),
            exp.as_bytes()
        );
    }
    for bad in ["a\\", "a\\Nb\n", "a\\x\n", "a\\\n", "\\.\tx\n"] {
        assert_eq!(
            dec(bad, '\t').unwrap_err().code,
            RdbErrorCode::InvalidTextRepresentation,
            "{bad:?}"
        );
    }
}
