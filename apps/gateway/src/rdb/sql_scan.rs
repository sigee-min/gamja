//! Executable SQL markers shared by both gateway protocols.

use contracts::rdb::sql_token::{SqlCursor, SqlToken};

pub(crate) enum Marker<'a> {
    Named(&'a str),
    Positional(&'a str),
}

/// Stream byte offsets and borrowed parameters using [`SqlCursor`] lexical rules.
/// Stops on EOF or lexer errors so preflight callers defer syntax diagnostics to the
/// transaction gate or engine, matching `split_sql_statements`.
pub(crate) fn markers(sql: &str) -> impl Iterator<Item = (usize, Marker<'_>)> {
    let mut cursor = SqlCursor::new(sql);
    std::iter::from_fn(move || {
        loop {
            match cursor.next_token() {
                Ok(None) | Err(_) => return None,
                Ok(Some(SqlToken::Param(raw))) => {
                    return Some((cursor.pos() - 1 - raw.len(), Marker::Positional(raw)));
                }
                Ok(Some(SqlToken::Other(":"))) => {
                    let offset = cursor.pos() - 1;
                    let rest = cursor.rest();
                    match cursor.peek_byte() {
                        Some(b':' | b'=') => cursor.advance(1),
                        Some(b) if b.is_ascii_digit() => {
                            let n = rest.bytes().take_while(u8::is_ascii_digit).count();
                            cursor.advance(n);
                        }
                        Some(b) if b.is_ascii_alphabetic() || b == b'_' => {
                            let n = rest
                                .bytes()
                                .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                                .count();
                            cursor.advance(n);
                            return Some((offset, Marker::Named(&rest[..n])));
                        }
                        _ => {}
                    }
                }
                Ok(Some(_)) => {}
            }
        }
    })
    .fuse()
}
