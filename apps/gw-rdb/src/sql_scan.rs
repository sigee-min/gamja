//! Executable SQL markers shared by both gateway protocols.

pub(crate) enum Marker<'a> {
    Named(&'a str),
    Positional(&'a str),
    Semicolon,
}

/// Stream byte offsets and borrowed parameters. All delimiters are ASCII,
/// so slices start and end on UTF-8 boundaries even when stepping by byte.
pub(crate) fn markers(sql: &str) -> impl Iterator<Item = (usize, Marker<'_>)> {
    let bytes = sql.as_bytes();
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < bytes.len() {
            let start = i;
            i += 1;
            match bytes[start] {
                b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                    while bytes
                        .get(i)
                        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
                    {
                        i += 1;
                    }
                }
                b';' => return Some((start, Marker::Semicolon)),
                // Doubled quotes close and immediately reopen protected spans.
                quote @ (b'\'' | b'"') => {
                    i = sql[i..]
                        .find(char::from(quote))
                        .map_or(bytes.len(), |n| i + n + 1);
                }
                b'-' if bytes.get(i) == Some(&b'-') => {
                    i += sql[i..].find('\n').unwrap_or(bytes.len() - i);
                }
                b'/' if bytes.get(i) == Some(&b'*') => {
                    i += 1;
                    let mut depth = 1usize;
                    while depth > 0 && i < bytes.len() {
                        match &bytes[i..] {
                            [b'/', b'*', ..] => {
                                depth += 1;
                                i += 2;
                            }
                            [b'*', b'/', ..] => {
                                depth -= 1;
                                i += 2;
                            }
                            _ => i += 1,
                        }
                    }
                }
                b':' if matches!(bytes.get(i), Some(b':' | b'=')) => i += 1,
                b':' | b'$' if bytes.get(i).is_some_and(u8::is_ascii_digit) => {
                    while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                        i += 1;
                    }
                    if bytes[start] == b'$' {
                        return Some((start, Marker::Positional(&sql[start + 1..i])));
                    }
                }
                b':' | b'$' => {
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                    {
                        i += 1;
                    }
                    if bytes[start] == b':' {
                        if i > start + 1 {
                            return Some((start, Marker::Named(&sql[start + 1..i])));
                        }
                    } else if bytes.get(i) == Some(&b'$') {
                        i += 1;
                        let tag = &sql[start..i];
                        i = sql[i..]
                            .find(tag)
                            .map_or(bytes.len(), |n| i + n + tag.len());
                    }
                }
                _ => {}
            }
        }
        None
    })
}
