use model::{Error, Result, encoding};

pub fn decode(raw: &str) -> Result<String> {
    if raw.len() > 16 * 1024 || !raw.starts_with('/') {
        return Err(Error::InvalidArgument("invalid DAV path".into()));
    }
    let value = encoding::percent_decode_utf8_rejecting_encoded(raw, 16 * 1024, &[b'/', b'\\', 0])?;
    let value = value.trim_end_matches('/');
    if value.split('/').skip(1).count() > 66 {
        return Err(Error::InvalidArgument(
            "DAV path depth exceeds64 components".into(),
        ));
    }
    if value.chars().any(char::is_control)
        || value.contains('\\')
        || value.contains('\0')
        || value
            .split('/')
            .skip(1)
            .any(|s| s.is_empty() || s == "." || s == ".." || s.len() > 255)
    {
        return Err(Error::InvalidArgument("invalid DAV component".into()));
    }
    Ok(value.into())
}

pub fn url(path: &str) -> String {
    format!(
        "/{}",
        path.split('/')
            .filter(|s| !s.is_empty())
            .map(|s| encoding::uri_encode(s.as_bytes()))
            .collect::<Vec<_>>()
            .join("/")
    )
}
