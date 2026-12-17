use contracts::headers::amz;
use s3s::S3Result;

pub(crate) fn extract(headers: &http::HeaderMap, uri: &http::Uri) -> S3Result<Option<String>> {
    let values = headers.get_all(amz::SECURITY_TOKEN);
    let mut values = values.iter();
    let header = values
        .next()
        .map(|value| {
            value
                .to_str()
                .map(str::to_owned)
                .map_err(|_| s3s::s3_error!(InvalidToken))
        })
        .transpose()?;
    if values.next().is_some() {
        return Err(s3s::s3_error!(
            InvalidToken,
            "Duplicate session token headers"
        ));
    }
    let mut query_token = None;
    if let Some(query) = uri.query() {
        if query.len() > 16 * 1024 {
            return Err(s3s::s3_error!(InvalidRequest));
        }
        for (index, field) in query.split('&').enumerate() {
            if index >= 128 {
                return Err(s3s::s3_error!(InvalidRequest));
            }
            let (name, value) = field.split_once('=').unwrap_or((field, ""));
            let name = decode(name)?;
            if name.eq_ignore_ascii_case(amz::SECURITY_TOKEN) {
                if query_token.is_some() {
                    return Err(s3s::s3_error!(
                        InvalidToken,
                        "Duplicate session token query parameters"
                    ));
                }
                query_token = Some(decode(value)?);
            }
        }
    }
    if let (Some(header), Some(query)) = (&header, &query_token)
        && !model::crypto::ct_eq(header.as_bytes(), query.as_bytes())
    {
        return Err(s3s::s3_error!(
            InvalidToken,
            "Header and query session tokens disagree"
        ));
    }
    let token = header.or(query_token);
    if token
        .as_ref()
        .is_some_and(|token| token.is_empty() || token.len() > 4096)
    {
        return Err(s3s::s3_error!(InvalidToken));
    }
    Ok(token)
}
fn decode(value: &str) -> S3Result<String> {
    model::encoding::percent_decode_utf8_bounded(value, 4096)
        .map_err(|_| s3s::s3_error!(InvalidToken))
}

