use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use model::{Error, Result};

pub fn request_cookie<B>(request: &Request<B>, name: &str) -> Option<String> {
    let value = request.headers().get("cookie")?.to_str().ok()?;
    if value.len() > 2048 {
        return None;
    }
    let mut found = None;
    for part in value.split(';') {
        if let Some((key, value)) = part.trim().split_once('=')
            && key == name
        {
            if found.is_some() {
                return None;
            }
            found = Some(value.to_owned());
        }
    }
    found
}
pub async fn body<B>(request: Request<B>) -> Result<Bytes>
where
    B: BodyExt<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    streaming::http::collect_limited_body(request.into_body(), 64 * 1024)
        .await
        .map_err(Error::from)
}
pub async fn body_json<T: serde::de::DeserializeOwned, B>(request: Request<B>) -> Result<T>
where
    B: BodyExt<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    serde_json::from_slice(&body(request).await?)
        .map_err(|_| Error::InvalidArgument("invalid JSON body".into()))
}
pub fn form(bytes: &[u8]) -> Result<std::collections::BTreeMap<String, String>> {
    model::encoding::parse_urlencoded_map_strict(bytes, 160, Some(128))
        .map_err(|_| Error::InvalidArgument("duplicate or excessive form fields".into()))
}
pub fn field<'a>(
    fields: &'a std::collections::BTreeMap<String, String>,
    key: &str,
) -> Result<&'a str> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or(Error::InvalidArgument("missing required form field".into()))
}
pub fn bytes_response(
    status: u16,
    content_type: Option<&'static str>,
    body: Bytes,
) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body));
    *response.status_mut() =
        http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
    if let Some(content_type) = content_type {
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static(content_type),
        );
    }
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        http::header::X_CONTENT_TYPE_OPTIONS,
        http::HeaderValue::from_static("nosniff"),
    );
    response
}

pub fn text(status: u16, value: &str) -> Response<Full<Bytes>> {
    bytes_response(status, None, Bytes::copy_from_slice(value.as_bytes()))
}

pub fn text_plain_response(status: u16, value: &'static str) -> Response<Full<Bytes>> {
    bytes_response(
        status,
        Some("text/plain; charset=utf-8"),
        Bytes::from_static(value.as_bytes()),
    )
}

pub(crate) fn json_status(
    status: http::StatusCode,
    value: &impl serde::Serialize,
) -> Result<Response<Full<Bytes>>> {
    let encoded = serde_json::to_vec(value).map_err(Error::backend)?;
    Ok(bytes_response(
        status.as_u16(),
        Some("application/json"),
        Bytes::from(encoded),
    ))
}

pub fn json(value: &impl serde::Serialize) -> Result<Response<Full<Bytes>>> {
    json_status(http::StatusCode::OK, value)
}

pub fn checked_security_headers<B>(response: &mut Response<B>) {
    for (name, value) in [
        (
            http::header::CONTENT_SECURITY_POLICY,
            http::HeaderValue::from_static(
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            ),
        ),
        (
            http::header::X_CONTENT_TYPE_OPTIONS,
            http::HeaderValue::from_static("nosniff"),
        ),
        (
            http::header::REFERRER_POLICY,
            http::HeaderValue::from_static("no-referrer"),
        ),
        (
            http::header::X_FRAME_OPTIONS,
            http::HeaderValue::from_static("DENY"),
        ),
    ] {
        response.headers_mut().insert(name, value);
    }
}

pub fn json_no_store_response(
    bytes: Vec<u8>,
    max_bytes: usize,
    err_msg: &'static str,
) -> Result<Response<Full<Bytes>>> {
    if bytes.len() > max_bytes {
        return Err(Error::ResourceExhausted(err_msg.into()));
    }
    let mut response = bytes_response(
        200,
        Some("application/json; charset=utf-8"),
        Bytes::from(bytes),
    );
    checked_security_headers(&mut response);
    Ok(response)
}

pub fn catalog_json(value: &impl serde::Serialize) -> Result<Response<Full<Bytes>>> {
    struct Buffer(Vec<u8>);
    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.0.len().saturating_add(bytes.len()) > 512 * 1024 {
                return Err(std::io::Error::other("catalog response bound"));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut buffer = Buffer(Vec::new());
    serde_json::to_writer(&mut buffer, value)
        .map_err(|_| Error::ResourceExhausted("catalog response exceeds512KiB".into()))?;
    json_no_store_response(buffer.0, usize::MAX, "catalog response exceeds512KiB")
}

pub(super) fn set_cookie(
    response: &mut Response<Full<Bytes>>,
    name: &str,
    value: &str,
    same_site: &str,
    secure: bool,
    age: u64,
) -> Result<()> {
    response.headers_mut().append(
        "set-cookie",
        format!(
            "{name}={value}; HttpOnly; Path=/; SameSite={same_site}; Max-Age={age}{}",
            if secure { "; Secure" } else { "" }
        )
        .parse()
        .map_err(|_| Error::Unauthorized)?,
    );
    Ok(())
}
pub(crate) fn iso8601(seconds: u64) -> String {
    model::time::format_rfc3339_utc(seconds)
}

