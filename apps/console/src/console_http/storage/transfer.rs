use super::*;
use auth::http::{HttpReply, boxed_reply, quarantine_denial, wire::checked_security_headers};
use bytes::Buf;
use http_body_util::StreamBody;
use hyper::body::Frame;
use std::io::{self, Read};

fn denied(error: Error) -> HttpReply {
    let (status, message) =
        quarantine_denial(&error).unwrap_or_else(|| (error.http_status(), "file request denied"));
    boxed_reply(text(status, message))
}
pub(super) fn spawn_sync<T: Send + 'static>(
    job: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<tokio::task::JoinHandle<Result<T>>> {
    let handle = tokio::runtime::Handle::try_current()
        .map_err(|_| Error::ResourceExhausted("storage transfer runtime unavailable".into()))?;
    Ok(handle.spawn_blocking(job))
}
struct UploadReader {
    rx: tokio::sync::mpsc::Receiver<Bytes>,
    current: Bytes,
    remaining: u64,
}
impl Read for UploadReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.remaining == 0 {
            return Ok(0);
        }
        while self.current.is_empty() {
            self.current = Bytes::new();
            self.current = self.rx.blocking_recv().ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "upload interrupted")
            })?;
        }
        let count = out
            .len()
            .min(self.current.len())
            .min(self.remaining as usize);
        out[..count].copy_from_slice(&self.current[..count]);
        self.current.advance(count);
        self.remaining -= count as u64;
        Ok(count)
    }
}
impl ConsoleHttpHandler {
    pub(in crate::console_http) async fn handle_file_download(
        &self,
        request: Request<Incoming>,
        transport: FrontDoorTransport,
    ) -> HttpReply {
        let Ok(_http) = self.authority.try_acquire_http_slot() else {
            return boxed_reply(text(503, "busy"));
        };
        if transport.require_https_or_loopback(true).is_err() {
            return boxed_reply(text(403, "untrusted transport"));
        }
        match self.file_download(request).await {
            Ok(r) => r,
            Err(e) => denied(e),
        }
    }
    async fn file_download(&self, request: Request<Incoming>) -> Result<HttpReply> {
        let _request = self.authority.enter_http_request()?;
        let query = request.uri().query().unwrap_or("");
        if query.len() > 14 * 1024 {
            return Err(Error::InvalidArgument("query too long".into()));
        }
        let fields = form(query.as_bytes())?;
        let share = field(&fields, "share")?.to_owned();
        let path = field(&fields, "path")?.to_owned();
        let version = field(&fields, "version")?.to_owned();
        if version.len() > 128 {
            return Err(Error::InvalidArgument("invalid file version".into()));
        }
        let cookie = request_cookie(&request, contracts::headers::CONSOLE_SESSION_COOKIE)
            .unwrap_or_default();
        let space = Space::from_path(request.uri().path());
        if self
            .authorized_storage_access(&cookie, None, space, &share, &path, &["get"])
            .await?
            .is_none()
        {
            // The authorizer recorded the denied object read under the current
            // request ID. Let the user router include that ID in the 403 body.
            return match space {
                Space::Objects => Ok(boxed_reply(text(403, "object download denied"))),
                Space::Files => Err(Error::Unauthorized),
            };
        }
        let (s, p) = (share.clone(), path.clone());
        let node = self
            .storage_work(space, false, move |f| f.stat(&s, &p))
            .await?;
        if node.kind != "file" || node.version != version {
            return Err(Error::Conflict("file changed or is not regular".into()));
        }
        let mut response = Response::new(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed_unsync(),
        );
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/octet-stream"),
        );
        response.headers_mut().insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from(node.size),
        );
        let name = url::form_urlencoded::byte_serialize(node.name.as_bytes())
            .collect::<String>()
            .replace('+', "%20");
        response.headers_mut().insert(
            "content-disposition",
            format!("attachment; filename=\"download\"; filename*=UTF-8''{name}")
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid file name".into()))?,
        );
        response.headers_mut().insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        );
        checked_security_headers(&mut response);
        if request.method() == http::Method::HEAD || node.size == 0 {
            return Ok(response);
        }
        let permit = self.authority.try_acquire_file_slot()?;
        let (mut writer, rx) = streaming::channel(
            streaming::Config {
                buffer_bytes: 64 * 1024,
                buffer_count: 2,
            },
            node.size,
            self.authority.memory_reserve(),
        )?;
        let files = self.storage_port(space)?;
        let _completion = spawn_sync(move || {
            let _permit = permit;
            let files = files;
            let result = files.download(&share, &path, &version, &mut writer);
            writer.finish(result.map_err(|e| io::Error::other(e.to_string())));
            Ok(())
        })?;
        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|frame| (frame.map(Frame::data), rx))
        });
        *response.body_mut() = StreamBody::new(stream).boxed_unsync();
        Ok(response)
    }
    pub(super) async fn file_upload<B>(
        &self,
        request: Request<B>,
        cookie: &str,
        csrf: &str,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes> + Unpin,
    {
        let fields = form(request.uri().query().unwrap_or("").as_bytes())?;
        let share = field(&fields, "share")?.to_owned();
        let path = field(&fields, "path")?.to_owned();
        let space = Space::from_path(request.uri().path());
        self.storage_access(cookie, Some(csrf), space, &share, &path, "put")
            .await?;
        let files = self.storage_port(space)?;
        if files
            .shares()?
            .iter()
            .find(|s| s.id == share)
            .is_none_or(|s| s.read_only)
        {
            return Err(Error::Unauthorized);
        }
        let expected = request
            .headers()
            .get("if-match")
            .map(|v| v.to_str().map(|s| s.trim_matches('"').to_owned()))
            .transpose()
            .map_err(|_| Error::InvalidArgument("invalid expected version".into()))?;
        if expected
            .as_ref()
            .is_some_and(|v| v.is_empty() || v.len() > 128)
        {
            return Err(Error::InvalidArgument("invalid expected version".into()));
        }
        let content_type = request
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        if content_type.len() > 1024 {
            return Err(Error::InvalidArgument("content type too long".into()));
        }
        let length = request
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or(Error::InvalidArgument("Content-Length required".into()))?;
        if length > MAX_UPLOAD {
            return Ok(text(413, "file exceeds upload limit"));
        }
        let permit = self.authority.try_acquire_file_slot()?;
        let lease = self
            .authority
            .memory_reserve()
            .map(|r| r(4 * (length.min(64 * 1024) as usize + 256) + 4096))
            .transpose()?;
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        let mut incoming = request.into_body();
        let task = spawn_sync(move || {
            let _permit = permit;
            let _lease = lease;
            let files = files;
            let mut reader = UploadReader {
                rx,
                current: Bytes::new(),
                remaining: length,
            };
            match expected {
                Some(version) => files.replace(&share, &path, &version, &mut reader, &content_type),
                None => files.upload_typed(&share, &path, &mut reader, &content_type),
            }
        })?;
        let mut sent = 0u64;
        'incoming: while let Some(frame) = incoming.frame().await {
            let frame = frame.map_err(|_| Error::InvalidArgument("incomplete upload".into()))?;
            if let Ok(data) = frame.into_data() {
                sent = sent
                    .checked_add(data.len() as u64)
                    .ok_or(Error::InvalidArgument("upload overflow".into()))?;
                if sent > length {
                    return Err(Error::InvalidArgument(
                        "upload exceeds Content-Length".into(),
                    ));
                }
                for chunk in data.chunks(64 * 1024) {
                    if tx.send(Bytes::copy_from_slice(chunk)).await.is_err() {
                        break 'incoming;
                    }
                }
            }
        }
        drop(tx);
        let node = task
            .await
            .map_err(|_| Error::ResourceExhausted("upload worker failed".into()))??;
        if sent != length {
            return Err(Error::InvalidArgument("incomplete upload".into()));
        }
        let mut response = json(&node)?;
        *response.status_mut() = http::StatusCode::CREATED;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::HashSet, thread::ThreadId};

    #[test]
    fn spawn_sync_uses_bounded_blocking_pool_and_fails_closed_without_runtime() {
        assert!(matches!(
            spawn_sync(|| Ok(1usize)),
            Err(Error::ResourceExhausted(_))
        ));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(2)
            .build()
            .unwrap();
        let threads = rt.block_on(async {
            let mut handles = Vec::with_capacity(32);
            for i in 0..32usize {
                handles.push(spawn_sync(move || Ok((i, std::thread::current().id()))).unwrap());
            }
            let mut seen: HashSet<ThreadId> = HashSet::new();
            for (expected, h) in handles.into_iter().enumerate() {
                let (got, tid) = h.await.unwrap().unwrap();
                assert_eq!(got, expected);
                seen.insert(tid);
            }
            seen
        });
        assert!(
            !threads.is_empty() && threads.len() <= 2,
            "expected <= 2 pooled blocking threads, saw {}",
            threads.len()
        );
    }
}
