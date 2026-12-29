use super::*;
use crate::uploads::{Body, Command};
use contracts::authz::Arn;
use futures_util::StreamExt;
impl ConsoleHttpHandler {
    pub(in crate::console_http) async fn upload_response<B>(
        &self,
        request: Request<B>,
        cookie: &str,
        csrf: &str,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes> + Send + Sync + 'static,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let _request = self.authority.enter_http_request()?;
        let port = self.uploads.clone().ok_or(Error::NotFound)?;
        let part = request.uri().path().ends_with("/part");
        let q = if part {
            let fields = form(request.uri().query().unwrap_or("").as_bytes())?;
            Command {
                operation: "part".into(),
                kind: match field(&fields, "kind")? {
                    "bucket" => contracts::containers::Kind::Bucket,
                    "share" => contracts::containers::Kind::Share,
                    _ => return Err(Error::InvalidArgument("invalid upload namespace".into())),
                },
                share: field(&fields, "share")?.into(),
                path: field(&fields, "path")?.into(),
                id: Some(field(&fields, "id")?.into()),
                source: None,
                expected_version: None,
                after: None,
                after_part: None,
                sha256: None,
            }
        } else {
            let (parts, body) = request.into_parts();
            let q: Command = body_json(Request::from_parts(parts, body)).await?;
            return self.upload_command(q, cookie, csrf).await;
        };
        let owner = self.upload_access(&q, cookie, csrf).await?;
        let fields = form(request.uri().query().unwrap_or("").as_bytes())?;
        let number = field(&fields, "number")?
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid upload part number".into()))?;
        let length = request
            .headers()
            .get("content-length")
            .and_then(|h| h.to_str().ok())
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or(Error::InvalidArgument("Content-Length required".into()))?;
        if length > 5 * 1024 * 1024 * 1024 {
            return Ok(text(413, "part exceeds limit"));
        }
        let checksum = request
            .headers()
            .get("x-content-sha256")
            .and_then(|v| v.to_str().ok())
            .filter(|s| s.len() <= 64)
            .ok_or(Error::InvalidArgument("SHA-256 required".into()))?
            .to_owned();
        let _transfer = self
            .authority
            .try_acquire_file_slot()
            .map_err(|_| Error::ResourceExhausted("upload transfers busy".into()))?;
        let body: Body = Box::pin(
            request
                .into_body()
                .into_data_stream()
                .map(|v| v.map_err(std::io::Error::other)),
        );
        json(&port.part(owner, q, number, length, checksum, body).await?)
    }
    async fn upload_access(&self, q: &Command, cookie: &str, csrf: &str) -> Result<String> {
        if q.path.len() > 4096 || q.path.contains('\0') || q.share.is_empty() || q.share.len() > 128
        {
            return Err(Error::InvalidArgument("invalid upload target".into()));
        }
        if q.id.as_ref().is_some_and(|s| s.len() > 128)
            || q.after.as_ref().is_some_and(|s| s.len() > 5600)
            || q.expected_version.as_ref().is_some_and(|s| s.len() > 128)
        {
            return Err(Error::InvalidArgument(
                "upload metadata exceeds bounds".into(),
            ));
        }
        let space = if q.kind == contracts::containers::Kind::Bucket {
            Space::Objects
        } else {
            Space::Files
        };
        if q.operation == "list" {
            let a = self
                .authority
                .resolve_session_access(cookie, Some(csrf))
                .await?;
            let allowed = if q.kind == contracts::containers::Kind::Bucket {
                a.allows(
                    contracts::iam_actions::s3::LIST_BUCKET,
                    &Arn::s3_bucket(&q.share).to_gamja_arn(),
                )
            } else {
                a.allows_share("share", &q.share, "")
            };
            if !allowed {
                return Err(Error::Unauthorized);
            }
            return Ok(a.upload_owner);
        }
        let a = self
            .storage_access(cookie, Some(csrf), space, &q.share, &q.path, "put")
            .await?;
        if space == Space::Files
            && self
                .storage_port(space)?
                .shares()?
                .iter()
                .find(|s| s.id == q.share)
                .is_none_or(|s| s.read_only)
        {
            return Err(Error::Unauthorized);
        }
        Ok(a.upload_owner)
    }
    async fn upload_command(
        &self,
        mut q: Command,
        cookie: &str,
        csrf: &str,
    ) -> Result<Response<Full<Bytes>>> {
        let owner = self.upload_access(&q, cookie, csrf).await?;
        let port = self.uploads.clone().ok_or(Error::NotFound)?;
        let _permit = self
            .authority
            .try_acquire_file_slot()
            .map_err(|_| Error::ResourceExhausted("upload workers busy".into()))?;
        let listing = q.operation == "list";
        let kind = q.kind;
        let share = q.share.clone();
        let scope = format!("uploads:{}:{}", kind.prefix(), share);
        let prefix = q.path.clone();
        let access = self
            .authority
            .resolve_session_access(cookie, Some(csrf))
            .await?;
        let revision = access.revision.clone().unwrap_or_default();
        if listing && let Some(token) = q.after.take() {
            q.after = Some(
                self.authority
                    .open_cursor(cookie, &scope, &prefix, &revision, &token)?,
            );
        }
        let mut result = port.command(owner, q).await?;
        if listing {
            let a = self
                .authority
                .resolve_session_access(cookie, Some(csrf))
                .await?;
            if let Some(sessions) = result.get_mut("sessions").and_then(|v| v.as_array_mut()) {
                sessions.retain(|s| {
                    s.get("path").and_then(|p| p.as_str()).is_some_and(|path| {
                        if kind == contracts::containers::Kind::Bucket {
                            a.allows(
                                contracts::iam_actions::s3::PUT_OBJECT,
                                &Arn::s3_object(&share, path).to_gamja_arn(),
                            )
                        } else {
                            a.allows_share("put", &share, path)
                        }
                    })
                });
            }
        }
        if listing && let Some(cursor) = result.get("next_cursor").and_then(|v| v.as_str()) {
            result["next_cursor"] = self
                .authority
                .seal_cursor(cookie, &scope, &prefix, &revision, cursor)?
                .into();
        }
        let mut response = json(&result)?;
        if result.get("accepted").and_then(|v| v.as_bool()) == Some(true) {
            *response.status_mut() = http::StatusCode::ACCEPTED;
        }
        Ok(response)
    }
}
