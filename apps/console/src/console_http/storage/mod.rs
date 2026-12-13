//! Session/RBAC boundary for file shares; transfer buffers and actual workers remain bounded.
mod access;
mod command;
#[cfg(test)]
pub(super) mod tests;
pub(super) mod transfer;
mod uploads;
use super::*;
use access::Space;
use auth::user::storage::{Storage, validate_path};
pub(super) const MAX_UPLOAD: u64 = 16 * 1024 * 1024 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    share: String,
    #[serde(default)]
    path: String,
    after: Option<String>,
    #[serde(default = "limit")]
    limit: usize,
}
fn limit() -> usize {
    20
}
impl ConsoleHttpHandler {
    pub(super) async fn file_response<B>(
        &self,
        request: Request<B>,
        cookie: &str,
        csrf: &str,
        path: &str,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes> + Unpin,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let _request = self.authority.enter_http_request()?;
        if path == "/console/api/user/files/shares" && request.method() == http::Method::GET {
            return self.file_shares_response(cookie).await;
        }
        if request.method() != http::Method::POST {
            return Err(Error::NotFound);
        }
        if path.ends_with("/command") {
            return self
                .storage_command(request, cookie, csrf, Space::from_path(path))
                .await;
        }
        if path.ends_with("/upload") {
            return self.file_upload(request, cookie, csrf).await;
        }
        let mut q: Query = body_json(request).await?;
        let space = Space::from_path(path);
        if space == Space::Objects && path.ends_with("/mkdir") {
            q.path = format!("{}/", q.path.trim_end_matches('/'));
        }
        if !(1..=64).contains(&q.limit) || q.after.as_ref().is_some_and(|c| c.len() > 5600) {
            return Err(Error::InvalidArgument("file page exceeds bounds".into()));
        }
        let action = match path {
            "/console/api/user/files/list" => "list",
            "/console/api/user/files/mkdir" | "/console/api/user/objects/mkdir" => "mkdir",
            _ => return Err(Error::NotFound),
        };
        let access = self
            .storage_access(cookie, Some(csrf), space, &q.share, &q.path, action)
            .await?;
        let files = self.storage_port(space)?;
        let share_config = files
            .shares()?
            .into_iter()
            .find(|s| s.id == q.share)
            .ok_or(Error::NotFound)?;
        if action == "mkdir" {
            return self
                .file_mkdir_response(space, &files, share_config.read_only, q.share, q.path)
                .await;
        }
        self.file_list_response(space, q, cookie, &access, share_config.read_only)
            .await
    }

    async fn file_shares_response(&self, cookie: &str) -> Result<Response<Full<Bytes>>> {
        let access = self.authority.resolve_session_access(cookie, None).await?;
        let mut shares = match self.user_files.as_ref() {
            Some(f) => f.shares()?,
            None => Vec::new(),
        };
        if shares.len() > 128
            || shares
                .iter()
                .any(|s| s.id.len() > 128 || s.name.len() > 256 || s.host.len() > 253)
        {
            return Err(Error::ResourceExhausted(
                "file share metadata exceeds bounds".into(),
            ));
        }
        shares.retain(|s| access.allows_share("share", &s.id, ""));
        let webdav_shares: Vec<_> = if self.authority.webdav_enabled() {
            shares
                .iter()
                .filter(|s| access.allows_share("list", &s.id, ""))
                .map(|s| &s.id)
                .collect()
        } else {
            Vec::new()
        };
        json(&serde_json::json!({
            "shares": shares,
            "max_upload_bytes": self.uploads.as_ref().map_or(MAX_UPLOAD, |p| p.max_bytes()),
            "resumable": self.uploads.is_some(),
            "webdav_endpoint": self.authority.webdav_enabled().then(|| format!("{}/dav/", self.authority.public_origin().origin().ascii_serialization())),
            "webdav_shares": webdav_shares,
        }))
    }

    async fn file_mkdir_response(
        &self,
        space: Space,
        files: &Arc<dyn Storage>,
        read_only: bool,
        share: String,
        path: String,
    ) -> Result<Response<Full<Bytes>>> {
        if !files.supports_mkdir(&share) {
            return Err(Error::InvalidArgument(
                "folder markers unsupported on this binding".into(),
            ));
        }
        if read_only {
            return Err(Error::Unauthorized);
        }
        self.storage_work(space, false, move |files| files.mkdir(&share, &path))
            .await?;
        json(&serde_json::json!({"ok": true}))
    }

    async fn file_list_response(
        &self,
        space: Space,
        q: Query,
        cookie: &str,
        access: &auth::user::Access,
        read_only: bool,
    ) -> Result<Response<Full<Bytes>>> {
        let (share, path) = (q.share.clone(), q.path.clone());
        let directory = self
            .storage_work(space, false, move |files| files.stat(&share, &path))
            .await?;
        if directory.kind != "directory" {
            return Err(Error::InvalidArgument("path is not a directory".into()));
        }
        let revision = format!(
            "{}:files:{}",
            access.revision.as_deref().unwrap_or(""),
            directory.version
        );
        let scope = format!("files:{}", q.share);
        let after = q
            .after
            .as_ref()
            .map(|t| {
                self.authority
                    .open_cursor(cookie, &scope, &q.path, &revision, t)
            })
            .transpose()?;
        if after
            .as_ref()
            .is_some_and(|s| s.is_empty() || s.len() > 255 || s.contains('/'))
        {
            return Err(Error::InvalidArgument("invalid file cursor".into()));
        }
        let (share, path) = (q.share.clone(), q.path.clone());
        let mut page = self
            .storage_work(space, false, move |files| {
                files.list(&share, &path, after.as_deref(), q.limit)
            })
            .await?;
        validate_file_page(&page, q.limit, &directory.version)?;
        let entries = encode_file_entries(access, &q, read_only, &mut page.entries)?;
        let next_cursor = page
            .next_cursor
            .map(|after| {
                self.authority
                    .seal_cursor(cookie, &scope, &q.path, &revision, &after)
            })
            .transpose()?;
        let directory_object = if q.path.is_empty() {
            String::new()
        } else {
            format!("{}/", q.path)
        };
        catalog_json(&serde_json::json!({
            "entries": entries,
            "next_cursor": next_cursor,
            "read_only": read_only,
            "can_upload": !read_only && access.allows_share("put", &q.share, &directory_object),
            "can_mkdir": !read_only && access.allows_share("mkdir", &q.share, &directory_object),
            "directory_version": directory.version,
        }))
    }
}

fn validate_file_page(
    page: &auth::user::storage::Directory,
    limit: usize,
    dir_version: &str,
) -> Result<()> {
    if page.entries.len() > limit
        || page.entries.iter().any(|e| {
            e.name.is_empty()
                || e.name.len() > 255
                || e.name.contains('/')
                || e.name.contains('\0')
                || e.version.len() > 128
        })
        || page.next_cursor.as_ref().is_some_and(|c| c.len() > 255)
    {
        return Err(Error::ResourceExhausted(
            "file metadata exceeds bounds".into(),
        ));
    }
    if page.version != dir_version {
        return Err(Error::Conflict("directory changed while listing".into()));
    }
    Ok(())
}

fn encode_file_entries(
    access: &auth::user::Access,
    q: &Query,
    read_only: bool,
    entries: &mut Vec<auth::user::storage::Node>,
) -> Result<Vec<serde_json::Value>> {
    entries.retain(|e| {
        let path = entry_rel_path(&q.path, &e.name);
        access.allows_share(
            if e.kind == "directory" { "list" } else { "get" },
            &q.share,
            &format!("{path}{}", if e.kind == "directory" { "/" } else { "" }),
        )
    });
    entries
        .iter()
        .map(|entry| {
            let path = entry_rel_path(&q.path, &entry.name);
            let mut value = serde_json::to_value(entry).map_err(Error::backend)?;
            let delete = !read_only && access.allows_share("delete", &q.share, &path);
            let can_move = !read_only && access.allows_file_move_source(&q.share, &path);
            value["can_replace"] =
                (!read_only && entry.kind == "file" && access.allows_share("put", &q.share, &path))
                    .into();
            value["can_delete"] = delete.into();
            value["can_move"] = can_move.into();
            value["can_copy"] = (!read_only && entry.kind == "file").into();
            Ok(value)
        })
        .collect()
}

fn entry_rel_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}
