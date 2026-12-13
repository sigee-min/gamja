use super::*;
use contracts::authz::Arn;
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Space {
    Files,
    Objects,
}
impl Space {
    pub fn from_path(path: &str) -> Self {
        if path.starts_with("/console/api/user/objects/") {
            Self::Objects
        } else {
            Self::Files
        }
    }
}
impl ConsoleHttpHandler {
    pub(super) fn storage_port(&self, space: Space) -> Result<Arc<dyn Storage>> {
        match space {
            Space::Files => self.user_files.clone(),
            Space::Objects => self.user_objects.clone(),
        }
        .ok_or(Error::NotFound)
    }
    pub(super) async fn storage_work<T: Send + 'static>(
        &self,
        space: Space,
        transfer: bool,
        f: impl FnOnce(Arc<dyn Storage>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let files = self.storage_port(space)?;
        let permit = if transfer {
            self.authority.try_acquire_file_slot()
        } else {
            self.authority.try_acquire_catalog_slot()
        }
        .map_err(|_| Error::ResourceExhausted("storage workers busy".into()))?;
        if transfer {
            return super::transfer::spawn_sync(move || {
                let result = f(files);
                drop(permit);
                result
            })?
            .await
            .map_err(|_| Error::ResourceExhausted("storage transfer worker failed".into()))?;
        }
        tokio::task::spawn_blocking(move || {
            let result = f(files);
            drop(permit);
            result
        })
        .await
        .map_err(|_| Error::ResourceExhausted("storage worker failed".into()))?
    }
    pub(super) async fn storage_access(
        &self,
        cookie: &str,
        csrf: Option<&str>,
        space: Space,
        share: &str,
        path: &str,
        action: &str,
    ) -> Result<auth::user::Access> {
        self.storage_access_actions(cookie, csrf, space, share, path, &[action])
            .await
    }

    pub(super) async fn storage_access_actions(
        &self,
        cookie: &str,
        csrf: Option<&str>,
        space: Space,
        share: &str,
        path: &str,
        actions: &[&str],
    ) -> Result<auth::user::Access> {
        self.authorized_storage_access(cookie, csrf, space, share, path, actions)
            .await?
            .ok_or(Error::Unauthorized)
    }

    /// Distinguish a verified session denied by policy from a failed session check.
    pub(super) async fn authorized_storage_access(
        &self,
        cookie: &str,
        csrf: Option<&str>,
        space: Space,
        share: &str,
        path: &str,
        actions: &[&str],
    ) -> Result<Option<auth::user::Access>> {
        if actions.is_empty() {
            return Err(Error::InvalidArgument("storage action required".into()));
        }
        if space == Space::Files {
            validate_path(path)?;
        } else if path.is_empty() || path.len() > 4096 || path.contains('\0') {
            return Err(Error::InvalidArgument("invalid object key".into()));
        }
        if share.is_empty()
            || share.len() > 128
            || !share
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        {
            return Err(Error::InvalidArgument("invalid storage id".into()));
        }
        let access = self.authority.resolve_session_access(cookie, csrf).await?;
        let needs_write = actions
            .iter()
            .any(|action| matches!(*action, "put" | "mkdir" | "delete"));
        let needs_read = actions
            .iter()
            .any(|action| !matches!(*action, "put" | "mkdir" | "delete"));
        if needs_read {
            self.authority
                .check_principal_read_allowed(&access.principal, Some(&access.upload_owner))?;
        }
        if needs_write {
            self.authority
                .check_principal_write_allowed(&access.principal, Some(&access.upload_owner))?;
        }
        let allowed = match space {
            Space::Files => {
                access.allows_share("share", share, "")
                    && actions.iter().all(|action| {
                        let target = format!(
                            "{path}{}",
                            if *action == "list" && !path.is_empty() {
                                "/"
                            } else {
                                ""
                            }
                        );
                        access.allows_share(action, share, &target)
                    })
            }
            Space::Objects => {
                let arn = Arn::s3_object(share, path).to_gamja_arn();
                let mut all_allowed = true;
                for action in actions {
                    let iam_action = match *action {
                        "get" => contracts::iam_actions::s3::GET_OBJECT,
                        "put" | "mkdir" => contracts::iam_actions::s3::PUT_OBJECT,
                        "delete" => contracts::iam_actions::s3::DELETE_OBJECT,
                        _ => return Err(Error::InvalidArgument("unknown object action".into())),
                    };
                    if !access.allows(iam_action, &arn) {
                        all_allowed = false;
                        break;
                    }
                }
                all_allowed
            }
        };
        Ok(allowed.then_some(access))
    }
}
