//! Registry metadata stays behind the signed console session and repository authorization boundary.
use super::*;
use crate::user_storage::registry::{Grants, Registry};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    repository: Option<String>,
    #[serde(default)]
    prefix: String,
    reference: Option<String>,
    after: Option<String>,
    #[serde(default)]
    manifests: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    operation: String,
    repository: String,
    reference: Option<String>,
    revision: Option<String>,
}
struct Access {
    policy: auth::user::Access,
    identity: Option<auth::identity::Identity>,
    port: Arc<dyn Registry>,
    region: String,
}
impl Access {
    fn grants(&self, repo: Option<&str>) -> Grants {
        self.identity.as_ref().map_or_else(
            || Grants {
                any_access: true,
                any_pull: true,
                any_push: true,
                catalog: true,
                pull: true,
                push: true,
                delete: true,
                ..Default::default()
            },
            |id| self.port.grants(id, repo),
        )
    }
    fn allows(&self, action: &str, repo: &str, enabled: bool) -> bool {
        enabled
            && (self.identity.is_none()
                || self.policy.registry_only
                || self.policy.allows_registry(&self.region, action, repo))
    }
}
impl ConsoleHttpHandler {
    async fn registry_work<T: Send + 'static>(
        &self,
        port: Arc<dyn Registry>,
        f: impl FnOnce(&dyn Registry) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = self.authority.try_acquire_catalog_slot()?;
        tokio::task::spawn_blocking(move || {
            let result = f(port.as_ref());
            drop(port);
            drop(permit);
            result
        })
        .await
        .map_err(|_| Error::ResourceExhausted("registry metadata worker failed".into()))?
    }
    pub(super) async fn registry_response<B>(
        &self,
        request: Request<B>,
        cookie: &str,
        csrf: &str,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let _permit = self.authority.enter_http_request()?;
        let policy = self
            .authority
            .resolve_session_access(cookie, Some(csrf))
            .await?;
        let Some(port) = self.user_registry.clone() else {
            return json(&serde_json::json!({"configured":false,"items":[],"next_cursor":null}));
        };
        let identity = self.authority.resolve_session_identity(cookie).await?;
        let access = Access {
            policy,
            identity,
            port: port.clone(),
            region: self.registry_region.clone(),
        };
        if request.uri().path() == "/console/api/user/registry/command" {
            return self.registry_command_response(request, &access).await;
        }
        self.registry_query_response(request, cookie, &access).await
    }

    async fn registry_command_response<B>(
        &self,
        request: Request<B>,
        access: &Access,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        self.authority.check_principal_write_allowed(
            &access.policy.principal,
            Some(&access.policy.upload_owner),
        )?;
        let c: Command = body_json(request).await?;
        if c.repository.len() > 255 {
            return Err(Error::InvalidArgument("repository too long".into()));
        }
        let grants = access.grants(Some(&c.repository));
        match c.operation.as_str() {
            "create" => {
                if !access.allows("push", &c.repository, grants.push) {
                    return Err(Error::Unauthorized);
                }
                self.registry_work(access.port.clone(), move |p| {
                    p.create_repository(&c.repository)
                })
                .await?;
            }
            "delete" => {
                if !access.allows("delete", &c.repository, grants.delete) {
                    return Err(Error::Unauthorized);
                }
                let reference = c
                    .reference
                    .ok_or(Error::InvalidArgument("reference required".into()))?;
                let revision = c
                    .revision
                    .ok_or(Error::InvalidArgument("revision required".into()))?;
                if reference.len() > 128 || revision.len() > 128 {
                    return Err(Error::InvalidArgument("invalid registry reference".into()));
                }
                self.registry_work(access.port.clone(), move |p| {
                    p.delete(&c.repository, &reference, &revision)
                })
                .await?;
            }
            _ => return Err(Error::InvalidArgument("unknown registry command".into())),
        }
        json(&serde_json::json!({"ok":true}))
    }

    async fn registry_query_response<B>(
        &self,
        request: Request<B>,
        cookie: &str,
        access: &Access,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        self.authority.check_principal_read_allowed(
            &access.policy.principal,
            Some(&access.policy.upload_owner),
        )?;
        let q: Query = body_json(request).await?;
        validate_registry_query(&q)?;
        let grants = access.grants(q.repository.as_deref());
        let endpoint = (grants.any_access || access.identity.is_none())
            .then(|| access.port.endpoint().to_owned());
        let repo = q.repository.as_deref().unwrap_or("*").to_owned();
        let revision = format!(
            "{}:{}",
            access.policy.revision.as_deref().unwrap_or(""),
            access.port.policy_revision()
        );
        let (scope, cursor_scope) = if q.manifests {
            ("registry:manifests", repo.clone())
        } else if q.repository.is_some() {
            ("registry:tags", repo.clone())
        } else {
            ("registry:repositories", format!("*:{}", q.prefix))
        };
        let after = q
            .after
            .as_deref()
            .map(|c| {
                self.authority
                    .open_cursor(cookie, scope, &cursor_scope, &revision, c)
            })
            .transpose()?;
        let cursor = RegistryCursor {
            cookie,
            scope,
            cursor_scope: &cursor_scope,
            revision: &revision,
            after,
        };
        let caps = RegistryCaps::from_access(access, &grants, &repo, endpoint);
        if let Some(reference) = q.reference {
            let repo_name = q
                .repository
                .ok_or(Error::InvalidArgument("repository required".into()))?;
            return self
                .registry_manifest_response(access, &grants, &caps, repo_name, reference)
                .await;
        }
        if let Some(repository) = q.repository {
            return self
                .registry_images_response(access, &grants, &caps, cursor, repository, q.manifests)
                .await;
        }
        self.registry_repositories_response(access, &caps, cursor, q.prefix)
            .await
    }

    async fn registry_manifest_response(
        &self,
        access: &Access,
        grants: &Grants,
        caps: &RegistryCaps,
        repository: String,
        reference: String,
    ) -> Result<Response<Full<Bytes>>> {
        if !caps.can_pull {
            return Err(Error::Unauthorized);
        }
        let details = self
            .registry_work(access.port.clone(), move |p| {
                p.manifest(&repository, &reference)
            })
            .await?;
        catalog_json(&serde_json::json!({
            "configured": true,
            "manifest": details,
            "endpoint": caps.endpoint,
            "can_pull": caps.can_pull,
            "can_push": caps.can_push,
            "can_delete": caps.can_delete,
            "pull_aliases": grants.pull_aliases,
            "push_aliases": grants.push_aliases,
        }))
    }

    async fn registry_images_response(
        &self,
        access: &Access,
        grants: &Grants,
        caps: &RegistryCaps,
        cursor: RegistryCursor<'_>,
        repository: String,
        manifests: bool,
    ) -> Result<Response<Full<Bytes>>> {
        if !caps.can_pull {
            return json(&serde_json::json!({
                "configured": true,
                "items": [],
                "next_cursor": null,
                "endpoint": caps.endpoint,
                "can_pull": false,
                "can_push": caps.can_push,
                "can_delete": caps.can_delete,
                "pull_aliases": grants.pull_aliases,
                "push_aliases": grants.push_aliases,
            }));
        }
        let after = cursor.after;
        let mut page = self
            .registry_work(access.port.clone(), move |p| {
                p.images(&repository, manifests, after.as_deref(), 20)
            })
            .await?;
        if page.items.len() > 20 {
            return Err(Error::ResourceExhausted(
                "registry page exceeds bounds".into(),
            ));
        }
        page.next_cursor = page
            .next_cursor
            .map(|c| {
                self.authority.seal_cursor(
                    cursor.cookie,
                    cursor.scope,
                    &caps.repo,
                    cursor.revision,
                    &c,
                )
            })
            .transpose()?;
        catalog_json(&serde_json::json!({
            "configured": true,
            "items": page.items,
            "next_cursor": page.next_cursor,
            "endpoint": caps.endpoint,
            "can_pull": caps.can_pull,
            "can_push": caps.can_push,
            "can_delete": caps.can_delete,
            "pull_aliases": grants.pull_aliases,
            "push_aliases": grants.push_aliases,
        }))
    }

    async fn registry_repositories_response(
        &self,
        access: &Access,
        caps: &RegistryCaps,
        cursor: RegistryCursor<'_>,
        prefix: String,
    ) -> Result<Response<Full<Bytes>>> {
        if !caps.can_catalog {
            return json(&serde_json::json!({
                "configured": true,
                "items": [],
                "next_cursor": null,
                "endpoint": caps.endpoint,
                "can_catalog": false,
                "can_create": caps.can_create,
                "can_connect": caps.can_connect,
            }));
        }
        let after = cursor.after;
        let mut page = self
            .registry_work(access.port.clone(), move |p| {
                p.repositories(&prefix, after.as_deref(), 20)
            })
            .await?;
        if page.items.len() > 20 || page.items.iter().any(|n| n.len() > 255) {
            return Err(Error::ResourceExhausted(
                "registry page exceeds bounds".into(),
            ));
        }
        page.items
            .retain(|name| access.allows("pull", name, access.grants(Some(name)).pull));
        page.next_cursor = page
            .next_cursor
            .map(|c| {
                self.authority.seal_cursor(
                    cursor.cookie,
                    cursor.scope,
                    cursor.cursor_scope,
                    cursor.revision,
                    &c,
                )
            })
            .transpose()?;
        catalog_json(&serde_json::json!({
            "configured": true,
            "items": page.items,
            "next_cursor": page.next_cursor,
            "endpoint": caps.endpoint,
            "can_catalog": caps.can_catalog,
            "can_create": caps.can_create,
            "can_connect": caps.can_connect,
        }))
    }
}

struct RegistryCursor<'a> {
    cookie: &'a str,
    scope: &'a str,
    cursor_scope: &'a str,
    revision: &'a str,
    after: Option<String>,
}

fn validate_registry_query(q: &Query) -> Result<()> {
    if q.prefix.len() > 255
        || q.repository.as_ref().is_some_and(|s| s.len() > 255)
        || q.reference.as_ref().is_some_and(|s| s.len() > 128)
        || q.after.as_ref().is_some_and(|s| s.len() > 5600)
    {
        return Err(Error::InvalidArgument(
            "registry query exceeds bounds".into(),
        ));
    }
    Ok(())
}

struct RegistryCaps {
    repo: String,
    endpoint: Option<String>,
    can_catalog: bool,
    can_connect: bool,
    can_pull: bool,
    can_push: bool,
    can_delete: bool,
    can_create: bool,
}

impl RegistryCaps {
    fn from_access(access: &Access, grants: &Grants, repo: &str, endpoint: Option<String>) -> Self {
        let target = if repo.is_empty() { "*" } else { repo };
        let can_catalog = access.allows("catalog", "*", grants.catalog);
        let can_connect = access.allows("pull", target, grants.any_pull)
            || access.allows("push", target, grants.any_push);
        let can_create = access.allows("push", target, grants.any_push);
        Self {
            repo: repo.to_owned(),
            endpoint,
            can_catalog,
            can_connect,
            can_pull: access.allows("pull", repo, grants.pull),
            can_push: access.allows("push", repo, grants.push),
            can_delete: access.allows("delete", repo, grants.delete),
            can_create,
        }
    }
}
