//! Cookie + current role policy authorize each lifecycle operation; data adapters never decide policy.
use super::*;
use contracts::containers::{Create, Kind};
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Operation {
    List,
    Create,
    Delete,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    operation: Operation,
    kind: Kind,
    name: String,
    revision: Option<u64>,
    #[serde(default)]
    read_only: bool,
    uid: Option<u32>,
    gid: Option<u32>,
    mode: Option<u32>,
}
impl ConsoleHttpHandler {
    pub(super) async fn containers_response<B>(
        &self,
        request: Request<B>,
        cookie: &str,
        csrf: &str,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let _request = self.authority.enter_http_request()?;
        let store = self.authority.authz_store().clone();
        let epoch = tokio::task::spawn_blocking(move || store.epoch_pair())
            .await
            .map_err(Error::backend)??
            .0;
        let a = self
            .authority
            .resolve_session_access(cookie, Some(csrf))
            .await?;
        let command: Command = body_json(request).await?;
        let is_bucket = command.kind == Kind::Bucket;
        let port = self.containers.clone().ok_or(Error::NotFound)?;
        let permit = self.authority.try_acquire_catalog_slot()?;
        let action = match command.operation {
            Operation::List => None,
            Operation::Create => Some("create"),
            Operation::Delete => Some("delete"),
        };
        if let Some(action) = action {
            self.authority
                .check_principal_write_allowed(&a.principal, Some(&a.upload_owner))?;
            if !a.allows_container(is_bucket, action, &command.name) {
                return Err(Error::Unauthorized);
            }
        } else {
            self.authority
                .check_principal_read_allowed(&a.principal, Some(&a.upload_owner))?;
        }
        let result = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
            let _permit = permit;
            match command.operation {
                Operation::List => {
                    let records = port.containers(command.kind)?;
                    let visible = records
                        .into_iter()
                        .filter(|container| a.allows_container(is_bucket, "get", &container.id))
                        .map(|container| {
                            let mut value =
                                serde_json::to_value(&container).map_err(Error::backend)?;
                            value["can_delete"] = a
                                .allows_container(is_bucket, "delete", &container.name)
                                .into();
                            Ok(value)
                        })
                        .collect::<Result<Vec<_>>>()?;
                    Ok(serde_json::json!({
                        "containers": visible,
                        "can_create": a.allows_container(is_bucket, "create", "*"),
                    }))
                }
                Operation::Create => {
                    let role =
                        contracts::authz::parse_arn(a.role.as_deref().ok_or(Error::Unauthorized)?)?;
                    if role.account.is_empty()
                        || a.authz_principal
                            .as_ref()
                            .is_some_and(|p| p.namespace() != role.namespace)
                    {
                        return Err(Error::Unauthorized);
                    }
                    let mut request = Create {
                        kind: command.kind,
                        name: command.name,
                        read_only: command.read_only,
                        uid: command.uid,
                        gid: command.gid,
                        mode: command.mode,
                        creation_token: None,
                    };
                    let claim = a.authorizer.store().reserve_container(
                        &role.namespace,
                        epoch,
                        request.clone(),
                    )?;
                    request.creation_token = Some(claim.token());
                    let container = port.create(request)?;
                    Ok(serde_json::json!({"container": container}))
                }
                Operation::Delete => {
                    let revision = command
                        .revision
                        .ok_or(Error::InvalidArgument("container revision required".into()))?;
                    port.delete(command.kind, &command.name, revision)?;
                    Ok(serde_json::json!({"ok": true}))
                }
            }
        })
        .await
        .map_err(|_| Error::ResourceExhausted("catalog worker failed".into()))??;
        catalog_json(&result)
    }
}
