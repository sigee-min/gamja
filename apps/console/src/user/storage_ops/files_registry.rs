//! File Share rename and OCI Registry repository creation operations for User Space.

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserOpsService},
};
use auth::user::storage::{Storage, validate_path};
use contracts::validation::{MAX_IDENTIFIER_BYTES, oci_repo, validate_identifier};
use model::Error;
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameFileRequest {
    pub share: String,
    pub path: String,
    pub target: String,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRepositoryRequest {
    pub repository: String,
}

impl UserOpsService {
    pub async fn rename_file(
        &self,
        auth: &UserHttpAuth,
        req: RenameFileRequest,
    ) -> ApiResult<Value> {
        validate_identifier(&req.share, MAX_IDENTIFIER_BYTES, "invalid share identifier")?;
        validate_path(&req.path)?;
        validate_path(&req.target)?;
        if req.path.is_empty() || req.target.is_empty() || req.path == req.target {
            return Err(Error::InvalidArgument(
                "source and target paths must be non-empty and distinct".into(),
            )
            .into());
        }
        let required =
            auth::user::file_move_iam_checks(&req.share, &req.path, &req.share, &req.target);
        let batch: Vec<(String, String)> = required
            .iter()
            .map(|(action, resource)| ((*action).to_owned(), resource.clone()))
            .collect();
        let allowed = self.authorize_authz_batch(auth, &batch).await?;
        if allowed.len() != required.len() {
            return Err(crate::shared::error_mapper::UserApiError::Forbidden(
                "file rename denied by IAM policy",
            ));
        }
        for ((action, _), is_allowed) in required.iter().zip(allowed) {
            if !is_allowed {
                let denied_msg = match *action {
                    "webdav:List" => "file rename share read denied by IAM policy",
                    "webdav:Read" => "file rename source read denied by IAM policy",
                    "webdav:Delete" => "file rename delete denied by IAM policy",
                    "webdav:Write" => "file rename write denied by IAM policy",
                    _ => "file rename denied by IAM policy",
                };
                return Err(crate::shared::error_mapper::UserApiError::Forbidden(
                    denied_msg,
                ));
            }
        }
        let version = match req
            .version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(v) => v.to_owned(),
            None => {
                let files = Arc::clone(&self.file_share_storage);
                let share = req.share.clone();
                let path = req.path.clone();
                tokio::task::spawn_blocking(move || files.stat(&share, &path))
                    .await
                    .map_err(|_| Error::ResourceExhausted("file stat failed".into()))??
                    .version
            }
        };
        if !auth.cookie.is_empty() {
            self.authority
                .verify_session_write(&auth.cookie, &auth.csrf_token)
                .await?;
        } else {
            self.authority.check_write_allowed(&auth.principal, None)?;
        }
        let files = Arc::clone(&self.file_share_storage);
        let share = req.share.clone();
        let path = req.path.clone();
        let target = req.target.clone();
        let moved = tokio::task::spawn_blocking(move || {
            let cancel = std::sync::atomic::AtomicBool::new(false);
            files.move_item(&share, &path, &version, &share, &target, &cancel)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("file move failed".into()))??;
        Ok(serde_json::json!({
            "ok": true,
            "source_removed": moved.source_removed,
        }))
    }

    pub async fn create_repository(
        &self,
        auth: &UserHttpAuth,
        req: CreateRepositoryRequest,
    ) -> ApiResult<Value> {
        oci_repo(&req.repository)?;
        let repo_arn = self.registry_repo_arn(auth, &req.repository).await?;
        self.require_authz(auth, "registry:Push", &repo_arn, "registry push denied")
            .await?;
        let Some(port) = self.user_registry.clone() else {
            return Ok(serde_json::json!({
                "configured": false,
                "items": [],
                "next_cursor": null
            }));
        };
        let map_unauth = |err: Error| match err {
            Error::Unauthorized => {
                crate::shared::error_mapper::UserApiError::Forbidden("registry push denied")
            }
            other => crate::shared::error_mapper::UserApiError::Core(other),
        };
        if !auth.cookie.is_empty() {
            let policy = self
                .authority
                .resolve_session_access(&auth.cookie, Some(&auth.csrf_token))
                .await
                .map_err(map_unauth)?;
            self.authority
                .check_principal_write_allowed(&policy.principal, Some(&policy.upload_owner))?;
            if let Some(identity) = self
                .authority
                .resolve_session_identity(&auth.cookie)
                .await
                .map_err(map_unauth)?
            {
                let grants = port.grants(&identity, Some(&req.repository));
                if !grants.push {
                    return Err(crate::shared::error_mapper::UserApiError::Forbidden(
                        "registry push denied",
                    ));
                }
            }
        } else {
            self.authority
                .check_principal_write_allowed("sts-caller", None)?;
        }
        let permit = self.authority.try_acquire_catalog_slot()?;
        let repo = req.repository;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            port.create_repository(&repo)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("registry metadata worker failed".into()))?
        .map_err(map_unauth)?;
        Ok(serde_json::json!({ "ok": true }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        shared::{error_mapper::UserApiError, tests::test_tables},
        user_ops::{UserEndpointsResponse, UserOpsParams},
        user_storage::{RemoteBucketStorage, new_file_share_storage},
    };
    use auth::{
        Authority, Config,
        authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    };
    use contracts::{
        authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind},
        containers::{Container, Create, Directory as ContainerDirectory, Kind as CK},
        test_support::MemFiles,
    };
    use model::DatasetId;
    use serde_json::json;
    use std::{
        collections::BTreeMap,
        net::{Ipv4Addr, SocketAddr},
    };
    use transport::{AgentEndpoint, AgentPool};

    struct SingleShareCatalog(Container);

    impl ContainerDirectory for SingleShareCatalog {
        fn containers(&self, kind: CK) -> model::Result<Vec<Container>> {
            Ok(if kind == CK::Share {
                vec![self.0.clone()]
            } else {
                Vec::new()
            })
        }
        fn create(&self, _: Create) -> model::Result<Container> {
            Err(Error::Unauthorized)
        }
        fn delete(&self, _: CK, _: &str, _: u64) -> model::Result<()> {
            Err(Error::Unauthorized)
        }
        fn enter(&self, ds: DatasetId) -> model::Result<Box<dyn Send + Sync>> {
            (ds.0 == self.0.dataset)
                .then(|| Box::new(()) as Box<dyn Send + Sync>)
                .ok_or(Error::NotFound)
        }
    }

    fn seed_role(auth: &Authority, name: &str, policy_json: &str) -> String {
        let actor = ActorAuthority::root();
        if auth.authz_store().get_namespace("root").unwrap().is_none() {
            auth.authz_store()
                .upsert_namespace(
                    &actor,
                    UpsertNamespaceInput {
                        namespace: "root".into(),
                        display_name: None,
                        description: None,
                        boundary_policy_json: None,
                    },
                )
                .unwrap();
        }
        auth.authz_store()
            .upsert_role(
                &actor,
                UpsertRoleInput {
                    namespace: "root".into(),
                    name: name.into(),
                    description: None,
                    trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}]}"#.into(),
                    attached_policies: Vec::new(),
                    inline_policy_json: Some(policy_json.into()),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
        format!("arn:gamja:iam::root:role/{name}")
    }

    fn bearer_auth(role_arn: String, role_name: &str, name: &str) -> UserHttpAuth {
        let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: role_arn,
            namespace: "root".into(),
            userid: name.into(),
            role_name: Some(role_name.into()),
            role_session_name: Some(name.into()),
            source_identity: None,
            issuer: Some("https://idp".into()),
            sub: Some(name.into()),
            aud: Vec::new(),
            tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            claims: BTreeMap::new(),
            auth_method: AuthMethod::OidcCookie,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        })
        .unwrap();
        UserHttpAuth {
            principal: name.into(),
            cookie: String::new(),
            csrf_token: String::new(),
            signing_access_key: None,
            signing_credential: None,
            authz_principal: Some(principal),
        }
    }

    #[tokio::test]
    async fn rename_file_requires_source_read_and_leaves_source_unchanged_on_denial() {
        let mut cfg = Config::new("http://127.0.0.1:33335").unwrap();
        cfg.network.allow_insecure_loopback = true;
        let authority = Authority::new(test_tables(), cfg).await.unwrap();

        let files = Arc::new(
            MemFiles::new(21)
                .with_export_id([2; 16])
                .with_write_batch_limit(None),
        );
        let private_dir = files.seed_dir(1, "private").unwrap();
        files
            .seed_file(private_dir, "secret.txt", b"classified")
            .unwrap();
        let _public_dir = files.seed_dir(1, "public").unwrap();

        let share_catalog = Arc::new(SingleShareCatalog(Container {
            kind: CK::Share,
            name: "share-a".into(),
            id: "share-a".into(),
            dataset: 21,
            revision: 1,
            slot: 3,
            read_only: false,
            creation_token: None,
        }));
        let files_for_factory = Arc::clone(&files);
        let file_share_storage = Arc::new(new_file_share_storage(
            share_catalog,
            Arc::new(move |_| Arc::clone(&files_for_factory) as _),
            "127.0.0.1".into(),
            2049,
        ));

        let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 7000));
        let pool = AgentPool::direct(
            AgentEndpoint::direct(lo),
            crate::test_mtls::get().pool_cfg(),
        )
        .unwrap();
        let cat = Arc::new(pool.pooled_catalog());
        let ops = UserOpsService::new(UserOpsParams {
            authority: authority.clone(),
            pool: pool.clone(),
            controller: None,
            hooks: Arc::new(crate::shared::hooks_client::HooksClient::new(None, true).unwrap()),
            bucket_storage: Arc::new(RemoteBucketStorage::new(
                cat as _,
                Arc::new(pool.pooled_objects(None, Some("user")).unwrap()),
            )),
            file_share_storage: Arc::clone(&file_share_storage),
            public_origin: "http://127.0.0.1:33335".into(),
            endpoints: UserEndpointsResponse {
                s3: None,
                table: None,
                dynamodb: None,
                registry: None,
                webdav: None,
                nfs: None,
                rdb: None,
                function: None,
            },
        })
        .unwrap();

        let delete_only_arn = seed_role(
            &authority,
            "rename-delete-only",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":"arn:gamja:webdav:::share/share-a"},{"Effect":"Allow","Action":"webdav:Delete","Resource":"arn:gamja:webdav:::share/share-a/private/*"},{"Effect":"Allow","Action":["webdav:Write","webdav:Read"],"Resource":"arn:gamja:webdav:::share/share-a/public/*"}]}"#,
        );
        let err = ops
            .rename_file(
                &bearer_auth(delete_only_arn, "rename-delete-only", "rename-user"),
                RenameFileRequest {
                    share: "share-a".into(),
                    path: "private/secret.txt".into(),
                    target: "public/stolen.txt".into(),
                    version: None,
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                UserApiError::Forbidden("file rename source read denied by IAM policy")
            ),
            "expected source read forbidden error, got {err:?}"
        );
        let unchanged = file_share_storage
            .stat("share-a", "private/secret.txt")
            .unwrap();
        let mut original_bytes = Vec::new();
        file_share_storage
            .download(
                "share-a",
                "private/secret.txt",
                &unchanged.version,
                &mut original_bytes,
            )
            .unwrap();
        assert_eq!(original_bytes, b"classified");
        assert!(
            file_share_storage
                .stat("share-a", "public/stolen.txt")
                .is_err()
        );

        let allowed_arn = seed_role(
            &authority,
            "rename-allowed",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":"arn:gamja:webdav:::share/share-a"},{"Effect":"Allow","Action":["webdav:Read","webdav:Delete"],"Resource":"arn:gamja:webdav:::share/share-a/private/*"},{"Effect":"Allow","Action":"webdav:Write","Resource":"arn:gamja:webdav:::share/share-a/public/*"}]}"#,
        );
        let ok = ops
            .rename_file(
                &bearer_auth(allowed_arn, "rename-allowed", "rename-user"),
                RenameFileRequest {
                    share: "share-a".into(),
                    path: "private/secret.txt".into(),
                    target: "public/renamed.txt".into(),
                    version: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(ok, json!({"ok": true, "source_removed": true}));
        assert!(
            file_share_storage
                .stat("share-a", "private/secret.txt")
                .is_err()
        );
        let moved = file_share_storage
            .stat("share-a", "public/renamed.txt")
            .unwrap();
        let mut moved_bytes = Vec::new();
        file_share_storage
            .download(
                "share-a",
                "public/renamed.txt",
                &moved.version,
                &mut moved_bytes,
            )
            .unwrap();
        assert_eq!(moved_bytes, b"classified");
    }

    #[tokio::test]
    async fn create_repository_emits_scoped_registry_arn_and_rejects_unscoped_or_mismatched_scope()
    {
        use crate::shared::auth_gate::{AUTHORIZATION_TRACE, AuthorizationTrace};
        use crate::user_ops::tests::test_user_ops_with_authority;

        let mut cfg = Config::new("http://127.0.0.1:33337").unwrap();
        cfg.network.allow_insecure_loopback = true;
        let authority = Authority::new(test_tables(), cfg).await.unwrap();
        let ops = test_user_ops_with_authority(authority.clone()).with_registry(None, "eu-west-1");
        let actor = ActorAuthority::root();
        authority
            .authz_store()
            .upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: "acme".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();

        let make_caller = |role_name: &str, resource: &str| {
            let policy_json = format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"registry:Push","Resource":"{resource}"}}]}}"#
            );
            authority
                .authz_store()
                .upsert_role(
                    &actor,
                    UpsertRoleInput {
                        namespace: "acme".into(),
                        name: role_name.into(),
                        description: None,
                        trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}]}"#.into(),
                        attached_policies: Vec::new(),
                        inline_policy_json: Some(policy_json),
                        permission_boundary: None,
                        max_session_secs: 3600,
                        allow_console_admin: false,
                        enabled: true,
                    },
                )
                .unwrap();
            let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
                kind: PrincipalKind::RoleSession,
                arn: format!("arn:gamja:iam::acme:role/{role_name}"),
                namespace: "acme".into(),
                userid: role_name.into(),
                role_name: Some(role_name.into()),
                role_session_name: Some(role_name.into()),
                source_identity: None,
                issuer: Some("https://idp".into()),
                sub: Some(role_name.into()),
                aud: Vec::new(),
                tags: BTreeMap::new(),
                transitive_tag_keys: Vec::new(),
                claims: BTreeMap::new(),
                auth_method: AuthMethod::OidcCookie,
                expires_at: None,
                revocation_epoch: None,
                scim_active: true,
                access_key_id: None,
                service_account_id: None,
                peer_node_id: None,
            })
            .unwrap();
            UserHttpAuth {
                principal: role_name.into(),
                cookie: String::new(),
                csrf_token: String::new(),
                signing_access_key: None,
                signing_credential: None,
                authz_principal: Some(principal),
            }
        };

        let exact = make_caller(
            "repo-exact",
            "arn:gamja:registry:eu-west-1:acme:repository/team/app",
        );
        let trace = Arc::new(parking_lot::Mutex::new(AuthorizationTrace::default()));
        let res = AUTHORIZATION_TRACE
            .scope(trace.clone(), async {
                ops.create_repository(
                    &exact,
                    CreateRepositoryRequest {
                        repository: "team/app".into(),
                    },
                )
                .await
            })
            .await
            .unwrap();
        assert_eq!(res["configured"], false);
        assert_eq!(
            trace.lock().checks,
            vec![(
                "registry:Push".to_owned(),
                "arn:gamja:registry:eu-west-1:acme:repository/team/app".to_owned(),
                None,
            )]
        );

        for (role_name, resource) in [
            (
                "repo-other-region",
                "arn:gamja:registry:us-east-1:acme:repository/team/app",
            ),
            (
                "repo-other-ns",
                "arn:gamja:registry:eu-west-1:root:repository/team/app",
            ),
            ("repo-legacy", "arn:gamja:registry:::repository/team/app"),
            ("repo-legacy-wc", "arn:gamja:registry:::repository/*"),
            (
                "repo-no-ns",
                "arn:gamja:registry:eu-west-1::repository/team/app",
            ),
            (
                "repo-no-region",
                "arn:gamja:registry::acme:repository/team/app",
            ),
        ] {
            let caller = make_caller(role_name, resource);
            let err = ops
                .create_repository(
                    &caller,
                    CreateRepositoryRequest {
                        repository: "team/app".into(),
                    },
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, UserApiError::Forbidden("registry push denied")),
                "{role_name} must be denied, got {err:?}"
            );
        }

        let unscoped_ops = test_user_ops_with_authority(authority.clone()).with_registry(None, "");
        let wc = make_caller("repo-wc", "arn:gamja:registry:*:*:repository/*");
        assert!(matches!(
            unscoped_ops
                .create_repository(
                    &wc,
                    CreateRepositoryRequest {
                        repository: "team/app".into(),
                    },
                )
                .await
                .unwrap_err(),
            UserApiError::Forbidden("registry push denied")
        ));
    }
}
