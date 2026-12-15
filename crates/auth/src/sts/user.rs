//! Console-authenticated User Space STS credential issuance under `Authority`.

use super::{Issued, TemporaryCredentials, assume::build_assumed_role_arn};
use crate::{
    Authority,
    identity::{Identity, IdentityProvider},
    session::Principal,
};
use contracts::{
    authz::{Arn, PolicyKind, compile_policy, validate_sts_session_name},
    iam_actions::{
        dynamodb as ddb_actions, gamjavector as vec_actions, lambda, rds_data, s3 as s3_actions,
        secretsmanager,
    },
};
use model::{Error, Result};
use std::sync::{Arc, LazyLock};
use tokio::{sync::oneshot, task::JoinHandle};

const USER_STS_MIN_DURATION_SECS: u64 = 900;
const USER_STS_MAX_DURATION_SECS: u64 = 3_600;

static POLICY_ALL_JSON: LazyLock<String> = LazyLock::new(|| {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["{}","{}","{}"],"Resource":"*"}}]}}"#,
        s3_actions::ALL,
        ddb_actions::ALL,
        vec_actions::ALL
    )
});
static POLICY_S3_JSON: LazyLock<String> = LazyLock::new(|| {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"{}","Resource":"*"}}]}}"#,
        s3_actions::ALL
    )
});
static POLICY_DYNAMODB_JSON: LazyLock<String> = LazyLock::new(|| {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["{}","{}"],"Resource":"*"}}]}}"#,
        ddb_actions::ALL,
        vec_actions::ALL
    )
});
static POLICY_RDS_DATA_JSON: LazyLock<String> = LazyLock::new(|| {
    serde_json::json!({"Version":"2012-10-17","Statement":[{
        "Effect":"Allow","Action":[rds_data::ALL,secretsmanager::GET_SECRET_VALUE,secretsmanager::LIST_SECRETS],"Resource":"*"
    }]}).to_string()
});
static POLICY_FUNCTION_CONSOLE_JSON: LazyLock<String> = LazyLock::new(|| {
    serde_json::json!({"Version":"2012-10-17","Statement":[{
        "Effect":"Allow","Action":[
            lambda::LIST_FUNCTIONS, lambda::GET_FUNCTION,
            lambda::LIST_INVOCATIONS, lambda::GET_INVOCATION,
            lambda::CREATE_EVENT_SOURCE_MAPPING, lambda::GET_EVENT_SOURCE_MAPPING,
            lambda::UPDATE_EVENT_SOURCE_MAPPING, lambda::DELETE_EVENT_SOURCE_MAPPING,
            lambda::LIST_EVENT_SOURCE_MAPPINGS,
            lambda::LIST_DEAD_LETTERS, lambda::REDRIVE_DEAD_LETTERS
        ],"Resource":"*"
    }]})
    .to_string()
});
const POLICY_DENY_ALL_JSON: &str =
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#;

/// Service permission scope for User Space temporary STS credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserStsScope {
    All,
    S3,
    DynamoDb,
    /// Internal Console RDB requests only. Never accepted by the public parser.
    RdsData,
    /// Internal, role-bound Console requests only.
    FunctionConsole,
    /// Internal role intersection for named-cluster Console sessions.
    KvConsole,
}

impl UserStsScope {
    /// Parse `"all"`, `"s3"`, or `"dynamodb"` (trimmed, ASCII case-insensitive).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "s3" => Ok(Self::S3),
            "dynamodb" => Ok(Self::DynamoDb),
            _ => Err(Error::InvalidArgument(
                "STS scope must be all, s3, or dynamodb".into(),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::S3 => "s3",
            Self::DynamoDb => "dynamodb",
            Self::RdsData => "rds-data",
            Self::FunctionConsole => "function-console",
            Self::KvConsole => "kv-console",
        }
    }

    pub(crate) fn role_arn(self) -> String {
        Arn::iam_role("root", &format!("gamja-user-{}", self.as_str())).to_gamja_arn()
    }

    /// Multi-service IAM policy JSON (`PolicyScope::MultiService`) enforcing this scope.
    pub fn policy_json(self) -> &'static str {
        match self {
            Self::All => POLICY_ALL_JSON.as_str(),
            Self::S3 => POLICY_S3_JSON.as_str(),
            Self::FunctionConsole => POLICY_FUNCTION_CONSOLE_JSON.as_str(),
            Self::KvConsole => {
                static POLICY: LazyLock<String> = LazyLock::new(|| {
                    serde_json::json!({
                        "Version":"2012-10-17","Statement":[{"Effect":"Allow",
                        "Action":contracts::iam_actions::kvstore::CONNECT,"Resource":"*"}]
                    })
                    .to_string()
                });
                POLICY.as_str()
            }
            Self::RdsData => POLICY_RDS_DATA_JSON.as_str(),
            Self::DynamoDb => POLICY_DYNAMODB_JSON.as_str(),
        }
    }
}

/// Request parameters for issuing scoped User Space STS credentials via `Authority`.
#[derive(Clone, Copy, Debug)]
pub struct IssueUserStsRequest<'a> {
    pub cookie: &'a str,
    pub csrf: &'a str,
    pub duration_seconds: u64,
    pub scope: UserStsScope,
    pub role_session_name: Option<&'a str>,
}

/// Temporary User Space STS credentials issued and persisted by `Authority`.
pub struct UserStsCredentials {
    pub credentials: TemporaryCredentials,
    pub scope: String,
    pub arn: String,
}

/// A single gateway call. Dropping the sender wakes the same cleanup task
/// whether the caller awaits completion or cancels the request.
pub struct FunctionStsLease {
    credentials: Arc<TemporaryCredentials>,
    release: oneshot::Sender<()>,
    cleanup: JoinHandle<Result<()>>,
}

impl FunctionStsLease {
    pub fn credentials(&self) -> &TemporaryCredentials {
        &self.credentials
    }

    pub async fn finish(self) -> Result<()> {
        drop(self.release);
        self.cleanup.await.map_err(|_| lease_failure())?
    }
}

fn lease_failure() -> Error {
    Error::OutcomeUnknown("Console STS lease task stopped".into())
}

impl Authority {
    /// Admission bounds the number of tasks, including detached cleanup. The
    /// task owns issuance too, so cancellation during persistence cannot lose
    /// the access key before the release path receives it.
    pub async fn lease_function_sts(
        self: &Arc<Self>,
        cookie: &str,
        csrf: &str,
        scope: UserStsScope,
    ) -> Result<FunctionStsLease> {
        if !matches!(scope, UserStsScope::FunctionConsole | UserStsScope::S3) {
            return Err(Error::InvalidArgument("invalid Function STS scope".into()));
        }
        self.lease_console_sts(cookie, csrf, scope).await
    }

    pub async fn lease_kv_sts(
        self: &Arc<Self>,
        cookie: &str,
        csrf: &str,
    ) -> Result<FunctionStsLease> {
        self.lease_console_sts(cookie, csrf, UserStsScope::KvConsole)
            .await
    }

    async fn lease_console_sts(
        self: &Arc<Self>,
        cookie: &str,
        csrf: &str,
        scope: UserStsScope,
    ) -> Result<FunctionStsLease> {
        let permit = self.enter()?;
        let authority = self.clone();
        let (cookie, csrf) = (cookie.to_owned(), csrf.to_owned());
        let (ready, credentials) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let cleanup = tokio::spawn(async move {
            let _permit = permit;
            let issued = authority
                .issue_user_sts_inner(
                    IssueUserStsRequest {
                        cookie: &cookie,
                        csrf: &csrf,
                        duration_seconds: USER_STS_MIN_DURATION_SECS,
                        scope,
                        role_session_name: None,
                    },
                    true,
                )
                .await?;
            let credential = Arc::new(issued.credentials);
            if ready.send(credential.clone()).is_ok() {
                let _ = released.await;
            }
            authority
                .revoke_owned_sts_credential(&credential.access_key_id, |row| {
                    row.principal_id.as_deref() == Some(credential.principal.as_str())
                        && row.expires == credential.expiration
                        && row.session_policy_json.as_deref() == Some(scope.policy_json())
                        && row.inline_policy_json.is_none()
                })
                .await
        });
        match credentials.await {
            Ok(credentials) => Ok(FunctionStsLease {
                credentials,
                release,
                cleanup,
            }),
            Err(_) => {
                cleanup.await.map_err(|_| lease_failure())??;
                Err(lease_failure())
            }
        }
    }

    /// Issue AWS-standard `ASIA...` temporary STS credentials for an authenticated Console user.
    ///
    /// Persists a standard `Issued` record (`auth/v1/credential/<access_key>`) with a
    /// `PolicyScope::MultiService` scoped policy (public or internal scopes) and canonical
    /// `sts-secret` / `sts-token` derivation so credentials validate in `signing_session()`,
    /// respect `revoke()` and live `QuarantineSet`, and enforce RBAC/mapping intersection.
    pub async fn issue_user_sts(&self, req: IssueUserStsRequest<'_>) -> Result<UserStsCredentials> {
        let _permit = self.enter()?;
        self.issue_user_sts_inner(
            req,
            matches!(
                req.scope,
                UserStsScope::RdsData | UserStsScope::FunctionConsole | UserStsScope::KvConsole
            ),
        )
        .await
    }

    /// Use the existing S3 scope for Console bucket notifications, with the same
    /// mandatory role intersection as the Function session.
    pub async fn issue_function_notifications_sts(
        &self,
        cookie: &str,
        csrf: &str,
    ) -> Result<UserStsCredentials> {
        let _permit = self.enter()?;
        self.issue_user_sts_inner(
            IssueUserStsRequest {
                cookie,
                csrf,
                duration_seconds: USER_STS_MIN_DURATION_SECS,
                scope: UserStsScope::S3,
                role_session_name: None,
            },
            true,
        )
        .await
    }

    async fn issue_user_sts_inner(
        &self,
        req: IssueUserStsRequest<'_>,
        require_role: bool,
    ) -> Result<UserStsCredentials> {
        let max_ttl = self
            .config
            .limits
            .credential_max_ttl
            .as_secs()
            .min(USER_STS_MAX_DURATION_SECS);
        if !(USER_STS_MIN_DURATION_SECS..=USER_STS_MAX_DURATION_SECS)
            .contains(&req.duration_seconds)
            || req.duration_seconds > max_ttl
            || (req.scope == UserStsScope::FunctionConsole
                && req.duration_seconds != USER_STS_MIN_DURATION_SECS)
        {
            return Err(Error::InvalidArgument(
                "invalid STS duration or role session name".into(),
            ));
        }

        let ctx = self
            .resolve_checked_session_context(req.cookie, Some(req.csrf))
            .await?;
        let principal = ctx.session.principal;
        let session_expires = ctx.session.expires;
        let access = ctx.access;
        let identity_opt = ctx.identity;
        self.check_write_allowed(
            &access.principal,
            identity_opt.as_ref().map(|id| id.subject.as_str()),
        )?;

        let session_name = resolve_user_session_name(req.role_session_name, &access.principal)?;
        let scope_policy_json = req.scope.policy_json();
        compile_policy(scope_policy_json, PolicyKind::Session)?;

        let identity = identity_opt.unwrap_or_else(|| Identity {
            provider: IdentityProvider::Local,
            issuer: "local".to_owned(),
            subject: access.principal.clone(),
            ..Identity::default()
        });
        identity.validate()?;

        let (role_arn, inline_policy_json, session_policy_json) = match &principal {
            Principal::External { role_arn, .. }
                if contracts::authz::canonical_role_key(role_arn).is_ok() =>
            {
                let canonical_role_arn = access.role.clone().ok_or(Error::Unauthorized)?;
                (canonical_role_arn, None, Some(scope_policy_json.to_owned()))
            }
            // Internal Console scopes can only narrow an existing role. Never mint an inline grant.
            _ if require_role => return Err(Error::Unauthorized),
            Principal::External { role_arn, .. } if role_arn == "oidc:registry" => (
                req.scope.role_arn(),
                Some(POLICY_DENY_ALL_JSON.to_owned()),
                Some(scope_policy_json.to_owned()),
            ),
            _ => (
                req.scope.role_arn(),
                Some(scope_policy_json.to_owned()),
                None,
            ),
        };

        let now = crate::now()?;
        let expires = now
            .checked_add(req.duration_seconds)
            .ok_or(Error::InvalidArgument("STS expiration overflow".into()))?
            .min(session_expires);
        if expires <= now {
            return Err(Error::Unauthorized);
        }

        let credentials = self
            .persist_issued_credentials(Issued {
                operator_revision: None,
                identity,
                role_arn: role_arn.clone(),
                wire_role: None,
                principal_id: None,
                session_name: session_name.clone(),
                expires,
                revoked: false,
                inline_policy_json,
                session_policy_json,
                chain_depth: 0,
                revocation_epoch: None,
                user_revocation_gen: None,
                email_verified: None,
            })
            .await?;

        let arn = build_assumed_role_arn(&role_arn, &session_name)?;
        Ok(UserStsCredentials {
            credentials,
            scope: req.scope.as_str().to_owned(),
            arn,
        })
    }
}

fn resolve_user_session_name(requested: Option<&str>, principal: &str) -> Result<String> {
    match requested.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => {
            validate_sts_session_name(name)?;
            Ok(name.to_owned())
        }
        None => {
            let derived: String = principal
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || "_+=,.@-".contains(*c))
                .take(64)
                .collect();
            let candidate = if derived.len() >= 2 {
                derived
            } else {
                "user".to_owned()
            };
            validate_sts_session_name(&candidate)?;
            Ok(candidate)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config,
        authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
        session::Principal,
        sigv4::SigV4Request,
        test_support::{MockOidcIdp, loopback_cfg, mem_tables, signed_sts_headers},
    };
    use contracts::security_shield::QuarantinedPrincipal;

    #[tokio::test]
    async fn user_sts_validates_enforces_scopes_role_quarantine_and_revoke() -> Result<()> {
        let idp = MockOidcIdp::start().await;
        let mut cfg = loopback_cfg();
        cfg.providers.oidc = Some(idp.oidc_config());
        cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        let auth = Authority::new(mem_tables(), cfg).await?;

        let actor = ActorAuthority::root();
        auth.authz_store().upsert_namespace(
            &actor,
            UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
        let secret = "arn:aws:secretsmanager:us-east-1:0:secret:test";
        let role_pol = serde_json::json!({
            "Version":"2012-10-17",
            "Statement":[
                {"Effect":"Allow","Action":[vec_actions::ALL,secretsmanager::DELETE_SECRET,secretsmanager::LIST_SECRETS],"Resource":"*"},
                {"Effect":"Allow","Action":secretsmanager::GET_SECRET_VALUE,"Resource":secret},
                {"Effect":"Allow","Action":s3_actions::ALL,"Resource":"arn:aws:s3:::team-a/*"},
                {"Effect":"Allow","Action":ddb_actions::ALL,"Resource":"arn:aws:dynamodb:*:*:table/team_a_*"}
            ]
        });
        auth.authz_store().upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "root".into(),
                name: "dev".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(role_pol.to_string()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;

        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let user_id = Identity {
            provider: IdentityProvider::Oidc,
            issuer: idp.issuer.clone(),
            subject: "alice".into(),
            groups: vec!["devs".into()],
            ..Identity::default()
        };
        let user_sess = auth
            .create_session(Principal::External {
                identity: Box::new(user_id),
                role_arn: "arn:gamja:iam::root:role/dev".into(),
            })
            .await?;

        assert!(UserStsScope::parse(UserStsScope::RdsData.as_str()).is_err());
        let registry = auth
            .create_session(Principal::External {
                identity: Box::new(Identity {
                    provider: IdentityProvider::Oidc,
                    issuer: idp.issuer.clone(),
                    subject: "registry".into(),
                    ..Identity::default()
                }),
                role_arn: "oidc:registry".into(),
            })
            .await;
        assert!(registry.is_err());
        assert!(matches!(
            auth.issue_user_sts(IssueUserStsRequest {
                cookie: &admin.cookie,
                csrf: &admin.csrf_token,
                duration_seconds: 900,
                scope: UserStsScope::RdsData,
                role_session_name: None
            })
            .await,
            Err(Error::Unauthorized)
        ));
        assert!(
            auth.records
                .list(super::super::CREDENTIAL_PREFIX, None, 1)?
                .keys
                .is_empty()
        );
        let kv = UserStsScope::KvConsole;
        assert!(UserStsScope::parse(kv.as_str()).is_err());
        for public in ["all", "s3", "dynamodb"] {
            assert!(
                !UserStsScope::parse(public)?
                    .policy_json()
                    .contains("kvstore")
            );
        }
        let request = IssueUserStsRequest {
            cookie: &user_sess.cookie,
            csrf: &user_sess.csrf_token,
            duration_seconds: 900,
            scope: kv,
            role_session_name: None,
        };
        assert!(
            auth.issue_user_sts(IssueUserStsRequest {
                csrf: "wrong",
                ..request
            })
            .await
            .is_err()
        );
        assert!(matches!(
            auth.issue_user_sts(IssueUserStsRequest {
                cookie: &admin.cookie,
                csrf: &admin.csrf_token,
                ..request
            })
            .await,
            Err(Error::Unauthorized)
        ));
        let issued = auth.issue_user_sts(request).await?;
        let session = auth
            .signing_session(&issued.credentials.access_key_id)
            .await?
            .expect("role");
        assert!(session.inline_policy_json().is_none());
        assert_eq!(session.session_policy_json(), Some(kv.policy_json()));
        assert!(!session.allows(
            contracts::iam_actions::kvstore::CONNECT,
            "arn:gamja:kvstore:us-east-1:root:cluster:private"
        )?);
        assert!(!session.allows(secretsmanager::GET_SECRET_VALUE, secret)?);
        let rds = auth
            .issue_user_sts(IssueUserStsRequest {
                cookie: &user_sess.cookie,
                csrf: &user_sess.csrf_token,
                duration_seconds: 900,
                scope: UserStsScope::RdsData,
                role_session_name: None,
            })
            .await?;
        let signing = auth
            .signing_session(&rds.credentials.access_key_id)
            .await?
            .expect("role session");
        assert!(signing.allows(secretsmanager::GET_SECRET_VALUE, secret)?);
        assert!(signing.allows(secretsmanager::LIST_SECRETS, secret)?);
        for (action, resource) in [
            (s3_actions::GET_OBJECT, "arn:aws:s3:::team-a/data.txt"),
            (
                ddb_actions::GET_ITEM,
                "arn:aws:dynamodb:us-east-1:0:table/team_a_orders",
            ),
            (
                vec_actions::QUERY,
                "arn:aws:gamjavector:us-east-1:0:index/test",
            ),
            (secretsmanager::DELETE_SECRET, secret),
            (
                secretsmanager::GET_SECRET_VALUE,
                "arn:aws:secretsmanager:us-east-1:0:secret:other",
            ),
            (
                rds_data::EXECUTE_STATEMENT,
                "arn:aws:rds:us-east-1:0:cluster:default",
            ),
        ] {
            assert!(!signing.allows(action, resource)?, "{action}");
        }

        // S3-scoped user STS validates in signing_session(), authorizes S3 in team-a,
        // rejects other buckets and rejects DynamoDB.
        let s3_creds = auth
            .issue_user_sts(IssueUserStsRequest {
                cookie: &user_sess.cookie,
                csrf: &user_sess.csrf_token,
                duration_seconds: 1800,
                scope: UserStsScope::S3,
                role_session_name: Some("ci-s3"),
            })
            .await?;
        assert!(s3_creds.credentials.access_key_id.starts_with("ASIA"));
        assert_eq!(s3_creds.arn, "arn:gamja:sts::root:assumed-role/dev/ci-s3");
        let s3_signing = auth
            .signing_session(&s3_creds.credentials.access_key_id)
            .await?
            .expect("S3 user STS must resolve in signing_session");
        assert_eq!(
            s3_signing.credential.secret_key,
            s3_creds.credentials.secret_access_key
        );
        assert_eq!(
            s3_signing.credential.session_token.as_deref(),
            Some(s3_creds.credentials.session_token.as_str())
        );
        assert!(s3_signing.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::team-a/data.txt")?);
        assert!(!s3_signing.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::team-b/data.txt")?);
        assert!(!s3_signing.allows(
            ddb_actions::GET_ITEM,
            "arn:aws:dynamodb:us-east-1:0:table/team_a_orders"
        )?);
        assert!(
            auth.authorize(
                &s3_creds.credentials.access_key_id,
                Some(&s3_creds.credentials.session_token),
                s3_actions::GET_OBJECT,
                "arn:aws:s3:::team-a/data.txt",
            )
            .await?
        );
        assert!(
            !auth
                .authorize(
                    &s3_creds.credentials.access_key_id,
                    Some(&s3_creds.credentials.session_token),
                    ddb_actions::GET_ITEM,
                    "arn:aws:dynamodb:us-east-1:0:table/team_a_orders",
                )
                .await?
        );

        // SigV4 GetCallerIdentity succeeds with the canonical sts-secret / sts-token.
        let body = b"Action=GetCallerIdentity&Version=2011-06-15";
        let headers = signed_sts_headers(
            &s3_creds.credentials.access_key_id,
            s3_creds.credentials.secret_access_key.expose_secret(),
            Some(&s3_creds.credentials.session_token),
            body,
        );
        let caller = auth
            .get_caller_identity_sigv4(SigV4Request {
                method: "POST",
                path: "/sts",
                query: "",
                headers: &headers,
                body,
            })
            .await?;
        assert_eq!(caller.arn, s3_creds.arn);

        // DynamoDB-scoped user STS allows team_a_* tables and blocks S3 and team_b_* tables.
        let ddb_creds = auth
            .issue_user_sts(IssueUserStsRequest {
                cookie: &user_sess.cookie,
                csrf: &user_sess.csrf_token,
                duration_seconds: 900,
                scope: UserStsScope::DynamoDb,
                role_session_name: None,
            })
            .await?;
        let ddb_signing = auth
            .signing_session(&ddb_creds.credentials.access_key_id)
            .await?
            .expect("DynamoDB user STS must resolve in signing_session");
        assert!(ddb_signing.allows(
            ddb_actions::PUT_ITEM,
            "arn:aws:dynamodb:us-east-1:0:table/team_a_orders"
        )?);
        assert!(!ddb_signing.allows(
            ddb_actions::PUT_ITEM,
            "arn:aws:dynamodb:us-east-1:0:table/team_b_orders"
        )?);
        assert!(!ddb_signing.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::team-a/data.txt")?);

        // QuarantineSet immediately blocks write actions on cached session AND blocks new issuance.
        auth.quarantine_principal(QuarantinedPrincipal {
            target: contracts::security_shield::QuarantineTarget {
                principal_id: "alice".into(),
                reason: "burst".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-user-sts".into(),
            quarantined_at_ms: 1_000,
            quarantined_by: "admin".into(),
        })?;
        let quarantined_session = auth
            .signing_session(&s3_creds.credentials.access_key_id)
            .await?
            .expect("quarantined session still resolves for check");
        assert!(quarantined_session.is_quarantined());
        assert!(
            !quarantined_session.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::team-a/data.txt")?
        );
        assert!(
            auth.issue_user_sts(IssueUserStsRequest {
                cookie: &user_sess.cookie,
                csrf: &user_sess.csrf_token,
                duration_seconds: 900,
                scope: UserStsScope::All,
                role_session_name: None,
            })
            .await
            .is_err()
        );
        auth.unquarantine_principal("alice");

        // Revoke permanently invalidates the credential and evicts STS cache.
        auth.revoke(
            &admin.cookie,
            &admin.csrf_token,
            &s3_creds.credentials.access_key_id,
        )
        .await?;
        assert!(
            auth.signing_session(&s3_creds.credentials.access_key_id)
                .await?
                .is_none()
        );
        assert!(
            !auth
                .authorize(
                    &s3_creds.credentials.access_key_id,
                    Some(&s3_creds.credentials.session_token),
                    s3_actions::GET_OBJECT,
                    "arn:aws:s3:::team-a/data.txt",
                )
                .await?
        );

        // LocalAdmin `all` scope allows both S3 and DynamoDB, and respects non-escalation (no sts:AssumeRole).
        let admin_creds = auth
            .issue_user_sts(IssueUserStsRequest {
                cookie: &admin.cookie,
                csrf: &admin.csrf_token,
                duration_seconds: 900,
                scope: UserStsScope::All,
                role_session_name: Some("admin-cli"),
            })
            .await?;
        let admin_signing = auth
            .signing_session(&admin_creds.credentials.access_key_id)
            .await?
            .expect("admin user STS must resolve");
        assert!(admin_signing.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::any/obj")?);
        assert!(admin_signing.allows(
            ddb_actions::PUT_ITEM,
            "arn:aws:dynamodb:us-east-1:0:table/any_tbl"
        )?);
        assert!(!admin_signing.allows(
            contracts::iam_actions::sts::ASSUME_ROLE,
            "arn:aws:iam::123456789012:role/any"
        )?);

        Ok(())
    }

    #[tokio::test]
    async fn function_console_only_narrows_canonical_roles() -> Result<()> {
        let mut cfg = Config::new("https://auth.example.test")?;
        cfg.providers.oidc = Some(crate::OidcConfig::new(
            "https://idp.example.test",
            "console",
        ));
        cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        let auth = Authority::new(mem_tables(), cfg).await?;
        let actor = ActorAuthority::root();
        auth.authz_store().upsert_namespace(
            &actor,
            UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
        let scope = UserStsScope::FunctionConsole;
        assert!(UserStsScope::parse(scope.as_str()).is_err());
        let local = auth.create_session(Principal::LocalAdmin).await?;
        assert!(matches!(
            auth.issue_user_sts(IssueUserStsRequest {
                cookie: &local.cookie,
                csrf: &local.csrf_token,
                duration_seconds: 900,
                scope,
                role_session_name: None
            })
            .await,
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            auth.issue_function_notifications_sts(&local.cookie, &local.csrf_token)
                .await,
            Err(Error::Unauthorized)
        ));
        for (name, action) in [("full", "*"), ("limited", lambda::LIST_FUNCTIONS)] {
            let role = format!("arn:gamja:iam::root:role/{name}");
            auth.authz_store().upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "root".into(),
                name: name.into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":action,"Resource":"*"}]}).to_string()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;

            let bob = auth
                .create_session(Principal::External {
                    identity: Box::new(Identity {
                        provider: IdentityProvider::Oidc,
                        issuer: "https://idp.example.test".into(),
                        subject: name.into(),
                        ..Identity::default()
                    }),
                    role_arn: role,
                })
                .await?;
            let req = IssueUserStsRequest {
                cookie: &bob.cookie,
                csrf: &bob.csrf_token,
                duration_seconds: 900,
                scope,
                role_session_name: None,
            };
            assert!(
                auth.issue_user_sts(IssueUserStsRequest {
                    duration_seconds: 901,
                    ..req
                })
                .await
                .is_err()
            );
            let issued = auth.issue_user_sts(req).await?;
            let session = auth
                .signing_session(&issued.credentials.access_key_id)
                .await?
                .unwrap();
            let resource = "arn:gamja:lambda:us-east-1:root:function:test";
            assert!(session.inline_policy_json().is_none());
            assert_eq!(session.session_policy_json(), Some(scope.policy_json()));
            let notifications = auth
                .issue_function_notifications_sts(&bob.cookie, &bob.csrf_token)
                .await?;
            let s3 = auth
                .signing_session(&notifications.credentials.access_key_id)
                .await?
                .unwrap();
            assert_eq!(
                s3.allows(s3_actions::GET_BUCKET_NOTIFICATION, "arn:aws:s3:::test")?,
                name == "full"
            );
            assert!(!s3.allows(lambda::LIST_FUNCTIONS, "*")?);
            assert!(session.allows(lambda::LIST_FUNCTIONS, "*")?);
            for allowed in [
                lambda::GET_FUNCTION,
                lambda::LIST_INVOCATIONS,
                lambda::GET_INVOCATION,
                lambda::CREATE_EVENT_SOURCE_MAPPING,
                lambda::GET_EVENT_SOURCE_MAPPING,
                lambda::UPDATE_EVENT_SOURCE_MAPPING,
                lambda::DELETE_EVENT_SOURCE_MAPPING,
                lambda::LIST_EVENT_SOURCE_MAPPINGS,
                lambda::LIST_DEAD_LETTERS,
                lambda::REDRIVE_DEAD_LETTERS,
            ] {
                assert_eq!(
                    session.allows(allowed, resource)?,
                    name == "full",
                    "{allowed}"
                );
            }
            for denied in [
                lambda::INVOKE_FUNCTION,
                lambda::UPDATE_FUNCTION_CODE,
                contracts::iam_actions::iam::PASS_ROLE,
                s3_actions::GET_OBJECT,
                ddb_actions::GET_ITEM,
            ] {
                assert!(!session.allows(denied, resource)?, "{denied}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn user_sts_intersects_role_policy_when_scoped() -> Result<()> {
        let mut cfg = Config::new("https://auth.example.test")?;
        cfg.providers.oidc = Some(crate::OidcConfig::new(
            "https://idp.example.test",
            "console",
        ));
        let auth = Authority::new(mem_tables(), cfg).await?;
        let actor = ActorAuthority::root();
        auth.authz_store().upsert_namespace(
            &actor,
            UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
        let role = "arn:gamja:iam::root:role/s3-reader";
        auth.authz_store().upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "root".into(),
                name: "s3-reader".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::docs/*"}]}"#.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;

        let bob = auth
            .create_session(Principal::External {
                identity: Box::new(Identity {
                    provider: IdentityProvider::Oidc,
                    issuer: "https://idp.example.test".into(),
                    subject: "bob".into(),
                    ..Identity::default()
                }),
                role_arn: role.into(),
            })
            .await?;

        let creds = auth
            .issue_user_sts(IssueUserStsRequest {
                cookie: &bob.cookie,
                csrf: &bob.csrf_token,
                duration_seconds: 900,
                scope: UserStsScope::All,
                role_session_name: Some("bob-cli"),
            })
            .await?;
        let session = auth
            .signing_session(&creds.credentials.access_key_id)
            .await?
            .expect("mapped user STS must resolve");
        assert!(session.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::docs/readme.md")?);
        assert!(!session.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::docs/readme.md")?);
        assert!(!session.allows(
            ddb_actions::GET_ITEM,
            "arn:aws:dynamodb:us-east-1:0:table/orders"
        )?);
        Ok(())
    }
}
