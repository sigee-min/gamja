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
        self.lease_console_sts(
            cookie,
            csrf,
            scope.policy_json().into(),
            USER_STS_MIN_DURATION_SECS,
        )
        .await
    }

    pub async fn lease_kv_sts(
        self: &Arc<Self>,
        cookie: &str,
        csrf: &str,
    ) -> Result<FunctionStsLease> {
        self.lease_console_sts(
            cookie,
            csrf,
            UserStsScope::KvConsole.policy_json().into(),
            USER_STS_MIN_DURATION_SECS,
        )
        .await
    }

    /// A private search lease has no public STS scope. Its session policy
    /// intersects the caller's role with the selected schema resources.
    pub async fn lease_hybrid_search(
        self: &Arc<Self>,
        cookie: &str,
        csrf: &str,
        region: &str,
        schema: &contracts::table::TableSchema,
        embed_index: Option<&str>,
    ) -> Result<FunctionStsLease> {
        let ns = schema.user_namespace().ok_or(Error::Unauthorized)?;
        contracts::authz::validate_namespace(ns)?;
        contracts::table::TableName::parse(&schema.name)?;
        if region.is_empty()
            || !region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::Unauthorized);
        }
        let mut statements = vec![
            serde_json::json!({"Effect":"Allow","Action":vec_actions::HYBRID_SEARCH,
            "Resource":Arn::table(region,ns,&schema.name).to_gamja_arn()}),
        ];
        if let Some(index) = embed_index {
            let binding = schema
                .vector_indexes
                .iter()
                .find(|v| v.name == index)
                .and_then(|v| v.embedding.as_ref())
                .ok_or(Error::Unauthorized)?;
            binding.validate()?;
            statements.push(
                serde_json::json!({"Effect":"Allow","Action":contracts::iam_actions::rag::INVOKE,
                "Resource":Arn::rag_provider(region,ns,&binding.provider_id).to_gamja_arn()}),
            );
        }
        let policy = serde_json::json!({"Version":"2012-10-17","Statement":statements}).to_string();
        self.lease_console_sts(cookie, csrf, policy, 30).await
    }

    async fn lease_console_sts(
        self: &Arc<Self>,
        cookie: &str,
        csrf: &str,
        policy: String,
        duration: u64,
    ) -> Result<FunctionStsLease> {
        let permit = self.enter()?;
        let authority = self.clone();
        let (cookie, csrf) = (cookie.to_owned(), csrf.to_owned());
        let (ready, credentials) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let cleanup = tokio::spawn(async move {
            let _permit = permit;
            let (issued, _) = authority
                .issue_user_sts_inner(&cookie, &csrf, duration, None, &policy, None)
                .await?;
            let credential = Arc::new(issued);
            if ready.send(credential.clone()).is_ok() {
                let _ = released.await;
            }
            authority
                .revoke_owned_sts_credential(&credential.access_key_id, |row| {
                    row.principal_id == credential.principal
                        && row.expires == credential.expiration
                        && row.session_policy_json.as_deref() == Some(policy.as_str())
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

        let public_scope = match req.scope {
            UserStsScope::RdsData | UserStsScope::FunctionConsole | UserStsScope::KvConsole => None,
            scope => Some(scope),
        };
        let (credentials, arn) = self
            .issue_user_sts_inner(
                req.cookie,
                req.csrf,
                req.duration_seconds,
                req.role_session_name,
                req.scope.policy_json(),
                public_scope,
            )
            .await?;
        Ok(UserStsCredentials {
            credentials,
            scope: req.scope.as_str().to_owned(),
            arn,
        })
    }

    async fn issue_user_sts_inner(
        &self,
        cookie: &str,
        csrf: &str,
        duration: u64,
        role_session_name: Option<&str>,
        scope_policy_json: &str,
        public_scope: Option<UserStsScope>,
    ) -> Result<(TemporaryCredentials, String)> {
        if duration > self.config.limits.credential_max_ttl.as_secs() {
            return Err(Error::Unauthorized);
        }
        let ctx = self
            .resolve_checked_session_context(cookie, Some(csrf))
            .await?;
        let principal = ctx.session.principal;
        let session_expires = ctx.session.expires;
        let access = ctx.access;
        let identity_opt = ctx.identity;
        self.check_write_allowed(
            &access.principal,
            identity_opt.as_ref().map(|id| id.subject.as_str()),
        )?;

        let session_name = resolve_user_session_name(role_session_name, &access.principal)?;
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
            Principal::External { role_arn, .. } if role_arn == "oidc:registry" => (
                public_scope.ok_or(Error::Unauthorized)?.role_arn(),
                Some(POLICY_DENY_ALL_JSON.to_owned()),
                Some(scope_policy_json.to_owned()),
            ),
            _ => (
                public_scope.ok_or(Error::Unauthorized)?.role_arn(),
                Some(scope_policy_json.to_owned()),
                None,
            ),
        };

        let now = crate::now()?;
        let expires = now
            .checked_add(duration)
            .ok_or(Error::InvalidArgument("STS expiration overflow".into()))?
            .min(session_expires);
        if expires <= now {
            return Err(Error::Unauthorized);
        }

        let credentials = self
            .persist_issued_credentials(Issued {
                inline_policy_json,
                session_policy_json,
                ..Issued::new(identity, &role_arn, &session_name, expires)?
            })
            .await?;

        let arn = build_assumed_role_arn(&role_arn, &session_name)?;
        Ok((credentials, arn))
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
