//! Unified KVStore `AUTH` verifier backed by `auth::Authority` (Presigned SigV4 + OIDC JWT)
//! and `auth::Authorizer` (`kvstore:Connect` on `arn:gamja:kvstore:<region>:<ns>:cluster:<id>`).

use auth::{
    authz::{Authorizer, AuthzRequest},
    http::role_session::RoleLookup,
    sigv4::{EMPTY_BODY_SHA256, SigV4PresignedRequest, UNSIGNED_PAYLOAD},
    sts::assume::SigV4SessionError,
};
use contracts::{
    authz::{Arn, Principal},
    branch::BranchOwner,
    iam_actions::kvstore as kvstore_actions,
    table::kv_branch::{Binding, KvBranchPort, Read, Selector},
};
use gateway_kit::security::SecuritySyncTracker;
use http::{HeaderMap, HeaderValue, header::HOST};
use model::time::{now_ms, now_secs};
use std::{net::IpAddr, sync::Arc};

/// Maximum validity window for ElastiCache/KVStore presigned IAM auth tokens (15 minutes).
pub const MAX_KVSTORE_IAM_EXPIRES_SECS: u64 = 900;

/// Accepted SigV4 service scopes for presigned KVStore `Action=connect` tokens.
pub const KVSTORE_IAM_ALLOWED_SERVICES: &[&str] = &["elasticache", "kvstore"];

const KVSTORE_IAM_PAYLOAD_HASHES: &[&str] = &[EMPTY_BODY_SHA256, UNSIGNED_PAYLOAD];
const MAX_AUTH_TOKEN_BYTES: usize = 16 * 1024;
const MAX_USERNAME_BYTES: usize = 128;

/// Verified KVStore caller identity bound immutably to a connection's `Keyspace`.
#[derive(Clone)]
pub struct KvAuthIdentity {
    pub principal: String,
    pub cluster: String,
    pub namespace: String,
    pub username: String,
    pub(crate) access: Option<BranchAccess>,
}

#[derive(Clone)]
pub(crate) struct BranchAccess {
    pub binding: Binding,
    principal: Principal,
    policies: (Option<String>, Option<String>),
    key: Option<String>,
    pub port: Arc<dyn KvBranchPort>,
}

/// Parsed presigned SigV4 `Action=connect` token envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedKvAuthToken {
    pub host_header: String,
    pub user: String,
    pub query: String,
}

/// Parameters for constructing a [`KvAuthVerifier`].
pub struct KvAuthVerifierConfig {
    pub region: String,
    pub store: Arc<kvstore::KvstoreControlStore>,
    pub role_claim: String,
    pub max_clock_skew_secs: u64,
    pub allow_loopback_plaintext_auth: bool,
}

/// Fail-closed KVStore authentication and IAM authorization verifier.
pub struct KvAuthVerifier {
    region: String,
    store: Arc<kvstore::KvstoreControlStore>,
    max_clock_skew_secs: u64,
    allow_loopback_plaintext_auth: bool,
    authority: Arc<auth::Authority>,
    roles: RoleLookup,
    branches: Option<Arc<dyn KvBranchPort>>,
    sync_tracker: Arc<SecuritySyncTracker>,
}

impl KvAuthVerifier {
    pub fn new(
        cfg: KvAuthVerifierConfig,
        authority: Arc<auth::Authority>,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> Self {
        let roles = RoleLookup::new(Arc::clone(&authority), cfg.role_claim);
        Self {
            region: cfg.region,
            store: cfg.store,
            max_clock_skew_secs: cfg.max_clock_skew_secs,
            allow_loopback_plaintext_auth: cfg.allow_loopback_plaintext_auth,
            authority,
            roles,
            branches: None,
            sync_tracker,
        }
    }

    pub(crate) fn with_branches(mut self, port: Arc<dyn KvBranchPort>) -> Self {
        self.branches = Some(port);
        self
    }

    pub(crate) async fn recheck(
        &self,
        access: &BranchAccess,
        ip: Option<IpAddr>,
        tls: bool,
    ) -> Result<(), String> {
        let s = &access.binding.selector;
        if let Some(key) = &access.key {
            let current = self
                .authority
                .signing_session(key)
                .await
                .map_err(|_| "NOPERM signing session unavailable")?
                .ok_or("NOPERM signing session revoked")?;
            if current.authz_principal() != Some(&access.principal)
                || current.inline_policy_json() != access.policies.0.as_deref()
                || current.session_policy_json() != access.policies.1.as_deref()
            {
                return Err("NOPERM signing session changed".into());
            }
        }
        if self.sync_tracker.is_stale_configured(now_ms())
            || access
                .key
                .as_deref()
                .is_some_and(|key| self.authority.is_quarantined(key))
            || access
                .principal
                .expires_at()
                .is_some_and(|e| e <= now_secs())
            || self
                .authority
                .check_write_allowed(access.principal.arn(), access.principal.sub())
                .is_err()
        {
            return Err("NOPERM branch access revoked".into());
        }
        authorize_access(
            self.authority.authorizer().clone(),
            access.principal.clone(),
            resources(&s.region, &s.namespace, &s.cluster, Some(&s.stack)),
            access.policies.clone(),
            ip,
            tls,
        )
        .await?;
        let access = access.clone();
        tokio::task::spawn_blocking(move || access.port.read(&access.binding, Read::Check))
            .await
            .map_err(|_| "ERR branch lookup failed")?
            .map_err(|_| "NOPERM branch unavailable")?;
        Ok(())
    }

    /// Authenticate `(username, password)` via Presigned SigV4 (`elasticache` / `kvstore`)
    /// or OIDC/IdP JWT Bearer token and authorize `kvstore:Connect`.
    pub async fn verify_auth(
        &self,
        username: &str,
        password: &str,
        peer_ip: Option<IpAddr>,
        is_tls: bool,
    ) -> Result<KvAuthIdentity, String> {
        let is_loopback = peer_ip.is_some_and(|ip| ip.is_loopback());
        if !is_tls && !(self.allow_loopback_plaintext_auth && is_loopback) {
            return Err("WRONGPASS TLS is required for KVStore authentication".to_owned());
        }
        if self.sync_tracker.is_stale_configured(now_ms()) {
            return Err("ERR security state synchronization is stale".to_owned());
        }
        if username.is_empty()
            || username.len() > MAX_USERNAME_BYTES + 1 + contracts::branch_stack::MAX_STACK_NAME_LEN
            || username.contains('/')
            || username.contains(':')
        {
            return Err("WRONGPASS invalid username".to_owned());
        }
        if password.is_empty() || password.len() > MAX_AUTH_TOKEN_BYTES {
            return Err("WRONGPASS invalid authentication token length".to_owned());
        }

        let identity = if looks_like_kvstore_sigv4_token(password) {
            self.verify_presigned_sigv4(username, password, peer_ip, is_tls)
                .await
        } else {
            self.verify_oidc_jwt(username, password, peer_ip, is_tls)
                .await
        }?;
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            match store.get_cluster(&identity.namespace, &identity.cluster) {
                Ok(Some(record)) if record.status == kvstore::CLUSTER_STATUS_AVAILABLE => {
                    Ok(identity)
                }
                Ok(_) => Err("WRONGPASS cluster unavailable".into()),
                Err(_) => Err("ERR cluster lookup failed".into()),
            }
        })
        .await
        .map_err(|_| "ERR cluster lookup failed".to_owned())?
    }

    async fn verify_presigned_sigv4(
        &self,
        username: &str,
        token: &str,
        peer_ip: Option<IpAddr>,
        is_tls: bool,
    ) -> Result<KvAuthIdentity, String> {
        let parsed = parse_kvstore_auth_token(token)?;
        if parsed.user != username || username.len() > MAX_USERNAME_BYTES {
            return Err("WRONGPASS IAM auth token User mismatch".to_owned());
        }

        let mut headers = HeaderMap::with_capacity(1);
        let host_val = HeaderValue::from_str(&parsed.host_header)
            .map_err(|_| "WRONGPASS invalid host header in IAM auth token".to_owned())?;
        headers.insert(HOST, host_val);

        let (access_key, session) = self
            .authority
            .verify_presigned_sigv4_session_detailed(
                SigV4PresignedRequest {
                    method: "GET",
                    path: "/",
                    query: &parsed.query,
                    headers: &headers,
                    max_expires_secs: MAX_KVSTORE_IAM_EXPIRES_SECS,
                    allowed_payload_hashes: KVSTORE_IAM_PAYLOAD_HASHES,
                },
                &self.region,
                KVSTORE_IAM_ALLOWED_SERVICES,
                self.max_clock_skew_secs,
                now_secs(),
            )
            .await
            .map_err(map_sigv4_error)?;

        if self.authority.is_quarantined(&access_key) {
            return Err(format!("NOPERM {}", contracts::QUARANTINED_MSG));
        }

        let Some(principal) = session.authz_principal().cloned() else {
            // Credentials without a principal cannot identify a stack owner.
            let (cluster, stack) = parse_selector(&parsed.host_header)?;
            if stack.is_some() {
                return Err("NOPERM missing authenticated principal".into());
            }
            let resource = Arn::kvstore_cluster(&self.region, "root", cluster).to_gamja_arn();
            if !session
                .allows(kvstore_actions::CONNECT, &resource)
                .map_err(|e| format!("NOPERM {e}"))?
            {
                return Err("NOPERM IAM policy denies kvstore:Connect".into());
            }
            return Ok(KvAuthIdentity {
                principal: session.credential.principal,
                namespace: "root".into(),
                cluster: cluster.into(),
                username: username.into(),
                access: None,
            });
        };
        let policies = (
            session.inline_policy_json().map(str::to_owned),
            session.session_policy_json().map(str::to_owned),
        );
        let mut identity = self
            .authorized_identity(principal, &parsed.host_header, policies, peer_ip, is_tls)
            .await?;
        identity.username = username.into();
        identity.principal = session.credential.principal;
        if let Some(access) = &mut identity.access {
            access.key = Some(access_key.to_string());
        }
        Ok(identity)
    }

    async fn verify_oidc_jwt(
        &self,
        username: &str,
        raw_token: &str,
        peer_ip: Option<IpAddr>,
        is_tls: bool,
    ) -> Result<KvAuthIdentity, String> {
        let jwt = raw_token
            .strip_prefix("Bearer ")
            .or_else(|| raw_token.strip_prefix("bearer "))
            .unwrap_or(raw_token);

        let role_arn = self
            .roles
            .resolve_authz_role_arn(None, jwt)
            .await
            .map_err(|e| format!("WRONGPASS {e}"))?;
        let Some(role_arn) = role_arn else {
            return Err("WRONGPASS invalid or unrecognized JWT role binding".to_owned());
        };

        let principal = self
            .authority
            .verify_web_identity_principal(&role_arn, jwt, "gw-kvstore")
            .await
            .map_err(|_| "WRONGPASS invalid or unauthorized OIDC JWT".to_owned())?;

        self.authority
            .check_write_allowed(principal.arn(), principal.sub())
            .map_err(|e| format!("NOPERM {e}"))?;
        self.authorized_identity(principal, username, (None, None), peer_ip, is_tls)
            .await
    }

    async fn authorized_identity(
        &self,
        principal: Principal,
        resource: &str,
        policies: (Option<String>, Option<String>),
        ip: Option<IpAddr>,
        tls: bool,
    ) -> Result<KvAuthIdentity, String> {
        let (cluster, stack) = parse_selector(resource)?;
        let namespace = principal.namespace().to_owned();
        let arn = principal.arn().to_owned();
        authorize_access(
            self.authority.authorizer().clone(),
            principal.clone(),
            resources(&self.region, &namespace, cluster, stack),
            policies.clone(),
            ip,
            tls,
        )
        .await?;
        let access = if let Some(stack) = stack {
            let port = self
                .branches
                .clone()
                .ok_or("NOPERM branch lookup unavailable")?;
            let selector = Selector {
                owner: BranchOwner::try_from(&principal)
                    .map_err(|_| "NOPERM invalid branch owner")?
                    .encode(),
                namespace: namespace.clone(),
                region: self.region.clone(),
                cluster: cluster.into(),
                stack: stack.into(),
            };
            let client = port.clone();
            let binding = tokio::task::spawn_blocking(move || {
                client.bind(&selector).map(|incarnation| Binding {
                    selector,
                    incarnation,
                })
            })
            .await
            .map_err(|_| "ERR branch lookup failed")?
            .map_err(|_| "NOPERM branch unavailable")?;
            Some(BranchAccess {
                principal,
                policies,
                key: None,
                port,
                binding,
            })
        } else {
            None
        };
        Ok(KvAuthIdentity {
            principal: arn,
            namespace,
            cluster: cluster.into(),
            username: resource.into(),
            access,
        })
    }
}

fn parse_selector(value: &str) -> Result<(&str, Option<&str>), String> {
    let (cluster, stack) = value
        .split_once('@')
        .map_or((value, None), |(cluster, stack)| (cluster, Some(stack)));
    kvstore::validate_cluster_id(cluster).map_err(|_| "WRONGPASS invalid cluster")?;
    if let Some(name) = stack {
        contracts::branch_stack::validate_stack_name(name)
            .map_err(|_| "WRONGPASS invalid branch")?;
    }
    Ok((cluster, stack))
}

fn resources(
    region: &str,
    namespace: &str,
    cluster: &str,
    stack: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut checks = vec![(
        kvstore_actions::CONNECT,
        Arn::kvstore_cluster(region, namespace, cluster).to_gamja_arn(),
    )];
    if let Some(stack) = stack {
        checks.push((
            contracts::iam_actions::branch::GET_BRANCH,
            contracts::branch_stack::stack_arn(region, namespace, stack),
        ));
    }
    checks
}

/// Returns `true` when `password` looks like a presigned SigV4 `Action=connect` token.
pub fn looks_like_kvstore_sigv4_token(password: &str) -> bool {
    password.contains("X-Amz-Signature=") && password.contains("Action=connect")
}

/// Parse an AWS ElastiCache / Gamja KVStore presigned SigV4 `Action=connect` token URL.
pub fn parse_kvstore_auth_token(raw: &str) -> Result<ParsedKvAuthToken, String> {
    if raw.is_empty() || raw.len() > MAX_AUTH_TOKEN_BYTES {
        return Err("WRONGPASS invalid IAM auth token length".to_owned());
    }
    // URL host normalization loses case and rewrites numeric cluster names as IPv4.
    let target = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw);
    let (authority, query) = target
        .split_once('?')
        .filter(|_| !raw.contains('#'))
        .ok_or_else(|| "WRONGPASS malformed IAM auth token URL".to_owned())?;
    let host = authority.strip_suffix('/').unwrap_or(authority);
    parse_selector(host)?;
    let mut action: Option<String> = None;
    let mut user: Option<String> = None;
    let mut signed_headers: Option<String> = None;
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        let field = match k.as_ref() {
            "Action" => &mut action,
            "User" => &mut user,
            "X-Amz-SignedHeaders" => &mut signed_headers,
            _ => continue,
        };
        if field.replace(v.into_owned()).is_some() {
            return Err("WRONGPASS ambiguous IAM auth token".into());
        }
    }
    if action.as_deref() != Some("connect") {
        return Err("WRONGPASS IAM auth token Action must be 'connect'".to_owned());
    }
    if signed_headers.as_deref() != Some("host") {
        return Err("WRONGPASS IAM auth token SignedHeaders must be 'host'".to_owned());
    }
    let user = user
        .filter(|u| !u.is_empty())
        .ok_or_else(|| "WRONGPASS IAM auth token missing User".to_owned())?;
    Ok(ParsedKvAuthToken {
        host_header: host.to_owned(),
        user,
        query: query.to_owned(),
    })
}

fn map_sigv4_error(err: SigV4SessionError) -> String {
    match err {
        SigV4SessionError::Backend(e) => format!("ERR {e}"),
        SigV4SessionError::SigV4(e) => format!("WRONGPASS {}", e.message),
        SigV4SessionError::InvalidHeader(msg) => format!("WRONGPASS {msg}"),
        SigV4SessionError::UnknownAccessKey => {
            "WRONGPASS invalid or expired AWS access key".to_owned()
        }
        SigV4SessionError::Expired => "WRONGPASS AWS security token expired".to_owned(),
        SigV4SessionError::InvalidSecurityToken => "WRONGPASS invalid AWS session token".to_owned(),
    }
}

async fn authorize_access(
    authorizer: Arc<Authorizer>,
    principal: Principal,
    checks: Vec<(&'static str, String)>,
    policies: (Option<String>, Option<String>),
    source_ip: Option<IpAddr>,
    is_tls: bool,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        for (action, arn) in checks {
            let mut req = AuthzRequest::new(action, &arn);
            req.source_ip = source_ip;
            req.secure_transport = Some(is_tls);
            req.inline_policy_json = policies.0.as_deref();
            req.session_policy_json = policies.1.as_deref();
            if !authorizer
                .authorize(&principal, &req)
                .map_err(|e| format!("NOPERM {e}"))?
                .is_allow()
            {
                return Err(format!(
                    "NOPERM caller is not authorized to perform {action}"
                ));
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| "ERR authz worker failed".to_owned())?
}
