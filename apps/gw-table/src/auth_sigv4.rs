//! Thin DynamoDB protocol-error adapter over [`gateway_kit::sigv4::GatewaySigV4Authorizer`]
//! with lazy `dynamodb:LeadingKeys` context extraction.

pub use auth::sigv4::SigV4Request;
#[cfg(test)]
pub use auth::sigv4::{SigV4Credentials, sha256_hex};

use crate::{
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode},
    leading_keys::LeadingKeysError,
    mapper::TargetOp,
};
use auth::{
    authz::LazyResourceContext,
    sigv4::{SigV4Error, SigV4ErrorKind},
};
use contracts::{
    authz::{Arn, ContextNeeds, TableBranchOp},
    branch::{BranchId, BranchScope, BranchStatus},
    table::TableBranchContext,
};
use gateway_kit::{
    security::{FrontDoorTransport, SecuritySyncTracker},
    sigv4::{
        GatewaySigV4Authorizer, GatewaySigV4Error, QuarantineMode, SigV4AuthzInput,
        VerificationFreshness,
    },
};
use http::HeaderMap;
use serde_json::Value;
use std::{net::IpAddr, sync::Arc};

const ALLOWED_SERVICES: &[&str] = &["dynamodb", "gamjavector"];
const AUTHZ_BACKEND_ERROR_MSG: &str = "table authorization temporarily unavailable";

/// Authenticated caller identity attached to validated requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthIdentity {
    pub access_key: String,
    pub principal: String,
    pub namespace: String,
}

/// Optional per-request context passed to `SigV4Verifier` for lazy `LeadingKeys` / branch / network conditions.
pub struct TableAuthContext<'a> {
    pub op: Option<TargetOp>,
    pub body: Option<&'a Arc<Value>>,
    pub branch_ctx: Option<&'a TableBranchContext>,
    pub executor: Option<&'a Arc<dyn PartitionExecutor>>,
    pub source_ip: Option<IpAddr>,
    pub secure_transport: Option<bool>,
    pub request_id: Option<contracts::RequestId>,
    pub freshness: VerificationFreshness,
}

impl Default for TableAuthContext<'_> {
    fn default() -> Self {
        Self {
            op: None,
            body: None,
            branch_ctx: None,
            executor: None,
            source_ip: None,
            secure_transport: None,
            request_id: None,
            freshness: VerificationFreshness::CachedDataPlane,
        }
    }
}

struct LeadingKeysContext {
    op: TargetOp,
    table: String,
    body: Arc<Value>,
    branch_ctx: Option<TableBranchContext>,
    executor: Arc<dyn PartitionExecutor>,
}

impl LeadingKeysContext {
    fn from_auth_ctx(table_name: Option<&str>, ctx: &TableAuthContext<'_>) -> Option<Self> {
        match (ctx.op, table_name, ctx.body, ctx.executor) {
            (Some(op), Some(table), Some(body), Some(executor)) => Some(Self {
                op,
                table: table.to_owned(),
                body: Arc::clone(body),
                branch_ctx: ctx.branch_ctx.cloned(),
                executor: Arc::clone(executor),
            }),
            _ => None,
        }
    }
}

/// Thin DynamoDB SigV4 authenticator and `Authorizer` adapter over [`GatewaySigV4Authorizer`].
pub struct SigV4Verifier {
    pub(crate) inner: GatewaySigV4Authorizer,
}

impl SigV4Verifier {
    pub fn new(
        region: impl Into<String>,
        max_clock_skew_secs: u64,
        authority: Option<Arc<auth::Authority>>,
    ) -> model::Result<Self> {
        Ok(Self {
            inner: GatewaySigV4Authorizer::new(
                region,
                ALLOWED_SERVICES,
                max_clock_skew_secs,
                authority,
            ),
        })
    }

    pub(crate) fn with_stack_pool(mut self, pool: transport::AgentPool) -> Self {
        self.inner.stack_pool = Some(pool);
        self
    }

    pub fn with_sync_tracker(mut self, tracker: Arc<SecuritySyncTracker>) -> Self {
        self.inner = self.inner.with_sync_tracker(tracker);
        self
    }

    /// Resolve effective client `source_ip` and `aws:SecureTransport`: forwarded headers are
    /// trusted only from a verified `PeerRole::Edge` mTLS principal (no IP/CIDR trust).
    pub fn resolve_edge_transport(
        &self,
        peer: Option<IpAddr>,
        principal: Option<&gateway_kit::http::PeerPrincipal>,
        headers: &HeaderMap,
    ) -> FrontDoorTransport {
        self.inner.resolve_edge_transport(peer, principal, headers)
    }

    pub async fn verify_and_authorize_ctx(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        table_name: Option<&str>,
        is_write: bool,
        ctx: &TableAuthContext<'_>,
    ) -> Result<AuthIdentity, DynamoError> {
        let now_secs = model::time::now_secs();
        self.verify_and_authorize_ctx_at(request, action, table_name, is_write, ctx, now_secs)
            .await
    }

    pub async fn verify_and_authorize_ctx_at(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        table_name: Option<&str>,
        is_write: bool,
        ctx: &TableAuthContext<'_>,
        now_secs: u64,
    ) -> Result<AuthIdentity, DynamoError> {
        let verified = self
            .inner
            .verify_session_at_with_freshness(
                request,
                QuarantineMode::WriteOrConfiguredReads { is_write },
                now_secs,
                ctx.freshness,
            )
            .await
            .map_err(map_gateway_error)?;

        let selector_signed = verified.is_payload_signed()
            && auth::sigv4::is_sigv4_header_signed(
                request.headers,
                &http::Uri::from_static("/"),
                contracts::headers::amz::TARGET,
            );
        let authz_branch_id = resolve_table_authz_branch_id(
            selector_signed,
            action,
            table_name,
            ctx.branch_ctx,
            ctx.executor,
        )
        .await?;

        let leading_ctx = LeadingKeysContext::from_auth_ctx(table_name, ctx);
        let op_requires_leading_keys = ctx
            .op
            .is_some_and(crate::leading_keys::requires_leading_keys);
        let loader = move |needs: &ContextNeeds| -> Result<LazyResourceContext, GatewaySigV4Error> {
            let mut leading_keys = Vec::new();
            if needs.needs_leading_keys {
                if let Some(lctx) = leading_ctx.as_ref() {
                    leading_keys = crate::leading_keys::extract_for_table_with_branch(
                        lctx.op,
                        &lctx.table,
                        lctx.body.as_ref(),
                        lctx.branch_ctx.as_ref(),
                        lctx.executor.as_ref(),
                    )
                    .map_err(|err| match err {
                        LeadingKeysError::Request(msg) => GatewaySigV4Error::AccessDenied(msg),
                        LeadingKeysError::Backend(msg) => GatewaySigV4Error::Backend(msg),
                    })?;
                } else if op_requires_leading_keys {
                    return Err(GatewaySigV4Error::AccessDenied(
                            "leading key context: LeadingKeys authorization context is unavailable for key-bearing operation"
                                .to_owned(),
                        ));
                }
            }
            Ok(LazyResourceContext {
                leading_keys,
                ..LazyResourceContext::default()
            })
        };

        self.inner
            .authorize_session_with_loader_freshness(
                &verified,
                SigV4AuthzInput {
                    passed_to_service: None,
                    source_arn: None,
                    source_account: None,
                    action: action.to_owned(),
                    resource_arn: self.resource_arn(table_name),
                    resource_policy_json: None,
                    resource_policy_namespace: None,
                    transport: FrontDoorTransport::resolved(ctx.source_ip, ctx.secure_transport),
                    deny_message: "caller policy denies requested table operation",
                    request_id: ctx.request_id,
                    branch_id: authz_branch_id,
                },
                Some(loader),
                ctx.freshness,
            )
            .await
            .map_err(map_gateway_error)?;

        let namespace = verified.namespace().to_owned();
        Ok(AuthIdentity {
            access_key: verified.access_key,
            namespace,
            principal: verified.session.credential.principal,
        })
    }

    /// Verify SigV4 and authorize `action` against an explicit canonical `resource_arn`
    /// (used by DynamoDB Streams operations targeting stream ARNs).
    pub async fn verify_and_authorize_resource_arn_ctx(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        resource_arn: String,
        is_write: bool,
        ctx: &TableAuthContext<'_>,
    ) -> Result<AuthIdentity, DynamoError> {
        let now_secs = model::time::now_secs();
        let verified = self
            .inner
            .verify_session_at_with_freshness(
                request,
                QuarantineMode::WriteOrConfiguredReads { is_write },
                now_secs,
                ctx.freshness,
            )
            .await
            .map_err(map_gateway_error)?;

        self.inner
            .authorize_session_with_freshness(
                &verified,
                SigV4AuthzInput {
                    passed_to_service: None,
                    source_arn: None,
                    source_account: None,
                    action: action.to_owned(),
                    resource_arn,
                    resource_policy_json: None,
                    resource_policy_namespace: None,
                    transport: FrontDoorTransport::resolved(ctx.source_ip, ctx.secure_transport),
                    deny_message: "caller policy denies requested table stream operation",
                    request_id: ctx.request_id,
                    branch_id: None,
                },
                ctx.freshness,
            )
            .await
            .map_err(map_gateway_error)?;

        let namespace = verified.namespace().to_owned();
        Ok(AuthIdentity {
            access_key: verified.access_key,
            namespace,
            principal: verified.session.credential.principal,
        })
    }

    /// Verify SigV4 authentication without policy evaluation (used to prevent unauthenticated
    /// error-oracle responses when a caller supplies a malformed or tampered stream token).
    pub async fn verify_session_only_ctx(
        &self,
        request: SigV4Request<'_>,
        is_write: bool,
        ctx: &TableAuthContext<'_>,
    ) -> Result<AuthIdentity, DynamoError> {
        let now_secs = model::time::now_secs();
        let verified = self
            .inner
            .verify_session_at_with_freshness(
                request,
                QuarantineMode::WriteOrConfiguredReads { is_write },
                now_secs,
                ctx.freshness,
            )
            .await
            .map_err(map_gateway_error)?;
        let namespace = verified.namespace().to_owned();
        Ok(AuthIdentity {
            access_key: verified.access_key,
            namespace,
            principal: verified.session.credential.principal,
        })
    }

    pub fn resource_arn(&self, table_name: Option<&str>) -> String {
        match table_name {
            Some(t) => Arn::table(self.inner.region(), "root", t).to_gamja_arn(),
            None => "*".to_owned(),
        }
    }
}

async fn resolve_table_authz_branch_id(
    payload_signed: bool,
    action: &str,
    table_name: Option<&str>,
    branch_ctx: Option<&TableBranchContext>,
    executor: Option<&Arc<dyn PartitionExecutor>>,
) -> Result<Option<String>, DynamoError> {
    if !payload_signed {
        return Ok(None);
    }
    if TableBranchOp::from_iam_action(action).is_none() {
        return Ok(None);
    }
    let Some(table_name) = table_name else {
        return Ok(None);
    };
    let Some(branch_ctx) = branch_ctx else {
        return Ok(None);
    };
    // Historical AsOfMs reads can read main history outside the branch fork snapshot.
    if branch_ctx.as_of_ms.is_some() {
        return Ok(None);
    }
    let Some(raw_branch) = branch_ctx.branch_name.as_deref() else {
        return Ok(None);
    };
    let Ok(branch_id) = BranchId::parse(raw_branch) else {
        return Ok(None);
    };
    if branch_id.is_main() {
        return Ok(None);
    }
    let Some(executor) = executor else {
        return Ok(None);
    };
    if executor.branch_port().is_none() {
        return Ok(None);
    }
    let executor = Arc::clone(executor);
    let lookup_id = branch_id.clone();
    let branch = tokio::task::spawn_blocking(move || {
        let Some(port) = executor.branch_port() else {
            return Ok(None);
        };
        port.get_branch(&lookup_id)
    })
    .await
    .map_err(|_| {
        DynamoError::new(
            DynamoErrorCode::InternalServerError,
            AUTHZ_BACKEND_ERROR_MSG,
        )
    })??;
    let Some(branch) = branch else {
        return Ok(None);
    };
    let belongs_to_table = branch.branch_id == branch_id
        && branch.status == BranchStatus::Active
        && matches!(&branch.scope, BranchScope::Table(name) if name == table_name);
    Ok(belongs_to_table.then(|| branch.branch_id.as_str().to_owned()))
}

fn map_gateway_error(err: GatewaySigV4Error) -> DynamoError {
    match err {
        GatewaySigV4Error::StaleSecuritySync => {
            DynamoError::access_denied("security state synchronization is stale")
        }
        GatewaySigV4Error::NoAuthority => DynamoError::new(
            DynamoErrorCode::UnrecognizedClientException,
            "unknown AWS access key",
        ),
        GatewaySigV4Error::SigV4(e) => map_sigv4_error(e),
        GatewaySigV4Error::InvalidHeader(msg) => DynamoError::validation(msg),
        GatewaySigV4Error::UnknownAccessKey => DynamoError::new(
            DynamoErrorCode::UnrecognizedClientException,
            "invalid or expired AWS access key",
        ),
        GatewaySigV4Error::TokenExpired => DynamoError::access_denied("security token expired"),
        GatewaySigV4Error::InvalidSecurityToken => DynamoError::new(
            DynamoErrorCode::UnrecognizedClientException,
            "invalid security token",
        ),
        GatewaySigV4Error::Quarantined => DynamoError::access_denied(contracts::QUARANTINED_MSG),
        GatewaySigV4Error::AccessDenied(msg) => DynamoError::access_denied(msg),
        GatewaySigV4Error::Backend(msg) => {
            model::log::error(
                "gw-table",
                "authorization backend failure",
                &[model::log::Field::str("error", &msg)],
            );
            DynamoError::new(
                DynamoErrorCode::InternalServerError,
                AUTHZ_BACKEND_ERROR_MSG,
            )
        }
    }
}

fn map_sigv4_error(err: SigV4Error) -> DynamoError {
    match err.kind {
        SigV4ErrorKind::MissingAuthorization => {
            DynamoError::new(DynamoErrorCode::AccessDeniedException, err.message)
        }
        SigV4ErrorKind::InvalidHeader => DynamoError::validation(err.message),
        SigV4ErrorKind::MalformedAuthorization
        | SigV4ErrorKind::InvalidScope
        | SigV4ErrorKind::MissingDate
        | SigV4ErrorKind::InvalidDate
        | SigV4ErrorKind::ClockSkewExceeded
        | SigV4ErrorKind::PayloadDigestMismatch
        | SigV4ErrorKind::MissingSignedHeader
        | SigV4ErrorKind::SignatureMismatch => {
            DynamoError::new(DynamoErrorCode::InvalidSignatureException, err.message)
        }
    }
}

/// Sign an HTTP request with AWS SigV4 (used by tests and client helpers).
#[cfg(test)]
pub fn sign_v4(
    credentials: SigV4Credentials<'_>,
    method: &str,
    path: &str,
    host: &str,
    amz_date: &str,
    target: Option<&str>,
    body: &[u8],
) -> String {
    let payload_hash = sha256_hex(body);
    let mut headers = vec![
        ("host", host),
        (
            contracts::headers::amz::CONTENT_SHA256,
            payload_hash.as_str(),
        ),
        (contracts::headers::amz::DATE, amz_date),
    ];
    if let Some(t) = target {
        headers.push((contracts::headers::amz::TARGET, t));
    }
    auth::sigv4::sign_v4(
        credentials,
        method,
        path,
        "",
        &headers,
        amz_date,
        &payload_hash,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{make_auth_verifier, make_schema};
    use contracts::table::{
        PartitionDirectorySnapshot, PartitionId, PartitionRange, TableId, TablePort, TableSchema,
    };
    use serde_json::json;
    use std::{
        collections::BTreeMap,
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct CountingSchemaExecutor {
        schemas: BTreeMap<String, Arc<TableSchema>>,
        resolve_calls: Arc<AtomicUsize>,
    }

    impl CountingSchemaExecutor {
        fn with_schemas(
            schemas: Vec<TableSchema>,
        ) -> (Arc<dyn PartitionExecutor>, Arc<AtomicUsize>) {
            let resolve_calls = Arc::new(AtomicUsize::new(0));
            let map = schemas
                .into_iter()
                .map(|s| (s.name.clone(), Arc::new(s)))
                .collect();
            let exec: Arc<dyn PartitionExecutor> = Arc::new(Self {
                schemas: map,
                resolve_calls: Arc::clone(&resolve_calls),
            });
            (exec, resolve_calls)
        }
    }

    fn unused<T>() -> std::result::Result<T, DynamoError> {
        Err(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            "unused in authz test",
        ))
    }

    impl PartitionExecutor for CountingSchemaExecutor {
        fn resolve_schema(
            &self,
            table_name: &str,
        ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
            self.resolve_calls.fetch_add(1, Ordering::SeqCst);
            self.schemas.get(table_name).cloned().ok_or_else(|| {
                DynamoError::new(
                    DynamoErrorCode::ResourceNotFoundException,
                    format!("table '{table_name}' not found"),
                )
            })
        }

        fn resolve_schema_by_id(
            &self,
            _: TableId,
        ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
            unused()
        }

        fn directory(
            &self,
            _: TableId,
        ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            unused()
        }

        fn refresh_directory(
            &self,
            _: TableId,
        ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            unused()
        }

        fn route_key(
            &self,
            _: TableId,
            _: &[u8],
        ) -> std::result::Result<PartitionRange, DynamoError> {
            unused()
        }

        fn port_for_partition(
            &self,
            _: TableId,
            _: PartitionId,
        ) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
            unused()
        }

        fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
            unused()
        }
    }

    fn signed_dynamo_request(
        access_key: &str,
        secret_key: &str,
        amz_date: &str,
        target: &str,
        body: &Value,
    ) -> (Vec<u8>, HeaderMap) {
        let raw_body = serde_json::to_vec(body).unwrap();
        let authz = sign_v4(
            SigV4Credentials {
                access_key,
                secret_key,
                region: "us-east-1",
                service: "dynamodb",
            },
            "POST",
            "/",
            "localhost",
            amz_date,
            Some(target),
            &raw_body,
        );
        let payload_hash = sha256_hex(&raw_body);
        let mut headers = HeaderMap::new();
        headers.insert("host", "localhost".parse().unwrap());
        headers.insert(
            contracts::headers::amz::CONTENT_SHA256,
            payload_hash.parse().unwrap(),
        );
        headers.insert(contracts::headers::amz::DATE, amz_date.parse().unwrap());
        headers.insert(contracts::headers::amz::TARGET, target.parse().unwrap());
        headers.insert(http::header::AUTHORIZATION, authz.parse().unwrap());
        (raw_body, headers)
    }

    fn signed_batch_get(
        access_key: &str,
        secret_key: &str,
        amz_date: &str,
        body: &Value,
    ) -> (Vec<u8>, HeaderMap) {
        signed_dynamo_request(
            access_key,
            secret_key,
            amz_date,
            "DynamoDB_20120810.BatchGetItem",
            body,
        )
    }

    fn sig_post<'a>(headers: &'a HeaderMap, body: &'a [u8]) -> SigV4Request<'a> {
        SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers,
            body,
        }
    }

    #[tokio::test]
    async fn multi_table_auth_shares_parsed_body_without_deep_clone_and_stays_lazy() {
        let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:BatchGetItem","Resource":"*"}]}"#;
        let (verifier, access_key, secret_key) = make_auth_verifier(Some(policy)).await;
        let (executor, resolve_calls) = CountingSchemaExecutor::with_schemas(vec![
            make_schema(10, "orders", false, 0, 0),
            make_schema(20, "users", false, 0, 0),
        ]);

        let body = Arc::new(json!({
            "RequestItems": {
                "orders": { "Keys": [{ "pk": { "S": "ord-1" } }] },
                "users": { "Keys": [{ "pk": { "S": "usr-1" } }] }
            }
        }));
        let amz_date = "20260410T120000Z";
        let now_secs = auth::sigv4::parse_amz_date(amz_date, &amz_date[..8]).unwrap();
        let (raw_body, headers) =
            signed_batch_get(&access_key, &secret_key, amz_date, body.as_ref());
        let sig_req = sig_post(&headers, &raw_body);
        let auth_ctx = TableAuthContext {
            op: Some(TargetOp::BatchGetItem),
            body: Some(&body),
            executor: Some(&executor),
            ..Default::default()
        };

        // Prove per-table loader contexts share the exact same Arc<Value> allocation (zero deep copy).
        let orders_ctx = LeadingKeysContext::from_auth_ctx(Some("orders"), &auth_ctx).unwrap();
        let users_ctx = LeadingKeysContext::from_auth_ctx(Some("users"), &auth_ctx).unwrap();
        assert!(Arc::ptr_eq(&orders_ctx.body, &body));
        assert!(Arc::ptr_eq(&users_ctx.body, &body));
        assert!(Arc::ptr_eq(&orders_ctx.body, &users_ctx.body));
        assert_eq!(Arc::strong_count(&body), 3);
        drop((orders_ctx, users_ctx));
        assert_eq!(Arc::strong_count(&body), 1);

        // Policy does not request dynamodb:LeadingKeys -> lazy extraction must not invoke executor.
        for table in ["orders", "users"] {
            verifier
                .verify_and_authorize_ctx_at(
                    sig_req,
                    "dynamodb:BatchGetItem",
                    Some(table),
                    false,
                    &auth_ctx,
                    now_secs,
                )
                .await
                .unwrap_or_else(|e| panic!("table {table} should be allowed: {e:?}"));
        }
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 0);
        assert_eq!(Arc::strong_count(&body), 1);
    }

    #[tokio::test]
    async fn multi_table_auth_preserves_leading_keys_extraction_per_table() {
        let policy = r#"{
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "dynamodb:BatchGetItem",
                    "Resource": "arn:aws:dynamodb:*:*:table/orders",
                    "Condition": { "ForAllValues:StringEquals": { "dynamodb:LeadingKeys": ["ord-1"] } }
                },
                {
                    "Effect": "Allow",
                    "Action": "dynamodb:BatchGetItem",
                    "Resource": "arn:aws:dynamodb:*:*:table/users",
                    "Condition": { "ForAllValues:StringEquals": { "dynamodb:LeadingKeys": ["usr-1"] } }
                }
            ]
        }"#;
        let (verifier, access_key, secret_key) = make_auth_verifier(Some(policy)).await;
        let (executor, resolve_calls) = CountingSchemaExecutor::with_schemas(vec![
            make_schema(10, "orders", false, 0, 0),
            make_schema(20, "users", false, 0, 0),
        ]);
        let amz_date = "20260410T120000Z";
        let now_secs = auth::sigv4::parse_amz_date(amz_date, &amz_date[..8]).unwrap();

        // 1. Both tables contain only their permitted LeadingKeys -> ALLOW for both.
        let allowed_body = Arc::new(json!({
            "RequestItems": {
                "orders": { "Keys": [{ "pk": { "S": "ord-1" } }] },
                "users": { "Keys": [{ "pk": { "S": "usr-1" } }] }
            }
        }));
        let (allowed_raw, allowed_headers) =
            signed_batch_get(&access_key, &secret_key, amz_date, allowed_body.as_ref());
        let allowed_req = sig_post(&allowed_headers, &allowed_raw);
        let allowed_ctx = TableAuthContext {
            op: Some(TargetOp::BatchGetItem),
            body: Some(&allowed_body),
            executor: Some(&executor),
            ..Default::default()
        };
        for table in ["orders", "users"] {
            verifier
                .verify_and_authorize_ctx_at(
                    allowed_req,
                    "dynamodb:BatchGetItem",
                    Some(table),
                    false,
                    &allowed_ctx,
                    now_secs,
                )
                .await
                .unwrap_or_else(|e| panic!("permitted LeadingKeys on {table} must allow: {e:?}"));
        }
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 2);
        assert_eq!(Arc::strong_count(&allowed_body), 1);

        // 2. Unauthorized key on users -> orders allows, users denies.
        let denied_body = Arc::new(json!({
            "RequestItems": {
                "orders": { "Keys": [{ "pk": { "S": "ord-1" } }] },
                "users": { "Keys": [{ "pk": { "S": "usr-999" } }] }
            }
        }));
        let (denied_raw, denied_headers) =
            signed_batch_get(&access_key, &secret_key, amz_date, denied_body.as_ref());
        let denied_req = sig_post(&denied_headers, &denied_raw);
        let denied_ctx = TableAuthContext {
            op: Some(TargetOp::BatchGetItem),
            body: Some(&denied_body),
            executor: Some(&executor),
            ..Default::default()
        };
        verifier
            .verify_and_authorize_ctx_at(
                denied_req,
                "dynamodb:BatchGetItem",
                Some("orders"),
                false,
                &denied_ctx,
                now_secs,
            )
            .await
            .expect("orders with ord-1 must still allow");
        let err = verifier
            .verify_and_authorize_ctx_at(
                denied_req,
                "dynamodb:BatchGetItem",
                Some("users"),
                false,
                &denied_ctx,
                now_secs,
            )
            .await
            .expect_err("users with usr-999 must be denied by LeadingKeys condition");
        assert_eq!(err.code, DynamoErrorCode::AccessDeniedException);
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 4);
        assert_eq!(Arc::strong_count(&denied_body), 1);
    }

    #[tokio::test]
    async fn table_resource_arn_is_canonical_gamja_and_matches_policies_in_either_spelling() {
        let amz_date = "20260410T120000Z";
        let now_secs = auth::sigv4::parse_amz_date(amz_date, &amz_date[..8]).unwrap();
        let body =
            Arc::new(json!({ "RequestItems": { "orders": { "Keys": [{ "pk": { "S": "o" } }] } } }));
        for resource in [
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders",
            "arn:aws:dynamodb:us-east-1:root:table/orders",
            "arn:gamja:table:us-east-1:root:table/orders",
            "arn:gamja:table:us-east-1:000000000000:table/orders",
        ] {
            let policy = json!({
                "Version": "2012-10-17",
                "Statement": [{ "Effect": "Allow", "Action": "dynamodb:BatchGetItem", "Resource": resource }]
            })
            .to_string();
            let (verifier, access_key, secret_key) = make_auth_verifier(Some(&policy)).await;
            assert_eq!(
                verifier.resource_arn(Some("orders")),
                "arn:gamja:table:us-east-1:root:table/orders"
            );
            assert_eq!(verifier.resource_arn(None), "*");
            let (executor, _) =
                CountingSchemaExecutor::with_schemas(vec![make_schema(10, "orders", false, 0, 0)]);
            let (raw, headers) =
                signed_batch_get(&access_key, &secret_key, amz_date, body.as_ref());
            let req = sig_post(&headers, &raw);
            let ctx = TableAuthContext {
                op: Some(TargetOp::BatchGetItem),
                body: Some(&body),
                executor: Some(&executor),
                ..Default::default()
            };
            verifier
                .verify_and_authorize_ctx_at(
                    req,
                    "dynamodb:BatchGetItem",
                    Some("orders"),
                    false,
                    &ctx,
                    now_secs,
                )
                .await
                .unwrap_or_else(|e| panic!("{resource} must allow canonical orders ARN: {e:?}"));
            let err = verifier
                .verify_and_authorize_ctx_at(
                    req,
                    "dynamodb:BatchGetItem",
                    Some("users"),
                    false,
                    &ctx,
                    now_secs,
                )
                .await
                .expect_err("policy scoped to orders must not allow users");
            assert_eq!(
                err.code,
                DynamoErrorCode::AccessDeniedException,
                "{resource}"
            );
        }
    }

    #[tokio::test]
    async fn backend_error_maps_to_retryable_500_with_safe_message_and_preserves_denials() {
        use contracts::{
            table::{GetItemReq, GetItemResp, PlatformTableClient, TableId, platform_specs},
            test_support::{MemTable, TestTablePort},
        };
        use std::sync::atomic::AtomicBool;

        const SECRET: &str = "internal-table-authz-rpc-saturation-detail";
        let capture = model::log::LogCapture::new(model::log::LogLevel::Error);
        let mapped = map_gateway_error(GatewaySigV4Error::Backend(SECRET.to_owned()));
        assert_eq!(mapped.code, DynamoErrorCode::InternalServerError);
        assert_eq!(
            mapped.code.http_status(),
            http::StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(mapped.message, AUTHZ_BACKEND_ERROR_MSG);
        assert!(!mapped.message.contains(SECRET));
        assert!(
            capture.snapshot().contains(SECRET),
            "internal backend error detail must be logged"
        );

        // Policy denial, quarantine, and credential validation responses stay unchanged.
        assert_eq!(
            map_gateway_error(GatewaySigV4Error::AccessDenied("denied".into())).code,
            DynamoErrorCode::AccessDeniedException
        );
        assert_eq!(
            map_gateway_error(GatewaySigV4Error::Quarantined).code,
            DynamoErrorCode::AccessDeniedException
        );
        assert_eq!(
            map_gateway_error(GatewaySigV4Error::TokenExpired).code,
            DynamoErrorCode::AccessDeniedException
        );
        assert_eq!(
            map_gateway_error(GatewaySigV4Error::UnknownAccessKey).code,
            DynamoErrorCode::UnrecognizedClientException
        );
        assert_eq!(
            map_gateway_error(GatewaySigV4Error::InvalidSecurityToken).code,
            DynamoErrorCode::UnrecognizedClientException
        );

        // End-to-end through SigV4Verifier: evaluation backend failure -> 500 InternalServerError,
        // explicit denial -> AccessDeniedException.
        struct FaultableAuthTable {
            inner: Arc<MemTable>,
            sessions_table: parking_lot::Mutex<Option<TableId>>,
            fail_authz_reads: AtomicBool,
        }
        impl TestTablePort for FaultableAuthTable {
            fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
                Some(self.inner.as_ref())
            }
            fn get_item(&self, req: &GetItemReq) -> model::Result<GetItemResp> {
                if self.fail_authz_reads.load(Ordering::Acquire)
                    && *self.sessions_table.lock() != Some(req.table_id)
                {
                    return Err(model::Error::ResourceExhausted(SECRET.into()));
                }
                self.inner.get_item(req)
            }
        }
        contracts::impl_table_port!(FaultableAuthTable);
        contracts::reject_vector_search!(FaultableAuthTable);

        let inner = Arc::new(MemTable::new());
        let raw = Arc::new(FaultableAuthTable {
            inner: Arc::clone(&inner),
            sessions_table: parking_lot::Mutex::new(None),
            fail_authz_reads: AtomicBool::new(false),
        });
        let tables = PlatformTableClient::new(raw.clone(), inner.clone()).with_directory(inner);
        let mut cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
        cfg.network.allow_insecure_loopback = true;
        let authority = auth::Authority::new(tables.clone(), cfg).await.unwrap();
        let sessions_tid = tables
            .ensure_table(&platform_specs::auth_sessions_spec())
            .unwrap();
        *raw.sessions_table.lock() = Some(sessions_tid);

        let allow_key = authority
            .create_static_key_as_root(auth::static_key::CreateStaticKeyRequest {
                name: "table-backend-allow".into(),
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:BatchGetItem","Resource":"*"}]}"#
                        .into(),
                ),
                ..Default::default()
            })
            .await
            .unwrap();
        let deny_key = authority
            .create_static_key_as_root(auth::static_key::CreateStaticKeyRequest {
                name: "table-backend-deny".into(),
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"dynamodb:BatchGetItem","Resource":"*"}]}"#
                        .into(),
                ),
                ..Default::default()
            })
            .await
            .unwrap();

        let verifier = SigV4Verifier::new("us-east-1", 300, Some(Arc::clone(&authority))).unwrap();
        let body = Arc::new(json!({
            "RequestItems": { "orders": { "Keys": [{ "pk": { "S": "ord-1" } }] } }
        }));
        let amz_date = "20260410T120000Z";
        let now_secs = auth::sigv4::parse_amz_date(amz_date, &amz_date[..8]).unwrap();
        let (allow_raw, allow_headers) = signed_batch_get(
            &allow_key.access_key,
            allow_key.secret_access_key.expose_secret(),
            amz_date,
            body.as_ref(),
        );
        let (deny_raw, deny_headers) = signed_batch_get(
            &deny_key.access_key,
            deny_key.secret_access_key.expose_secret(),
            amz_date,
            body.as_ref(),
        );

        raw.fail_authz_reads.store(true, Ordering::Release);
        authority.authorizer().invalidate_cache();
        let backend_err = verifier
            .verify_and_authorize_ctx_at(
                sig_post(&allow_headers, &allow_raw),
                "dynamodb:BatchGetItem",
                Some("orders"),
                false,
                &TableAuthContext::default(),
                now_secs,
            )
            .await
            .expect_err("authz backend failure must fail closed");
        assert_eq!(backend_err.code, DynamoErrorCode::InternalServerError);
        assert_eq!(backend_err.message, AUTHZ_BACKEND_ERROR_MSG);
        assert!(!backend_err.message.contains(SECRET));

        raw.fail_authz_reads.store(false, Ordering::Release);
        let deny_err = verifier
            .verify_and_authorize_ctx_at(
                sig_post(&deny_headers, &deny_raw),
                "dynamodb:BatchGetItem",
                Some("orders"),
                false,
                &TableAuthContext::default(),
                now_secs,
            )
            .await
            .expect_err("explicit deny policy must fail with AccessDeniedException");
        assert_eq!(deny_err.code, DynamoErrorCode::AccessDeniedException);

        // LeadingKeys policy: transient schema lookup/refresh failures -> retryable 500 with
        // fixed message and logged detail; missing partition key or missing table -> AccessDenied.
        struct FaultableSchemaExecutor {
            schema: Arc<TableSchema>,
            resolve_err: parking_lot::Mutex<Option<DynamoError>>,
            refresh_err: parking_lot::Mutex<Option<DynamoError>>,
        }
        impl PartitionExecutor for FaultableSchemaExecutor {
            fn resolve_schema(
                &self,
                table_name: &str,
            ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
                if let Some(err) = self.resolve_err.lock().clone() {
                    return Err(err);
                }
                if table_name == self.schema.name {
                    Ok(Arc::clone(&self.schema))
                } else {
                    Err(DynamoError::not_found(format!(
                        "table '{table_name}' not found"
                    )))
                }
            }
            fn try_refresh_schema_on_mismatch(
                &self,
                _: &str,
            ) -> std::result::Result<Option<Arc<TableSchema>>, DynamoError> {
                if let Some(err) = self.refresh_err.lock().clone() {
                    return Err(err);
                }
                Ok(None)
            }
            fn resolve_schema_by_id(
                &self,
                _: TableId,
            ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
                unused()
            }
            fn directory(
                &self,
                _: TableId,
            ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
                unused()
            }
            fn refresh_directory(
                &self,
                _: TableId,
            ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
                unused()
            }
            fn route_key(
                &self,
                _: TableId,
                _: &[u8],
            ) -> std::result::Result<PartitionRange, DynamoError> {
                unused()
            }
            fn port_for_partition(
                &self,
                _: TableId,
                _: PartitionId,
            ) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
                unused()
            }
            fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
                unused()
            }
        }

        let leading_key = authority
            .create_static_key_as_root(auth::static_key::CreateStaticKeyRequest {
                name: "table-leading-keys".into(),
                policy_json: Some(
                    r#"{
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Action": ["dynamodb:BatchGetItem", "dynamodb:Query"],
                            "Resource": "arn:aws:dynamodb:*:*:table/orders",
                            "Condition": { "ForAllValues:StringEquals": { "dynamodb:LeadingKeys": ["ord-1"] } }
                        }]
                    }"#
                    .into(),
                ),
                ..Default::default()
            })
            .await
            .unwrap();

        let schema_exec_concrete = Arc::new(FaultableSchemaExecutor {
            schema: Arc::new(make_schema(10, "orders", false, 0, 0)),
            resolve_err: parking_lot::Mutex::new(None),
            refresh_err: parking_lot::Mutex::new(None),
        });
        let schema_exec: Arc<dyn PartitionExecutor> = schema_exec_concrete.clone();

        let (lk_raw, lk_headers) = signed_batch_get(
            &leading_key.access_key,
            leading_key.secret_access_key.expose_secret(),
            amz_date,
            body.as_ref(),
        );
        let lk_ctx = TableAuthContext {
            op: Some(TargetOp::BatchGetItem),
            body: Some(&body),
            executor: Some(&schema_exec),
            ..Default::default()
        };

        for (code, secret_detail) in [
            (
                DynamoErrorCode::InternalServerError,
                "internal-schema-controller-timeout",
            ),
            (
                DynamoErrorCode::ProvisionedThroughputExceededException,
                "internal-schema-rpc-saturated",
            ),
        ] {
            *schema_exec_concrete.resolve_err.lock() = Some(DynamoError::new(code, secret_detail));
            let err = verifier
                .verify_and_authorize_ctx_at(
                    sig_post(&lk_headers, &lk_raw),
                    "dynamodb:BatchGetItem",
                    Some("orders"),
                    false,
                    &lk_ctx,
                    now_secs,
                )
                .await
                .expect_err("transient schema lookup failure must fail closed");
            assert_eq!(err.code, DynamoErrorCode::InternalServerError);
            assert_eq!(
                err.code.http_status(),
                http::StatusCode::INTERNAL_SERVER_ERROR
            );
            assert_eq!(err.message, AUTHZ_BACKEND_ERROR_MSG);
            assert!(!err.message.contains(secret_detail));
            assert!(
                capture.snapshot().contains(secret_detail),
                "schema lookup failure detail must be logged"
            );
        }

        // Missing table (ResourceNotFoundException) keeps AccessDeniedException.
        *schema_exec_concrete.resolve_err.lock() =
            Some(DynamoError::not_found("table 'orders' not found"));
        let not_found_err = verifier
            .verify_and_authorize_ctx_at(
                sig_post(&lk_headers, &lk_raw),
                "dynamodb:BatchGetItem",
                Some("orders"),
                false,
                &lk_ctx,
                now_secs,
            )
            .await
            .expect_err("missing table under LeadingKeys policy must remain AccessDenied");
        assert_eq!(not_found_err.code, DynamoErrorCode::AccessDeniedException);
        *schema_exec_concrete.resolve_err.lock() = None;

        // Missing partition key in the request keeps AccessDeniedException when schema resolves.
        let missing_pk_body = Arc::new(json!({
            "RequestItems": { "orders": { "Keys": [{ "other": { "S": "ord-1" } }] } }
        }));
        let (missing_pk_raw, missing_pk_headers) = signed_batch_get(
            &leading_key.access_key,
            leading_key.secret_access_key.expose_secret(),
            amz_date,
            missing_pk_body.as_ref(),
        );
        let missing_pk_ctx = TableAuthContext {
            op: Some(TargetOp::BatchGetItem),
            body: Some(&missing_pk_body),
            executor: Some(&schema_exec),
            ..Default::default()
        };
        let missing_pk_err = verifier
            .verify_and_authorize_ctx_at(
                sig_post(&missing_pk_headers, &missing_pk_raw),
                "dynamodb:BatchGetItem",
                Some("orders"),
                false,
                &missing_pk_ctx,
                now_secs,
            )
            .await
            .expect_err("request missing partition key must fail with AccessDeniedException");
        assert_eq!(missing_pk_err.code, DynamoErrorCode::AccessDeniedException);

        // Transient schema refresh failure on mismatch (Ok(true) branch) -> 500 without detail.
        const REFRESH_SECRET: &str = "internal-schema-refresh-mismatch-detail";
        *schema_exec_concrete.refresh_err.lock() = Some(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            REFRESH_SECRET,
        ));
        let refresh_err = verifier
            .verify_and_authorize_ctx_at(
                sig_post(&missing_pk_headers, &missing_pk_raw),
                "dynamodb:BatchGetItem",
                Some("orders"),
                false,
                &missing_pk_ctx,
                now_secs,
            )
            .await
            .expect_err("failed schema refresh on mismatch must fail with 500");
        assert_eq!(refresh_err.code, DynamoErrorCode::InternalServerError);
        assert_eq!(refresh_err.message, AUTHZ_BACKEND_ERROR_MSG);
        assert!(!refresh_err.message.contains(REFRESH_SECRET));
        assert!(capture.snapshot().contains(REFRESH_SECRET));

        // Transient schema refresh failure on Query extraction error (Err branch) -> 500, not denial.
        const QUERY_REFRESH_SECRET: &str = "internal-query-schema-refresh-detail";
        let bad_query_body = Arc::new(json!({
            "TableName": "orders",
            "IndexName": "unknown_gsi",
            "KeyConditionExpression": "pk = :pk",
            "ExpressionAttributeValues": { ":pk": { "S": "ord-1" } }
        }));
        let (query_raw, query_headers) = signed_dynamo_request(
            &leading_key.access_key,
            leading_key.secret_access_key.expose_secret(),
            amz_date,
            "DynamoDB_20120810.Query",
            bad_query_body.as_ref(),
        );
        let query_ctx = TableAuthContext {
            op: Some(TargetOp::Query),
            body: Some(&bad_query_body),
            executor: Some(&schema_exec),
            ..Default::default()
        };
        *schema_exec_concrete.refresh_err.lock() = Some(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            QUERY_REFRESH_SECRET,
        ));
        let query_refresh_err = verifier
            .verify_and_authorize_ctx_at(
                sig_post(&query_headers, &query_raw),
                "dynamodb:Query",
                Some("orders"),
                false,
                &query_ctx,
                now_secs,
            )
            .await
            .expect_err("failed schema refresh after Query mismatch must fail with 500");
        assert_eq!(query_refresh_err.code, DynamoErrorCode::InternalServerError);
        assert_eq!(query_refresh_err.message, AUTHZ_BACKEND_ERROR_MSG);
        assert!(!query_refresh_err.message.contains(QUERY_REFRESH_SECRET));
        assert!(capture.snapshot().contains(QUERY_REFRESH_SECRET));

        *schema_exec_concrete.refresh_err.lock() = None;
        let query_deny_err = verifier
            .verify_and_authorize_ctx_at(
                sig_post(&query_headers, &query_raw),
                "dynamodb:Query",
                Some("orders"),
                false,
                &query_ctx,
                now_secs,
            )
            .await
            .expect_err("unknown Query IndexName without refresh failure must remain AccessDenied");
        assert_eq!(query_deny_err.code, DynamoErrorCode::AccessDeniedException);
    }
}
