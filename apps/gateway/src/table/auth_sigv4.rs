//! Thin DynamoDB protocol-error adapter over [`gateway_kit::sigv4::GatewaySigV4Authorizer`]
//! with lazy `dynamodb:LeadingKeys` context extraction.

pub use auth::sigv4::SigV4Request;

use crate::table::{
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode},
    leading_keys::LeadingKeysError,
    mapper::{TableOpSpec, TargetOp},
    vector::embedding::{self, Embedded, EmbeddingCache, Job},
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
    security::FrontDoorTransport,
    sigv4::{
        GatewaySigV4Authorizer, GatewaySigV4Error, QuarantineMode, SigV4AuthzInput,
        VerificationFreshness,
    },
};
use http::HeaderMap;
use serde_json::Value;
use std::{net::IpAddr, sync::Arc};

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
    pub spec: Option<&'static TableOpSpec>,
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
            spec: None,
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
    spec: &'static TableOpSpec,
    table: String,
    body: Arc<Value>,
    branch_ctx: Option<TableBranchContext>,
    executor: Arc<dyn PartitionExecutor>,
}

impl LeadingKeysContext {
    fn from_auth_ctx(table_name: Option<&str>, ctx: &TableAuthContext<'_>) -> Option<Self> {
        match (ctx.spec, table_name, ctx.body, ctx.executor) {
            (Some(spec), Some(table), Some(body), Some(executor)) => Some(Self {
                spec,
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
    pub(crate) fn from_authorizer(inner: GatewaySigV4Authorizer) -> Self {
        Self { inner }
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

    async fn verify_ctx(
        &self,
        request: SigV4Request<'_>,
        is_write: bool,
        ctx: &TableAuthContext<'_>,
        now_secs: u64,
    ) -> Result<gateway_kit::sigv4::VerifiedSigV4Session, DynamoError> {
        self.inner
            .verify_session_at_with_freshness(
                request,
                QuarantineMode::WriteOrConfiguredReads { is_write },
                now_secs,
                ctx.freshness,
            )
            .await
            .map_err(map_gateway_error)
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
        let verified = self.verify_ctx(request, is_write, ctx, now_secs).await?;

        let resource_arn = self
            .resolve_target_resource_arn(table_name, verified.namespace(), ctx)
            .await?;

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
        let op_requires_leading_keys = ctx.spec.is_some_and(TableOpSpec::requires_leading_keys);
        let loader = move |needs: &ContextNeeds| -> Result<LazyResourceContext, GatewaySigV4Error> {
            let mut leading_keys = Vec::new();
            if needs.needs_leading_keys {
                if let Some(lctx) = leading_ctx.as_ref() {
                    leading_keys = crate::table::leading_keys::extract_for_table_with_branch(
                        lctx.spec,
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
                    resource_arn,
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

        Ok(into_auth_identity(verified))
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
        let verified = self
            .verify_ctx(request, is_write, ctx, model::time::now_secs())
            .await?;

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

        Ok(into_auth_identity(verified))
    }

    /// Verify SigV4 authentication without policy evaluation (used to prevent unauthenticated
    /// error-oracle responses when a caller supplies a malformed or tampered stream token).
    pub async fn verify_session_only_ctx(
        &self,
        request: SigV4Request<'_>,
        is_write: bool,
        ctx: &TableAuthContext<'_>,
    ) -> Result<AuthIdentity, DynamoError> {
        let verified = self
            .verify_ctx(request, is_write, ctx, model::time::now_secs())
            .await?;
        Ok(into_auth_identity(verified))
    }

    /// Private search capability. The caller supplies the signed search context,
    /// never a provider, account, region, or endpoint.
    pub(crate) async fn embed_query(
        &self,
        request: SigV4Request<'_>,
        ctx: &TableAuthContext<'_>,
        pool: &transport::AgentPool,
        cache: &EmbeddingCache,
        job: &Job,
    ) -> Result<Embedded, DynamoError> {
        use contracts::auto_rag::rpc::{
            EMBED_QUERY_MS, EmbedError, EmbedQuery, IndexVersion, QueryEmbedding, QueryInput,
        };
        let index = &job.index;
        let denied = || DynamoError::access_denied("query embedding denied");
        let timeout = || DynamoError::new(DynamoErrorCode::InternalServerError, "ProviderTimeout");
        let start = model::time::now_ms();
        let deadline_ms = job.deadline_ms.min(start.saturating_add(EMBED_QUERY_MS));
        if deadline_ms <= start {
            return Err(timeout());
        }
        let run = async {
            let spec = ctx
                .spec
                .filter(|s| {
                    matches!(
                        s.op,
                        TargetOp::QueryVectors
                            | TargetOp::HybridSearch
                            | TargetOp::MultiVectorSearch
                    )
                })
                .ok_or_else(denied)?;
            let tables = spec.tables(ctx.body.ok_or_else(denied)?)?;
            let [table] = tables.as_slice() else {
                return Err(denied());
            };
            let table = *table;
            let ctx = TableAuthContext {
                freshness: VerificationFreshness::LiveControlPlane,
                ..*ctx
            };
            let caller = self
                .verify_and_authorize_ctx(request, spec.iam_action, Some(table), false, &ctx)
                .await?;
            let executor = Arc::clone(ctx.executor.ok_or_else(denied)?);
            let selector = ctx.branch_ctx.cloned();
            let name = table.to_owned();
            let (schema, branch) = tokio::task::spawn_blocking(move || {
                if let Some(selector) = selector {
                    if selector.as_of_ms.is_some() {
                        return Err(DynamoError::validation("snapshot embedding unavailable"));
                    }
                    let id = BranchId::parse(selector.branch_name.as_deref().unwrap_or_default())
                        .map_err(|_| denied())?;
                    if !id.is_main() {
                        let branch = executor
                            .branch_port()
                            .ok_or_else(denied)?
                            .get_branch(&id)?
                            .ok_or_else(denied)?;
                        if branch.branch_id != id
                            || branch.status != BranchStatus::Active
                            || !matches!(branch.scope, BranchScope::Table(t) if t == name)
                        {
                            return Err(denied());
                        }
                        return Ok((
                            executor.resolve_branch_schema(&name, &selector)?,
                            Some((id, branch.base_generation, branch.base_timestamp_ms)),
                        ));
                    }
                }
                Ok((executor.resolve_schema(&name)?, None))
            })
            .await
            .map_err(|_| denied())??;
            if schema.name != table || schema.user_namespace() != Some(&caller.namespace) {
                return Err(denied());
            }
            let valid = if spec.op == TargetOp::MultiVectorSearch {
                schema.multi_vector_indexes.iter().any(|v| v.name == *index)
            } else {
                schema.vector_indexes.iter().any(|v| v.name == *index)
            };
            if !valid {
                return Err(DynamoError::validation(
                    "missing or incompatible embedding index",
                ));
            }
            let expected = IndexVersion::resolve(&schema, index)
                .map_err(|_| DynamoError::validation("index requires an explicit vector"))?;
            let region = self.inner.region();
            let arn = Arn::rag_provider(region, &caller.namespace, &expected.binding.provider_id)
                .to_gamja_arn();
            let invoke = self
                .verify_and_authorize_resource_arn_ctx(
                    request,
                    contracts::iam_actions::rag::INVOKE,
                    arn,
                    false,
                    &ctx,
                )
                .await?;
            if invoke != caller {
                return Err(denied());
            }
            let mut q = EmbedQuery {
                account: caller.namespace,
                region: region.into(),
                branch,
                expected,
                input: QueryInput::Revalidate,
                deadline_ms,
            };
            let scope = embedding::scope(&q)?;
            let client = pool.autorag_client().map_err(|_| denied())?;
            let send = async |q| {
                client.embed_query(q).await.map_err(|e| match e {
                    EmbedError::Denied => denied(),
                    EmbedError::InvalidInput => DynamoError::validation("invalid embedding input"),
                    EmbedError::ProviderTimeout => timeout(),
                    EmbedError::InvalidResult => DynamoError::new(
                        DynamoErrorCode::InternalServerError,
                        "invalid embedding result",
                    ),
                    EmbedError::StaleBinding => DynamoError::validation("stale embedding binding"),
                })
            };
            // The Agent checks serving source, generation and branch ownership even
            // for a warm request. Only a miss may send text to the provider.
            let (version, _) = send(q.clone()).await?;
            let (vector, cached) = match &job.input {
                QueryInput::Revalidate => (Vec::new(), false),
                QueryInput::Text(text) => {
                    if let Some(vector) =
                        cache.get(&embedding::key(scope, version.schema_version, text))
                    {
                        (vector, true)
                    } else {
                        q.input = job.input.clone();
                        let (_, QueryEmbedding::Vector(vector)) = send(q).await? else {
                            return Err(DynamoError::new(
                                DynamoErrorCode::InternalServerError,
                                "invalid embedding result",
                            ));
                        };
                        (vector, false)
                    }
                }
            };
            Ok(Embedded {
                version,
                scope,
                vector,
                cached,
            })
        };
        tokio::time::timeout(std::time::Duration::from_millis(deadline_ms - start), run)
            .await
            .map_err(|_| timeout())?
    }

    pub fn table_arn(&self, namespace: &str, table_name: &str) -> String {
        Arn::table(self.inner.region(), namespace, table_name).to_gamja_arn()
    }

    async fn resolve_target_resource_arn(
        &self,
        table_name: Option<&str>,
        caller_namespace: &str,
        ctx: &TableAuthContext<'_>,
    ) -> Result<String, DynamoError> {
        let Some(table) = table_name else {
            return Ok("*".to_owned());
        };
        if contracts::table::is_platform_table_name(table) {
            return Err(DynamoError::access_denied(format!(
                "access to platform-managed table '{table}' is forbidden"
            )));
        }
        if ctx.spec.is_some_and(|s| s.op == TargetOp::CreateTable) {
            contracts::authz::validate_namespace(caller_namespace)
                .map_err(|_| DynamoError::access_denied("invalid caller namespace"))?;
            return Ok(self.table_arn(caller_namespace, table));
        }
        let Some(executor) = ctx.executor else {
            return Err(DynamoError::new(
                DynamoErrorCode::InternalServerError,
                AUTHZ_BACKEND_ERROR_MSG,
            ));
        };
        let executor = Arc::clone(executor);
        let lookup_name = table.to_owned();
        let resolved = tokio::task::spawn_blocking(move || executor.resolve_schema(&lookup_name))
            .await
            .map_err(|_| {
                DynamoError::new(
                    DynamoErrorCode::InternalServerError,
                    AUTHZ_BACKEND_ERROR_MSG,
                )
            })?;
        match resolved {
            Ok(schema) => {
                let Some(owner_ns) = schema.user_namespace() else {
                    return Err(DynamoError::access_denied(format!(
                        "access to platform-managed table '{table}' is forbidden"
                    )));
                };
                contracts::authz::validate_namespace(owner_ns)
                    .map_err(|_| DynamoError::access_denied("invalid table owner namespace"))?;
                let arn = self.table_arn(owner_ns, table);
                if let Some(exec) = ctx.executor {
                    exec.lock_authz_schema(table, schema);
                }
                Ok(arn)
            }
            Err(err) if err.code == DynamoErrorCode::ResourceNotFoundException => {
                contracts::authz::validate_namespace(caller_namespace)
                    .map_err(|_| DynamoError::access_denied("invalid caller namespace"))?;
                if let Some(exec) = ctx.executor {
                    exec.lock_authz_absent(table);
                }
                Ok(self.table_arn(caller_namespace, table))
            }
            Err(err) => Err(err),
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

fn into_auth_identity(verified: gateway_kit::sigv4::VerifiedSigV4Session) -> AuthIdentity {
    let namespace = verified.namespace().to_owned();
    AuthIdentity {
        access_key: verified.access_key,
        namespace,
        principal: verified.session.credential.principal,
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
