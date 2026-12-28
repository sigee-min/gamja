//! `:8086` AWS RDS Data API (`RDSDataService`) REST JSON HTTP/1.1 router & server.
//!
//! Strictly stateless across `gamja-gw-rdb` replicas: transaction context is carried inside an
//! HMAC-SHA256-authenticated `transactionId` token ([`tx_token::StatelessTxToken`]) with zero
//! pod-local volatile transaction state.

pub mod error;
pub mod params;
pub(crate) mod plane;
mod result_cap;
mod rollback;
pub mod secret;
mod stack;
pub mod tx_token;
pub mod types;

pub use tx_token::{StatelessTxToken, TX_TOKEN_DOMAIN, TxCallerIdentity};

use crate::rdb::auth::{RdsDataIdentity, RdsDataVerifier};
use auth::sigv4::SigV4Request;
use bytes::{Buf, Bytes};
use contracts::{
    authz::parse_arn,
    controller::PeerRole,
    iam_actions::rds_data as iam,
    rdb::{RdbPort, RdbSessionContext},
};
use error::{DataApiError, body_collect_error_response, parse_json, to_http_error, to_json_vec};
use gateway_kit::{
    http::{
        BodyByteBudget, ClusterTlsSlot, HttpServerConfig, collect_budgeted_body,
        parse_content_length, request_id, response_with_request_id, serve_api_http,
        with_request_id_span,
    },
    plane::{PlaneIsolation, PlanePermit, PreAuthPermit},
};
use http::{Method, Request, Response, StatusCode, request::Parts};
use http_body_util::Full;
use hyper::body::{Body, Incoming};
use params::{bind_parameters, rewrite_named_sql};
use plane::{
    classify_data_api_plane, data_api_plane_error, freshness_for_data_api_path,
    plane_rejection_response,
};
use secret::{SecretResolver, resolve_and_verify_db_user, validate_secret_arn};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Mutex, watch},
};
use tx_token::{decode_tx_token, encode_tx_token};
use types::{
    BatchExecuteStatementRequest, BatchExecuteStatementResponse, BeginTransactionRequest,
    BeginTransactionResponse, CommitTransactionRequest, CommitTransactionResponse,
    ExecuteStatementRequest, UpdateResult, field_from_rdb,
};
use zeroize::Zeroizing;

/// Runtime options for [`RdsDataApiApp`].
pub struct DataApiOptions {
    pub cluster: String,
    pub tx_token_key: Zeroizing<[u8; 32]>,
    pub plane: Arc<PlaneIsolation>,
    pub max_body_bytes: usize,
    pub max_inflight_body_bytes: usize,
    pub body_read_timeout: Duration,
    pub request_timeout: Duration,
}

/// Shared stateless AWS RDS Data API (`RDSDataService`) application.
pub struct RdsDataApiApp {
    backend: Arc<dyn RdbPort>,
    verifier: Arc<RdsDataVerifier>,
    secret_resolver: Option<Arc<dyn SecretResolver>>,
    cluster: String,
    tx_token_key: Zeroizing<[u8; 32]>,
    plane: Arc<PlaneIsolation>,
    body_budget: Arc<BodyByteBudget>,
    max_body_bytes: usize,
    body_read_timeout: Duration,
    request_timeout: Duration,
    deferred_rollback: Arc<Mutex<()>>,
}

impl RdsDataApiApp {
    pub fn new(
        backend: Arc<dyn RdbPort>,
        verifier: Arc<RdsDataVerifier>,
        secret_resolver: Option<Arc<dyn SecretResolver>>,
        options: DataApiOptions,
    ) -> Arc<Self> {
        let budget_limit = options
            .max_inflight_body_bytes
            .max(options.max_body_bytes.max(1));
        Arc::new(Self {
            backend,
            verifier,
            secret_resolver,
            cluster: options.cluster,
            tx_token_key: options.tx_token_key,
            plane: options.plane,
            body_budget: Arc::new(BodyByteBudget::new(budget_limit)),
            max_body_bytes: options.max_body_bytes,
            body_read_timeout: options.body_read_timeout,
            request_timeout: options.request_timeout,
            deferred_rollback: Arc::new(Mutex::new(())),
        })
    }

    pub fn plane(&self) -> &Arc<PlaneIsolation> {
        &self.plane
    }

    pub fn body_budget(&self) -> &Arc<BodyByteBudget> {
        &self.body_budget
    }

    pub async fn handle_http(self: Arc<Self>, req: Request<Incoming>) -> Response<Full<Bytes>> {
        self.handle_http_body(req).await
    }

    pub async fn handle_http_body<B>(self: Arc<Self>, req: Request<B>) -> Response<Full<Bytes>>
    where
        B: Body + Unpin,
        B::Data: Buf,
    {
        let (parts, body) = req.into_parts();
        let Ok(req_id_val) = request_id(&parts) else {
            return gateway_kit::http::request_id_unavailable_response();
        };
        let req_id = req_id_val.to_string();
        with_request_id_span(req_id_val, async move {
            let transport = self.verifier.resolve_edge_transport(
                parts.extensions.get::<SocketAddr>().map(SocketAddr::ip),
                gateway_kit::http::verified_peer(&parts.extensions),
                &parts.headers,
            );

            if parts.method != Method::POST {
                return to_http_error(
                    &DataApiError::bad_request("RDS Data API requires HTTP POST"),
                    &req_id,
                );
            }

            let preauth = match self.plane.try_acquire_preauth() {
                Ok(permit) => permit,
                Err(rej) => return plane_rejection_response(rej, &req_id),
            };

            let body_bytes = match collect_budgeted_body(
                body,
                parse_content_length(&parts.headers),
                self.max_body_bytes,
                &self.body_budget,
                self.body_read_timeout,
            )
            .await
            {
                Ok(b) => b,
                Err(err) => return body_collect_error_response(err, &req_id),
            };

            let path = parts.uri.path();
            let sig_req = data_api_sigv4_request(&parts, &body_bytes);

            let mut truncated = false;
            let result = match path {
                _ if parts
                    .headers
                    .contains_key(contracts::headers::STACK_MUTATION) =>
                {
                    self.handle_stack(preauth, sig_req, transport).await
                }
                "/Execute" => self
                    .handle_execute(preauth, sig_req, body_bytes.as_bytes(), transport)
                    .await
                    .map(|out| {
                        truncated = out.truncated;
                        out.body
                    }),
                "/BatchExecute" => {
                    self.handle_batch_execute(preauth, sig_req, body_bytes.as_bytes(), transport)
                        .await
                }
                "/BeginTransaction" => {
                    self.handle_begin_tx(preauth, sig_req, body_bytes.as_bytes(), transport)
                        .await
                }
                "/CommitTransaction" => {
                    self.handle_commit_tx(preauth, sig_req, body_bytes.as_bytes(), transport)
                        .await
                }
                "/RollbackTransaction" => {
                    self.handle_rollback_tx(preauth, &parts, body_bytes, transport)
                        .await
                }
                _ => Err(DataApiError::not_found(format!(
                    "unknown RDS Data API route '{path}'"
                ))),
            };

            match result {
                Ok(json_bytes) => {
                    let mut resp = response_with_request_id(
                        StatusCode::OK,
                        "application/json",
                        json_bytes,
                        &req_id,
                    );
                    if truncated {
                        result_cap::attach_truncated_header(&mut resp);
                    }
                    resp
                }
                Err(err) => to_http_error(&err, &req_id),
            }
        })
        .await
    }

    async fn authorize_request<'a>(
        &self,
        preauth: PreAuthPermit,
        sig_req: SigV4Request<'_>,
        action: &str,
        resource_arn: &str,
        secret_arn: SecretArnArg<'a>,
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> std::result::Result<
        (ClusterTarget, Option<&'a str>, RdsDataIdentity, PlanePermit),
        DataApiError,
    > {
        let target = parse_cluster_from_arn(resource_arn, self.verifier.region(), &self.cluster)?;
        let secret_arn = match secret_arn {
            SecretArnArg::Required(raw) => Some(validate_secret_arn(raw)?),
            SecretArnArg::Optional(raw) => validate_optional_secret_arn(raw)?,
        };
        let path = sig_req.path;
        let id = self
            .verifier
            .verify_and_authorize_with_freshness(
                sig_req,
                action,
                &target.resource_arn,
                secret_arn,
                transport,
                freshness_for_data_api_path(path),
            )
            .await?;
        target.require_namespace(&id.namespace)?;
        let plane = preauth
            .handoff(classify_data_api_plane(path))
            .map_err(data_api_plane_error)?;
        Ok((target, secret_arn, id, plane))
    }

    async fn prepare_secret_session(
        &self,
        target: &ClusterTarget,
        id: &RdsDataIdentity,
        secret_arn: &str,
        transaction_id: Option<&str>,
        database: Option<String>,
        schema: Option<String>,
    ) -> std::result::Result<RdbSessionContext, DataApiError> {
        let caller = TxCallerIdentity {
            principal: &id.principal,
            namespace: &id.namespace,
        };
        let tx_token = transaction_id
            .map(|raw| decode_tx_token(&self.tx_token_key, raw, &target.resource_arn, caller))
            .transpose()?;
        let db_user = resolve_and_verify_db_user(
            self.secret_resolver.as_deref(),
            self.backend.as_ref(),
            &target.cluster,
            secret_arn,
            &id.secret_creds,
        )
        .await?;
        build_session(
            target.cluster.clone(),
            database,
            schema,
            db_user,
            tx_token.as_ref(),
        )
    }

    fn decode_tx_session(
        &self,
        target: &ClusterTarget,
        principal: &str,
        namespace: &str,
        transaction_id: &str,
    ) -> std::result::Result<(StatelessTxToken, RdbSessionContext), DataApiError> {
        let caller = TxCallerIdentity {
            principal,
            namespace,
        };
        let tx_token = decode_tx_token(
            &self.tx_token_key,
            transaction_id,
            &target.resource_arn,
            caller,
        )?;
        let session = build_session(
            target.cluster.clone(),
            None,
            None,
            tx_token.user.clone(),
            Some(&tx_token),
        )?;
        Ok((tx_token, session))
    }

    async fn handle_execute(
        &self,
        preauth: PreAuthPermit,
        sig_req: SigV4Request<'_>,
        body: &[u8],
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> std::result::Result<result_cap::ExecuteHttpPayload, DataApiError> {
        let req: ExecuteStatementRequest = parse_json(body)?;
        let (target, secret_arn, id, _plane) = self
            .authorize_request(
                preauth,
                sig_req,
                iam::EXECUTE_STATEMENT,
                &req.resource_arn,
                SecretArnArg::Required(req.secret_arn.as_deref()),
                transport,
            )
            .await?;
        let cap = result_cap::parse_result_cap_headers(sig_req.headers)?;
        let session = self
            .prepare_secret_session(
                &target,
                &id,
                secret_arn.unwrap_or_default(),
                req.transaction_id.as_deref(),
                req.database.clone(),
                req.schema.clone(),
            )
            .await?;

        let record_format = result_cap::validate_execute_options(&req)?;
        let (rewritten_sql, ordered_names) = rewrite_named_sql(&req.sql)?;
        let values = bind_parameters(&ordered_names, &req.parameters)?;

        let res = tokio::time::timeout(
            self.request_timeout,
            self.backend
                .execute_statement_capped(&session, &rewritten_sql, &values, cap),
        )
        .await
        .map_err(|_| DataApiError::timeout("SQL statement execution timed out"))?
        .map_err(DataApiError::from_rdb_error)?;

        result_cap::encode_execute_response(&req, record_format, &session.schema, &res, cap)
    }

    async fn handle_batch_execute(
        &self,
        preauth: PreAuthPermit,
        sig_req: SigV4Request<'_>,
        body: &[u8],
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> std::result::Result<Vec<u8>, DataApiError> {
        let req: BatchExecuteStatementRequest = parse_json(body)?;
        let (target, secret_arn, id, _plane) = self
            .authorize_request(
                preauth,
                sig_req,
                iam::BATCH_EXECUTE_STATEMENT,
                &req.resource_arn,
                SecretArnArg::Required(req.secret_arn.as_deref()),
                transport,
            )
            .await?;
        let session = self
            .prepare_secret_session(
                &target,
                &id,
                secret_arn.unwrap_or_default(),
                req.transaction_id.as_deref(),
                req.database,
                req.schema,
            )
            .await?;

        let (rewritten_sql, ordered_names) = rewrite_named_sql(&req.sql)?;
        let mut bound_sets = Vec::with_capacity(req.parameter_sets.len());
        for set in &req.parameter_sets {
            bound_sets.push(bind_parameters(&ordered_names, set)?);
        }

        let batch = tokio::time::timeout(
            self.request_timeout,
            self.backend
                .batch_execute(&session, &rewritten_sql, &bound_sets),
        )
        .await
        .map_err(|_| DataApiError::timeout("batch statement execution timed out"))?
        .map_err(DataApiError::from_rdb_error)?;

        let update_results = batch
            .results
            .iter()
            .map(|r| {
                let generated_fields = r
                    .rows
                    .first()
                    .map(|row| row.values.iter().map(field_from_rdb).collect())
                    .transpose()?
                    .unwrap_or_default();
                Ok(UpdateResult { generated_fields })
            })
            .collect::<Result<Vec<_>, DataApiError>>()?;

        to_json_vec(&BatchExecuteStatementResponse { update_results })
    }

    async fn handle_begin_tx(
        &self,
        preauth: PreAuthPermit,
        sig_req: SigV4Request<'_>,
        body: &[u8],
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> std::result::Result<Vec<u8>, DataApiError> {
        let req: BeginTransactionRequest = parse_json(body)?;
        let (target, secret_arn, id, _plane) = self
            .authorize_request(
                preauth,
                sig_req,
                iam::BEGIN_TRANSACTION,
                &req.resource_arn,
                SecretArnArg::Required(req.secret_arn.as_deref()),
                transport,
            )
            .await?;
        let session = self
            .prepare_secret_session(
                &target,
                &id,
                secret_arn.unwrap_or_default(),
                None,
                req.database,
                req.schema,
            )
            .await?;
        let resp = tokio::time::timeout(
            self.request_timeout,
            self.backend
                .begin_tx(&session, session.isolation, session.read_only),
        )
        .await
        .map_err(|_| DataApiError::timeout("BeginTransaction timed out"))?
        .map_err(DataApiError::from_rdb_error)?;

        let transaction_id = encode_tx_token(
            &self.tx_token_key,
            &StatelessTxToken {
                tx_id: resp.tx_id,
                resource_arn: target.resource_arn,
                database: session.database,
                schema: session.schema,
                user: session.user,
                caller_principal: id.principal,
                caller_namespace: id.namespace,
            },
        )?;
        to_json_vec(&BeginTransactionResponse { transaction_id })
    }

    async fn handle_commit_tx(
        &self,
        preauth: PreAuthPermit,
        sig_req: SigV4Request<'_>,
        body: &[u8],
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> std::result::Result<Vec<u8>, DataApiError> {
        let req: CommitTransactionRequest = parse_json(body)?;
        let (target, _secret_arn, id, _plane) = self
            .authorize_request(
                preauth,
                sig_req,
                iam::COMMIT_TRANSACTION,
                &req.resource_arn,
                SecretArnArg::Optional(req.secret_arn.as_deref()),
                transport,
            )
            .await?;
        let (tx_token, session) =
            self.decode_tx_session(&target, &id.principal, &id.namespace, &req.transaction_id)?;
        tokio::time::timeout(
            self.request_timeout,
            self.backend.commit_tx(&session, tx_token.tx_id),
        )
        .await
        .map_err(|_| DataApiError::timeout("CommitTransaction timed out"))?
        .map_err(DataApiError::from_rdb_error)?;

        to_json_vec(&CommitTransactionResponse {
            transaction_status: "Transaction Committed".to_owned(),
        })
    }
}

enum SecretArnArg<'a> {
    Required(Option<&'a str>),
    Optional(Option<&'a str>),
}

fn validate_optional_secret_arn(
    secret_arn: Option<&str>,
) -> std::result::Result<Option<&str>, DataApiError> {
    secret_arn
        .filter(|s| !s.trim().is_empty())
        .map(|s| validate_secret_arn(Some(s)))
        .transpose()
}

fn data_api_sigv4_request<'a>(parts: &'a Parts, body: &'a [u8]) -> SigV4Request<'a> {
    SigV4Request {
        method: parts.method.as_str(),
        path: parts.uri.path(),
        query: parts.uri.query().unwrap_or(""),
        headers: &parts.headers,
        body,
    }
}

struct ClusterTarget {
    cluster: String,
    resource_arn: String,
    namespace: String,
}

impl ClusterTarget {
    fn require_namespace(&self, namespace: &str) -> Result<(), DataApiError> {
        if self.namespace != namespace {
            return Err(DataApiError::access_denied(
                "resourceArn belongs to another namespace",
            ));
        }
        Ok(())
    }
}

/// Resolve the target cluster and the canonical `arn:gamja:rdb:` Authorizer resource from a
/// client `resourceArn` written in either the `arn:aws:rds:` or `arn:gamja:rdb:` spelling.
fn parse_cluster_from_arn(
    resource_arn: &str,
    region: &str,
    expected_cluster: &str,
) -> Result<ClusterTarget, DataApiError> {
    let arn = parse_arn(resource_arn)
        .map_err(|e| DataApiError::bad_request(format!("invalid resourceArn: {e}")))?;
    if arn.canonical_service() != "rdb" {
        return Err(DataApiError::bad_request(
            "resourceArn must target service 'rds' or 'rdb'",
        ));
    }
    let cluster = arn
        .resource
        .strip_prefix("cluster:")
        .filter(|id| {
            !id.is_empty() && !id.contains([':', '*', '?']) && !id.contains(char::is_whitespace)
        })
        .ok_or_else(|| {
            DataApiError::bad_request("resourceArn requires an explicit cluster:<id>")
        })?;
    if cluster != expected_cluster || arn.region != region || arn.namespace.is_empty() {
        return Err(DataApiError::access_denied(
            "resourceArn does not match the gateway cluster",
        ));
    }
    Ok(ClusterTarget {
        cluster: cluster.to_owned(),
        resource_arn: arn.to_gamja_arn(),
        namespace: arn.namespace,
    })
}

fn build_session(
    cluster: String,
    database: Option<String>,
    schema: Option<String>,
    user: String,
    tx_token: Option<&StatelessTxToken>,
) -> Result<RdbSessionContext, DataApiError> {
    if tx_token.is_some_and(|tx| tx.user != user) {
        return Err(DataApiError::access_denied(
            "transactionId belongs to another database role",
        ));
    }
    let db = database
        .or_else(|| tx_token.map(|t| t.database.clone()))
        .unwrap_or_else(|| "postgres".to_owned());
    let sch = schema
        .or_else(|| tx_token.map(|t| t.schema.clone()))
        .unwrap_or_else(|| "public".to_owned());
    Ok(RdbSessionContext {
        cluster,
        database: db,
        schema: sch.clone(),
        user,
        tx_id: tx_token.map(|t| t.tx_id),
        search_path: vec![sch],
        ..Default::default()
    })
}

/// Serve `:8086` HTTP/2 + HTTP/1.1 RDS Data API connections (mTLS allowlist: `Edge`) until
/// `stopping` fires; `:5432` pgwire is served separately.
pub async fn serve_data_api(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    app: Arc<RdsDataApiApp>,
    max_connections: usize,
    header_timeout: Duration,
    drain_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> model::Result<()> {
    serve_api_http(
        listener,
        tls,
        HttpServerConfig::api(max_connections, header_timeout, drain_timeout)
            .with_allowed_roles([PeerRole::Edge]),
        stopping,
        move |req, _peer| {
            let app = Arc::clone(&app);
            async move { app.handle_http(req).await }
        },
    )
    .await
}
