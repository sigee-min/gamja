//! `:8086` AWS RDS Data API (`RDSDataService`) REST JSON HTTP/1.1 router & server.
//!
//! Strictly stateless across `gamja-gw-rdb` replicas: transaction context is carried inside an
//! HMAC-SHA256-authenticated `transactionId` token ([`tx_token::StatelessTxToken`]) with zero
//! pod-local volatile transaction state.

pub mod error;
mod http_server;
pub mod params;
pub(crate) mod plane;
mod result_cap;
mod rollback;
pub mod secret;
mod stack;
pub mod tx_token;
pub mod types;

pub use http_server::serve_data_api;
pub use tx_token::{StatelessTxToken, TX_TOKEN_DOMAIN, TxCallerIdentity};

use crate::auth::RdsDataVerifier;
use auth::sigv4::SigV4Request;
use bytes::{Buf, Bytes};
use contracts::{
    authz::parse_arn,
    iam_actions::rds_data as iam,
    rdb::{RdbPort, RdbSessionContext},
};
use error::{DataApiError, body_collect_error_response, parse_json, to_http_error, to_json_vec};
use gateway_kit::{
    http::{BodyByteBudget, request_id, with_request_id_span},
    plane::{PlaneIsolation, PreAuthPermit},
};
use http::{Method, Request, Response, request::Parts};
use http_body_util::Full;
use http_server::{collect_budgeted_body, ok_json_response};
use hyper::body::{Body, Incoming};
use params::{bind_parameters, rewrite_named_sql};
use plane::{
    classify_data_api_plane, data_api_plane_error, freshness_for_data_api_path,
    plane_rejection_response,
};
use secret::{SecretResolver, resolve_and_verify_db_user, validate_secret_arn};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::Mutex;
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
                &parts.headers,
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
                    let mut resp = ok_json_response(json_bytes, &req_id);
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

    async fn handle_execute(
        &self,
        preauth: PreAuthPermit,
        sig_req: SigV4Request<'_>,
        body: &[u8],
        transport: gateway_kit::security::FrontDoorTransport,
    ) -> std::result::Result<result_cap::ExecuteHttpPayload, DataApiError> {
        let req: ExecuteStatementRequest = parse_json(body)?;
        let target =
            parse_cluster_from_arn(&req.resource_arn, self.verifier.region(), &self.cluster)?;
        let secret_arn = validate_secret_arn(req.secret_arn.as_deref())?;
        let id = self
            .verifier
            .verify_and_authorize_with_freshness(
                sig_req,
                iam::EXECUTE_STATEMENT,
                &target.resource_arn,
                Some(secret_arn),
                transport,
                freshness_for_data_api_path("/Execute"),
            )
            .await?;
        target.require_namespace(&id.namespace)?;
        let _plane = preauth
            .handoff(classify_data_api_plane("/Execute"))
            .map_err(data_api_plane_error)?;
        let cap = result_cap::parse_result_cap_headers(sig_req.headers)?;
        let caller = TxCallerIdentity {
            principal: &id.principal,
            namespace: &id.namespace,
        };
        let tx_token = req
            .transaction_id
            .as_deref()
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
        let session = build_session(
            target.cluster,
            req.database.clone(),
            req.schema.clone(),
            db_user,
            tx_token.as_ref(),
        )?;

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
        let target =
            parse_cluster_from_arn(&req.resource_arn, self.verifier.region(), &self.cluster)?;
        let secret_arn = validate_secret_arn(req.secret_arn.as_deref())?;
        let id = self
            .verifier
            .verify_and_authorize_with_freshness(
                sig_req,
                iam::BATCH_EXECUTE_STATEMENT,
                &target.resource_arn,
                Some(secret_arn),
                transport,
                freshness_for_data_api_path("/BatchExecute"),
            )
            .await?;
        target.require_namespace(&id.namespace)?;
        let _plane = preauth
            .handoff(classify_data_api_plane("/BatchExecute"))
            .map_err(data_api_plane_error)?;
        let caller = TxCallerIdentity {
            principal: &id.principal,
            namespace: &id.namespace,
        };
        let tx_token = req
            .transaction_id
            .as_deref()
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
        let session = build_session(
            target.cluster,
            req.database,
            req.schema,
            db_user,
            tx_token.as_ref(),
        )?;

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
            .map(|r| UpdateResult {
                generated_fields: r
                    .rows
                    .first()
                    .map(|row| row.values.iter().map(field_from_rdb).collect())
                    .unwrap_or_default(),
            })
            .collect();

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
        let target =
            parse_cluster_from_arn(&req.resource_arn, self.verifier.region(), &self.cluster)?;
        let secret_arn = validate_secret_arn(req.secret_arn.as_deref())?;
        let id = self
            .verifier
            .verify_and_authorize_with_freshness(
                sig_req,
                iam::BEGIN_TRANSACTION,
                &target.resource_arn,
                Some(secret_arn),
                transport,
                freshness_for_data_api_path("/BeginTransaction"),
            )
            .await?;
        target.require_namespace(&id.namespace)?;
        let _plane = preauth
            .handoff(classify_data_api_plane("/BeginTransaction"))
            .map_err(data_api_plane_error)?;
        let db_user = resolve_and_verify_db_user(
            self.secret_resolver.as_deref(),
            self.backend.as_ref(),
            &target.cluster,
            secret_arn,
            &id.secret_creds,
        )
        .await?;

        let session = build_session(target.cluster, req.database, req.schema, db_user, None)?;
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
        let target =
            parse_cluster_from_arn(&req.resource_arn, self.verifier.region(), &self.cluster)?;
        let secret_arn = req
            .secret_arn
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| validate_secret_arn(Some(s)))
            .transpose()?;
        let id = self
            .verifier
            .verify_and_authorize_with_freshness(
                sig_req,
                iam::COMMIT_TRANSACTION,
                &target.resource_arn,
                secret_arn,
                transport,
                freshness_for_data_api_path("/CommitTransaction"),
            )
            .await?;
        target.require_namespace(&id.namespace)?;
        let _plane = preauth
            .handoff(classify_data_api_plane("/CommitTransaction"))
            .map_err(data_api_plane_error)?;

        let caller = TxCallerIdentity {
            principal: &id.principal,
            namespace: &id.namespace,
        };
        let tx_token = decode_tx_token(
            &self.tx_token_key,
            &req.transaction_id,
            &target.resource_arn,
            caller,
        )?;
        let session = build_session(
            target.cluster,
            None,
            None,
            tx_token.user.clone(),
            Some(&tx_token),
        )?;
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

#[cfg(test)]
mod arn_tests {
    use super::parse_cluster_from_arn;

    #[test]
    fn parse_cluster_from_arn_accepts_aws_and_gamja_spellings_and_returns_canonical_resource() {
        for raw in [
            "arn:aws:rds:us-east-1:000000000000:cluster:orders",
            "arn:aws:rds:us-east-1:root:cluster:orders",
            "arn:gamja:rdb:us-east-1:root:cluster:orders",
            "arn:gamja:rdb:us-east-1:000000000000:cluster:orders",
        ] {
            let target = parse_cluster_from_arn(raw, "us-east-1", "orders").unwrap();
            let cluster = target.cluster;
            let resource = target.resource_arn;
            assert_eq!(cluster, "orders", "{raw}");
            assert_eq!(
                resource, "arn:gamja:rdb:us-east-1:root:cluster:orders",
                "{raw}"
            );
        }
        for bad in [
            "arn:aws:rds:us-east-1:tenant-a:db:main",
            "arn:aws:s3:::bucket",
            "arn:gamja:table:us-east-1:root:table/orders",
            "arn:other:rds:us-east-1:root:cluster:orders",
            "arn:aws:rds:us-east-1:root:cluster:",
            "not-an-arn",
        ] {
            assert!(
                parse_cluster_from_arn(bad, "us-east-1", "orders").is_err(),
                "{bad}"
            );
        }
    }
}
