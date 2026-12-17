//! Data API rollback authorization and bounded owner cleanup.

use super::{
    RdsDataApiApp, build_session, data_api_sigv4_request,
    error::{DataApiError, parse_json, to_json_vec},
    parse_cluster_from_arn,
    plane::{classify_data_api_plane, data_api_plane_error, freshness_for_data_api_path},
    secret::validate_secret_arn,
    tx_token::{TxCallerIdentity, decode_tx_token},
    types::{RollbackTransactionRequest, RollbackTransactionResponse},
};
use crate::rdb::auth::rds_data_sigv4::RdsDataAuthzOutcome;
use contracts::iam_actions::rds_data as iam;
use gateway_kit::{http::BudgetedBody, plane::PreAuthPermit, security::FrontDoorTransport};
use http::request::Parts;
use std::sync::Arc;
use tokio::sync::oneshot;

impl RdsDataApiApp {
    pub(super) async fn handle_rollback_tx(
        &self,
        preauth: PreAuthPermit,
        parts: &Parts,
        body: BudgetedBody,
        transport: FrontDoorTransport,
    ) -> std::result::Result<Vec<u8>, DataApiError> {
        let req: RollbackTransactionRequest = parse_json(&body)?;
        let target =
            parse_cluster_from_arn(&req.resource_arn, self.verifier.region(), &self.cluster)?;
        let secret_arn = req
            .secret_arn
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| validate_secret_arn(Some(s)))
            .transpose()?;
        let outcome = self
            .verifier
            .verify_and_authorize_outcome(
                data_api_sigv4_request(parts, &body),
                iam::ROLLBACK_TRANSACTION,
                &target.resource_arn,
                secret_arn,
                transport,
                freshness_for_data_api_path("/RollbackTransaction"),
            )
            .await?;
        let plane_class = classify_data_api_plane("/RollbackTransaction");
        match outcome {
            RdsDataAuthzOutcome::Allowed(id) => {
                target.require_namespace(&id.namespace)?;
                let _plane = preauth.handoff(plane_class).map_err(data_api_plane_error)?;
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
                    self.backend.rollback_tx(&session, tx_token.tx_id),
                )
                .await
                .map_err(|_| DataApiError::timeout("RollbackTransaction timed out"))?
                .map_err(DataApiError::from_rdb_error)?;

                to_json_vec(&RollbackTransactionResponse {
                    transaction_status: "Rollback Complete".to_owned(),
                })
            }
            RdsDataAuthzOutcome::Denied {
                principal,
                namespace,
                error,
            } => {
                target.require_namespace(&namespace)?;
                let caller = TxCallerIdentity {
                    principal: &principal,
                    namespace: &namespace,
                };
                let Ok(tx_token) = decode_tx_token(
                    &self.tx_token_key,
                    &req.transaction_id,
                    &target.resource_arn,
                    caller,
                ) else {
                    return Err(error);
                };
                let session = build_session(
                    target.cluster,
                    None,
                    None,
                    tx_token.user.clone(),
                    Some(&tx_token),
                )?;
                let backend = Arc::clone(&self.backend);
                let request_timeout = self.request_timeout;
                let rollback = async move {
                    let _ = tokio::time::timeout(
                        request_timeout,
                        backend.rollback_tx(&session, tx_token.tx_id),
                    )
                    .await;
                };
                if let Ok(plane) = preauth.handoff(plane_class) {
                    let _ = tokio::spawn(async move {
                        let _plane = plane;
                        rollback.await;
                    })
                    .await;
                } else {
                    let deferred = Arc::clone(&self.deferred_rollback);
                    let (started, wait_for_slot) = oneshot::channel();
                    tokio::spawn(async move {
                        // Each queued cleanup keeps its original body reservation until it
                        // gets the single deferred slot, even if its HTTP request is canceled.
                        let _slot = deferred.lock().await;
                        drop(body);
                        let _ = started.send(());
                        rollback.await;
                    });
                    let _ = wait_for_slot.await;
                }
                Err(error)
            }
        }
    }
}
