//! Multi-partition Two-Phase Commit (2PC) coordinator adapter for `TransactWriteItems`,
//! delegating all 2PC orchestration to [`transport::table_2pc::Table2pcCoordinator`].

mod executor;

pub use executor::PartitionExecutor;

use crate::table::error::{CancellationCode, DynamoError, DynamoErrorCode, DynamoErrorMapper};
use contracts::table::{
    ConditionCheck, TableConflict, TableConflictReason, TransactWriteAction, TransactWriteReq,
    TransactWriteResp,
};
use executor::GatewayTx2pcResolver;
use std::sync::Arc;
use transport::table_2pc::{Table2pcCoordinator, Tx2pcCancelKind, Tx2pcError};

/// Stateless 2PC coordinator adapter mapping [`Table2pcCoordinator`] outcomes into [`DynamoError`].
pub struct TransactCoordinator {}

impl TransactCoordinator {
    pub fn new(_executor: Arc<dyn PartitionExecutor>) -> Self {
        Self {}
    }

    /// Execute a 2PC transaction using a request-scoped [`PartitionExecutor`].
    pub fn execute_with_executor(
        &self,
        executor: &dyn PartitionExecutor,
        req: &TransactWriteReq,
    ) -> Result<TransactWriteResp, DynamoError> {
        let resolver = GatewayTx2pcResolver::new(executor);
        Table2pcCoordinator::execute(&resolver, req).map_err(|err| {
            if let Some(dynamo_err) = resolver.take_error() {
                return dynamo_err;
            }
            match err {
                Tx2pcError::Validation(msg) => DynamoError::validation(msg),
                Tx2pcError::SingleParticipant(err) => {
                    let Some((code, msg)) = (match &err {
                        model::Error::Conflict(msg) => {
                            CancellationCode::for_conflict(TableConflictReason::classify(msg))
                                .map(|c| (c, msg.to_string()))
                        }
                        _ => None,
                    }) else {
                        return DynamoErrorMapper::from_model_error(err);
                    };
                    let mut indices: Vec<usize> = match TableConflict::of(&err) {
                        Some(TableConflict::Condition(kind)) => req
                            .items
                            .iter()
                            .enumerate()
                            .filter(|(_, a)| {
                                matches!(
                                    (a.as_ref(), kind),
                                    (
                                        TransactWriteAction::ConditionCheck { .. },
                                        ConditionCheck::TxConditionCheck
                                    ) | (
                                        TransactWriteAction::Put {
                                            condition: Some(_),
                                            ..
                                        },
                                        ConditionCheck::TxPut
                                    ) | (
                                        TransactWriteAction::Update {
                                            condition: Some(_),
                                            ..
                                        },
                                        ConditionCheck::TxUpdate
                                    ) | (
                                        TransactWriteAction::Delete {
                                            condition: Some(_),
                                            ..
                                        },
                                        ConditionCheck::TxDelete
                                    )
                                )
                            })
                            .map(|(i, _)| i)
                            .collect(),
                        _ => Vec::new(),
                    };
                    if indices.is_empty() {
                        indices.extend(0..req.items.len());
                    }
                    let failures: Vec<_> = indices
                        .into_iter()
                        .map(|i| (i, code, msg.clone()))
                        .collect();
                    let mut error =
                        DynamoError::transaction_canceled_for_reasons(req.items.len(), &failures);
                    error.message = format!("Transaction cancelled: {msg}");
                    error
                }
                Tx2pcError::Canceled {
                    total_items,
                    failures,
                } => {
                    let mapped: Vec<_> = failures
                        .into_iter()
                        .map(|f| {
                            let code = match f.kind {
                                Tx2pcCancelKind::ConditionalCheckFailed => {
                                    CancellationCode::ConditionalCheckFailed
                                }
                                Tx2pcCancelKind::TransactionConflict => {
                                    CancellationCode::TransactionConflict
                                }
                                Tx2pcCancelKind::ProvisionedThroughputExceeded => {
                                    CancellationCode::ProvisionedThroughputExceeded
                                }
                                Tx2pcCancelKind::ValidationError => {
                                    CancellationCode::ValidationError
                                }
                            };
                            (f.index, code, f.message)
                        })
                        .collect();
                    DynamoError::transaction_canceled_for_reasons(total_items, &mapped)
                }
                Tx2pcError::Request(e) => DynamoErrorMapper::from_model_error(e),
                Tx2pcError::OutcomeUnknown(msg) => {
                    DynamoErrorMapper::from_model_error(model::Error::outcome_unknown(msg))
                }
                Tx2pcError::Internal(msg) => {
                    DynamoError::new(DynamoErrorCode::InternalServerError, msg)
                }
                Tx2pcError::PartitionMoved(_) => DynamoError::transaction_canceled_for_reasons(
                    req.items.len(),
                    &[(
                        0,
                        CancellationCode::TransactionConflict,
                        "partition moved during 2PC retry".to_owned(),
                    )],
                ),
            }
        })
    }
}
