//! DynamoDB JSON 1.0 error classification for canonical [`transport::table_2pc::Tx2pcError`].

use crate::table::error::{CancellationCode, DynamoError, DynamoErrorCode, DynamoErrorMapper};
use contracts::table::{
    ConditionCheck, TableConflict, TableConflictReason, TransactWriteAction, TransactWriteReq,
};
use transport::table_2pc::{Tx2pcCancelKind, Tx2pcError};

pub(super) fn map_tx2pc_error(
    err: Tx2pcError,
    resolver_err: Option<DynamoError>,
    req: &TransactWriteReq,
) -> DynamoError {
    if let Some(dynamo_err) = resolver_err {
        return dynamo_err;
    }
    match err {
        Tx2pcError::Validation(msg) => DynamoError::validation(msg),
        Tx2pcError::SingleParticipant(e) => map_single_tx_error(e, &req.items),
        Tx2pcError::Canceled {
            total_items,
            failures,
        } => {
            let mapped: Vec<(usize, CancellationCode, String)> = failures
                .into_iter()
                .map(|f| (f.index, map_cancel_kind(f.kind), f.message))
                .collect();
            DynamoError::transaction_canceled_for_reasons(total_items, &mapped)
        }
        Tx2pcError::Request(e) => DynamoErrorMapper::from_model_error(e),
        Tx2pcError::OutcomeUnknown(msg) => {
            DynamoErrorMapper::from_model_error(model::Error::outcome_unknown(msg))
        }
        Tx2pcError::Internal(msg) => DynamoError::new(DynamoErrorCode::InternalServerError, msg),
        Tx2pcError::PartitionMoved(_) => DynamoError::transaction_canceled_for_reasons(
            req.items.len(),
            &[(
                0,
                CancellationCode::TransactionConflict,
                "partition moved during 2PC retry".to_owned(),
            )],
        ),
    }
}

pub(super) const fn map_cancel_kind(kind: Tx2pcCancelKind) -> CancellationCode {
    match kind {
        Tx2pcCancelKind::ConditionalCheckFailed => CancellationCode::ConditionalCheckFailed,
        Tx2pcCancelKind::TransactionConflict => CancellationCode::TransactionConflict,
        Tx2pcCancelKind::ProvisionedThroughputExceeded => {
            CancellationCode::ProvisionedThroughputExceeded
        }
        Tx2pcCancelKind::ValidationError => CancellationCode::ValidationError,
    }
}

/// Maps a single-partition `TransactWriteItems` failure. The participant applies the whole
/// transaction atomically, so a `Conflict` is a definite cancellation.
pub(super) fn map_single_tx_error(
    err: model::Error,
    items: &[std::sync::Arc<TransactWriteAction>],
) -> DynamoError {
    let cancel = match &err {
        model::Error::Conflict(msg) => {
            CancellationCode::for_conflict(TableConflictReason::classify(msg))
                .map(|code| (code, msg.to_string()))
        }
        _ => None,
    };
    match cancel {
        Some((code, msg)) => {
            let failures: Vec<_> = failing_items(&err, items)
                .into_iter()
                .map(|index| (index, code, msg.clone()))
                .collect();
            let mut error = DynamoError::transaction_canceled_for_reasons(items.len(), &failures);
            error.message = format!("Transaction cancelled: {msg}");
            error
        }
        None => DynamoErrorMapper::from_model_error(err),
    }
}

/// Indices of the items that can have caused a single-partition cancellation.
fn failing_items(err: &model::Error, items: &[std::sync::Arc<TransactWriteAction>]) -> Vec<usize> {
    let condition_kind = |action: &TransactWriteAction| match action {
        TransactWriteAction::ConditionCheck { .. } => Some(ConditionCheck::TxConditionCheck),
        TransactWriteAction::Put {
            condition: Some(_), ..
        } => Some(ConditionCheck::TxPut),
        TransactWriteAction::Update {
            condition: Some(_), ..
        } => Some(ConditionCheck::TxUpdate),
        TransactWriteAction::Delete {
            condition: Some(_), ..
        } => Some(ConditionCheck::TxDelete),
        _ => None,
    };
    if let Some(TableConflict::Condition(kind)) = TableConflict::of(err) {
        let candidates: Vec<usize> = items
            .iter()
            .enumerate()
            .filter(|(_, action)| condition_kind(action) == Some(kind))
            .map(|(index, _)| index)
            .collect();
        if !candidates.is_empty() {
            return candidates;
        }
    }
    (0..items.len()).collect()
}
